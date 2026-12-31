//! Pure-Rust SQLite-compatible date/time functions (`julianday`, `unixepoch`, `strftime`,
//! `date`, `time`, `datetime`) using proleptic Gregorian calendar arithmetic.

use std::fmt::Write as _;

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Value};

use super::now_micros;

/// Julian day number at Unix epoch `1970-01-01 00:00:00 UTC`.
const UNIX_EPOCH_JD: f64 = 2_440_587.5;
const SECS_PER_DAY: i64 = 86_400;
const MICROS_PER_SEC: i64 = 1_000_000;

/// Howard Hinnant's civil-to-days algorithm: days since `1970-01-01`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm: `(year, month 1..=12, day 1..=31)`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Internal UTC timestamp represented as `(unix_secs, subsec_micros 0..999_999)`.
#[derive(Clone, Copy, Debug)]
struct UtcTime {
    secs: i64,
    micros: u32,
}

impl UtcTime {
    fn from_unix_micros(us: i64) -> Self {
        let secs = us.div_euclid(MICROS_PER_SEC);
        let rem = us.rem_euclid(MICROS_PER_SEC);
        Self {
            secs,
            micros: u32::try_from(rem).unwrap_or(0),
        }
    }

    fn from_unix_secs_f64(s: f64) -> Option<Self> {
        if !s.is_finite() {
            return None;
        }
        let whole = s.floor();
        let frac = ((s - whole) * 1_000_000.0).round();
        #[allow(clippy::cast_possible_truncation)]
        let mut secs = whole as i64;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let mut micros = frac.max(0.0) as u32;
        if micros >= 1_000_000 {
            secs = secs.saturating_add(1);
            micros -= 1_000_000;
        }
        Some(Self { secs, micros })
    }

    fn from_julian_day(jd: f64) -> Option<Self> {
        if !jd.is_finite() {
            return None;
        }
        Self::from_unix_secs_f64((jd - UNIX_EPOCH_JD) * 86_400.0)
    }

    #[allow(clippy::cast_precision_loss)]
    fn to_julian_day(self) -> f64 {
        let secs_f = self.secs as f64 + f64::from(self.micros) / 1_000_000.0;
        secs_f / 86_400.0 + UNIX_EPOCH_JD
    }

    #[allow(clippy::cast_precision_loss)]
    fn to_unix_f64(self) -> f64 {
        self.secs as f64 + f64::from(self.micros) / 1_000_000.0
    }

    fn decompose(self) -> (i64, u32, u32, u32, u32, u32, u32) {
        let days = self.secs.div_euclid(SECS_PER_DAY);
        let tod = self.secs.rem_euclid(SECS_PER_DAY);
        let (y, m, d) = civil_from_days(days);
        let hour = u32::try_from(tod / 3600).unwrap_or(0);
        let min = u32::try_from((tod % 3600) / 60).unwrap_or(0);
        let sec = u32::try_from(tod % 60).unwrap_or(0);
        (y, m, d, hour, min, sec, self.micros)
    }

    fn from_parts(
        year: i64,
        month: u32,
        day: u32,
        hour: u32,
        min: u32,
        sec: u32,
        micros: u32,
    ) -> Self {
        let days = days_from_civil(year, month, day);
        let secs = days
            .saturating_mul(SECS_PER_DAY)
            .saturating_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec));
        Self { secs, micros }
    }

    /// Day of week: 0 = Sunday .. 6 = Saturday (`1970-01-01` was Thursday = 4).
    fn weekday(self) -> u32 {
        let days = self.secs.div_euclid(SECS_PER_DAY);
        u32::try_from((days + 4).rem_euclid(7)).unwrap_or(0)
    }

    /// 1-based day of year (`1..=366`).
    fn day_of_year(self) -> u32 {
        let days = self.secs.div_euclid(SECS_PER_DAY);
        let (y, _, _) = civil_from_days(days);
        let jan1 = days_from_civil(y, 1, 1);
        u32::try_from(days - jan1 + 1).unwrap_or(1)
    }
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32, u32, i64)> {
    // Parse `HH:MM[:SS[.fff]][Z|+HH:MM|-HH:MM]` returning `(h, m, s, micros, tz_offset_secs)`.
    let s = s.trim();
    let (time_part, tz_secs) = if let Some(stripped) = s.strip_suffix(['Z', 'z']) {
        (stripped, 0_i64)
    } else if s.len() >= 6
        && let Some(sign_pos) = s.len().checked_sub(6)
        && matches!(s.as_bytes()[sign_pos], b'+' | b'-')
        && s.as_bytes()[sign_pos + 3] == b':'
    {
        let sign = if s.as_bytes()[sign_pos] == b'-' {
            -1_i64
        } else {
            1_i64
        };
        let th: i64 = s[sign_pos + 1..sign_pos + 3].parse().ok()?;
        let tm: i64 = s[sign_pos + 4..sign_pos + 6].parse().ok()?;
        if th > 23 || tm > 59 {
            return None;
        }
        (&s[..sign_pos], sign * (th * 3600 + tm * 60))
    } else {
        (s, 0_i64)
    };

    let mut parts = time_part.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let min: u32 = parts.next()?.parse().ok()?;
    let sec_part = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let (sec, micros) = if let Some(sp) = sec_part {
        if let Some((sec_s, frac_s)) = sp.split_once('.') {
            let sec: u32 = sec_s.parse().ok()?;
            let mut frac_us = 0_u32;
            let mut scale = 100_000_u32;
            for b in frac_s.bytes().take(6) {
                if !b.is_ascii_digit() {
                    return None;
                }
                frac_us += u32::from(b - b'0') * scale;
                scale /= 10;
            }
            (sec, frac_us)
        } else {
            (sp.parse().ok()?, 0)
        }
    } else {
        (0, 0)
    };
    if hour > 24 || min > 59 || sec > 59 || (hour == 24 && (min > 0 || sec > 0 || micros > 0)) {
        return None;
    }
    Some((hour, min, sec, micros, tz_secs))
}

fn parse_iso_datetime(raw: &str) -> Option<UtcTime> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("now") {
        return Some(UtcTime::from_unix_micros(now_micros()));
    }
    // Time-only `HH:MM[:SS[.fff]]` defaults to `2000-01-01` per SQLite.
    if s.len() >= 5 && s.as_bytes()[2] == b':' {
        let (h, m, sec, us, tz) = parse_hms(s)?;
        let mut t = UtcTime::from_parts(2000, 1, 1, h, m, sec, us);
        t.secs = t.secs.saturating_sub(tz);
        return Some(t);
    }
    // Date or datetime: `YYYY-MM-DD[ |T HH:MM[:SS[.fff]][tz]]`
    let (date_str, time_opt) = if let Some(pos) = s.find([' ', 'T', 't']) {
        (&s[..pos], Some(s[pos + 1..].trim()))
    } else {
        (s, None)
    };
    let mut dparts = date_str.split('-');
    let year: i64 = dparts.next()?.parse().ok()?;
    let month: u32 = dparts.next()?.parse().ok()?;
    let day: u32 = dparts.next()?.parse().ok()?;
    if dparts.next().is_some() {
        return None;
    }
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let (h, m, sec, us, tz) = if let Some(ts) = time_opt {
        parse_hms(ts)?
    } else {
        (0, 0, 0, 0, 0)
    };
    let mut t = UtcTime::from_parts(year, month, day, h, m, sec, us);
    t.secs = t.secs.saturating_sub(tz);
    Some(t)
}

fn apply_modifier(mut utc: UtcTime, raw_mod: &str, subsec: &mut bool) -> Option<UtcTime> {
    let modifier = raw_mod.trim().to_ascii_lowercase();
    match modifier.as_str() {
        "utc" | "localtime" | "auto" | "unixepoch" => return Some(utc),
        "subsec" | "subsecond" => {
            *subsec = true;
            return Some(utc);
        }
        "start of year" => {
            let (year, _, _, _, _, _, _) = utc.decompose();
            return Some(UtcTime::from_parts(year, 1, 1, 0, 0, 0, 0));
        }
        "start of month" => {
            let (year, mo, _, _, _, _, _) = utc.decompose();
            return Some(UtcTime::from_parts(year, mo, 1, 0, 0, 0, 0));
        }
        "start of day" => {
            let (year, mo, day, _, _, _, _) = utc.decompose();
            return Some(UtcTime::from_parts(year, mo, day, 0, 0, 0, 0));
        }
        _ => {}
    }
    if let Some(rest) = modifier.strip_prefix("weekday ") {
        let target: u32 = rest.trim().parse().ok()?;
        if target > 6 {
            return None;
        }
        let cur = utc.weekday();
        let delta = i64::from((target + 7 - cur) % 7);
        utc.secs = utc.secs.saturating_add(delta * SECS_PER_DAY);
        return Some(utc);
    }
    // Relative offset: `[+-]N <unit>`
    let mut parts = modifier.split_whitespace();
    let num_str = parts.next()?;
    let unit = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let val: f64 = num_str.parse().ok()?;
    if !val.is_finite() {
        return None;
    }
    match unit {
        "second" | "seconds" => UtcTime::from_unix_secs_f64(utc.to_unix_f64() + val),
        "minute" | "minutes" => UtcTime::from_unix_secs_f64(utc.to_unix_f64() + val * 60.0),
        "hour" | "hours" => UtcTime::from_unix_secs_f64(utc.to_unix_f64() + val * 3600.0),
        "day" | "days" => UtcTime::from_unix_secs_f64(utc.to_unix_f64() + val * 86_400.0),
        "month" | "months" => {
            #[allow(clippy::cast_possible_truncation)]
            let whole = val.trunc() as i64;
            let frac_days = (val - val.trunc()) * 30.0;
            let (year, mo, day, hour, min, sec, us) = utc.decompose();
            let total_months = year * 12 + (i64::from(mo) - 1) + whole;
            let ny = total_months.div_euclid(12);
            let nmo = u32::try_from(total_months.rem_euclid(12) + 1).unwrap_or(1);
            let max_d = days_in_month(ny, nmo);
            let extra_days = if day > max_d {
                i64::from(day - max_d)
            } else {
                0
            };
            let mut out = UtcTime::from_parts(ny, nmo, day.min(max_d), hour, min, sec, us);
            out.secs = out.secs.saturating_add(extra_days * SECS_PER_DAY);
            if frac_days == 0.0 {
                Some(out)
            } else {
                UtcTime::from_unix_secs_f64(out.to_unix_f64() + frac_days * 86_400.0)
            }
        }
        "year" | "years" => {
            #[allow(clippy::cast_possible_truncation)]
            let whole = val.trunc() as i64;
            let frac_days = (val - val.trunc()) * 365.0;
            let (year, mo, day, hour, min, sec, us) = utc.decompose();
            let ny = year + whole;
            let max_d = days_in_month(ny, mo);
            let extra_days = if day > max_d {
                i64::from(day - max_d)
            } else {
                0
            };
            let mut out = UtcTime::from_parts(ny, mo, day.min(max_d), hour, min, sec, us);
            out.secs = out.secs.saturating_add(extra_days * SECS_PER_DAY);
            if frac_days == 0.0 {
                Some(out)
            } else {
                UtcTime::from_unix_secs_f64(out.to_unix_f64() + frac_days * 86_400.0)
            }
        }
        _ => None,
    }
}

fn resolve_datetime(args: &[Value]) -> Result<Option<(UtcTime, bool)>, HpqlError> {
    if args.is_empty() {
        return Ok(Some((UtcTime::from_unix_micros(now_micros()), false)));
    }
    if args.iter().any(|v| matches!(v, Value::Null)) {
        return Ok(None);
    }
    let mods: Vec<&str> = args[1..]
        .iter()
        .map(|v| match v {
            Value::Str(s) => Ok(s.as_str()),
            _ => Err(HpqlError::TypeMismatch {
                expected: "str modifier".to_owned(),
                actual: "non-string datetime modifier".to_owned(),
            }),
        })
        .collect::<Result<_, _>>()?;

    let has_unixepoch = mods
        .first()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("unixepoch"));
    let has_auto = mods
        .first()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("auto"));

    let mut subsec = false;
    let base = match &args[0] {
        Value::Timestamp(us) => Some(UtcTime::from_unix_micros(*us)),
        Value::Date(days) => Some(UtcTime {
            secs: i64::from(*days) * SECS_PER_DAY,
            micros: 0,
        }),
        Value::I64(n) => {
            #[allow(clippy::cast_precision_loss)]
            let f = *n as f64;
            if has_unixepoch || (has_auto && !((0.0..=5_373_484.5).contains(&f))) {
                Some(UtcTime {
                    secs: *n,
                    micros: 0,
                })
            } else {
                UtcTime::from_julian_day(f)
            }
        }
        Value::I32(n) => {
            let f = f64::from(*n);
            if has_unixepoch {
                Some(UtcTime {
                    secs: i64::from(*n),
                    micros: 0,
                })
            } else {
                UtcTime::from_julian_day(f)
            }
        }
        Value::F64(f) => {
            if has_unixepoch || (has_auto && !((0.0..=5_373_484.5).contains(f))) {
                UtcTime::from_unix_secs_f64(*f)
            } else {
                UtcTime::from_julian_day(*f)
            }
        }
        Value::Str(s) => {
            if has_unixepoch && let Ok(f) = s.trim().parse::<f64>() {
                UtcTime::from_unix_secs_f64(f)
            } else {
                parse_iso_datetime(s)
            }
        }
        _ => None,
    };

    let Some(mut t) = base else {
        return Ok(None);
    };
    for m in mods {
        let Some(next) = apply_modifier(t, m, &mut subsec) else {
            return Ok(None);
        };
        t = next;
    }
    Ok(Some((t, subsec)))
}

#[allow(clippy::too_many_lines)]
fn format_strftime(fmt: &str, utc: UtcTime) -> Result<String, HpqlError> {
    let (year, mo, day, hour, min, sec, us) = utc.decompose();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') | None => out.push('%'),
            Some('Y') => {
                let _ = write!(out, "{year:04}");
            }
            Some('m') => {
                let _ = write!(out, "{mo:02}");
            }
            Some('d') => {
                let _ = write!(out, "{day:02}");
            }
            Some('H') => {
                let _ = write!(out, "{hour:02}");
            }
            Some('M') => {
                let _ = write!(out, "{min:02}");
            }
            Some('S') => {
                let _ = write!(out, "{sec:02}");
            }
            Some('s') => {
                let _ = write!(out, "{}", utc.secs);
            }
            Some('f') => {
                let ms = us / 1_000;
                let _ = write!(out, "{sec:02}.{ms:03}");
            }
            Some('w') => {
                let _ = write!(out, "{}", utc.weekday());
            }
            Some('j') => {
                let _ = write!(out, "{:03}", utc.day_of_year());
            }
            Some('J') => {
                let _ = write!(out, "{:.10}", utc.to_julian_day());
            }
            Some('W') => {
                let doy = utc.day_of_year();
                let dow_mon = (utc.weekday() + 6) % 7; // 0=Mon..6=Sun
                let week = (doy + 6 - dow_mon) / 7;
                let _ = write!(out, "{week:02}");
            }
            Some('U') => {
                let doy = utc.day_of_year();
                let week = (doy + 6 - utc.weekday()) / 7;
                let _ = write!(out, "{week:02}");
            }
            Some('u') => {
                let iso_dow = if utc.weekday() == 0 { 7 } else { utc.weekday() };
                let _ = write!(out, "{iso_dow}");
            }
            Some('F') => {
                let _ = write!(out, "{year:04}-{mo:02}-{day:02}");
            }
            Some('T') => {
                let _ = write!(out, "{hour:02}:{min:02}:{sec:02}");
            }
            Some('R') => {
                let _ = write!(out, "{hour:02}:{min:02}");
            }
            Some('e') => {
                let _ = write!(out, "{day:2}");
            }
            Some('k') => {
                let _ = write!(out, "{hour:2}");
            }
            Some('I') => {
                let h12 = match hour % 12 {
                    0 => 12,
                    rem => rem,
                };
                let _ = write!(out, "{h12:02}");
            }
            Some('l') => {
                let h12 = match hour % 12 {
                    0 => 12,
                    rem => rem,
                };
                let _ = write!(out, "{h12:2}");
            }
            Some('p') => {
                out.push_str(if hour < 12 { "AM" } else { "PM" });
            }
            Some('P') => {
                out.push_str(if hour < 12 { "am" } else { "pm" });
            }
            Some(other) => {
                out.push('%');
                out.push(other);
            }
        }
    }
    charge(out.len(), 1)?;
    Ok(out)
}

pub(crate) fn evaluate(name: &str, values: &[Value]) -> Result<Value, HpqlError> {
    charge(0, 1 + values.len())?;
    match name {
        "julianday" => Ok(match resolve_datetime(values)? {
            Some((t, _)) => Value::F64(t.to_julian_day()),
            None => Value::Null,
        }),
        "unixepoch" => Ok(match resolve_datetime(values)? {
            Some((t, true)) => Value::F64(t.to_unix_f64()),
            Some((t, false)) => Value::I64(t.secs),
            None => Value::Null,
        }),
        "strftime" => {
            let Some(fmt_val) = values.first() else {
                return Err(HpqlError::Syntax {
                    offset: 0,
                    message: "strftime() requires at least 1 argument".to_owned(),
                });
            };
            let Value::Str(fmt) = fmt_val else {
                return if matches!(fmt_val, Value::Null) {
                    Ok(Value::Null)
                } else {
                    Err(HpqlError::TypeMismatch {
                        expected: "str".to_owned(),
                        actual: "non-string format in strftime()".to_owned(),
                    })
                };
            };
            Ok(match resolve_datetime(&values[1..])? {
                Some((t, _)) => Value::Str(format_strftime(fmt, t)?),
                None => Value::Null,
            })
        }
        "date" => Ok(match resolve_datetime(values)? {
            Some((t, _)) => Value::Str(format_strftime("%Y-%m-%d", t)?),
            None => Value::Null,
        }),
        "time" => Ok(match resolve_datetime(values)? {
            Some((t, true)) => Value::Str(format_strftime("%H:%M:%f", t)?),
            Some((t, false)) => Value::Str(format_strftime("%H:%M:%S", t)?),
            None => Value::Null,
        }),
        "datetime" => Ok(match resolve_datetime(values)? {
            Some((t, true)) => Value::Str(format_strftime("%Y-%m-%d %H:%M:%f", t)?),
            Some((t, false)) => Value::Str(format_strftime("%Y-%m-%d %H:%M:%S", t)?),
            None => Value::Null,
        }),
        _ => Err(HpqlError::Syntax {
            offset: 0,
            message: format!("unknown datetime function `{name}`"),
        }),
    }
}
