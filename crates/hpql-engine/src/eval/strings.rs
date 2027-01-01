//! String offsets in SQL are one-based. Text positions count characters,
//! whereas `LENGTH` / `OCTET_LENGTH` returns byte counts for strings and binary data.

use super::{HpqlError, Value, charge, float_number};

fn integer(v: &Value) -> Result<i64, HpqlError> {
    match v {
        Value::I64(n) => Ok(*n),
        Value::I32(n) => Ok(i64::from(*n)),
        Value::Bool(b) => Ok(i64::from(*b)),
        _ => Err(HpqlError::TypeMismatch {
            expected: "integer".into(),
            actual: "non-integer argument".into(),
        }),
    }
}

fn signed_str(raw: &str) -> Result<Value, HpqlError> {
    charge(0, 1 + raw.len() / 64)?;
    let s = raw.trim_start();
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    let len = digits.bytes().take_while(u8::is_ascii_digit).count();
    if len == 0 {
        return Ok(Value::I64(0));
    }
    let prefix = &s[..s.len() - digits.len() + len];
    Ok(Value::I64(prefix.parse().unwrap_or_else(|_| {
        if prefix.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        }
    })))
}

fn signed(v: &Value) -> Result<Value, HpqlError> {
    match v {
        Value::Null => Ok(Value::Null),
        Value::I64(n) => Ok(Value::I64(*n)),
        Value::I32(n) => Ok(Value::I64(i64::from(*n))),
        Value::Bool(b) => Ok(Value::I64(i64::from(*b))),
        Value::F64(f) => {
            #[allow(clippy::cast_possible_truncation)]
            let n = if f.is_nan() {
                0
            } else if *f >= 9_223_372_036_854_775_808.0 {
                i64::MAX
            } else if *f <= -9_223_372_036_854_775_808.0 {
                i64::MIN
            } else {
                f.trunc() as i64
            };
            Ok(Value::I64(n))
        }
        Value::Decimal { mantissa, scale } => {
            let div = 10_i128.saturating_pow(u32::from(*scale));
            let n = if div == 0 { 0 } else { *mantissa / div };
            Ok(Value::I64(i64::try_from(n).unwrap_or(if n < 0 {
                i64::MIN
            } else {
                i64::MAX
            })))
        }
        Value::Str(s) | Value::Json(s) => signed_str(s),
        Value::Bytes(b) => {
            let s = String::from_utf8_lossy(b);
            signed_str(&s)
        }
        _ => integer(v).map(Value::I64),
    }
}

fn cast_real_str(raw: &str) -> Result<Value, HpqlError> {
    charge(0, 1 + raw.len() / 64)?;
    let s = raw.trim_start();
    // SQLite parses the longest leading numeric float prefix, defaulting to 0.0.
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        i += 1;
    }
    let mut has_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        has_digit = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_digit = true;
            i += 1;
        }
    }
    if has_digit && i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let save = i;
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            i = save;
        }
    }
    if !has_digit {
        return Ok(Value::F64(0.0));
    }
    let val = s[..i].parse::<f64>().unwrap_or(0.0);
    Ok(Value::F64(if val.is_finite() { val } else { 0.0 }))
}

fn cast_real(v: &Value) -> Result<Value, HpqlError> {
    match v {
        Value::Null => Ok(Value::Null),
        Value::F64(f) => Ok(Value::F64(*f)),
        Value::I32(n) => Ok(Value::F64(f64::from(*n))),
        #[allow(clippy::cast_precision_loss)]
        Value::I64(n) => Ok(Value::F64(*n as f64)),
        Value::Bool(b) => Ok(Value::F64(f64::from(u8::from(*b)))),
        Value::Decimal { .. } => Ok(Value::F64(float_number(v)?)),
        Value::Str(s) | Value::Json(s) => cast_real_str(s),
        Value::Bytes(b) => {
            let s = String::from_utf8_lossy(b);
            cast_real_str(&s)
        }
        _ => Ok(Value::F64(0.0)),
    }
}

pub(crate) fn value_to_text(v: &Value) -> Result<String, HpqlError> {
    let out = match v {
        Value::Str(s) | Value::Json(s) => s.clone(),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Value::Bool(b) => if *b { "1" } else { "0" }.to_owned(),
        Value::I32(n) => n.to_string(),
        Value::I64(n) => n.to_string(),
        Value::F64(f) => {
            if super::is_sqlite_mode() {
                super::format_sqlite_f64(*f)
            } else {
                format!("{f}")
            }
        }
        Value::Decimal { mantissa, scale } => {
            if *scale == 0 {
                mantissa.to_string()
            } else {
                let sign = if *mantissa < 0 { "-" } else { "" };
                let digits = mantissa.unsigned_abs().to_string();
                let s = usize::from(*scale);
                if digits.len() <= s {
                    format!("{sign}0.{}{digits}", "0".repeat(s - digits.len()))
                } else {
                    let split = digits.len() - s;
                    format!("{sign}{}.{}", &digits[..split], &digits[split..])
                }
            }
        }
        Value::Uuid(u) => u.to_string(),
        Value::Timestamp(t) => t.to_string(),
        Value::Date(d) => d.to_string(),
        Value::Null => String::new(),
        other => format!("{other:?}"),
    };
    charge(out.len(), 1)?;
    Ok(out)
}

fn cast_blob(v: &Value) -> Result<Value, HpqlError> {
    match v {
        Value::Null => Ok(Value::Null),
        Value::Bytes(b) => {
            charge(b.len(), 1)?;
            Ok(Value::Bytes(b.clone()))
        }
        other => {
            let s = value_to_text(other)?;
            Ok(Value::Bytes(s.into_bytes()))
        }
    }
}

fn cast_numeric_sqlite_str(s: &str) -> Result<Value, HpqlError> {
    charge(0, 1 + s.len() / 64)?;
    let f = super::parse_sqlite_leading_f64(s);
    if f.is_finite()
        && f.fract() == 0.0
        && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&f)
    {
        // Preserve full 64-bit integer precision if leading prefix is a plain integer.
        let trimmed = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
        let digits = trimmed.strip_prefix(['-', '+']).unwrap_or(trimmed);
        let len = digits.bytes().take_while(u8::is_ascii_digit).count();
        let next_byte = digits.as_bytes().get(len).copied();
        if len > 0 && !matches!(next_byte, Some(b'.' | b'e' | b'E')) {
            let prefix = &trimmed[..trimmed.len() - digits.len() + len];
            if let Ok(i) = prefix.parse::<i64>() {
                return Ok(Value::I64(i));
            }
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        let i = f as i64;
        #[allow(clippy::cast_precision_loss, clippy::float_cmp)]
        if (i as f64) == f {
            return Ok(Value::I64(i));
        }
    }
    Ok(Value::F64(if f.is_finite() { f } else { 0.0 }))
}

fn cast_numeric(v: &Value) -> Result<Value, HpqlError> {
    if super::is_sqlite_mode() {
        return match v {
            Value::Null | Value::I32(_) | Value::I64(_) | Value::Decimal { .. } => Ok(v.clone()),
            Value::Bool(b) => Ok(Value::I64(i64::from(*b))),
            Value::F64(f) => {
                if f.is_finite()
                    && f.fract() == 0.0
                    && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(f)
                {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
                    let i = *f as i64;
                    #[allow(clippy::cast_precision_loss, clippy::float_cmp)]
                    if (i as f64) == *f {
                        return Ok(Value::I64(i));
                    }
                }
                Ok(Value::F64(*f))
            }
            Value::Str(s) | Value::Json(s) => cast_numeric_sqlite_str(s),
            Value::Bytes(b) => {
                let s = String::from_utf8_lossy(b);
                cast_numeric_sqlite_str(&s)
            }
            other => cast_real(other),
        };
    }
    match v {
        Value::Null | Value::I32(_) | Value::I64(_) | Value::F64(_) | Value::Decimal { .. } => {
            Ok(v.clone())
        }
        Value::Bool(b) => Ok(Value::I64(i64::from(*b))),
        Value::Str(s) | Value::Json(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                return Ok(Value::I64(i));
            }
            if let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
            {
                return Ok(Value::F64(f));
            }
            cast_real(v)
        }
        other => cast_real(other),
    }
}

fn sqlite_slice_bounds(total_len: usize, pos: i64, len: Option<i64>) -> (usize, usize) {
    let total = i128::try_from(total_len).unwrap_or(i128::MAX);
    let mut start: i128 = match pos.cmp(&0) {
        std::cmp::Ordering::Greater => i128::from(pos) - 1,
        std::cmp::Ordering::Less => total + i128::from(pos),
        std::cmp::Ordering::Equal => -1,
    };
    let mut count: i128 = match len {
        None => total.saturating_sub(start.max(0)),
        Some(l) if l < 0 => {
            let take = -i128::from(l);
            start -= take;
            take
        }
        Some(l) => i128::from(l),
    };
    if start < 0 {
        count += start;
        start = 0;
    }
    if count <= 0 || start >= total {
        return (0, 0);
    }
    let end = (start + count).min(total);
    let s = usize::try_from(start).unwrap_or(total_len);
    let e = usize::try_from(end).unwrap_or(total_len);
    (s, e)
}

fn substring_sqlite(s: &str, pos: i64, len: Option<i64>) -> Result<Value, HpqlError> {
    charge(0, 1 + s.len() / 64)?;
    let char_count = s.chars().count();
    let (start_c, end_c) = sqlite_slice_bounds(char_count, pos, len);
    if start_c >= end_c {
        return Ok(Value::Str(String::new()));
    }
    let start_b = s
        .char_indices()
        .nth(start_c)
        .map_or(s.len(), |(idx, _)| idx);
    let end_b = if end_c >= char_count {
        s.len()
    } else {
        s.char_indices().nth(end_c).map_or(s.len(), |(idx, _)| idx)
    };
    charge(end_b.saturating_sub(start_b), 0)?;
    Ok(Value::Str(s[start_b..end_b].to_owned()))
}

fn substring_bytes_sqlite(b: &[u8], pos: i64, len: Option<i64>) -> Result<Value, HpqlError> {
    charge(0, 1 + b.len() / 64)?;
    let (start, end) = sqlite_slice_bounds(b.len(), pos, len);
    if start >= end {
        return Ok(Value::Bytes(Vec::new()));
    }
    charge(end - start, 0)?;
    Ok(Value::Bytes(b[start..end].to_vec()))
}

fn substring(s: &str, pos: i64, len: i64) -> Result<Value, HpqlError> {
    charge(0, 1 + s.len() / 64)?;
    let offset = match pos {
        1.. => pos - 1,
        0 => return Ok(Value::Str(String::new())),
        _ => i64::try_from(s.chars().count()).unwrap_or(i64::MAX) + pos,
    };
    let Some(tail) = usize::try_from(offset)
        .ok()
        .and_then(|i| s.char_indices().nth(i))
        .map(|(i, _)| &s[i..])
    else {
        return Ok(Value::Str(String::new()));
    };
    let count = usize::try_from(len.max(0)).unwrap_or(usize::MAX);
    let end = if count >= tail.len() {
        tail.len()
    } else {
        tail.char_indices()
            .nth(count)
            .map_or(tail.len(), |(i, _)| i)
    };
    charge(end, 0)?;
    Ok(Value::Str(tail[..end].to_owned()))
}

fn trim_str(s: &str, chars: Option<&str>, left: bool, right: bool) -> Result<Value, HpqlError> {
    let set_len = chars.map_or(0, str::len);
    charge(s.len(), 1 + (s.len().saturating_add(set_len)) / 64)?;
    let out = match chars {
        None if super::is_sqlite_mode() => match (left, right) {
            (true, true) => s.trim_matches(' '),
            (true, false) => s.trim_start_matches(' '),
            (false, true) => s.trim_end_matches(' '),
            (false, false) => s,
        },
        None => match (left, right) {
            (true, true) => s.trim(),
            (true, false) => s.trim_start(),
            (false, true) => s.trim_end(),
            (false, false) => s,
        },
        Some(set) if set.len() <= 8 => {
            let pat = |c: char| set.contains(c);
            match (left, right) {
                (true, true) => s.trim_matches(pat),
                (true, false) => s.trim_start_matches(pat),
                (false, true) => s.trim_end_matches(pat),
                (false, false) => s,
            }
        }
        Some(set) => {
            // O(|set| + |s|) membership lookup instead of O(|s| * |set|).
            let mut ascii = [false; 128];
            let mut non_ascii: Option<std::collections::HashSet<char>> = None;
            for ch in set.chars() {
                hpql_core::budget::check_interrupt()?;
                if ch.is_ascii() {
                    ascii[ch as usize] = true;
                } else {
                    non_ascii.get_or_insert_with(Default::default).insert(ch);
                }
            }
            let pat = |c: char| {
                if c.is_ascii() {
                    ascii[c as usize]
                } else {
                    non_ascii.as_ref().is_some_and(|m| m.contains(&c))
                }
            };
            match (left, right) {
                (true, true) => s.trim_matches(pat),
                (true, false) => s.trim_start_matches(pat),
                (false, true) => s.trim_end_matches(pat),
                (false, false) => s,
            }
        }
    };
    Ok(Value::Str(out.to_owned()))
}

fn replace_str(s: &str, from: &str, to: &str) -> Result<Value, HpqlError> {
    charge(0, 1 + s.len() / 64)?;
    if from.is_empty() {
        charge(s.len(), 0)?;
        return Ok(Value::Str(s.to_owned()));
    }
    // Pre-compute exact output length so pathological expansions fail closed under the budget.
    let matches = s.matches(from).count();
    let out_len = s
        .len()
        .saturating_sub(matches.saturating_mul(from.len()))
        .saturating_add(matches.saturating_mul(to.len()));
    charge(out_len, 1 + matches)?;
    Ok(Value::Str(s.replace(from, to)))
}

fn encode_hex(bytes: &[u8]) -> Result<Value, HpqlError> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let out_len = bytes.len().saturating_mul(2);
    charge(out_len, 1 + bytes.len() / 64)?;
    let mut out = String::with_capacity(out_len);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    Ok(Value::Str(out))
}

fn random_blob(n: i64) -> Result<Value, HpqlError> {
    let len = usize::try_from(n.max(1)).unwrap_or(usize::MAX);
    charge(len, 1 + len / 64)?;
    let mut buf = vec![0u8; len];
    hpql_crypto::fill_random(&mut buf);
    Ok(Value::Bytes(buf))
}

const MAX_ZEROBLOB_BYTES: usize = 256 * 1024 * 1024;

fn zero_blob(n: i64) -> Result<Value, HpqlError> {
    if n <= 0 {
        return Ok(Value::Bytes(Vec::new()));
    }
    let len = usize::try_from(n).unwrap_or(usize::MAX);
    if len > MAX_ZEROBLOB_BYTES {
        return Err(HpqlError::ResourceLimit(
            "zeroblob size exceeds limit".to_owned(),
        ));
    }
    charge(len, 1 + len / 64)?;
    Ok(Value::Bytes(vec![0u8; len]))
}

#[allow(clippy::too_many_lines)]
fn eval_printf(values: &[Value]) -> Result<Value, HpqlError> {
    let Some(first) = values.first() else {
        return Err(HpqlError::Syntax {
            offset: 0,
            message: "printf() expects at least 1 argument".to_owned(),
        });
    };
    if matches!(first, Value::Null) {
        return Ok(Value::Null);
    }
    let fmt = value_to_text(first)?;
    let args = &values[1..];
    let mut arg_idx = 0usize;
    let mut out = String::with_capacity(fmt.len() + 16);
    let bytes = fmt.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'%' {
            let ch = fmt[i..].chars().next().expect("valid char");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            out.push('%');
            break;
        }
        if bytes[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }
        // Parse optional flags: `-`, `+`, ` `, `0`
        let mut left_align = false;
        let mut zero_pad = false;
        let mut plus_sign = false;
        while i < bytes.len() {
            match bytes[i] {
                b'-' => left_align = true,
                b'0' => zero_pad = true,
                b'+' => plus_sign = true,
                b' ' => {}
                _ => break,
            }
            i += 1;
        }
        // Optional width (`digits` or `*`)
        let width: Option<usize> = if i < bytes.len() && bytes[i] == b'*' {
            i += 1;
            let w_val = args.get(arg_idx).unwrap_or(&Value::Null);
            arg_idx += 1;
            let n = match signed(w_val)? {
                Value::I64(n) => n,
                _ => 0,
            };
            if n < 0 {
                left_align = true;
            }
            Some(usize::try_from(n.unsigned_abs()).unwrap_or(4096).min(4096))
        } else {
            let w_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i > w_start {
                fmt[w_start..i].parse::<usize>().ok().map(|w| w.min(4096))
            } else {
                None
            }
        };
        // Optional precision (`.digits` or `.*`)
        let precision: Option<usize> = if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                i += 1;
                let p_val = args.get(arg_idx).unwrap_or(&Value::Null);
                arg_idx += 1;
                let n = match signed(p_val)? {
                    Value::I64(n) => n,
                    _ => 0,
                };
                Some(usize::try_from(n.max(0)).unwrap_or(0))
            } else {
                let p_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                Some(fmt[p_start..i].parse::<usize>().unwrap_or(0))
            }
        } else {
            None
        };
        // Optional length modifier (`l`, `ll`)
        while i < bytes.len() && bytes[i] == b'l' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        hpql_core::budget::check_interrupt()?;
        let spec_ch = fmt[i..].chars().next().expect("valid char");
        i += spec_ch.len_utf8();
        let spec = if spec_ch.is_ascii() {
            spec_ch as u8
        } else {
            // Non-ASCII character immediately after `%`: emit verbatim without splitting UTF-8.
            out.push('%');
            out.push(spec_ch);
            continue;
        };

        let val = args.get(arg_idx).unwrap_or(&Value::Null);
        arg_idx += 1;

        let formatted = match spec {
            b's' => {
                let mut s = if matches!(val, Value::Null) {
                    String::new()
                } else {
                    value_to_text(val)?
                };
                if let Some(p) = precision {
                    s = s.chars().take(p).collect();
                }
                s
            }
            b'c' => {
                let repeat = precision.unwrap_or(1);
                if repeat == 0 || matches!(val, Value::Null) {
                    String::new()
                } else {
                    let text = value_to_text(val)?;
                    if let Some(ch) = text.chars().next() {
                        let total_bytes = repeat.saturating_mul(ch.len_utf8());
                        if total_bytes > 64 * 1024 * 1024 {
                            return Err(HpqlError::ResourceLimit(
                                "printf output exceeds maximum length".into(),
                            ));
                        }
                        charge(total_bytes, 1 + repeat / 64)?;
                        let mut s = String::with_capacity(total_bytes);
                        for _ in 0..repeat {
                            s.push(ch);
                        }
                        s
                    } else {
                        String::new()
                    }
                }
            }
            b'd' | b'i' => {
                let n = match signed(val)? {
                    Value::I64(n) => n,
                    _ => 0,
                };
                if plus_sign && n >= 0 {
                    format!("+{n}")
                } else {
                    format!("{n}")
                }
            }
            b'u' => {
                let n = match signed(val)? {
                    Value::I64(n) => n.cast_unsigned(),
                    _ => 0,
                };
                format!("{n}")
            }
            b'o' => {
                let n = match signed(val)? {
                    Value::I64(n) => n.cast_unsigned(),
                    _ => 0,
                };
                format!("{n:o}")
            }
            b'x' | b'X' => {
                let n = match signed(val)? {
                    Value::I64(n) => n.cast_unsigned(),
                    _ => 0,
                };
                if spec == b'X' {
                    format!("{n:X}")
                } else {
                    format!("{n:x}")
                }
            }
            b'f' | b'F' => {
                let f = match cast_real(val)? {
                    Value::F64(f) => f,
                    _ => 0.0,
                };
                let p = precision.unwrap_or(6).min(128);
                if plus_sign && f >= 0.0 {
                    format!("+{f:.p$}")
                } else {
                    format!("{f:.p$}")
                }
            }
            other => {
                let mut s = String::from("%");
                s.push(char::from(other));
                s
            }
        };

        if let Some(w) = width {
            let char_len = formatted.chars().count();
            if w > char_len {
                let pad = w - char_len;
                charge(pad, 0)?;
                if left_align {
                    out.push_str(&formatted);
                    for _ in 0..pad {
                        out.push(' ');
                    }
                } else if zero_pad && matches!(spec, b'd' | b'i' | b'x' | b'X' | b'f' | b'F') {
                    if let Some(rest) = formatted.strip_prefix(['-', '+']) {
                        let sign = formatted.chars().next().expect("sign");
                        out.push(sign);
                        for _ in 0..pad {
                            out.push('0');
                        }
                        out.push_str(rest);
                    } else {
                        for _ in 0..pad {
                            out.push('0');
                        }
                        out.push_str(&formatted);
                    }
                } else {
                    for _ in 0..pad {
                        out.push(' ');
                    }
                    out.push_str(&formatted);
                }
            } else {
                out.push_str(&formatted);
            }
        } else {
            out.push_str(&formatted);
        }
        charge(out.len(), 1)?;
    }

    Ok(Value::Str(out))
}

/// Case-sensitive `SQLite` `GLOB` pattern matcher supporting `*`, `?`, and `[...]` / `[^...]` / `[!...]`.
/// Runs in worst-case O(N * M) time with explicit query budget charging (no exponential backtracking).
pub(super) fn checked_glob(text: &str, pattern: &str) -> Result<bool, HpqlError> {
    if text.is_ascii() && pattern.is_ascii() {
        return checked_glob_ascii(text.as_bytes(), pattern.as_bytes());
    }
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    charge(
        (t.len() + p.len()).saturating_mul(size_of::<char>()),
        1 + (t.len().saturating_mul(p.len())) / 64,
    )?;

    let last_rbracket = p.iter().rposition(|&c| c == ']');
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pat: Option<usize> = None;
    let mut star_txt = 0usize;

    while ti < t.len() {
        charge(0, 1)?;
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star_pat = Some(pi);
                    star_txt = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                '[' => {
                    let class_res = if last_rbracket.is_some_and(|r| r > pi + 1) {
                        match_glob_class(&p, pi, t[ti])
                    } else {
                        None
                    };
                    if let Some((matched, next_pi)) = class_res {
                        if matched {
                            ti += 1;
                            pi = next_pi;
                            continue;
                        }
                    } else if t[ti] == '[' {
                        ti += 1;
                        pi += 1;
                        continue;
                    }
                }
                c if c == t[ti] => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pat {
            star_txt += 1;
            ti = star_txt;
            pi = sp + 1;
        } else {
            return Ok(false);
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    Ok(pi == p.len())
}

fn checked_glob_ascii(tb: &[u8], pb: &[u8]) -> Result<bool, HpqlError> {
    charge(
        tb.len() + pb.len(),
        1 + (tb.len().saturating_mul(pb.len())) / 64,
    )?;
    let last_rbracket = pb.iter().rposition(|&b| b == b']');
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pat: Option<usize> = None;
    let mut star_txt = 0usize;
    while ti < tb.len() {
        charge(0, 1)?;
        if pi < pb.len() {
            match pb[pi] {
                b'*' => {
                    star_pat = Some(pi);
                    star_txt = ti;
                    pi += 1;
                    continue;
                }
                b'?' => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                b'[' => {
                    let class_res = if last_rbracket.is_some_and(|r| r > pi + 1) {
                        match_glob_class_ascii(pb, pi, tb[ti])
                    } else {
                        None
                    };
                    if let Some((matched, next_pi)) = class_res {
                        if matched {
                            ti += 1;
                            pi = next_pi;
                            continue;
                        }
                    } else if tb[ti] == b'[' {
                        ti += 1;
                        pi += 1;
                        continue;
                    }
                }
                c if c == tb[ti] => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pat {
            star_txt += 1;
            ti = star_txt;
            pi = sp + 1;
        } else {
            return Ok(false);
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    Ok(pi == pb.len())
}

fn match_glob_class_ascii(p: &[u8], open_idx: usize, ch: u8) -> Option<(bool, usize)> {
    let mut i = open_idx + 1;
    if i >= p.len() {
        return None;
    }
    let negated = matches!(p[i], b'^' | b'!');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if !first && p[i] == b']' {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        first = false;
        let lo = p[i];
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            let hi = p[i + 2];
            if ch >= lo && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if ch == lo {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn match_glob_class(p: &[char], open_idx: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = open_idx + 1;
    if i >= p.len() {
        return None;
    }
    let negated = matches!(p[i], '^' | '!');
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if !first && p[i] == ']' {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        first = false;
        let lo = p[i];
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let hi = p[i + 2];
            if ch >= lo && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if ch == lo {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[allow(clippy::too_many_lines)]
pub(super) fn evaluate(name: &str, values: &[Value]) -> Result<Value, HpqlError> {
    if name == "printf" {
        return eval_printf(values);
    }
    if name == "hex" && super::is_sqlite_mode() && matches!(values, [Value::Null]) {
        return Ok(Value::Str(String::new()));
    }
    if values.contains(&Value::Null) {
        return Ok(Value::Null);
    }
    let n = match (name, values) {
        ("cast_signed" | "cast_int", [v]) => return signed(v),
        ("cast_real", [v]) => return cast_real(v),
        ("cast_text", [v]) => return Ok(Value::Str(value_to_text(v)?)),
        ("cast_blob", [v]) => return cast_blob(v),
        ("cast_numeric", [v]) => return cast_numeric(v),
        ("octet_length", [Value::Str(s) | Value::Json(s)]) => s.len(),
        ("length", [Value::Str(s) | Value::Json(s)]) => {
            if super::is_sqlite_mode() {
                charge(0, 1 + s.len() / 64)?;
                s.chars().count()
            } else {
                s.len()
            }
        }
        ("char_length" | "character_length", [Value::Str(s) | Value::Json(s)]) => {
            charge(0, 1 + s.len() / 64)?;
            s.chars().count()
        }
        ("length" | "octet_length" | "char_length" | "character_length", [Value::Bytes(b)]) => {
            b.len()
        }
        ("length" | "char_length" | "character_length", [v]) => {
            let text = value_to_text(v)?;
            if name == "length" && !super::is_sqlite_mode() {
                text.len()
            } else {
                text.chars().count()
            }
        }
        ("octet_length", [v]) => value_to_text(v)?.len(),
        ("substring" | "substr", [Value::Str(s) | Value::Json(s), pos]) => {
            if super::is_sqlite_mode() {
                return substring_sqlite(s, integer(pos)?, None);
            }
            return substring(s, integer(pos)?, i64::MAX);
        }
        ("substring" | "substr", [Value::Str(s) | Value::Json(s), pos, len]) => {
            if super::is_sqlite_mode() {
                return substring_sqlite(s, integer(pos)?, Some(integer(len)?));
            }
            return substring(s, integer(pos)?, integer(len)?);
        }
        ("substring" | "substr", [Value::Bytes(b), pos]) if super::is_sqlite_mode() => {
            return substring_bytes_sqlite(b, integer(pos)?, None);
        }
        ("substring" | "substr", [Value::Bytes(b), pos, len]) if super::is_sqlite_mode() => {
            return substring_bytes_sqlite(b, integer(pos)?, Some(integer(len)?));
        }
        ("substring" | "substr", [v, pos]) if super::is_sqlite_mode() => {
            let s = value_to_text(v)?;
            return substring_sqlite(&s, integer(pos)?, None);
        }
        ("substring" | "substr", [v, pos, len]) if super::is_sqlite_mode() => {
            let s = value_to_text(v)?;
            return substring_sqlite(&s, integer(pos)?, Some(integer(len)?));
        }
        (
            "locate",
            [
                Value::Str(needle) | Value::Json(needle),
                Value::Str(haystack) | Value::Json(haystack),
            ],
        ) => {
            charge(0, 1 + (needle.len() + haystack.len()) / 64)?;
            haystack
                .find(needle)
                .map_or(0, |i| haystack[..i].chars().count() + 1)
        }
        (
            "instr",
            [
                Value::Str(haystack) | Value::Json(haystack),
                Value::Str(needle) | Value::Json(needle),
            ],
        ) => {
            charge(0, 1 + (needle.len() + haystack.len()) / 64)?;
            if needle.is_empty() {
                1
            } else {
                haystack
                    .find(needle)
                    .map_or(0, |i| haystack[..i].chars().count() + 1)
            }
        }
        ("instr", [Value::Bytes(haystack), Value::Bytes(needle)]) => {
            charge(
                needle.len().saturating_mul(size_of::<usize>()),
                1 + (needle.len() + haystack.len()) / 64,
            )?;
            if needle.is_empty() {
                1
            } else if needle.len() > haystack.len() {
                0
            } else {
                // Linear O(N + M) KMP search with cooperative interrupt checks.
                let m = needle.len();
                let mut lps = vec![0usize; m];
                let mut len = 0usize;
                let mut i = 1usize;
                while i < m {
                    hpql_core::budget::check_interrupt()?;
                    if needle[i] == needle[len] {
                        len += 1;
                        lps[i] = len;
                        i += 1;
                    } else if len != 0 {
                        len = lps[len - 1];
                    } else {
                        i += 1;
                    }
                }
                let mut found = 0usize;
                let mut hi = 0usize;
                let mut ni = 0usize;
                while hi < haystack.len() {
                    hpql_core::budget::check_interrupt()?;
                    if haystack[hi] == needle[ni] {
                        hi += 1;
                        ni += 1;
                        if ni == m {
                            found = hi - m + 1;
                            break;
                        }
                    } else if ni != 0 {
                        ni = lps[ni - 1];
                    } else {
                        hi += 1;
                    }
                }
                found
            }
        }
        ("trim", [Value::Str(s) | Value::Json(s)]) => return trim_str(s, None, true, true),
        (
            "trim",
            [
                Value::Str(s) | Value::Json(s),
                Value::Str(chars) | Value::Json(chars),
            ],
        ) => {
            return trim_str(s, Some(chars), true, true);
        }
        ("ltrim", [Value::Str(s) | Value::Json(s)]) => return trim_str(s, None, true, false),
        (
            "ltrim",
            [
                Value::Str(s) | Value::Json(s),
                Value::Str(chars) | Value::Json(chars),
            ],
        ) => {
            return trim_str(s, Some(chars), true, false);
        }
        ("rtrim", [Value::Str(s) | Value::Json(s)]) => return trim_str(s, None, false, true),
        (
            "rtrim",
            [
                Value::Str(s) | Value::Json(s),
                Value::Str(chars) | Value::Json(chars),
            ],
        ) => {
            return trim_str(s, Some(chars), false, true);
        }
        (
            "replace",
            [
                Value::Str(s) | Value::Json(s),
                Value::Str(from) | Value::Json(from),
                Value::Str(to) | Value::Json(to),
            ],
        ) => {
            return replace_str(s, from, to);
        }
        ("hex", [Value::Bytes(b)]) => return encode_hex(b),
        ("hex", [Value::Str(s) | Value::Json(s)]) => return encode_hex(s.as_bytes()),
        ("hex", [v]) => {
            let s = value_to_text(v)?;
            return encode_hex(s.as_bytes());
        }
        ("randomblob", [v]) => return random_blob(integer(v)?),
        ("zeroblob", [v]) => {
            let n = if super::is_sqlite_mode() {
                match signed(v)? {
                    Value::I64(n) => n,
                    _ => 0,
                }
            } else {
                integer(v)?
            };
            return zero_blob(n);
        }
        _ => {
            return Err(HpqlError::Syntax {
                offset: 0,
                message: format!("invalid arguments to {name}()"),
            });
        }
    };
    Ok(Value::I64(i64::try_from(n).unwrap_or(i64::MAX)))
}
