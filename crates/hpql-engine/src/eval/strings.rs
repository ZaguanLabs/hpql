//! String offsets in SQL are one-based. Text positions count characters,
//! whereas LENGTH returns the byte count, including for binary data.

use super::{HpqlError, Value, charge};

fn integer(v: &Value) -> Result<i64, HpqlError> {
    match v {
        Value::I64(n) => Ok(*n),
        Value::I32(n) => Ok(i64::from(*n)),
        _ => Err(HpqlError::TypeMismatch {
            expected: "integer".into(),
            actual: "non-integer string position".into(),
        }),
    }
}

fn signed(v: &Value) -> Result<Value, HpqlError> {
    let Value::Str(s) = v else {
        return integer(v).map(Value::I64);
    };
    charge(0, 1 + s.len() / 64)?;
    let s = s.trim_start();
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

pub(super) fn evaluate(name: &str, values: &[Value]) -> Result<Value, HpqlError> {
    if values.contains(&Value::Null) {
        return Ok(Value::Null);
    }
    let n = match (name, values) {
        ("cast_signed", [v]) => return signed(v),
        ("length", [Value::Str(s)]) => s.len(),
        ("char_length" | "character_length", [Value::Str(s)]) => {
            charge(0, 1 + s.len() / 64)?;
            s.chars().count()
        }
        ("length" | "char_length" | "character_length", [Value::Bytes(b)]) => b.len(),
        ("substring" | "substr", [Value::Str(s), pos]) => {
            return substring(s, integer(pos)?, i64::MAX);
        }
        ("substring" | "substr", [Value::Str(s), pos, len]) => {
            return substring(s, integer(pos)?, integer(len)?);
        }
        ("locate", [Value::Str(needle), Value::Str(haystack)]) => {
            charge(0, 1 + (needle.len() + haystack.len()) / 64)?;
            haystack
                .find(needle)
                .map_or(0, |i| haystack[..i].chars().count() + 1)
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
