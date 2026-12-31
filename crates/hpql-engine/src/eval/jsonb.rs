#![forbid(unsafe_code)]

//! Compact sorted-key binary JSON (`Jsonb`) with `O(log K)` binary-search field
//! lookup and `O(1)` random array indexing directly over raw byte slices without
//! constructing a `serde_json::Value` DOM tree.

use hpql_core::budget::charge;
use hpql_core::{HpqlError, Value};
use serde_json::{Map, Number, Value as JsonValue};

use super::json1::{PathSeg, parse_path};

const TAG_NULL: u8 = 0x00;
const TAG_FALSE: u8 = 0x01;
const TAG_TRUE: u8 = 0x02;
const TAG_I64: u8 = 0x03;
const TAG_F64: u8 = 0x04;
const TAG_STR: u8 = 0x05;
const TAG_ARRAY: u8 = 0x06;
const TAG_OBJECT: u8 = 0x07;

const MAX_NESTING_DEPTH: usize = 128;

/// Compact binary JSON representation with sorted object key directories and
/// direct byte-offset tables for zero-DOM path extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jsonb {
    bytes: Vec<u8>,
}

impl Jsonb {
    /// Parses a UTF-8 JSON document string into compact binary `Jsonb`.
    pub fn from_json_str(raw: &str) -> Result<Self, HpqlError> {
        charge(raw.len().saturating_mul(2), 1 + raw.len() / 64)?;
        let parsed: JsonValue = serde_json::from_str(raw).map_err(|e| HpqlError::TypeMismatch {
            expected: "valid JSON".to_owned(),
            actual: format!("malformed JSON: {e}"),
        })?;
        Self::from_json_value(&parsed)
    }

    /// Encodes a [`serde_json::Value`] into compact binary `Jsonb`.
    pub fn from_json_value(val: &JsonValue) -> Result<Self, HpqlError> {
        let mut bytes = Vec::with_capacity(64);
        encode_value(val, &mut bytes, 0)?;
        Ok(Self { bytes })
    }

    /// Wraps and validates raw `Jsonb` bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, HpqlError> {
        let end = validate_node(&bytes, 0, 0)?;
        if end != bytes.len() {
            return Err(HpqlError::Corrupt(
                "trailing bytes in binary Jsonb payload".into(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Returns the underlying compact binary bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes `self` and returns the underlying byte buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Materializes the full [`serde_json::Value`] DOM tree.
    pub fn to_json_value(&self) -> Result<JsonValue, HpqlError> {
        let (val, _) = decode_value(&self.bytes, 0, 0)?;
        Ok(val)
    }

    /// Extracts an HPQL [`Value`] at a `JSONPath` (`$.a.b[0]`, `$.arr[#-1]`) directly
    /// from the binary layout using `O(log K)` object binary search and `O(1)` array jumps.
    pub fn extract_path(&self, path: &str) -> Result<Value, HpqlError> {
        let segs = parse_path(path)?;
        let Some(offset) = navigate_path(&self.bytes, &segs)? else {
            return Ok(Value::Null);
        };
        node_to_hpql_value(&self.bytes, offset)
    }

    /// Returns the `SQLite` JSON1 type name (`"null"`, `"true"`, `"false"`, `"integer"`,
    /// `"real"`, `"text"`, `"array"`, `"object"`) at `path`, or `None` if the path is absent.
    pub fn type_at_path(&self, path: &str) -> Result<Option<&'static str>, HpqlError> {
        let segs = parse_path(path)?;
        let Some(offset) = navigate_path(&self.bytes, &segs)? else {
            return Ok(None);
        };
        let tag = *self
            .bytes
            .get(offset)
            .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb node".into()))?;
        Ok(Some(tag_type_name(tag)?))
    }

    /// Returns the array length at `path` (`Some(0)` for non-array JSON values,
    /// `None` if `path` does not resolve).
    pub fn array_len_at_path(&self, path: &str) -> Result<Option<usize>, HpqlError> {
        let segs = parse_path(path)?;
        let Some(offset) = navigate_path(&self.bytes, &segs)? else {
            return Ok(None);
        };
        let tag = *self
            .bytes
            .get(offset)
            .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb node".into()))?;
        if tag != TAG_ARRAY {
            return Ok(Some(0));
        }
        let count = read_u32(&self.bytes, offset + 5)? as usize;
        Ok(Some(count))
    }
}

fn tag_type_name(tag: u8) -> Result<&'static str, HpqlError> {
    match tag {
        TAG_NULL => Ok("null"),
        TAG_FALSE => Ok("false"),
        TAG_TRUE => Ok("true"),
        TAG_I64 => Ok("integer"),
        TAG_F64 => Ok("real"),
        TAG_STR => Ok("text"),
        TAG_ARRAY => Ok("array"),
        TAG_OBJECT => Ok("object"),
        _ => Err(HpqlError::Corrupt(format!("invalid Jsonb tag 0x{tag:02x}"))),
    }
}

fn encode_varint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(n & 0x7F).unwrap_or(0);
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if n == 0 {
            break;
        }
    }
}

fn decode_varint(buf: &[u8], mut pos: usize) -> Result<(usize, usize), HpqlError> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(pos)
            .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb varint".into()))?;
        pos += 1;
        let chunk = usize::from(b & 0x7F);
        if shift == usize::BITS - 1 && chunk > 1 {
            return Err(HpqlError::Corrupt("Jsonb varint overflow".into()));
        }
        val |= chunk
            .checked_shl(shift)
            .ok_or_else(|| HpqlError::Corrupt("Jsonb varint overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
        if shift >= usize::BITS {
            return Err(HpqlError::Corrupt("Jsonb varint too long".into()));
        }
    }
}

#[inline]
fn read_u32(buf: &[u8], off: usize) -> Result<u32, HpqlError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb u32".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_i64(buf: &[u8], off: usize) -> Result<i64, HpqlError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb i64".into()))?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
fn read_f64(buf: &[u8], off: usize) -> Result<f64, HpqlError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb f64".into()))?;
    Ok(f64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn encode_value(val: &JsonValue, out: &mut Vec<u8>, depth: usize) -> Result<(), HpqlError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(HpqlError::ResourceLimit(
            "JSON nesting depth limit exceeded".into(),
        ));
    }
    charge(16, 1)?;
    match val {
        JsonValue::Null => out.push(TAG_NULL),
        JsonValue::Bool(false) => out.push(TAG_FALSE),
        JsonValue::Bool(true) => out.push(TAG_TRUE),
        JsonValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push(TAG_I64);
                out.extend_from_slice(&i.to_le_bytes());
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    out.push(TAG_I64);
                    out.extend_from_slice(&i.to_le_bytes());
                } else {
                    out.push(TAG_F64);
                    out.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_le_bytes());
                }
            } else {
                out.push(TAG_F64);
                out.extend_from_slice(&n.as_f64().unwrap_or(0.0).to_le_bytes());
            }
        }
        JsonValue::String(s) => {
            charge(s.len(), 1)?;
            out.push(TAG_STR);
            encode_varint(s.len(), out);
            out.extend_from_slice(s.as_bytes());
        }
        JsonValue::Array(items) => {
            let count = u32::try_from(items.len())
                .map_err(|_| HpqlError::ResourceLimit("Jsonb array too large".into()))?;
            charge(items.len().saturating_mul(4), items.len().max(1))?;
            let header_pos = out.len();
            out.push(TAG_ARRAY);
            out.extend_from_slice(&0u32.to_le_bytes()); // total_payload_len placeholder
            out.extend_from_slice(&count.to_le_bytes());
            let table_start = out.len();
            out.resize(table_start + items.len() * 4, 0);
            let payload_base = out.len();
            for (i, item) in items.iter().enumerate() {
                let rel_off = u32::try_from(out.len() - payload_base)
                    .map_err(|_| HpqlError::ResourceLimit("Jsonb array exceeds 4 GiB".into()))?;
                let slot = table_start + i * 4;
                out[slot..slot + 4].copy_from_slice(&rel_off.to_le_bytes());
                encode_value(item, out, depth + 1)?;
            }
            let total_payload = u32::try_from(out.len() - (header_pos + 5))
                .map_err(|_| HpqlError::ResourceLimit("Jsonb payload exceeds 4 GiB".into()))?;
            out[header_pos + 1..header_pos + 5].copy_from_slice(&total_payload.to_le_bytes());
        }
        JsonValue::Object(map) => {
            charge(map.len().saturating_mul(24), map.len().max(1))?;
            // Sort entries lexicographically by key bytes for O(log K) binary search.
            let mut entries: Vec<(&str, &JsonValue)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

            let count = u32::try_from(entries.len())
                .map_err(|_| HpqlError::ResourceLimit("Jsonb object too large".into()))?;
            let header_pos = out.len();
            out.push(TAG_OBJECT);
            out.extend_from_slice(&0u32.to_le_bytes()); // total_payload_len placeholder
            out.extend_from_slice(&count.to_le_bytes());

            // Directory: 12 bytes per entry: (key_off: u32, key_len: u32, val_off: u32)
            // all relative to `body_base` (immediately after the directory).
            let dir_start = out.len();
            out.resize(dir_start + entries.len() * 12, 0);
            let body_base = out.len();

            // Write contiguous key pool first for cache-friendly binary search comparisons.
            let mut key_spans: Vec<(u32, u32)> = Vec::with_capacity(entries.len());
            for (k, _) in &entries {
                charge(k.len(), 1)?;
                let koff = u32::try_from(out.len() - body_base)
                    .map_err(|_| HpqlError::ResourceLimit("Jsonb object exceeds 4 GiB".into()))?;
                let klen = u32::try_from(k.len())
                    .map_err(|_| HpqlError::ResourceLimit("Jsonb key exceeds 4 GiB".into()))?;
                out.extend_from_slice(k.as_bytes());
                key_spans.push((koff, klen));
            }
            // Write child value payloads and populate directory entries.
            for (i, ((_, v), (koff, klen))) in entries.into_iter().zip(key_spans).enumerate() {
                let voff = u32::try_from(out.len() - body_base)
                    .map_err(|_| HpqlError::ResourceLimit("Jsonb object exceeds 4 GiB".into()))?;
                let slot = dir_start + i * 12;
                out[slot..slot + 4].copy_from_slice(&koff.to_le_bytes());
                out[slot + 4..slot + 8].copy_from_slice(&klen.to_le_bytes());
                out[slot + 8..slot + 12].copy_from_slice(&voff.to_le_bytes());
                encode_value(v, out, depth + 1)?;
            }
            let total_payload = u32::try_from(out.len() - (header_pos + 5))
                .map_err(|_| HpqlError::ResourceLimit("Jsonb payload exceeds 4 GiB".into()))?;
            out[header_pos + 1..header_pos + 5].copy_from_slice(&total_payload.to_le_bytes());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_node(buf: &[u8], off: usize, depth: usize) -> Result<usize, HpqlError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(HpqlError::Corrupt("Jsonb nesting depth exceeded".into()));
    }
    charge(0, 1)?;
    let tag = *buf
        .get(off)
        .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb node".into()))?;
    match tag {
        TAG_NULL | TAG_FALSE | TAG_TRUE => Ok(off + 1),
        TAG_I64 => {
            if off + 9 > buf.len() {
                return Err(HpqlError::Corrupt("truncated Jsonb numeric".into()));
            }
            Ok(off + 9)
        }
        TAG_F64 => {
            if off + 9 > buf.len() {
                return Err(HpqlError::Corrupt("truncated Jsonb numeric".into()));
            }
            if !read_f64(buf, off + 1)?.is_finite() {
                return Err(HpqlError::Corrupt("non-finite f64 in Jsonb".into()));
            }
            Ok(off + 9)
        }
        TAG_STR => {
            let (len, start) = decode_varint(buf, off + 1)?;
            let end = start
                .checked_add(len)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb string".into()))?;
            charge(0, 1 + len / 64)?;
            std::str::from_utf8(&buf[start..end])
                .map_err(|_| HpqlError::Corrupt("invalid UTF-8 in Jsonb string".into()))?;
            Ok(end)
        }
        TAG_ARRAY => {
            let payload_len = read_u32(buf, off + 1)? as usize;
            let end = (off + 5)
                .checked_add(payload_len)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb array".into()))?;
            let count = read_u32(buf, off + 5)? as usize;
            let table_start = off + 9;
            let table_bytes = count
                .checked_mul(4)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb array table".into()))?;
            let payload_base = table_start
                .checked_add(table_bytes)
                .filter(|&b| b <= end)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb array table".into()))?;
            // Enforce strictly disjoint, monotonically advancing element byte spans so every
            // byte of the buffer is visited at most once (blocks O(K^D) DAG hangs & bombs).
            let mut cursor = payload_base;
            for i in 0..count {
                let rel = read_u32(buf, table_start + i * 4)? as usize;
                let elem_off = payload_base
                    .checked_add(rel)
                    .filter(|&o| o >= cursor && o < end)
                    .ok_or_else(|| {
                        HpqlError::Corrupt(
                            "corrupt or overlapping Jsonb array element offset".into(),
                        )
                    })?;
                let elem_end = validate_node(buf, elem_off, depth + 1)?;
                if elem_end > end {
                    return Err(HpqlError::Corrupt(
                        "Jsonb array element out of bounds".into(),
                    ));
                }
                cursor = elem_end;
            }
            Ok(end)
        }
        TAG_OBJECT => {
            let payload_len = read_u32(buf, off + 1)? as usize;
            let end = (off + 5)
                .checked_add(payload_len)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb object".into()))?;
            let count = read_u32(buf, off + 5)? as usize;
            let dir_start = off + 9;
            let dir_bytes = count
                .checked_mul(12)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb object directory".into()))?;
            let body_base = dir_start
                .checked_add(dir_bytes)
                .filter(|&b| b <= end)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb object directory".into()))?;
            // Pass 1: validate strictly disjoint, monotonically advancing, strictly sorted keys.
            let mut prev_key: Option<&[u8]> = None;
            let mut key_cursor = body_base;
            for i in 0..count {
                charge(0, 1)?;
                let slot = dir_start + i * 12;
                let koff = read_u32(buf, slot)? as usize;
                let klen = read_u32(buf, slot + 4)? as usize;
                let kstart = body_base
                    .checked_add(koff)
                    .filter(|&s| s >= key_cursor)
                    .ok_or_else(|| {
                        HpqlError::Corrupt("overlapping or out-of-order Jsonb key offset".into())
                    })?;
                let kend = kstart
                    .checked_add(klen)
                    .filter(|&e| e <= end)
                    .ok_or_else(|| HpqlError::Corrupt("Jsonb key out of bounds".into()))?;
                let key_bytes = &buf[kstart..kend];
                std::str::from_utf8(key_bytes)
                    .map_err(|_| HpqlError::Corrupt("invalid UTF-8 in Jsonb key".into()))?;
                if let Some(prev) = prev_key
                    && prev >= key_bytes
                {
                    return Err(HpqlError::Corrupt(
                        "Jsonb object directory keys not strictly sorted".into(),
                    ));
                }
                prev_key = Some(key_bytes);
                key_cursor = kend;
            }
            // Pass 2: validate strictly disjoint, monotonically advancing values after keys.
            let mut val_cursor = key_cursor;
            for i in 0..count {
                let slot = dir_start + i * 12;
                let voff = read_u32(buf, slot + 8)? as usize;
                let val_off = body_base
                    .checked_add(voff)
                    .filter(|&o| o >= val_cursor && o < end)
                    .ok_or_else(|| {
                        HpqlError::Corrupt("overlapping or out-of-bounds Jsonb value offset".into())
                    })?;
                let val_end = validate_node(buf, val_off, depth + 1)?;
                if val_end > end {
                    return Err(HpqlError::Corrupt("Jsonb value out of bounds".into()));
                }
                val_cursor = val_end;
            }
            Ok(end)
        }
        _ => Err(HpqlError::Corrupt(format!("invalid Jsonb tag 0x{tag:02x}"))),
    }
}

fn navigate_path(buf: &[u8], segs: &[PathSeg]) -> Result<Option<usize>, HpqlError> {
    let mut cur = 0usize;
    for seg in segs {
        charge(0, 1)?;
        let tag = *buf
            .get(cur)
            .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb node".into()))?;
        match (tag, seg) {
            (TAG_OBJECT, PathSeg::Field(target)) => {
                let count = read_u32(buf, cur + 5)? as usize;
                if count == 0 {
                    return Ok(None);
                }
                let dir_start = cur + 9;
                let body_base = dir_start + count * 12;
                let target_bytes = target.as_bytes();
                // O(log K) binary search over the sorted object key directory.
                let mut lo = 0usize;
                let mut hi = count;
                let mut matched = None;
                while lo < hi {
                    hpql_core::budget::check_interrupt()?;
                    let mid = lo + (hi - lo) / 2;
                    let slot = dir_start + mid * 12;
                    let koff = read_u32(buf, slot)? as usize;
                    let klen = read_u32(buf, slot + 4)? as usize;
                    let kstart = body_base + koff;
                    let key_slice = buf
                        .get(kstart..kstart + klen)
                        .ok_or_else(|| HpqlError::Corrupt("Jsonb key out of bounds".into()))?;
                    match key_slice.cmp(target_bytes) {
                        std::cmp::Ordering::Less => lo = mid + 1,
                        std::cmp::Ordering::Greater => hi = mid,
                        std::cmp::Ordering::Equal => {
                            let voff = read_u32(buf, slot + 8)? as usize;
                            matched = Some(body_base + voff);
                            break;
                        }
                    }
                }
                let Some(next) = matched else {
                    return Ok(None);
                };
                cur = next;
            }
            (TAG_ARRAY, PathSeg::Index(idx)) => {
                let count = read_u32(buf, cur + 5)? as usize;
                if *idx >= count {
                    return Ok(None);
                }
                let table_start = cur + 9;
                let payload_base = table_start + count * 4;
                let rel = read_u32(buf, table_start + *idx * 4)? as usize;
                cur = payload_base + rel;
            }
            (TAG_ARRAY, PathSeg::FromEnd(n)) => {
                let count = read_u32(buf, cur + 5)? as usize;
                let Some(idx) = count.checked_sub(*n) else {
                    return Ok(None);
                };
                let table_start = cur + 9;
                let payload_base = table_start + count * 4;
                let rel = read_u32(buf, table_start + idx * 4)? as usize;
                cur = payload_base + rel;
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(cur))
}

fn node_to_hpql_value(buf: &[u8], off: usize) -> Result<Value, HpqlError> {
    let tag = *buf
        .get(off)
        .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb node".into()))?;
    match tag {
        TAG_NULL => Ok(Value::Null),
        TAG_FALSE => Ok(Value::Bool(false)),
        TAG_TRUE => Ok(Value::Bool(true)),
        TAG_I64 => Ok(Value::I64(read_i64(buf, off + 1)?)),
        TAG_F64 => Ok(Value::F64(read_f64(buf, off + 1)?)),
        TAG_STR => {
            let (len, start) = decode_varint(buf, off + 1)?;
            let slice = buf
                .get(start..start + len)
                .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb string".into()))?;
            let s = std::str::from_utf8(slice)
                .map_err(|_| HpqlError::Corrupt("invalid UTF-8 in Jsonb string".into()))?;
            charge(s.len(), 0)?;
            Ok(Value::Str(s.to_owned()))
        }
        TAG_ARRAY | TAG_OBJECT => {
            let (jv, _) = decode_value(buf, off, 0)?;
            super::json1::serialize_json_value(&jv)
        }
        _ => Err(HpqlError::Corrupt(format!("invalid Jsonb tag 0x{tag:02x}"))),
    }
}

fn decode_value(buf: &[u8], off: usize, depth: usize) -> Result<(JsonValue, usize), HpqlError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(HpqlError::Corrupt("Jsonb nesting depth exceeded".into()));
    }
    charge(32, 1)?;
    let tag = *buf
        .get(off)
        .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb node".into()))?;
    match tag {
        TAG_NULL => Ok((JsonValue::Null, off + 1)),
        TAG_FALSE => Ok((JsonValue::Bool(false), off + 1)),
        TAG_TRUE => Ok((JsonValue::Bool(true), off + 1)),
        TAG_I64 => Ok((JsonValue::Number(read_i64(buf, off + 1)?.into()), off + 9)),
        TAG_F64 => {
            let f = read_f64(buf, off + 1)?;
            Ok((
                Number::from_f64(f).map_or(JsonValue::Null, JsonValue::Number),
                off + 9,
            ))
        }
        TAG_STR => {
            let (len, start) = decode_varint(buf, off + 1)?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb string".into()))?;
            let slice = buf
                .get(start..end)
                .ok_or_else(|| HpqlError::Corrupt("truncated Jsonb string".into()))?;
            let s = std::str::from_utf8(slice)
                .map_err(|_| HpqlError::Corrupt("invalid UTF-8 in Jsonb string".into()))?;
            charge(s.len(), 0)?;
            Ok((JsonValue::String(s.to_owned()), end))
        }
        TAG_ARRAY => {
            let payload_len = read_u32(buf, off + 1)? as usize;
            let count = read_u32(buf, off + 5)? as usize;
            let table_start = off + 9;
            let table_bytes = count
                .checked_mul(4)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb array table".into()))?;
            let payload_base = table_start
                .checked_add(table_bytes)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb array table".into()))?;
            charge(count.saturating_mul(32), 1)?;
            let mut items = Vec::with_capacity(count.min(buf.len() / 4));
            for i in 0..count {
                let rel = read_u32(buf, table_start + i * 4)? as usize;
                let elem_off = payload_base
                    .checked_add(rel)
                    .ok_or_else(|| HpqlError::Corrupt("Jsonb array offset overflow".into()))?;
                let (item, _) = decode_value(buf, elem_off, depth + 1)?;
                items.push(item);
            }
            Ok((JsonValue::Array(items), off + 5 + payload_len))
        }
        TAG_OBJECT => {
            let payload_len = read_u32(buf, off + 1)? as usize;
            let count = read_u32(buf, off + 5)? as usize;
            let dir_start = off + 9;
            let dir_bytes = count
                .checked_mul(12)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb object directory".into()))?;
            let body_base = dir_start
                .checked_add(dir_bytes)
                .ok_or_else(|| HpqlError::Corrupt("corrupt Jsonb object directory".into()))?;
            charge(count.saturating_mul(48), 1)?;
            let mut map = Map::with_capacity(count.min(buf.len() / 12));
            for i in 0..count {
                let slot = dir_start + i * 12;
                let koff = read_u32(buf, slot)? as usize;
                let klen = read_u32(buf, slot + 4)? as usize;
                let voff = read_u32(buf, slot + 8)? as usize;
                let kstart = body_base
                    .checked_add(koff)
                    .ok_or_else(|| HpqlError::Corrupt("Jsonb key offset overflow".into()))?;
                let kend = kstart
                    .checked_add(klen)
                    .ok_or_else(|| HpqlError::Corrupt("Jsonb key length overflow".into()))?;
                let kslice = buf
                    .get(kstart..kend)
                    .ok_or_else(|| HpqlError::Corrupt("Jsonb key out of bounds".into()))?;
                let key = std::str::from_utf8(kslice)
                    .map_err(|_| HpqlError::Corrupt("invalid UTF-8 in Jsonb key".into()))?;
                charge(key.len(), 0)?;
                let val_off = body_base
                    .checked_add(voff)
                    .ok_or_else(|| HpqlError::Corrupt("Jsonb value offset overflow".into()))?;
                let (val, _) = decode_value(buf, val_off, depth + 1)?;
                map.insert(key.to_owned(), val);
            }
            Ok((JsonValue::Object(map), off + 5 + payload_len))
        }
        _ => Err(HpqlError::Corrupt(format!("invalid Jsonb tag 0x{tag:02x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonb_roundtrip_and_binary_search_path_parity() -> Result<(), HpqlError> {
        let raw = r#"{
            "zeta": 99,
            "alpha": "hello\nworld",
            "nested": {
                "flag": true,
                "pi": 3.25,
                "empty": null,
                "items": [10, {"k": "v", "u": "日本語"}, false]
            }
        }"#;
        let jb = Jsonb::from_json_str(raw)?;
        let validated = Jsonb::from_bytes(jb.as_bytes().to_vec())?;
        let orig: JsonValue = serde_json::from_str(raw).unwrap();
        assert_eq!(validated.to_json_value()?, orig);

        assert_eq!(validated.extract_path("$.zeta")?, Value::I64(99));
        assert_eq!(
            validated.extract_path("$.alpha")?,
            Value::Str("hello\nworld".into())
        );
        assert_eq!(validated.extract_path("$.nested.flag")?, Value::Bool(true));
        assert_eq!(validated.extract_path("$.nested.pi")?, Value::F64(3.25));
        assert_eq!(validated.extract_path("$.nested.empty")?, Value::Null);
        assert_eq!(validated.extract_path("$.nested.items[0]")?, Value::I64(10));
        assert_eq!(
            validated.extract_path("$.nested.items[1].u")?,
            Value::Str("日本語".into())
        );
        assert_eq!(
            validated.extract_path("$.nested.items[#-1]")?,
            Value::Bool(false)
        );
        assert_eq!(validated.extract_path("$.does.not.exist")?, Value::Null);

        assert_eq!(validated.type_at_path("$.nested.items")?, Some("array"));
        assert_eq!(validated.type_at_path("$.nested.flag")?, Some("true"));
        assert_eq!(validated.type_at_path("$.missing")?, None);
        assert_eq!(validated.array_len_at_path("$.nested.items")?, Some(3));
        assert_eq!(validated.array_len_at_path("$.nested")?, Some(0));
        assert_eq!(validated.array_len_at_path("$.missing")?, None);
        Ok(())
    }
}
