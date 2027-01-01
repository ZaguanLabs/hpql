#![forbid(unsafe_code)]

//! Offset-indexed compact binary row codec (`0x04`) for O(1) selective column decoding.
//!
//! Layout (`ROW_CODEC_INDEXED = 0x04`):
//! - `[0x04: 1B]`
//! - `[num_cols: u16 LE]`
//! - `[end_offsets: u32 LE * num_cols]` (cumulative byte offsets relative to start of payload)
//! - `[col_0_bytes][col_1_bytes]...[col_{n-1}_bytes]`
//!
//! Because every column slice is directly addressable by index, `SELECT col_a, col_b`
//! on a 17-column table only decodes `col_a` and `col_b` — never touching or allocating
//! unprojected strings, blobs, or vectors.

use hpql_core::{HpqlError, TableDef, Value};
use uuid::Uuid;

pub(crate) const ROW_CODEC_INDEXED: u8 = 0x04;
pub(crate) const ROW_CODEC_INDEXED_U16: u8 = 0x05;

const TAG_NULL: u8 = 0x00;
const TAG_FALSE: u8 = 0x01;
const TAG_TRUE: u8 = 0x02;
const TAG_I32: u8 = 0x03;
const TAG_I64: u8 = 0x04;
const TAG_F64: u8 = 0x05;
const TAG_STR: u8 = 0x06;
const TAG_BYTES: u8 = 0x07;
const TAG_UUID: u8 = 0x08;
const TAG_TIMESTAMP: u8 = 0x09;
const TAG_DATE: u8 = 0x0A;
const TAG_JSON: u8 = 0x0B;
const TAG_DECIMAL: u8 = 0x0C;
const TAG_VEC_F32: u8 = 0x0D;
const TAG_FALLBACK: u8 = 0xFF;

fn encode_one_value(val: &Value, out: &mut Vec<u8>) -> Result<(), HpqlError> {
    match val {
        Value::Null => out.push(TAG_NULL),
        Value::Bool(false) => out.push(TAG_FALSE),
        Value::Bool(true) => out.push(TAG_TRUE),
        Value::I32(n) => {
            out.push(TAG_I32);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::I64(n) => {
            out.push(TAG_I64);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::F64(f) => {
            out.push(TAG_F64);
            out.extend_from_slice(&f.to_le_bytes());
        }
        Value::Str(s) => {
            out.push(TAG_STR);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(TAG_BYTES);
            out.extend_from_slice(b);
        }
        Value::Uuid(u) => {
            out.push(TAG_UUID);
            out.extend_from_slice(u.as_bytes());
        }
        Value::Timestamp(ts) => {
            out.push(TAG_TIMESTAMP);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        Value::Date(d) => {
            out.push(TAG_DATE);
            out.extend_from_slice(&d.to_le_bytes());
        }
        Value::Json(j) => {
            out.push(TAG_JSON);
            out.extend_from_slice(j.as_bytes());
        }
        Value::Decimal { mantissa, scale } => {
            out.push(TAG_DECIMAL);
            out.push(*scale);
            out.extend_from_slice(&mantissa.to_le_bytes());
        }
        Value::VecF32(vec) => {
            out.push(TAG_VEC_F32);
            for &f in vec {
                out.extend_from_slice(&f.to_le_bytes());
            }
        }
        other => {
            out.push(TAG_FALLBACK);
            let buf = std::mem::take(out);
            *out = postcard::to_extend(other, buf)
                .map_err(|e| HpqlError::Storage(format!("value encode failed: {e}")))?;
        }
    }
    Ok(())
}

#[inline]
fn decode_one_value(slice: &[u8]) -> Result<Value, HpqlError> {
    let err = || HpqlError::Storage("corrupt indexed row column payload".into());
    let (&tag, rest) = slice.split_first().ok_or_else(err)?;
    match tag {
        TAG_NULL => Ok(Value::Null),
        TAG_FALSE => Ok(Value::Bool(false)),
        TAG_TRUE => Ok(Value::Bool(true)),
        TAG_I32 => {
            let bytes: [u8; 4] = rest.try_into().map_err(|_| err())?;
            Ok(Value::I32(i32::from_le_bytes(bytes)))
        }
        TAG_I64 => {
            let bytes: [u8; 8] = rest.try_into().map_err(|_| err())?;
            Ok(Value::I64(i64::from_le_bytes(bytes)))
        }
        TAG_F64 => {
            let bytes: [u8; 8] = rest.try_into().map_err(|_| err())?;
            Ok(Value::F64(f64::from_le_bytes(bytes)))
        }
        TAG_STR => {
            let s = std::str::from_utf8(rest).map_err(|_| err())?;
            Ok(Value::Str(s.to_owned()))
        }
        TAG_BYTES => Ok(Value::Bytes(rest.to_vec())),
        TAG_UUID => {
            let bytes: [u8; 16] = rest.try_into().map_err(|_| err())?;
            Ok(Value::Uuid(Uuid::from_bytes(bytes)))
        }
        TAG_TIMESTAMP => {
            let bytes: [u8; 8] = rest.try_into().map_err(|_| err())?;
            Ok(Value::Timestamp(i64::from_le_bytes(bytes)))
        }
        TAG_DATE => {
            let bytes: [u8; 4] = rest.try_into().map_err(|_| err())?;
            Ok(Value::Date(i32::from_le_bytes(bytes)))
        }
        TAG_JSON => {
            let s = std::str::from_utf8(rest).map_err(|_| err())?;
            Ok(Value::Json(s.to_owned()))
        }
        TAG_DECIMAL => {
            let (&scale, mbytes) = rest.split_first().ok_or_else(err)?;
            let arr: [u8; 16] = mbytes.try_into().map_err(|_| err())?;
            Ok(Value::Decimal {
                mantissa: i128::from_le_bytes(arr),
                scale,
            })
        }
        TAG_VEC_F32 => {
            if !rest.len().is_multiple_of(4) {
                return Err(err());
            }
            let mut vec = Vec::with_capacity(rest.len() / 4);
            for chunk in rest.chunks_exact(4) {
                vec.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            Ok(Value::VecF32(vec))
        }
        TAG_FALLBACK => postcard::from_bytes(rest)
            .map_err(|e| HpqlError::Storage(format!("value decode failed: {e}"))),
        _ => Err(err()),
    }
}

/// Encodes positional column values with an O(1) offset directory into `out` (reusing buffer).
/// Uses compact 2-byte (`u16`, tag `0x05`) offsets whenever payload fits in 64 KiB, saving
/// 34+ bytes per row on 17-column tables; falls back to `u32` (`0x04`) for larger rows.
pub(crate) fn encode_indexed_values_into(
    values: &[Value],
    out: &mut Vec<u8>,
) -> Result<(), HpqlError> {
    out.clear();
    let ncols = u16::try_from(values.len())
        .map_err(|_| HpqlError::Storage("table exceeds 65535 columns".into()))?;
    // First attempt compact u16 offset table (`0x05`)!
    let header_len = 1 + 2 + values.len() * 2;
    out.resize(header_len, 0);
    out[0] = ROW_CODEC_INDEXED_U16;
    out[1..3].copy_from_slice(&ncols.to_le_bytes());

    let mut overflow = false;
    for (i, val) in values.iter().enumerate() {
        encode_one_value(val, out)?;
        let rel = out.len() - header_len;
        if let Ok(end_u16) = u16::try_from(rel) {
            let off_pos = 3 + i * 2;
            out[off_pos..off_pos + 2].copy_from_slice(&end_u16.to_le_bytes());
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        return Ok(());
    }
    // Rare row > 64 KiB: re-encode with u32 offsets (`0x04`).
    out.clear();
    let header_len_32 = 1 + 2 + values.len() * 4;
    out.resize(header_len_32, 0);
    out[0] = ROW_CODEC_INDEXED;
    out[1..3].copy_from_slice(&ncols.to_le_bytes());
    for (i, val) in values.iter().enumerate() {
        encode_one_value(val, out)?;
        if out.len() > super::MAX_DECOMPRESSED_ROW_BYTES {
            return Err(HpqlError::ResourceLimit(
                "row exceeds maximum size of 64 MiB".into(),
            ));
        }
        let end_rel = u32::try_from(out.len() - header_len_32)
            .map_err(|_| HpqlError::Storage("row payload exceeds 4 GiB".into()))?;
        let off_pos = 3 + i * 4;
        out[off_pos..off_pos + 4].copy_from_slice(&end_rel.to_le_bytes());
    }
    Ok(())
}

/// Encodes a covering secondary-index value into `out`:
/// `[0xFE][pk_len: u16 LE][pk_bytes][0x05/0x04 included cols]`.
pub(crate) fn encode_covering_index_value_into(
    pk_bytes: &[u8],
    values: &[Value],
    include_cols: &[usize],
    out: &mut Vec<u8>,
) -> Result<(), HpqlError> {
    out.clear();
    let pk_len = u16::try_from(pk_bytes.len())
        .map_err(|_| HpqlError::Storage("primary key exceeds 65535 bytes".into()))?;
    let ncols = u16::try_from(include_cols.len())
        .map_err(|_| HpqlError::Storage("covering index exceeds 65535 columns".into()))?;
    let payload_base = 3 + pk_bytes.len();
    let header_len = 1 + 2 + include_cols.len() * 2;
    out.push(hpql_storage::COVERING_INDEX_MAGIC);
    out.extend_from_slice(&pk_len.to_le_bytes());
    out.extend_from_slice(pk_bytes);
    out.resize(payload_base + header_len, 0);
    out[payload_base] = ROW_CODEC_INDEXED_U16;
    out[payload_base + 1..payload_base + 3].copy_from_slice(&ncols.to_le_bytes());

    let data_start = payload_base + header_len;
    let mut overflow = false;
    for (i, &col_idx) in include_cols.iter().enumerate() {
        let val = values.get(col_idx).unwrap_or(&Value::Null);
        encode_one_value(val, out)?;
        let rel = out.len() - data_start;
        if let Ok(end_u16) = u16::try_from(rel) {
            let off_pos = payload_base + 3 + i * 2;
            out[off_pos..off_pos + 2].copy_from_slice(&end_u16.to_le_bytes());
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        return Ok(());
    }
    // Fallback to u32 offsets (`0x04`).
    out.truncate(payload_base);
    let header_len_32 = 1 + 2 + include_cols.len() * 4;
    out.resize(payload_base + header_len_32, 0);
    out[payload_base] = ROW_CODEC_INDEXED;
    out[payload_base + 1..payload_base + 3].copy_from_slice(&ncols.to_le_bytes());
    let data_start_32 = payload_base + header_len_32;
    for (i, &col_idx) in include_cols.iter().enumerate() {
        let val = values.get(col_idx).unwrap_or(&Value::Null);
        encode_one_value(val, out)?;
        let end_rel = u32::try_from(out.len() - data_start_32)
            .map_err(|_| HpqlError::Storage("covering payload exceeds 4 GiB".into()))?;
        let off_pos = payload_base + 3 + i * 4;
        out[off_pos..off_pos + 4].copy_from_slice(&end_rel.to_le_bytes());
    }
    Ok(())
}

/// Encodes a covering secondary-index value from a `RowMap`.
pub(crate) fn encode_covering_index_value_map(
    pk_bytes: &[u8],
    row: &super::RowMap,
    include_col_names: &[String],
) -> Result<Vec<u8>, HpqlError> {
    let pk_len = u16::try_from(pk_bytes.len())
        .map_err(|_| HpqlError::Storage("primary key exceeds 65535 bytes".into()))?;
    let ncols = u16::try_from(include_col_names.len())
        .map_err(|_| HpqlError::Storage("covering index exceeds 65535 columns".into()))?;
    let payload_base = 3 + pk_bytes.len();
    let header_len = 1 + 2 + include_col_names.len() * 4;
    let mut out = Vec::with_capacity(payload_base + header_len + include_col_names.len() * 12);
    out.push(hpql_storage::COVERING_INDEX_MAGIC);
    out.extend_from_slice(&pk_len.to_le_bytes());
    out.extend_from_slice(pk_bytes);
    out.resize(payload_base + header_len, 0);
    out[payload_base] = ROW_CODEC_INDEXED;
    out[payload_base + 1..payload_base + 3].copy_from_slice(&ncols.to_le_bytes());

    let data_start = payload_base + header_len;
    for (i, col_name) in include_col_names.iter().enumerate() {
        let val = row.get(col_name).unwrap_or(&Value::Null);
        encode_one_value(val, &mut out)?;
        let end_rel = u32::try_from(out.len() - data_start)
            .map_err(|_| HpqlError::Storage("covering payload exceeds 4 GiB".into()))?;
        let off_pos = payload_base + 3 + i * 4;
        out[off_pos..off_pos + 4].copy_from_slice(&end_rel.to_le_bytes());
    }
    Ok(out)
}

/// Encodes borrowed column values with an O(1) offset directory (`0x04`).
pub(crate) fn encode_indexed_refs(values: &[&Value]) -> Result<Vec<u8>, HpqlError> {
    let ncols = u16::try_from(values.len())
        .map_err(|_| HpqlError::Storage("table exceeds 65535 columns".into()))?;
    let header_len = 1 + 2 + values.len() * 4;
    let mut out = vec![0u8; header_len];
    out[0] = ROW_CODEC_INDEXED;
    out[1..3].copy_from_slice(&ncols.to_le_bytes());

    for (i, val) in values.iter().enumerate() {
        encode_one_value(val, &mut out)?;
        if out.len() > super::MAX_DECOMPRESSED_ROW_BYTES {
            return Err(HpqlError::ResourceLimit(
                "row exceeds maximum size of 64 MiB".into(),
            ));
        }
        let end_rel = u32::try_from(out.len() - header_len)
            .map_err(|_| HpqlError::Storage("row payload exceeds 4 GiB".into()))?;
        let off_pos = 3 + i * 4;
        out[off_pos..off_pos + 4].copy_from_slice(&end_rel.to_le_bytes());
    }
    Ok(out)
}

/// Rebuilds an offset-indexed row (`0x05` u16 or `0x04` u32) by raw-copying untouched
/// columns directly from `iv` and encoding only the columns in `set_cols` (avoiding
/// decoding/cloning/re-encoding untouched strings or blobs during `bulk_update_by_pk`).
pub(crate) fn patch_indexed_row_into(
    iv: &IndexedRowView<'_>,
    total_cols: usize,
    set_cols: &[usize],
    new_vals: &[Value],
    out: &mut Vec<u8>,
) -> Result<(), HpqlError> {
    out.clear();
    let ncols = u16::try_from(total_cols)
        .map_err(|_| HpqlError::Storage("table exceeds 65535 columns".into()))?;
    let header_len = 1 + 2 + total_cols * 2;
    out.resize(header_len, 0);
    out[0] = ROW_CODEC_INDEXED_U16;
    out[1..3].copy_from_slice(&ncols.to_le_bytes());

    let mut overflow = false;
    for col_idx in 0..total_cols {
        if let Some(pos) = set_cols.iter().position(|&sc| sc == col_idx) {
            encode_one_value(&new_vals[pos], out)?;
        } else if let Some(raw_col) = iv.col_slice(col_idx)? {
            out.extend_from_slice(raw_col);
        } else {
            out.push(TAG_NULL);
        }
        let rel = out.len() - header_len;
        if let Ok(end_u16) = u16::try_from(rel) {
            let off_pos = 3 + col_idx * 2;
            out[off_pos..off_pos + 2].copy_from_slice(&end_u16.to_le_bytes());
        } else {
            overflow = true;
            break;
        }
    }
    if !overflow {
        return Ok(());
    }
    // Rare row > 64 KiB: re-encode with u32 offsets (`0x04`).
    out.clear();
    let header_len_32 = 1 + 2 + total_cols * 4;
    out.resize(header_len_32, 0);
    out[0] = ROW_CODEC_INDEXED;
    out[1..3].copy_from_slice(&ncols.to_le_bytes());
    for col_idx in 0..total_cols {
        if let Some(pos) = set_cols.iter().position(|&sc| sc == col_idx) {
            encode_one_value(&new_vals[pos], out)?;
        } else if let Some(raw_col) = iv.col_slice(col_idx)? {
            out.extend_from_slice(raw_col);
        } else {
            out.push(TAG_NULL);
        }
        let end_rel = u32::try_from(out.len() - header_len_32)
            .map_err(|_| HpqlError::Storage("row payload exceeds 4 GiB".into()))?;
        if out.len() > super::MAX_DECOMPRESSED_ROW_BYTES {
            return Err(HpqlError::ResourceLimit(
                "row exceeds maximum size of 64 MiB".into(),
            ));
        }
        let off_pos = 3 + col_idx * 4;
        out[off_pos..off_pos + 4].copy_from_slice(&end_rel.to_le_bytes());
    }
    Ok(())
}

/// Zero-allocation borrowed reference to a column value directly inside an
/// [`IndexedRowView`] payload slice.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ValueRef<'a> {
    Null,
    Bool(bool),
    I32(i32),
    I64(i64),
    F64(f64),
    Str(&'a str),
    Bytes(&'a [u8]),
    Uuid([u8; 16]),
    Timestamp(i64),
    Date(i32),
    Json(&'a str),
    Decimal { mantissa: i128, scale: u8 },
    Other,
}

impl ValueRef<'_> {
    #[allow(dead_code)]
    #[inline]
    pub(crate) const fn is_null(self) -> bool {
        matches!(self, Self::Null)
    }

    /// Converts this borrowed reference into an owned [`Value`], decoding `Other`
    /// lazily via `view.decode_col(col_idx)` if needed.
    #[inline]
    pub(crate) fn to_owned_value(
        self,
        view: &IndexedRowView<'_>,
        col_idx: usize,
    ) -> Result<Value, HpqlError> {
        Ok(match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(b),
            Self::I32(n) => Value::I32(n),
            Self::I64(n) => Value::I64(n),
            Self::F64(f) => Value::F64(f),
            Self::Str(s) => Value::Str(s.to_owned()),
            Self::Bytes(b) => Value::Bytes(b.to_vec()),
            Self::Uuid(u) => Value::Uuid(Uuid::from_bytes(u)),
            Self::Timestamp(t) => Value::Timestamp(t),
            Self::Date(d) => Value::Date(d),
            Self::Json(j) => Value::Json(j.to_owned()),
            Self::Decimal { mantissa, scale } => Value::Decimal { mantissa, scale },
            Self::Other => view.decode_col(col_idx)?,
        })
    }
}

/// Zero-allocation view over an offset-indexed (`0x04` u32 or `0x05` u16) encoded row.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IndexedRowView<'a> {
    bytes: &'a [u8],
    ncols: usize,
    payload_start: usize,
    u16_offsets: bool,
}

impl<'a> IndexedRowView<'a> {
    #[inline]
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 3 {
            return None;
        }
        let u16_offsets = match bytes[0] {
            ROW_CODEC_INDEXED_U16 => true,
            ROW_CODEC_INDEXED => false,
            _ => return None,
        };
        let ncols = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        let stride = if u16_offsets { 2 } else { 4 };
        let payload_start = 3 + ncols * stride;
        if bytes.len() < payload_start {
            return None;
        }
        Some(Self {
            bytes,
            ncols,
            payload_start,
            u16_offsets,
        })
    }

    #[inline]
    fn offset_at(&self, col_idx: usize) -> usize {
        if self.u16_offsets {
            let p = 3 + col_idx * 2;
            usize::from(u16::from_le_bytes([self.bytes[p], self.bytes[p + 1]]))
        } else {
            let p = 3 + col_idx * 4;
            u32::from_le_bytes([
                self.bytes[p],
                self.bytes[p + 1],
                self.bytes[p + 2],
                self.bytes[p + 3],
            ]) as usize
        }
    }

    #[inline]
    fn col_slice(&self, col_idx: usize) -> Result<Option<&'a [u8]>, HpqlError> {
        if col_idx >= self.ncols {
            return Ok(None);
        }
        let err = || HpqlError::Storage("corrupt indexed row offset table".into());
        let start_rel = if col_idx == 0 {
            0usize
        } else {
            self.offset_at(col_idx - 1)
        };
        let end_rel = self.offset_at(col_idx);
        if end_rel < start_rel {
            return Err(err());
        }
        let start = self.payload_start + start_rel;
        let end = self.payload_start + end_rel;
        self.bytes.get(start..end).ok_or_else(err).map(Some)
    }

    /// Zero-allocation borrowed typed view of a single column at `col_idx` in O(1).
    #[inline]
    pub(crate) fn col_ref(&self, col_idx: usize) -> Result<ValueRef<'a>, HpqlError> {
        let Some(slice) = self.col_slice(col_idx)? else {
            return Ok(ValueRef::Null);
        };
        let err = || HpqlError::Storage("corrupt indexed row column payload".into());
        let (&tag, rest) = slice.split_first().ok_or_else(err)?;
        Ok(match tag {
            TAG_NULL => ValueRef::Null,
            TAG_FALSE => ValueRef::Bool(false),
            TAG_TRUE => ValueRef::Bool(true),
            TAG_I32 => {
                let bytes: [u8; 4] = rest.try_into().map_err(|_| err())?;
                ValueRef::I32(i32::from_le_bytes(bytes))
            }
            TAG_I64 => {
                let bytes: [u8; 8] = rest.try_into().map_err(|_| err())?;
                ValueRef::I64(i64::from_le_bytes(bytes))
            }
            TAG_F64 => {
                let bytes: [u8; 8] = rest.try_into().map_err(|_| err())?;
                ValueRef::F64(f64::from_le_bytes(bytes))
            }
            TAG_STR => ValueRef::Str(std::str::from_utf8(rest).map_err(|_| err())?),
            TAG_BYTES => ValueRef::Bytes(rest),
            TAG_UUID => {
                let bytes: [u8; 16] = rest.try_into().map_err(|_| err())?;
                ValueRef::Uuid(bytes)
            }
            TAG_TIMESTAMP => {
                let bytes: [u8; 8] = rest.try_into().map_err(|_| err())?;
                ValueRef::Timestamp(i64::from_le_bytes(bytes))
            }
            TAG_DATE => {
                let bytes: [u8; 4] = rest.try_into().map_err(|_| err())?;
                ValueRef::Date(i32::from_le_bytes(bytes))
            }
            TAG_JSON => ValueRef::Json(std::str::from_utf8(rest).map_err(|_| err())?),
            TAG_DECIMAL => {
                let (&scale, mbytes) = rest.split_first().ok_or_else(err)?;
                let arr: [u8; 16] = mbytes.try_into().map_err(|_| err())?;
                ValueRef::Decimal {
                    mantissa: i128::from_le_bytes(arr),
                    scale,
                }
            }
            TAG_VEC_F32 | TAG_FALLBACK => ValueRef::Other,
            _ => return Err(err()),
        })
    }

    /// Decodes a single column at `col_idx` in O(1), returning `Value::Null` if trailing.
    #[inline]
    pub(crate) fn decode_col(&self, col_idx: usize) -> Result<Value, HpqlError> {
        match self.col_slice(col_idx)? {
            Some(slice) => decode_one_value(slice),
            None => Ok(Value::Null),
        }
    }

    /// Zero-copy check whether a string column at `col_idx` equals `want`.
    #[inline]
    pub(crate) fn col_str_eq(&self, col_idx: usize, want: &str) -> Result<bool, HpqlError> {
        let Some(slice) = self.col_slice(col_idx)? else {
            return Ok(false);
        };
        Ok(slice.first() == Some(&TAG_STR) && &slice[1..] == want.as_bytes())
    }

    /// Zero-copy borrowed string access directly over the row payload slice.
    #[inline]
    pub(crate) fn col_str(&self, col_idx: usize) -> Option<&'a str> {
        let slice = self.col_slice(col_idx).ok()??;
        let (&tag, rest) = slice.split_first()?;
        if tag == TAG_STR || tag == TAG_JSON {
            std::str::from_utf8(rest).ok()
        } else {
            None
        }
    }

    /// Zero-copy borrowed byte-slice access directly over the row payload slice.
    #[inline]
    pub(crate) fn col_bytes(&self, col_idx: usize) -> Option<&'a [u8]> {
        let slice = self.col_slice(col_idx).ok()??;
        let (&tag, rest) = slice.split_first()?;
        (tag == TAG_BYTES).then_some(rest)
    }

    /// Zero-allocation `i32` extraction from a column at `col_idx`.
    #[inline]
    pub(crate) fn col_i32(&self, col_idx: usize) -> Option<i32> {
        let slice = self.col_slice(col_idx).ok()??;
        let (&tag, rest) = slice.split_first()?;
        match tag {
            TAG_I32 | TAG_DATE => Some(i32::from_le_bytes(rest.try_into().ok()?)),
            TAG_I64 | TAG_TIMESTAMP => {
                i32::try_from(i64::from_le_bytes(rest.try_into().ok()?)).ok()
            }
            _ => None,
        }
    }

    /// Zero-allocation `f64` extraction from a column at `col_idx`.
    #[inline]
    pub(crate) fn col_f64(&self, col_idx: usize) -> Option<f64> {
        let slice = self.col_slice(col_idx).ok()??;
        let (&tag, rest) = slice.split_first()?;
        match tag {
            TAG_F64 => Some(f64::from_le_bytes(rest.try_into().ok()?)),
            TAG_I32 => Some(f64::from(i32::from_le_bytes(rest.try_into().ok()?))),
            #[allow(clippy::cast_precision_loss)]
            TAG_I64 => Some(i64::from_le_bytes(rest.try_into().ok()?) as f64),
            _ => None,
        }
    }

    /// Zero-allocation `bool` extraction from a column at `col_idx`.
    #[inline]
    pub(crate) fn col_bool(&self, col_idx: usize) -> Option<bool> {
        let slice = self.col_slice(col_idx).ok()??;
        match slice.first().copied()? {
            TAG_FALSE => Some(false),
            TAG_TRUE => Some(true),
            _ => None,
        }
    }

    /// Zero-allocation NULL check for a column at `col_idx`.
    #[inline]
    pub(crate) fn col_is_null(&self, col_idx: usize) -> bool {
        match self.col_slice(col_idx) {
            Ok(Some(slice)) => slice.first() == Some(&TAG_NULL),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Zero-allocation `i64` extraction from a column at `col_idx`.
    #[inline]
    pub(crate) fn col_i64(&self, col_idx: usize) -> Result<Option<i64>, HpqlError> {
        let Some(slice) = self.col_slice(col_idx)? else {
            return Ok(None);
        };
        let Some((&tag, rest)) = slice.split_first() else {
            return Ok(None);
        };
        match tag {
            TAG_I64 | TAG_TIMESTAMP => {
                let bytes: [u8; 8] = rest
                    .try_into()
                    .map_err(|_| HpqlError::Storage("corrupt indexed i64 column".into()))?;
                Ok(Some(i64::from_le_bytes(bytes)))
            }
            TAG_I32 | TAG_DATE => {
                let bytes: [u8; 4] = rest
                    .try_into()
                    .map_err(|_| HpqlError::Storage("corrupt indexed i32 column".into()))?;
                Ok(Some(i64::from(i32::from_le_bytes(bytes))))
            }
            _ => Ok(None),
        }
    }

    /// Decodes only the requested column indices into a compact `Vec<Value>`.
    #[inline]
    pub(crate) fn decode_selected(&self, indices: &[usize]) -> Result<Vec<Value>, HpqlError> {
        let mut out = Vec::with_capacity(indices.len());
        self.decode_selected_into(indices, &mut out)?;
        Ok(out)
    }

    /// Decodes only the requested column indices into a reusable `Vec<Value>` buffer.
    #[inline]
    pub(crate) fn decode_selected_into(
        &self,
        indices: &[usize],
        out: &mut Vec<Value>,
    ) -> Result<(), HpqlError> {
        out.clear();
        for &idx in indices {
            out.push(self.decode_col(idx)?);
        }
        Ok(())
    }

    /// Decodes every column up to `expected_cols`.
    pub(crate) fn decode_all(&self, expected_cols: usize) -> Result<Vec<Value>, HpqlError> {
        let mut out = Vec::with_capacity(expected_cols);
        for i in 0..expected_cols {
            out.push(self.decode_col(i)?);
        }
        Ok(out)
    }
}

/// Decodes only `indices` from any supported row codec (`0x04` O(1) selective, or fallback).
pub(crate) fn decode_selected_columns(
    tbl: &TableDef,
    bytes: &[u8],
    indices: &[usize],
) -> Result<Vec<Value>, HpqlError> {
    if let Some(view) = IndexedRowView::parse(bytes) {
        return view.decode_selected(indices);
    }
    let all = super::decode_positional_for_table(tbl, bytes)?;
    Ok(indices
        .iter()
        .map(|&idx| all.get(idx).cloned().unwrap_or(Value::Null))
        .collect())
}

#[cfg(test)]
mod compat_tests {
    use super::*;

    #[test]
    fn row_codec_v5_wire_bytes_are_pinned_both_directions() -> Result<(), HpqlError> {
        let values = vec![
            Value::Null,
            Value::Bool(false),
            Value::Bool(true),
            Value::I32(42),
            Value::I64(0x0102_0304_0506_0708),
            Value::Str("hi".to_owned()),
            Value::Date(100),
            Value::Timestamp(1_000_000),
        ];
        // Frozen `0x05` compact-u16 offset-indexed wire representation (encode + decode pin):
        let frozen: &[u8] = &[
            0x05, // ROW_CODEC_INDEXED_U16
            0x08, 0x00, // num_cols = 8
            // cumulative end offsets (u16 LE * 8):
            0x01, 0x00, // col 0: Null (1B) -> 1
            0x02, 0x00, // col 1: Bool(false) (1B) -> 2
            0x03, 0x00, // col 2: Bool(true) (1B) -> 3
            0x08, 0x00, // col 3: I32 (5B) -> 8
            0x11, 0x00, // col 4: I64 (9B) -> 17
            0x14, 0x00, // col 5: Str("hi") (3B) -> 20
            0x19, 0x00, // col 6: Date (5B) -> 25
            0x22, 0x00, // col 7: Timestamp (9B) -> 34
            // payload:
            0x00, // TAG_NULL
            0x01, // TAG_FALSE
            0x02, // TAG_TRUE
            0x03, 0x2a, 0x00, 0x00, 0x00, // TAG_I32 + 42 LE
            0x04, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // TAG_I64
            0x06, b'h', b'i', // TAG_STR + "hi"
            0x0a, 0x64, 0x00, 0x00, 0x00, // TAG_DATE + 100 LE
            0x09, 0x40, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, // TAG_TIMESTAMP + 1_000_000
        ];

        let mut encoded = Vec::new();
        encode_indexed_values_into(&values, &mut encoded)?;
        assert_eq!(
            encoded.as_slice(),
            frozen,
            "row_codec 0x05 wire format drifted"
        );

        let view = IndexedRowView::parse(frozen).expect("frozen 0x05 bytes parse");
        assert_eq!(view.decode_all(values.len())?, values);
        Ok(())
    }
}
