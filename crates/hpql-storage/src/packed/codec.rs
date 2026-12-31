#![forbid(unsafe_code)]

//! Adaptive pure-safe-Rust columnar and block compression codecs:
//!
//! - **4-byte lane transposition** ([`byte_shuffle_4`], [`byte_unshuffle_4`]): groups
//!   corresponding byte lanes of 32-bit floats/integers so LZ4 exploits exponent and
//!   high-byte correlation on vector/numeric blocks.
//! - **4-mode adaptive integer bitpacking** ([`BitpackIntCodec`]): selects the smallest
//!   lossless representation among Constant, Frame-of-Reference (FOR), Delta+FOR, and Raw.
//! - **Lossless decimal ALP & dictionary-prefix ALPRD float codecs** ([`AlpFloatCodec`]):
//!   exact IEEE-754 bit-preserving compression for decimal `f64`/`f32` analytics columns
//!   and high-entropy ML `f32` embeddings (preserving `-0.0`, subnormals, `±Inf`, and
//!   `NaN` payloads bit-for-bit).

use std::collections::HashMap;

use hpql_core::HpqlError;

const INT_MODE_CONSTANT: u8 = 0;
const INT_MODE_FOR: u8 = 1;
const INT_MODE_DELTA: u8 = 2;
const INT_MODE_RAW: u8 = 3;

const FLOAT_MODE_CONSTANT: u8 = 0;
const FLOAT_MODE_DECIMAL_ALP: u8 = 1;
const FLOAT_MODE_RD_DICT: u8 = 2;
const FLOAT_MODE_RAW: u8 = 3;

const RD_MAX_DICT: usize = 15;
const RD_ESCAPE: u64 = 15;
const MAX_CODEC_ELEMENTS: usize = 16 * 1024 * 1024;

const POW10_F64: [f64; 16] = [
    1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15,
];

const POW10_F32: [f32; 8] = [1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7];

// ---------------------------------------------------------------------------
// 4-byte lane transposition (ByteShuffle / ByteUnshuffle)
// ---------------------------------------------------------------------------

/// Transposes 4-byte aligned words in `src` into 4 contiguous byte lanes in `dst`,
/// copying any trailing `0..3` remainder bytes verbatim.
pub fn byte_shuffle_4_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.resize(src.len(), 0);
    let chunks = src.len() / 4;
    if chunks == 0 {
        dst.copy_from_slice(src);
        return;
    }
    let (l0, rest) = dst.split_at_mut(chunks);
    let (l1, rest) = rest.split_at_mut(chunks);
    let (l2, rest) = rest.split_at_mut(chunks);
    let (l3, tail_out) = rest.split_at_mut(chunks);

    let (body, tail_in) = src.split_at(chunks * 4);
    for (i, w) in body.chunks_exact(4).enumerate() {
        l0[i] = w[0];
        l1[i] = w[1];
        l2[i] = w[2];
        l3[i] = w[3];
    }
    tail_out.copy_from_slice(tail_in);
}

/// Convenience wrapper returning a newly allocated 4-byte shuffled buffer.
#[must_use]
pub fn byte_shuffle_4(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len());
    byte_shuffle_4_into(src, &mut dst);
    dst
}

/// Reverses [`byte_shuffle_4_into`], restoring the exact original byte sequence into `dst`.
pub fn byte_unshuffle_4_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.resize(src.len(), 0);
    let chunks = src.len() / 4;
    if chunks == 0 {
        dst.copy_from_slice(src);
        return;
    }
    let (l0, rest) = src.split_at(chunks);
    let (l1, rest) = rest.split_at(chunks);
    let (l2, rest) = rest.split_at(chunks);
    let (l3, tail_in) = rest.split_at(chunks);

    let (body_out, tail_out) = dst.split_at_mut(chunks * 4);
    for (i, w) in body_out.chunks_exact_mut(4).enumerate() {
        w[0] = l0[i];
        w[1] = l1[i];
        w[2] = l2[i];
        w[3] = l3[i];
    }
    tail_out.copy_from_slice(tail_in);
}

/// Convenience wrapper reversing [`byte_shuffle_4`] into a newly allocated buffer.
#[must_use]
pub fn byte_unshuffle_4(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len());
    byte_unshuffle_4_into(src, &mut dst);
    dst
}

// ---------------------------------------------------------------------------
// Safe LSB-first bit packing (0..=64 bits per value)
// ---------------------------------------------------------------------------

#[inline]
fn bit_width_u64(max_val: u64) -> u8 {
    if max_val == 0 {
        0
    } else {
        #[allow(clippy::cast_possible_truncation)]
        {
            (64 - max_val.leading_zeros()) as u8
        }
    }
}

fn pack_bits_u64(values: impl Iterator<Item = u64>, width: u8, out: &mut Vec<u8>) {
    if width == 0 {
        return;
    }
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let w = u32::from(width);
    let mut acc = 0u128;
    let mut bits = 0u32;
    for v in values {
        acc |= u128::from(v & mask) << bits;
        bits += w;
        while bits >= 8 {
            #[allow(clippy::cast_possible_truncation)]
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        #[allow(clippy::cast_possible_truncation)]
        out.push((acc & 0xFF) as u8);
    }
}

fn unpack_bits_u64(input: &[u8], count: usize, width: u8) -> Result<Vec<u64>, HpqlError> {
    if count > MAX_CODEC_ELEMENTS {
        return Err(HpqlError::Corrupt(
            "bitpack element count exceeds maximum limit".into(),
        ));
    }
    if width > 64 {
        return Err(HpqlError::Corrupt(format!("invalid bitpack width {width}")));
    }
    if width == 0 {
        if !input.is_empty() {
            return Err(HpqlError::Corrupt(
                "unexpected trailing bytes in 0-bit packed stream".into(),
            ));
        }
        return Ok(vec![0u64; count]);
    }
    let expected_bytes = count
        .checked_mul(usize::from(width))
        .ok_or_else(|| HpqlError::Corrupt("bitpack length overflow".into()))?
        .div_ceil(8);
    if input.len() != expected_bytes {
        return Err(HpqlError::Corrupt(format!(
            "bitpack byte length mismatch: expected {expected_bytes}, got {}",
            input.len()
        )));
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let w = u32::from(width);
    let mut out = Vec::with_capacity(count);
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut idx = 0usize;
    for _ in 0..count {
        while bits < w {
            acc |= u128::from(input[idx]) << bits;
            idx += 1;
            bits += 8;
        }
        #[allow(clippy::cast_possible_truncation)]
        out.push((acc as u64) & mask);
        acc >>= w;
        bits -= w;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 4-mode adaptive integer codec (Constant / FOR / Delta+FOR / Raw)
// ---------------------------------------------------------------------------

/// Adaptive 4-mode lossless integer codec (`Constant`, `FOR`, `Delta+FOR`, `Raw`).
#[derive(Debug, Clone, Copy)]
pub struct BitpackIntCodec;

impl BitpackIntCodec {
    /// Encodes a slice of `i64` values using the smallest lossless mode.
    #[must_use]
    pub fn encode_i64(values: &[i64]) -> Vec<u8> {
        let count_u32 = u32::try_from(values.len()).unwrap_or(u32::MAX);
        if values.is_empty() {
            let mut out = Vec::with_capacity(5);
            out.push(INT_MODE_RAW);
            out.extend_from_slice(&0u32.to_le_bytes());
            return out;
        }

        // Single pass computes min/max and min_delta/max_delta.
        let first = values[0];
        let mut min_v = first;
        let mut max_v = first;
        let mut min_d = i64::MAX;
        let mut max_d = i64::MIN;
        let mut prev = first;
        let mut delta_overflow = false;
        for &v in &values[1..] {
            min_v = min_v.min(v);
            max_v = max_v.max(v);
            if let Some(d) = v.checked_sub(prev) {
                min_d = min_d.min(d);
                max_d = max_d.max(d);
            } else {
                delta_overflow = true;
            }
            prev = v;
        }

        // 1. Constant mode.
        if min_v == max_v {
            let mut out = Vec::with_capacity(13);
            out.push(INT_MODE_CONSTANT);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.extend_from_slice(&first.to_le_bytes());
            return out;
        }

        // 2. Compare byte costs of FOR vs Delta+FOR vs Raw.
        let for_span = max_v.wrapping_sub(min_v).cast_unsigned();
        let for_width = bit_width_u64(for_span);
        let for_bytes = 5 + 8 + 1 + (values.len() * usize::from(for_width)).div_ceil(8);

        let (delta_width, delta_bytes) = if !delta_overflow && values.len() > 1 {
            let d_span = max_d.wrapping_sub(min_d).cast_unsigned();
            let dw = bit_width_u64(d_span);
            let db = 5 + 16 + 1 + ((values.len() - 1) * usize::from(dw)).div_ceil(8);
            (dw, db)
        } else {
            (64, usize::MAX)
        };

        let raw_bytes = 5 + values.len() * 8;

        if delta_bytes <= for_bytes && delta_bytes < raw_bytes {
            let mut out = Vec::with_capacity(delta_bytes);
            out.push(INT_MODE_DELTA);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.extend_from_slice(&first.to_le_bytes());
            out.extend_from_slice(&min_d.to_le_bytes());
            out.push(delta_width);
            pack_bits_u64(
                values
                    .windows(2)
                    .map(|w| w[1].wrapping_sub(w[0]).wrapping_sub(min_d).cast_unsigned()),
                delta_width,
                &mut out,
            );
            return out;
        }

        if for_bytes < raw_bytes {
            let mut out = Vec::with_capacity(for_bytes);
            out.push(INT_MODE_FOR);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.extend_from_slice(&min_v.to_le_bytes());
            out.push(for_width);
            pack_bits_u64(
                values
                    .iter()
                    .map(|&v| v.wrapping_sub(min_v).cast_unsigned()),
                for_width,
                &mut out,
            );
            return out;
        }

        let mut out = Vec::with_capacity(raw_bytes);
        out.push(INT_MODE_RAW);
        out.extend_from_slice(&count_u32.to_le_bytes());
        for &v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Decodes a byte buffer produced by [`Self::encode_i64`].
    pub fn decode_i64(bytes: &[u8]) -> Result<Vec<i64>, HpqlError> {
        if bytes.len() < 5 {
            return Err(HpqlError::Corrupt("truncated bitpack int header".into()));
        }
        let mode = bytes[0];
        let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        if count > MAX_CODEC_ELEMENTS {
            return Err(HpqlError::Corrupt(
                "bitpack int element count exceeds maximum limit".into(),
            ));
        }
        let body = &bytes[5..];
        match mode {
            INT_MODE_CONSTANT => {
                if body.len() != 8 {
                    return Err(HpqlError::Corrupt("corrupt constant int block".into()));
                }
                let val = i64::from_le_bytes(body.try_into().expect("8 bytes"));
                Ok(vec![val; count])
            }
            INT_MODE_FOR => {
                if body.len() < 9 {
                    return Err(HpqlError::Corrupt("truncated FOR int header".into()));
                }
                let min_v = i64::from_le_bytes(body[..8].try_into().expect("8 bytes"));
                let width = body[8];
                let unpacked = unpack_bits_u64(&body[9..], count, width)?;
                Ok(unpacked
                    .into_iter()
                    .map(|u| min_v.wrapping_add(u.cast_signed()))
                    .collect())
            }
            INT_MODE_DELTA => {
                if count == 0 {
                    return Ok(Vec::new());
                }
                if body.len() < 17 {
                    return Err(HpqlError::Corrupt("truncated delta int header".into()));
                }
                let first = i64::from_le_bytes(body[..8].try_into().expect("8 bytes"));
                let min_d = i64::from_le_bytes(body[8..16].try_into().expect("8 bytes"));
                let width = body[16];
                let deltas = unpack_bits_u64(&body[17..], count - 1, width)?;
                let mut out = Vec::with_capacity(count);
                out.push(first);
                let mut cur = first;
                for u in deltas {
                    cur = cur.wrapping_add(min_d.wrapping_add(u.cast_signed()));
                    out.push(cur);
                }
                Ok(out)
            }
            INT_MODE_RAW => {
                let expected = count
                    .checked_mul(8)
                    .ok_or_else(|| HpqlError::Corrupt("raw int length overflow".into()))?;
                if body.len() != expected {
                    return Err(HpqlError::Corrupt("corrupt raw int block length".into()));
                }
                let mut out = Vec::with_capacity(count);
                for chunk in body.chunks_exact(8) {
                    out.push(i64::from_le_bytes(chunk.try_into().expect("8 bytes")));
                }
                Ok(out)
            }
            other => Err(HpqlError::Corrupt(format!(
                "unknown bitpack int codec mode {other}"
            ))),
        }
    }

    /// Encodes a slice of `u32` values using [`Self::encode_i64`].
    #[must_use]
    pub fn encode_u32(values: &[u32]) -> Vec<u8> {
        let wide: Vec<i64> = values.iter().map(|&v| i64::from(v)).collect();
        Self::encode_i64(&wide)
    }

    /// Decodes a byte buffer produced by [`Self::encode_u32`].
    pub fn decode_u32(bytes: &[u8]) -> Result<Vec<u32>, HpqlError> {
        let wide = Self::decode_i64(bytes)?;
        wide.into_iter()
            .map(|v| {
                u32::try_from(v)
                    .map_err(|_| HpqlError::Corrupt(format!("u32 value out of range: {v}")))
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Adaptive Lossless Float Codec (Decimal ALP + ALPRD Prefix Dict + Raw)
// ---------------------------------------------------------------------------

/// Lossless adaptive floating-point codec combining decimal ALP scaling with
/// ALPRD upper-16-bit prefix-dictionary encoding for high-entropy embeddings.
#[derive(Debug, Clone, Copy)]
pub struct AlpFloatCodec;

impl AlpFloatCodec {
    /// Losslessly encodes `f64` values (preserving exact IEEE-754 bit patterns,
    /// including `-0.0`, subnormals, `±Inf`, and `NaN` payloads).
    #[must_use]
    pub fn encode_f64(values: &[f64]) -> Vec<u8> {
        let count_u32 = u32::try_from(values.len()).unwrap_or(u32::MAX);
        if values.is_empty() {
            let mut out = Vec::with_capacity(5);
            out.push(FLOAT_MODE_RAW);
            out.extend_from_slice(&0u32.to_le_bytes());
            return out;
        }
        let first_bits = values[0].to_bits();
        if values.iter().all(|v| v.to_bits() == first_bits) {
            let mut out = Vec::with_capacity(13);
            out.push(FLOAT_MODE_CONSTANT);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.extend_from_slice(&first_bits.to_le_bytes());
            return out;
        }

        let raw_len = 5 + values.len() * 8;
        let mut best: Option<Vec<u8>> = None;

        if let Some(alp) = Self::try_encode_decimal_f64(values)
            && alp.len() < raw_len
        {
            best = Some(alp);
        }
        if let Some(rd) = Self::try_encode_rd_f64(values)
            && rd.len() < best.as_ref().map_or(raw_len, Vec::len)
        {
            best = Some(rd);
        }
        if let Some(encoded) = best {
            return encoded;
        }

        let mut out = Vec::with_capacity(raw_len);
        out.push(FLOAT_MODE_RAW);
        out.extend_from_slice(&count_u32.to_le_bytes());
        for &v in values {
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        out
    }

    /// Decodes a byte buffer produced by [`Self::encode_f64`].
    pub fn decode_f64(bytes: &[u8]) -> Result<Vec<f64>, HpqlError> {
        if bytes.len() < 5 {
            return Err(HpqlError::Corrupt("truncated ALP f64 header".into()));
        }
        let mode = bytes[0];
        let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        if count > MAX_CODEC_ELEMENTS {
            return Err(HpqlError::Corrupt(
                "ALP f64 element count exceeds maximum limit".into(),
            ));
        }
        let body = &bytes[5..];
        match mode {
            FLOAT_MODE_CONSTANT => {
                if body.len() != 8 {
                    return Err(HpqlError::Corrupt("corrupt constant f64 block".into()));
                }
                let val = f64::from_bits(u64::from_le_bytes(body.try_into().expect("8 bytes")));
                Ok(vec![val; count])
            }
            FLOAT_MODE_DECIMAL_ALP => Self::decode_decimal_f64(body, count),
            FLOAT_MODE_RD_DICT => Self::decode_rd_f64(body, count),
            FLOAT_MODE_RAW => {
                let expected = count
                    .checked_mul(8)
                    .ok_or_else(|| HpqlError::Corrupt("raw f64 length overflow".into()))?;
                if body.len() != expected {
                    return Err(HpqlError::Corrupt("corrupt raw f64 block length".into()));
                }
                let mut out = Vec::with_capacity(count);
                for chunk in body.chunks_exact(8) {
                    out.push(f64::from_bits(u64::from_le_bytes(
                        chunk.try_into().expect("8 bytes"),
                    )));
                }
                Ok(out)
            }
            other => Err(HpqlError::Corrupt(format!(
                "unknown ALP f64 codec mode {other}"
            ))),
        }
    }

    /// Losslessly encodes `f32` values (e.g. ML embeddings and sensor floats),
    /// preserving exact IEEE-754 bit patterns.
    #[must_use]
    pub fn encode_f32(values: &[f32]) -> Vec<u8> {
        let count_u32 = u32::try_from(values.len()).unwrap_or(u32::MAX);
        if values.is_empty() {
            let mut out = Vec::with_capacity(5);
            out.push(FLOAT_MODE_RAW);
            out.extend_from_slice(&0u32.to_le_bytes());
            return out;
        }
        let first_bits = values[0].to_bits();
        if values.iter().all(|v| v.to_bits() == first_bits) {
            let mut out = Vec::with_capacity(9);
            out.push(FLOAT_MODE_CONSTANT);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.extend_from_slice(&first_bits.to_le_bytes());
            return out;
        }

        let raw_len = 5 + values.len() * 4;
        let mut best: Option<Vec<u8>> = None;

        if let Some(alp) = Self::try_encode_decimal_f32(values)
            && alp.len() < raw_len
        {
            best = Some(alp);
        }
        if let Some(rd) = Self::try_encode_rd_f32(values)
            && rd.len() < best.as_ref().map_or(raw_len, Vec::len)
        {
            best = Some(rd);
        }
        if let Some(encoded) = best {
            return encoded;
        }

        let mut out = Vec::with_capacity(raw_len);
        out.push(FLOAT_MODE_RAW);
        out.extend_from_slice(&count_u32.to_le_bytes());
        for &v in values {
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        out
    }

    /// Decodes a byte buffer produced by [`Self::encode_f32`].
    pub fn decode_f32(bytes: &[u8]) -> Result<Vec<f32>, HpqlError> {
        if bytes.len() < 5 {
            return Err(HpqlError::Corrupt("truncated ALP f32 header".into()));
        }
        let mode = bytes[0];
        let count = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        if count > MAX_CODEC_ELEMENTS {
            return Err(HpqlError::Corrupt(
                "ALP f32 element count exceeds maximum limit".into(),
            ));
        }
        let body = &bytes[5..];
        match mode {
            FLOAT_MODE_CONSTANT => {
                if body.len() != 4 {
                    return Err(HpqlError::Corrupt("corrupt constant f32 block".into()));
                }
                let val = f32::from_bits(u32::from_le_bytes(body.try_into().expect("4 bytes")));
                Ok(vec![val; count])
            }
            FLOAT_MODE_DECIMAL_ALP => Self::decode_decimal_f32(body, count),
            FLOAT_MODE_RD_DICT => Self::decode_rd_f32(body, count),
            FLOAT_MODE_RAW => {
                let expected = count
                    .checked_mul(4)
                    .ok_or_else(|| HpqlError::Corrupt("raw f32 length overflow".into()))?;
                if body.len() != expected {
                    return Err(HpqlError::Corrupt("corrupt raw f32 block length".into()));
                }
                let mut out = Vec::with_capacity(count);
                for chunk in body.chunks_exact(4) {
                    out.push(f32::from_bits(u32::from_le_bytes(
                        chunk.try_into().expect("4 bytes"),
                    )));
                }
                Ok(out)
            }
            other => Err(HpqlError::Corrupt(format!(
                "unknown ALP f32 codec mode {other}"
            ))),
        }
    }

    fn try_scale_f64(v: f64, exp: usize, factor: usize) -> Option<i64> {
        if !v.is_finite() {
            return None;
        }
        let scaled = (v * POW10_F64[exp] / POW10_F64[factor]).round();
        // Keep within exact f64 integer range (2^52) so round-trip is exact.
        if !scaled.is_finite() || scaled.abs() > 4_503_599_627_370_496.0 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation)]
        let int_val = scaled as i64;
        #[allow(clippy::cast_precision_loss)]
        let rebuilt = (int_val as f64) * POW10_F64[factor] / POW10_F64[exp];
        (rebuilt.to_bits() == v.to_bits()).then_some(int_val)
    }

    fn try_encode_decimal_f64(values: &[f64]) -> Option<Vec<u8>> {
        let step = (values.len() / 32).max(1);
        let sample: Vec<f64> = values.iter().step_by(step).take(32).copied().collect();
        let mut best_pair = None;
        let mut best_score = (usize::MAX, u8::MAX);

        for exp in 0..=14usize {
            for factor in 0..=exp {
                let mut exceptions = 0usize;
                let mut min_i = i64::MAX;
                let mut max_i = i64::MIN;
                for &v in &sample {
                    if let Some(iv) = Self::try_scale_f64(v, exp, factor) {
                        min_i = min_i.min(iv);
                        max_i = max_i.max(iv);
                    } else {
                        exceptions += 1;
                    }
                }
                if exceptions * 4 > sample.len() {
                    continue;
                }
                let bw = if min_i <= max_i {
                    bit_width_u64(max_i.wrapping_sub(min_i).cast_unsigned())
                } else {
                    64
                };
                let score = (exceptions, bw);
                if score < best_score {
                    best_score = score;
                    best_pair = Some((exp, factor));
                }
            }
        }

        let (exp, factor) = best_pair?;
        let mut ints = Vec::with_capacity(values.len());
        let mut exceptions: Vec<(u32, u64)> = Vec::new();
        let mut last_valid = 0i64;
        for (idx, &v) in values.iter().enumerate() {
            if let Some(iv) = Self::try_scale_f64(v, exp, factor) {
                ints.push(iv);
                last_valid = iv;
            } else {
                ints.push(last_valid);
                exceptions.push((u32::try_from(idx).ok()?, v.to_bits()));
            }
        }
        // Bail out early if too many exceptions defeat decimal compression.
        if exceptions.len() * 3 > values.len() {
            return None;
        }
        let encoded_ints = BitpackIntCodec::encode_i64(&ints);
        let count_u32 = u32::try_from(values.len()).ok()?;
        let ints_len_u32 = u32::try_from(encoded_ints.len()).ok()?;
        let exc_len_u32 = u32::try_from(exceptions.len()).ok()?;

        let mut out =
            Vec::with_capacity(5 + 2 + 4 + encoded_ints.len() + 4 + exceptions.len() * 12);
        out.push(FLOAT_MODE_DECIMAL_ALP);
        out.extend_from_slice(&count_u32.to_le_bytes());
        #[allow(clippy::cast_possible_truncation)]
        {
            out.push(exp as u8);
            out.push(factor as u8);
        }
        out.extend_from_slice(&ints_len_u32.to_le_bytes());
        out.extend_from_slice(&encoded_ints);
        out.extend_from_slice(&exc_len_u32.to_le_bytes());
        for (pos, bits) in exceptions {
            out.extend_from_slice(&pos.to_le_bytes());
            out.extend_from_slice(&bits.to_le_bytes());
        }
        Some(out)
    }

    fn decode_decimal_f64(body: &[u8], count: usize) -> Result<Vec<f64>, HpqlError> {
        if body.len() < 10 {
            return Err(HpqlError::Corrupt("truncated decimal ALP f64 body".into()));
        }
        let exp = usize::from(body[0]);
        let factor = usize::from(body[1]);
        if exp >= POW10_F64.len() || factor > exp {
            return Err(HpqlError::Corrupt("invalid ALP f64 scale exponent".into()));
        }
        let ints_len = u32::from_le_bytes(body[2..6].try_into().expect("4 bytes")) as usize;
        let ints_end = 6usize
            .checked_add(ints_len)
            .ok_or_else(|| HpqlError::Corrupt("ALP ints length overflow".into()))?;
        if ints_end + 4 > body.len() {
            return Err(HpqlError::Corrupt("truncated ALP f64 integer block".into()));
        }
        let ints = BitpackIntCodec::decode_i64(&body[6..ints_end])?;
        if ints.len() != count {
            return Err(HpqlError::Corrupt("ALP f64 integer count mismatch".into()));
        }
        let exc_count =
            u32::from_le_bytes(body[ints_end..ints_end + 4].try_into().expect("4 bytes")) as usize;
        let exc_bytes = &body[ints_end + 4..];
        let expected_exc_bytes = exc_count
            .checked_mul(12)
            .ok_or_else(|| HpqlError::Corrupt("ALP f64 exception overflow".into()))?;
        if exc_bytes.len() != expected_exc_bytes {
            return Err(HpqlError::Corrupt(
                "ALP f64 exception section length mismatch".into(),
            ));
        }

        let mul = POW10_F64[factor];
        let div = POW10_F64[exp];
        #[allow(clippy::cast_precision_loss)]
        let mut out: Vec<f64> = ints.into_iter().map(|i| (i as f64) * mul / div).collect();
        for chunk in exc_bytes.chunks_exact(12) {
            let pos = u32::from_le_bytes(chunk[0..4].try_into().expect("4 bytes")) as usize;
            let bits = u64::from_le_bytes(chunk[4..12].try_into().expect("8 bytes"));
            if pos >= out.len() {
                return Err(HpqlError::Corrupt(
                    "ALP f64 exception index out of bounds".into(),
                ));
            }
            out[pos] = f64::from_bits(bits);
        }
        Ok(out)
    }

    fn try_scale_f32(v: f32, exp: usize, factor: usize) -> Option<i64> {
        if !v.is_finite() {
            return None;
        }
        let scaled = (v * POW10_F32[exp] / POW10_F32[factor]).round();
        if !scaled.is_finite() || scaled.abs() > 8_388_608.0 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation)]
        let int_val = scaled as i64;
        #[allow(clippy::cast_precision_loss)]
        let rebuilt = (int_val as f32) * POW10_F32[factor] / POW10_F32[exp];
        (rebuilt.to_bits() == v.to_bits()).then_some(int_val)
    }

    fn try_encode_decimal_f32(values: &[f32]) -> Option<Vec<u8>> {
        let step = (values.len() / 32).max(1);
        let sample: Vec<f32> = values.iter().step_by(step).take(32).copied().collect();
        let mut best_pair = None;
        let mut best_score = (usize::MAX, u8::MAX);

        for exp in 0..=6usize {
            for factor in 0..=exp {
                let mut exceptions = 0usize;
                let mut min_i = i64::MAX;
                let mut max_i = i64::MIN;
                for &v in &sample {
                    if let Some(iv) = Self::try_scale_f32(v, exp, factor) {
                        min_i = min_i.min(iv);
                        max_i = max_i.max(iv);
                    } else {
                        exceptions += 1;
                    }
                }
                if exceptions * 4 > sample.len() {
                    continue;
                }
                let bw = if min_i <= max_i {
                    bit_width_u64(max_i.wrapping_sub(min_i).cast_unsigned())
                } else {
                    64
                };
                let score = (exceptions, bw);
                if score < best_score {
                    best_score = score;
                    best_pair = Some((exp, factor));
                }
            }
        }

        let (exp, factor) = best_pair?;
        let mut ints = Vec::with_capacity(values.len());
        let mut exceptions: Vec<(u32, u32)> = Vec::new();
        let mut last_valid = 0i64;
        for (idx, &v) in values.iter().enumerate() {
            if let Some(iv) = Self::try_scale_f32(v, exp, factor) {
                ints.push(iv);
                last_valid = iv;
            } else {
                ints.push(last_valid);
                exceptions.push((u32::try_from(idx).ok()?, v.to_bits()));
            }
        }
        if exceptions.len() * 3 > values.len() {
            return None;
        }
        let encoded_ints = BitpackIntCodec::encode_i64(&ints);
        let count_u32 = u32::try_from(values.len()).ok()?;
        let ints_len_u32 = u32::try_from(encoded_ints.len()).ok()?;
        let exc_len_u32 = u32::try_from(exceptions.len()).ok()?;

        let mut out = Vec::with_capacity(5 + 2 + 4 + encoded_ints.len() + 4 + exceptions.len() * 8);
        out.push(FLOAT_MODE_DECIMAL_ALP);
        out.extend_from_slice(&count_u32.to_le_bytes());
        #[allow(clippy::cast_possible_truncation)]
        {
            out.push(exp as u8);
            out.push(factor as u8);
        }
        out.extend_from_slice(&ints_len_u32.to_le_bytes());
        out.extend_from_slice(&encoded_ints);
        out.extend_from_slice(&exc_len_u32.to_le_bytes());
        for (pos, bits) in exceptions {
            out.extend_from_slice(&pos.to_le_bytes());
            out.extend_from_slice(&bits.to_le_bytes());
        }
        Some(out)
    }

    fn decode_decimal_f32(body: &[u8], count: usize) -> Result<Vec<f32>, HpqlError> {
        if body.len() < 10 {
            return Err(HpqlError::Corrupt("truncated decimal ALP f32 body".into()));
        }
        let exp = usize::from(body[0]);
        let factor = usize::from(body[1]);
        if exp >= POW10_F32.len() || factor > exp {
            return Err(HpqlError::Corrupt("invalid ALP f32 scale exponent".into()));
        }
        let ints_len = u32::from_le_bytes(body[2..6].try_into().expect("4 bytes")) as usize;
        let ints_end = 6usize
            .checked_add(ints_len)
            .ok_or_else(|| HpqlError::Corrupt("ALP f32 ints length overflow".into()))?;
        if ints_end + 4 > body.len() {
            return Err(HpqlError::Corrupt("truncated ALP f32 integer block".into()));
        }
        let ints = BitpackIntCodec::decode_i64(&body[6..ints_end])?;
        if ints.len() != count {
            return Err(HpqlError::Corrupt("ALP f32 integer count mismatch".into()));
        }
        let exc_count =
            u32::from_le_bytes(body[ints_end..ints_end + 4].try_into().expect("4 bytes")) as usize;
        let exc_bytes = &body[ints_end + 4..];
        let expected_exc_bytes = exc_count
            .checked_mul(8)
            .ok_or_else(|| HpqlError::Corrupt("ALP f32 exception overflow".into()))?;
        if exc_bytes.len() != expected_exc_bytes {
            return Err(HpqlError::Corrupt(
                "ALP f32 exception section length mismatch".into(),
            ));
        }

        let mul = POW10_F32[factor];
        let div = POW10_F32[exp];
        #[allow(clippy::cast_precision_loss)]
        let mut out: Vec<f32> = ints.into_iter().map(|i| (i as f32) * mul / div).collect();
        for chunk in exc_bytes.chunks_exact(8) {
            let pos = u32::from_le_bytes(chunk[0..4].try_into().expect("4 bytes")) as usize;
            let bits = u32::from_le_bytes(chunk[4..8].try_into().expect("4 bytes"));
            if pos >= out.len() {
                return Err(HpqlError::Corrupt(
                    "ALP f32 exception index out of bounds".into(),
                ));
            }
            out[pos] = f32::from_bits(bits);
        }
        Ok(out)
    }

    fn build_prefix_dict(prefixes: impl Iterator<Item = u16>) -> (Vec<u16>, HashMap<u16, u8>) {
        let mut freq: HashMap<u16, usize> = HashMap::new();
        for hi in prefixes {
            *freq.entry(hi).or_insert(0) += 1;
        }
        let mut ranked: Vec<(u16, usize)> = freq.into_iter().collect();
        ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(RD_MAX_DICT);
        let dict: Vec<u16> = ranked.into_iter().map(|(hi, _)| hi).collect();
        let mut map = HashMap::with_capacity(dict.len());
        for (i, &hi) in dict.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            map.insert(hi, i as u8);
        }
        (dict, map)
    }

    fn try_encode_rd_f32(values: &[f32]) -> Option<Vec<u8>> {
        let raw_len = 5 + values.len() * 4;
        let mut best: Option<Vec<u8>> = None;

        #[allow(clippy::cast_possible_truncation)]
        for hi_bits in [9u8, 10, 12, 16] {
            let lo_bits = 32 - hi_bits;
            let shift = u32::from(lo_bits);
            let lo_mask = (1u64 << lo_bits) - 1;
            let (dict, map) =
                Self::build_prefix_dict(values.iter().map(|v| (v.to_bits() >> shift) as u16));
            let mut codes = Vec::with_capacity(values.len());
            let mut exceptions: Vec<(u32, u16)> = Vec::new();
            let mut max_code = 0u64;
            let mut overflow = false;
            for (idx, &v) in values.iter().enumerate() {
                let hi = (v.to_bits() >> shift) as u16;
                if let Some(&code) = map.get(&hi) {
                    let c = u64::from(code);
                    max_code = max_code.max(c);
                    codes.push(c);
                } else {
                    max_code = max_code.max(RD_ESCAPE);
                    codes.push(RD_ESCAPE);
                    let Ok(pos) = u32::try_from(idx) else {
                        overflow = true;
                        break;
                    };
                    exceptions.push((pos, hi));
                }
            }
            if overflow {
                continue;
            }
            let code_width = bit_width_u64(max_code);
            let packed_codes_len = (values.len() * usize::from(code_width)).div_ceil(8);
            let packed_lo_len = (values.len() * usize::from(lo_bits)).div_ceil(8);
            let total = 5
                + 3
                + dict.len() * 2
                + packed_codes_len
                + packed_lo_len
                + 4
                + exceptions.len() * 6;
            if total >= best.as_ref().map_or(raw_len, Vec::len) {
                continue;
            }
            let count_u32 = u32::try_from(values.len()).ok()?;
            let exc_len_u32 = u32::try_from(exceptions.len()).ok()?;

            let mut out = Vec::with_capacity(total);
            out.push(FLOAT_MODE_RD_DICT);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.push(hi_bits);
            #[allow(clippy::cast_possible_truncation)]
            out.push(dict.len() as u8);
            out.push(code_width);
            for &hi in &dict {
                out.extend_from_slice(&hi.to_le_bytes());
            }
            pack_bits_u64(codes.into_iter(), code_width, &mut out);
            pack_bits_u64(
                values.iter().map(|v| u64::from(v.to_bits()) & lo_mask),
                lo_bits,
                &mut out,
            );
            out.extend_from_slice(&exc_len_u32.to_le_bytes());
            for (pos, hi) in exceptions {
                out.extend_from_slice(&pos.to_le_bytes());
                out.extend_from_slice(&hi.to_le_bytes());
            }
            best = Some(out);
        }
        best
    }

    fn decode_rd_f32(body: &[u8], count: usize) -> Result<Vec<f32>, HpqlError> {
        if body.len() < 3 {
            return Err(HpqlError::Corrupt("truncated ALPRD f32 header".into()));
        }
        let hi_bits = body[0];
        let dict_len = usize::from(body[1]);
        let code_width = body[2];
        if !(1..=16).contains(&hi_bits) || dict_len > RD_MAX_DICT || code_width > 4 {
            return Err(HpqlError::Corrupt(
                "invalid ALPRD f32 dictionary header".into(),
            ));
        }
        let lo_bits = 32 - hi_bits;
        let shift = u32::from(lo_bits);
        let lo_mask = (1u32 << lo_bits) - 1;
        let dict_end = 3 + dict_len * 2;
        if body.len() < dict_end {
            return Err(HpqlError::Corrupt("truncated ALPRD f32 dictionary".into()));
        }
        let mut dict = Vec::with_capacity(dict_len);
        for chunk in body[3..dict_end].chunks_exact(2) {
            dict.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let codes_bytes = count
            .checked_mul(usize::from(code_width))
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f32 code length overflow".into()))?
            .div_ceil(8);
        let codes_end = dict_end
            .checked_add(codes_bytes)
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f32 code offset overflow".into()))?;
        let lo_bytes = count
            .checked_mul(usize::from(lo_bits))
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f32 mantissa overflow".into()))?
            .div_ceil(8);
        let lo_end = codes_end
            .checked_add(lo_bytes)
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f32 mantissa offset overflow".into()))?;
        if lo_end + 4 > body.len() {
            return Err(HpqlError::Corrupt("truncated ALPRD f32 payload".into()));
        }
        let codes = unpack_bits_u64(&body[dict_end..codes_end], count, code_width)?;
        let los = unpack_bits_u64(&body[codes_end..lo_end], count, lo_bits)?;
        let exc_count =
            u32::from_le_bytes(body[lo_end..lo_end + 4].try_into().expect("4 bytes")) as usize;
        let exc_slice = &body[lo_end + 4..];
        let expected_exc = exc_count
            .checked_mul(6)
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f32 exception overflow".into()))?;
        if exc_slice.len() != expected_exc {
            return Err(HpqlError::Corrupt(
                "ALPRD f32 exception section mismatch".into(),
            ));
        }

        let mut out = Vec::with_capacity(count);
        for (code, lo) in codes.into_iter().zip(los) {
            let hi = if code == RD_ESCAPE {
                0u16
            } else {
                let idx = usize::try_from(code)
                    .map_err(|_| HpqlError::Corrupt("ALPRD f32 code overflow".into()))?;
                *dict.get(idx).ok_or_else(|| {
                    HpqlError::Corrupt("ALPRD f32 dict index out of bounds".into())
                })?
            };
            #[allow(clippy::cast_possible_truncation)]
            let bits = (u32::from(hi) << shift) | ((lo as u32) & lo_mask);
            out.push(f32::from_bits(bits));
        }
        for chunk in exc_slice.chunks_exact(6) {
            let pos = u32::from_le_bytes(chunk[0..4].try_into().expect("4 bytes")) as usize;
            let hi = u16::from_le_bytes([chunk[4], chunk[5]]);
            if pos >= out.len() {
                return Err(HpqlError::Corrupt(
                    "ALPRD f32 exception index out of bounds".into(),
                ));
            }
            let lo = out[pos].to_bits() & lo_mask;
            out[pos] = f32::from_bits((u32::from(hi) << shift) | lo);
        }
        Ok(out)
    }

    fn try_encode_rd_f64(values: &[f64]) -> Option<Vec<u8>> {
        let raw_len = 5 + values.len() * 8;
        let mut best: Option<Vec<u8>> = None;

        #[allow(clippy::cast_possible_truncation)]
        for hi_bits in [12u8, 14, 16] {
            let lo_bits = 64 - hi_bits;
            let shift = u32::from(lo_bits);
            let lo_mask = (1u64 << lo_bits) - 1;
            let (dict, map) =
                Self::build_prefix_dict(values.iter().map(|v| (v.to_bits() >> shift) as u16));
            let mut codes = Vec::with_capacity(values.len());
            let mut exceptions: Vec<(u32, u16)> = Vec::new();
            let mut max_code = 0u64;
            let mut overflow = false;
            for (idx, &v) in values.iter().enumerate() {
                let hi = (v.to_bits() >> shift) as u16;
                if let Some(&code) = map.get(&hi) {
                    let c = u64::from(code);
                    max_code = max_code.max(c);
                    codes.push(c);
                } else {
                    max_code = max_code.max(RD_ESCAPE);
                    codes.push(RD_ESCAPE);
                    let Ok(pos) = u32::try_from(idx) else {
                        overflow = true;
                        break;
                    };
                    exceptions.push((pos, hi));
                }
            }
            if overflow {
                continue;
            }
            let code_width = bit_width_u64(max_code);
            let packed_codes_len = (values.len() * usize::from(code_width)).div_ceil(8);
            let packed_lo_len = (values.len() * usize::from(lo_bits)).div_ceil(8);
            let total = 5
                + 3
                + dict.len() * 2
                + packed_codes_len
                + packed_lo_len
                + 4
                + exceptions.len() * 6;
            if total >= best.as_ref().map_or(raw_len, Vec::len) {
                continue;
            }
            let count_u32 = u32::try_from(values.len()).ok()?;
            let exc_len_u32 = u32::try_from(exceptions.len()).ok()?;

            let mut out = Vec::with_capacity(total);
            out.push(FLOAT_MODE_RD_DICT);
            out.extend_from_slice(&count_u32.to_le_bytes());
            out.push(hi_bits);
            #[allow(clippy::cast_possible_truncation)]
            out.push(dict.len() as u8);
            out.push(code_width);
            for &hi in &dict {
                out.extend_from_slice(&hi.to_le_bytes());
            }
            pack_bits_u64(codes.into_iter(), code_width, &mut out);
            pack_bits_u64(
                values.iter().map(|v| v.to_bits() & lo_mask),
                lo_bits,
                &mut out,
            );
            out.extend_from_slice(&exc_len_u32.to_le_bytes());
            for (pos, hi) in exceptions {
                out.extend_from_slice(&pos.to_le_bytes());
                out.extend_from_slice(&hi.to_le_bytes());
            }
            best = Some(out);
        }
        best
    }

    fn decode_rd_f64(body: &[u8], count: usize) -> Result<Vec<f64>, HpqlError> {
        if body.len() < 3 {
            return Err(HpqlError::Corrupt("truncated ALPRD f64 header".into()));
        }
        let hi_bits = body[0];
        let dict_len = usize::from(body[1]);
        let code_width = body[2];
        if !(1..=16).contains(&hi_bits) || dict_len > RD_MAX_DICT || code_width > 4 {
            return Err(HpqlError::Corrupt(
                "invalid ALPRD f64 dictionary header".into(),
            ));
        }
        let lo_bits = 64 - hi_bits;
        let shift = u32::from(lo_bits);
        let lo_mask = (1u64 << lo_bits) - 1;
        let dict_end = 3 + dict_len * 2;
        if body.len() < dict_end {
            return Err(HpqlError::Corrupt("truncated ALPRD f64 dictionary".into()));
        }
        let mut dict = Vec::with_capacity(dict_len);
        for chunk in body[3..dict_end].chunks_exact(2) {
            dict.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let codes_bytes = count
            .checked_mul(usize::from(code_width))
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f64 code length overflow".into()))?
            .div_ceil(8);
        let codes_end = dict_end
            .checked_add(codes_bytes)
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f64 code offset overflow".into()))?;
        let lo_bytes = count
            .checked_mul(usize::from(lo_bits))
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f64 mantissa overflow".into()))?
            .div_ceil(8);
        let lo_end = codes_end
            .checked_add(lo_bytes)
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f64 mantissa offset overflow".into()))?;
        if lo_end + 4 > body.len() {
            return Err(HpqlError::Corrupt("truncated ALPRD f64 payload".into()));
        }
        let codes = unpack_bits_u64(&body[dict_end..codes_end], count, code_width)?;
        let los = unpack_bits_u64(&body[codes_end..lo_end], count, lo_bits)?;
        let exc_count =
            u32::from_le_bytes(body[lo_end..lo_end + 4].try_into().expect("4 bytes")) as usize;
        let exc_slice = &body[lo_end + 4..];
        let expected_exc = exc_count
            .checked_mul(6)
            .ok_or_else(|| HpqlError::Corrupt("ALPRD f64 exception overflow".into()))?;
        if exc_slice.len() != expected_exc {
            return Err(HpqlError::Corrupt(
                "ALPRD f64 exception section mismatch".into(),
            ));
        }

        let mut out = Vec::with_capacity(count);
        for (code, lo) in codes.into_iter().zip(los) {
            let hi = if code == RD_ESCAPE {
                0u16
            } else {
                let idx = usize::try_from(code)
                    .map_err(|_| HpqlError::Corrupt("ALPRD f64 code overflow".into()))?;
                *dict.get(idx).ok_or_else(|| {
                    HpqlError::Corrupt("ALPRD f64 dict index out of bounds".into())
                })?
            };
            let bits = (u64::from(hi) << shift) | (lo & lo_mask);
            out.push(f64::from_bits(bits));
        }
        for chunk in exc_slice.chunks_exact(6) {
            let pos = u32::from_le_bytes(chunk[0..4].try_into().expect("4 bytes")) as usize;
            let hi = u16::from_le_bytes([chunk[4], chunk[5]]);
            if pos >= out.len() {
                return Err(HpqlError::Corrupt(
                    "ALPRD f64 exception index out of bounds".into(),
                ));
            }
            let lo = out[pos].to_bits() & lo_mask;
            out[pos] = f64::from_bits((u64::from(hi) << shift) | lo);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_shuffle_4_roundtrips_aligned_and_unaligned_lengths() {
        for len in [0usize, 1, 2, 3, 4, 5, 7, 16, 1023, 4096, 4099] {
            let src: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 11) % 251).expect("< 251"))
                .collect();
            let shuf = byte_shuffle_4(&src);
            assert_eq!(shuf.len(), src.len());
            let back = byte_unshuffle_4(&shuf);
            assert_eq!(back, src);
        }
    }

    #[test]
    fn bitpack_int_codec_covers_constant_for_delta_and_raw() -> Result<(), HpqlError> {
        // 1. Constant
        let constant = vec![42_i64; 1024];
        let enc_c = BitpackIntCodec::encode_i64(&constant);
        assert_eq!(enc_c[0], INT_MODE_CONSTANT);
        assert_eq!(enc_c.len(), 13);
        assert_eq!(BitpackIntCodec::decode_i64(&enc_c)?, constant);

        // 2. Monotonic timestamps -> Delta+FOR
        let timestamps: Vec<i64> = (0..1024_i64)
            .map(|i| 1_700_000_000_000 + i * 1000 + (i % 7))
            .collect();
        let enc_d = BitpackIntCodec::encode_i64(&timestamps);
        assert_eq!(enc_d[0], INT_MODE_DELTA);
        assert!(enc_d.len() < timestamps.len() * 8 / 10);
        assert_eq!(BitpackIntCodec::decode_i64(&enc_d)?, timestamps);

        // 3. Clustered negative & positive ints -> FOR
        let clustered: Vec<i64> = (0..1024_i64).map(|i| -500 + ((i * 17) % 63)).collect();
        let enc_f = BitpackIntCodec::encode_i64(&clustered);
        assert_eq!(enc_f[0], INT_MODE_FOR);
        assert!(enc_f.len() < clustered.len() * 8 / 6);
        assert_eq!(BitpackIntCodec::decode_i64(&enc_f)?, clustered);

        // 4. Full-range extremes -> Raw fallback
        let extremes = vec![i64::MIN, i64::MAX, 0, -1, 1];
        let enc_r = BitpackIntCodec::encode_i64(&extremes);
        assert_eq!(BitpackIntCodec::decode_i64(&enc_r)?, extremes);

        // 5. u32 convenience round-trip
        let u32s: Vec<u32> = (1000..2024).collect();
        let enc_u = BitpackIntCodec::encode_u32(&u32s);
        assert_eq!(BitpackIntCodec::decode_u32(&enc_u)?, u32s);
        Ok(())
    }

    #[test]
    fn alp_float_codec_preserves_exact_ieee754_bits_and_compresses_decimals_and_embeddings()
    -> Result<(), HpqlError> {
        // 1. Decimal analytics prices (2 decimal places) with edge cases (-0.0, NaN, Inf).
        let mut prices: Vec<f64> = (0..512_u16)
            .map(|i| f64::from(1000 + (i % 250)) / 100.0)
            .collect();
        prices[10] = -0.0_f64;
        prices[20] = f64::INFINITY;
        prices[30] = f64::NEG_INFINITY;
        prices[40] = f64::from_bits(0x7ff8_0000_0000_0123); // custom NaN payload
        let enc_p = AlpFloatCodec::encode_f64(&prices);
        assert_eq!(enc_p[0], FLOAT_MODE_DECIMAL_ALP);
        assert!(
            enc_p.len() < prices.len() * 8 / 3,
            "expected >= 3x decimal ALP compression, got {} vs {} raw bytes",
            enc_p.len(),
            prices.len() * 8
        );
        let dec_p = AlpFloatCodec::decode_f64(&enc_p)?;
        assert_eq!(dec_p.len(), prices.len());
        for (a, b) in dec_p.iter().zip(&prices) {
            assert_eq!(a.to_bits(), b.to_bits(), "bit-exact IEEE-754 mismatch");
        }

        // 2. High-entropy normalized ML f32 embeddings in [-1.0, 1.0] -> ALPRD dictionary mode!
        let mut emb: Vec<f32> = Vec::with_capacity(1024);
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for _ in 0..1024 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            // Mantissa noise in [0.125, 0.5) and [-0.5, -0.125) like unit-normalized vectors.
            let sign = if (state & 1) == 0 { 1.0_f32 } else { -1.0_f32 };
            let frac = f32::from(((state >> 48) as u16) & 0x3FFF) / 16384.0;
            emb.push(sign * (0.125 + frac * 0.375));
        }
        emb[5] = -0.0_f32;
        emb[6] = f32::from_bits(0x0000_0007); // subnormal
        emb[7] = f32::from_bits(0x7fc0_0042); // NaN payload
        let enc_e = AlpFloatCodec::encode_f32(&emb);
        assert_eq!(enc_e[0], FLOAT_MODE_RD_DICT);
        assert!(
            enc_e.len() < (emb.len() * 4 * 85) / 100,
            "expected ALPRD to shrink high-entropy f32 embeddings by >= 15%, got {} vs {} raw bytes",
            enc_e.len(),
            emb.len() * 4
        );
        let dec_e = AlpFloatCodec::decode_f32(&enc_e)?;
        for (a, b) in dec_e.iter().zip(&emb) {
            assert_eq!(a.to_bits(), b.to_bits(), "bit-exact f32 embedding mismatch");
        }
        Ok(())
    }
}
