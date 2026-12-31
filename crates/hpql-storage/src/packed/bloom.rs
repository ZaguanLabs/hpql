#![forbid(unsafe_code)]

//! Compact Kirsch-Mitzenmacher Bloom filter (~10 bits/key, < 1% false-positive rate).

/// Immutable bitset Bloom filter attached to each table inside a [`super::segment::Segment`].
#[derive(Debug, Clone)]
pub(crate) struct BloomFilter {
    bits: Box<[u8]>,
    k: u8,
}

impl BloomFilter {
    const BITS_PER_KEY: usize = 10;
    const DEFAULT_K: u8 = 7;

    /// Builds a Bloom filter sized for `keys`.
    pub(crate) fn build<'a>(keys: impl ExactSizeIterator<Item = &'a [u8]>) -> Self {
        let count = keys.len();
        if count == 0 {
            return Self {
                bits: Box::new([]),
                k: Self::DEFAULT_K,
            };
        }
        let bit_count = (count.saturating_mul(Self::BITS_PER_KEY)).max(64);
        let byte_len = bit_count.div_ceil(8);
        let total_bits = (byte_len * 8) as u64;
        let mut bits = vec![0u8; byte_len].into_boxed_slice();
        for key in keys {
            let (h1, h2) = hash_pair(key);
            for i in 0..u64::from(Self::DEFAULT_K) {
                let idx =
                    usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % total_bits).unwrap_or(0);
                bits[idx >> 3] |= 1u8 << (idx & 7);
            }
        }
        Self {
            bits,
            k: Self::DEFAULT_K,
        }
    }

    /// Allocates an empty Bloom filter sized for `expected_keys` (for streaming compaction
    /// without buffering a temporary `(u64, u64)` hashes vector in RAM).
    pub(crate) fn with_capacity(expected_keys: usize) -> Self {
        if expected_keys == 0 {
            return Self {
                bits: Box::new([]),
                k: Self::DEFAULT_K,
            };
        }
        let bit_count = (expected_keys.saturating_mul(Self::BITS_PER_KEY)).max(64);
        let byte_len = bit_count.div_ceil(8);
        Self {
            bits: vec![0u8; byte_len].into_boxed_slice(),
            k: Self::DEFAULT_K,
        }
    }

    /// Inserts a key directly into a pre-sized Bloom filter.
    #[inline]
    pub(crate) fn insert_key(&mut self, key: &[u8]) {
        if self.bits.is_empty() {
            return;
        }
        let total_bits = (self.bits.len() * 8) as u64;
        let (h1, h2) = hash_pair(key);
        for i in 0..u64::from(self.k) {
            let idx =
                usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % total_bits).unwrap_or(0);
            self.bits[idx >> 3] |= 1u8 << (idx & 7);
        }
    }

    /// Builds a Bloom filter from pre-computed `(h1, h2)` hash pairs.
    #[allow(dead_code)]
    pub(crate) fn build_from_hashes(hashes: &[(u64, u64)]) -> Self {
        let count = hashes.len();
        if count == 0 {
            return Self {
                bits: Box::new([]),
                k: Self::DEFAULT_K,
            };
        }
        let bit_count = (count.saturating_mul(Self::BITS_PER_KEY)).max(64);
        let byte_len = bit_count.div_ceil(8);
        let total_bits = (byte_len * 8) as u64;
        let mut bits = vec![0u8; byte_len].into_boxed_slice();
        for &(h1, h2) in hashes {
            for i in 0..u64::from(Self::DEFAULT_K) {
                let idx =
                    usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % total_bits).unwrap_or(0);
                bits[idx >> 3] |= 1u8 << (idx & 7);
            }
        }
        Self {
            bits,
            k: Self::DEFAULT_K,
        }
    }

    /// Returns `false` only if a Bloom filter is present and `key` is definitely absent.
    #[inline]
    pub(crate) fn may_contain(&self, key: &[u8]) -> bool {
        if self.bits.is_empty() {
            return true;
        }
        let total_bits = (self.bits.len() * 8) as u64;
        let (h1, h2) = hash_pair(key);
        for i in 0..u64::from(self.k) {
            let idx =
                usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % total_bits).unwrap_or(0);
            if (self.bits[idx >> 3] & (1u8 << (idx & 7))) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    pub(crate) fn encoded_len(&self) -> usize {
        5 + self.bits.len()
    }

    #[inline]
    pub(crate) fn bits(&self) -> &[u8] {
        &self.bits
    }

    #[inline]
    pub(crate) fn encode_header_into(&self, out: &mut Vec<u8>) {
        out.push(self.k);
        let len = u32::try_from(self.bits.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        self.encode_header_into(out);
        out.extend_from_slice(&self.bits);
    }

    pub(crate) fn decode(input: &[u8]) -> Option<(Self, &[u8])> {
        let (&k, rest) = input.split_first()?;
        let (len_bytes, rest) = rest.split_first_chunk::<4>()?;
        let len = u32::from_le_bytes(*len_bytes) as usize;
        if rest.len() < len {
            return None;
        }
        let (bits, tail) = rest.split_at(len);
        Some((
            Self {
                bits: Box::<[u8]>::from(bits),
                k: k.max(1),
            },
            tail,
        ))
    }
}

/// Fast non-cryptographic 128-bit split hash (FNV-1a + Murmur-style avalanche) for Bloom probing.
#[inline]
pub(crate) fn hash_pair(key: &[u8]) -> (u64, u64) {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
    for &b in key {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0100_0000_01b3);
        h2 = h2.wrapping_mul(0x517c_c1b7_2722_0a95) ^ u64::from(b);
    }
    h1 ^= h1 >> 33;
    h1 = h1.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h1 ^= h1 >> 33;

    h2 ^= h2 >> 30;
    h2 = h2.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h2 ^= h2 >> 27;
    h2 |= 1; // ensure odd delta
    (h1, h2)
}
