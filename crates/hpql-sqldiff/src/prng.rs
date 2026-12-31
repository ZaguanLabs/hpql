//! Deterministic `Xoshiro256**` PRNG for reproducible workload generation and mutation.

/// Deterministic 256-bit PRNG seeded via `SplitMix64`.
#[derive(Debug, Clone)]
pub struct Rng {
    state: [u64; 4],
}

impl Rng {
    /// Creates a new deterministic PRNG from a 64-bit seed.
    pub fn from_seed(mut seed: u64) -> Self {
        let mut next = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Self {
            state: [next(), next(), next(), next()],
        }
    }

    /// Generates the next 64-bit unsigned integer.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }

    /// Generates a uniform `usize` in `[0, upper)` (or `0` when `upper == 0`).
    pub fn usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
    }

    /// Generates an `i64` in the inclusive range `[min, max]`.
    pub fn range_i64(&mut self, min: i64, max: i64) -> i64 {
        if min >= max {
            return min;
        }
        let span = max.abs_diff(min);
        if span == u64::MAX {
            return i64::from_ne_bytes(self.next_u64().to_ne_bytes());
        }
        let offset = self.next_u64() % (span + 1);
        min.wrapping_add_unsigned(offset)
    }

    /// Returns `true` with probability `num / den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        if den == 0 || num == 0 {
            return false;
        }
        if num >= den {
            return true;
        }
        (self.next_u64() % den) < num
    }

    /// Returns a random boolean (`50%` true).
    pub fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    /// Picks a random element from a non-empty slice.
    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            Some(&items[self.usize(items.len())])
        }
    }

    /// Picks an item according to integer weights.
    pub fn weighted_choose<'a, T>(&mut self, items: &'a [(u64, T)]) -> Option<&'a T> {
        let total: u64 = items.iter().map(|(w, _)| *w).sum();
        if total == 0 {
            return None;
        }
        let mut pick = self.next_u64() % total;
        for (w, item) in items {
            if *w == 0 {
                continue;
            }
            if pick < *w {
                return Some(item);
            }
            pick -= *w;
        }
        items.last().map(|(_, item)| item)
    }

    /// Shuffles a mutable slice in place using Fisher-Yates.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.usize(i + 1);
            slice.swap(i, j);
        }
    }
}
