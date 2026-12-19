//! A small deterministic generator for tests: splitmix64. It is no source of secrets.

use crate::field::{F64, F192};
use std::ops::Range;

/// A generator of pseudo-random values.
#[derive(Clone, Debug)]
pub struct StdRng(u64);

impl StdRng {
    pub const fn seed_from_u64(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A uniform value.
    pub fn random<T: Random>(&mut self) -> T {
        T::random(self)
    }

    /// A value of a range that is not empty.
    pub fn random_range(&mut self, range: Range<usize>) -> usize {
        let span = (range.end - range.start) as u64;
        range.start + (self.next_u64() % span) as usize
    }
}

/// A type with uniform values.
pub trait Random {
    fn random(rng: &mut StdRng) -> Self;
}

impl Random for u64 {
    fn random(rng: &mut StdRng) -> Self {
        rng.next_u64()
    }
}

impl Random for u32 {
    fn random(rng: &mut StdRng) -> Self {
        rng.next_u64() as Self
    }
}

impl Random for u8 {
    fn random(rng: &mut StdRng) -> Self {
        rng.next_u64() as Self
    }
}

impl Random for u128 {
    fn random(rng: &mut StdRng) -> Self {
        Self::from(rng.next_u64()) << 64 | Self::from(rng.next_u64())
    }
}

impl Random for bool {
    fn random(rng: &mut StdRng) -> Self {
        rng.next_u64() >> 63 == 1
    }
}

impl Random for F64 {
    fn random(rng: &mut StdRng) -> Self {
        Self(rng.next_u64())
    }
}

impl Random for F192 {
    fn random(rng: &mut StdRng) -> Self {
        Self::new(rng.next_u64(), rng.next_u64(), rng.next_u64())
    }
}

impl<T: Random, const N: usize> Random for [T; N] {
    fn random(rng: &mut StdRng) -> Self {
        std::array::from_fn(|_| T::random(rng))
    }
}

impl<A: Random, B: Random> Random for (A, B) {
    fn random(rng: &mut StdRng) -> Self {
        (A::random(rng), B::random(rng))
    }
}
