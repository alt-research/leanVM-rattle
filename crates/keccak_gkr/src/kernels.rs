//! The bit-level kernels of the layer prover, over one block position at a time: the 32 packs of
//! one bit position of one block.

use primitives::field::F192;
use verifier::keccak::{EMBED_BITS, PRODUCT_BITS};

use crate::rmfe::RMFE;
use crate::witness::BLOCK_WORDS;

/// Packs in a block position.
pub(crate) const PACKS: usize = 32;
/// Packs the bit-level rounds fold together: half a block.
pub(crate) const GROUP: usize = 16;
/// Variables indexing the packs of a group.
pub(crate) const SKIP: usize = 4;
/// Points of `{0, 1, infinity}^SKIP`, and those of them with a coordinate at infinity.
pub(crate) const TERNARY: usize = 3usize.pow(SKIP as u32);
pub(crate) const MIXED: usize = TERNARY - GROUP;

/// The ternary index of each mixed point, in order: variable `k`'s coordinate is digit `k`, with infinity as 2.
pub(crate) const MIXED_POINTS: [usize; MIXED] = mixed_points();

const fn mixed_points() -> [usize; MIXED] {
    let mut points = [0; MIXED];
    let (mut p, mut n) = (0, 0);
    while p < TERNARY {
        let (mut digits, mut mixed) = (p, false);
        while digits > 0 {
            mixed |= digits % 3 == 2;
            digits /= 3;
        }
        if mixed {
            points[n] = p;
            n += 1;
        }
        p += 1;
    }
    points
}

/// The ternary index of a pack of a group.
pub(crate) fn ternary(pack: usize) -> usize {
    (0..SKIP).fold(0, |acc, k| acc + (pack >> k & 1) * 3usize.pow(k as u32))
}

/// Extend one group's values on the binary cube to `{0, 1, infinity}^SKIP`: along each variable, the value at infinity
/// is the sum of the two others. Returns the values at the [`MIXED_POINTS`].
pub(crate) fn extend_group(values: &[u32]) -> [u32; MIXED] {
    assert_eq!(values.len(), GROUP);
    // One variable at a time, the low one first: with `low` points of the variables done and `GROUP >> k` values of
    // the others, point `l` at value `h` of the others sits at `low * h + l`.
    let mut now = [0u32; TERNARY];
    now[..GROUP].copy_from_slice(values);
    let (mut low, mut high) = (1, GROUP);
    for _ in 0..SKIP {
        let mut next = [0u32; TERNARY];
        for h in 0..high / 2 {
            for l in 0..low {
                let (a, b) = (now[low * 2 * h + l], now[low * (2 * h + 1) + l]);
                next[3 * low * h + l] = a;
                next[3 * low * h + low + l] = b;
                next[3 * low * h + 2 * low + l] = a ^ b;
            }
        }
        now = next;
        low *= 3;
        high /= 2;
    }
    MIXED_POINTS.map(|p| now[p])
}

/// The 32 packs of a block position, embedded.
pub(crate) fn embed(words: &[u64; BLOCK_WORDS]) -> [u32; PACKS] {
    std::array::from_fn(|q| RMFE.embed((words[q / 4] >> (16 * (q % 4))) as u16))
}

/// The product of two embeddings, which are polynomials of 24 bits, by twelve integer products.
///
/// Split one operand into the three classes of its bit positions mod 3, and the low 21 bits of the other likewise.
/// A class of the first has 8 bits and one of the second 7, so in their integer product a coefficient sums at most
/// 7 bits, and its carries stay below the next bit of its class. The XOR of the three products that land in a class,
/// masked to that class's bits, is then the parities. Each of the other operand's top three bits meets a class of the
/// first at a position of its own, so those integer products have no carries at all.
#[inline]
pub(crate) fn product(a: u32, b: u32) -> u64 {
    const M0: u64 = 0x24_9249;
    const M1: u64 = M0 << 1;
    const M2: u64 = M0 << 2;
    const LOW: u64 = (1 << 21) - 1;
    const W0: u64 = 0x9249_2492_4924_9249;
    const W1: u64 = W0 << 1;
    const W2: u64 = W0 << 2;
    debug_assert!(a >> EMBED_BITS == 0 && b >> EMBED_BITS == 0);
    let (a, b) = (u64::from(a), u64::from(b));
    let (x0, x1, x2) = (a & M0, a & M1, a & M2);
    let (y0, y1, y2) = (b & M0 & LOW, b & M1 & LOW, b & M2 & LOW);
    let top = b & (M0 | M1 | M2) & !LOW;
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0);
    let tops = x0.wrapping_mul(top) ^ x1.wrapping_mul(top) ^ x2.wrapping_mul(top);
    (z0 & W0 | z1 & W1 | z2 & W2) ^ tops
}

/// The unprojected `chi` of a pack: `ones * (a + c) + b * c`.
#[inline]
pub(crate) fn chi_product(a: u32, b: u32, c: u32) -> u64 {
    product(RMFE.ones, a ^ c) ^ product(b, c)
}

/// Bits in a digit of a product.
const DIGIT: usize = 6;
/// Digits in a product.
const DIGITS: usize = PRODUCT_BITS.div_ceil(DIGIT);

/// A weighted sum of binary polynomials, the products: for each of their bits, the sum of the weights of the
/// products that have it.
///
/// A product adds its weight once for each of its digits, at that digit's value, and not once for each of its bits.
/// The bits' sums come from those at the end.
pub(crate) struct WeightedBits {
    /// For each digit and each of its values, the sum of the weights of the products that have it there.
    sums: Vec<[F192; 1 << DIGIT]>,
}

impl WeightedBits {
    pub(crate) fn new() -> Self {
        Self {
            sums: vec![[F192::ZERO; 1 << DIGIT]; DIGITS],
        }
    }

    /// Forget every product.
    pub(crate) fn clear(&mut self) {
        self.sums.fill([F192::ZERO; 1 << DIGIT]);
    }

    #[inline]
    pub(crate) fn add(&mut self, product: u64, weight: F192) {
        for (d, sums) in self.sums.iter_mut().enumerate() {
            sums[(product >> (DIGIT * d)) as usize & ((1 << DIGIT) - 1)] += weight;
        }
    }

    /// For each bit, the sum of the weights of the products that have it.
    pub(crate) fn bits(&self) -> [F192; PRODUCT_BITS] {
        std::array::from_fn(|bit| {
            let (sums, bit) = (&self.sums[bit / DIGIT], bit % DIGIT);
            let with_bit = sums.iter().enumerate().filter(|(value, _)| value >> bit & 1 == 1);
            with_bit.fold(F192::ZERO, |acc, (_, &sum)| acc + sum)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::rng::StdRng;

    /// The product of two embeddings against shifts and XORs, also with every class of bit positions full.
    #[test]
    fn products_match_shifts() {
        let mut rng = StdRng::seed_from_u64(32);
        let mask = (1 << EMBED_BITS) - 1;
        let full = [mask, mask >> 3, 0x24_9249, 0x92_4924, 7 << 21, 1 << 23, 0];
        let corners = full.iter().flat_map(|&a| full.iter().map(move |&b| (a, b)));
        for (a, b) in (0..10_000)
            .map(|_| (rng.random::<u32>(), rng.random::<u32>()))
            .chain(corners)
        {
            let (a, b) = (a & mask, b & mask);
            let want = (0..EMBED_BITS)
                .filter(|i| a >> i & 1 == 1)
                .fold(0, |acc, i| acc ^ u64::from(b) << i);
            assert_eq!(product(a, b), want, "{a:#x} {b:#x}");
        }
    }

    /// The sums by digit give each bit the weights of the products that have it.
    #[test]
    fn weighted_bits_sum_by_bit() {
        let mut rng = StdRng::seed_from_u64(33);
        let mut sums = WeightedBits::new();
        for round in 0..3 {
            sums.clear();
            let mut want = [F192::ZERO; PRODUCT_BITS];
            for _ in 0..200 * round {
                let (product, weight): (u64, F192) = (rng.random::<u64>() >> (64 - PRODUCT_BITS), rng.random());
                sums.add(product, weight);
                for (bit, want) in want.iter_mut().enumerate() {
                    if product >> bit & 1 == 1 {
                        *want += weight;
                    }
                }
            }
            assert_eq!(sums.bits(), want);
        }
    }

    #[test]
    fn extension_follows_the_ternary_digits() {
        let mut rng = StdRng::seed_from_u64(31);
        let v: [u32; GROUP] = rng.random();
        let out = extend_group(&v);
        let mut seen = [false; TERNARY];
        for (i, &p) in MIXED_POINTS.iter().enumerate() {
            // A digit at infinity sums both points of its variable.
            let digits: [usize; SKIP] = std::array::from_fn(|k| p / 3usize.pow(k as u32) % 3);
            assert!(digits.contains(&2) && !seen[p]);
            seen[p] = true;
            let expected = (0..GROUP)
                .filter(|q| (0..SKIP).all(|k| digits[k] == 2 || digits[k] == q >> k & 1))
                .fold(0, |acc, q| acc ^ v[q]);
            assert_eq!(out[i], expected, "output {i}");
        }
        for q in 0..GROUP {
            assert!(!seen[ternary(q)]);
            seen[ternary(q)] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }
}
