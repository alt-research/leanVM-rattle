//! The bit-level kernels of the layer prover, over one block position at a time: the 32 packs of
//! one bit position of one block.

use primitives::field::F192;
use primitives::field::gf2_64::mul_wide;
use verifier::keccak::PRODUCT_BITS;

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

/// The product of two embeddings.
#[inline]
pub(crate) fn product(a: u32, b: u32) -> u64 {
    mul_wide(u64::from(a), u64::from(b)) as u64
}

/// The unprojected `chi` of a pack: `ones * (a + c) + b * c`.
#[inline]
pub(crate) fn chi_product(a: u32, b: u32, c: u32) -> u64 {
    product(RMFE.ones, a ^ c) ^ product(b, c)
}

/// `sums[i] += weight` for every bit `i` of `product`: the coefficients of a weighted sum of binary polynomials.
#[inline]
pub(crate) fn add_bits(sums: &mut [F192; PRODUCT_BITS], mut product: u64, weight: F192) {
    while product != 0 {
        sums[product.trailing_zeros() as usize] += weight;
        product &= product - 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::rng::StdRng;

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
