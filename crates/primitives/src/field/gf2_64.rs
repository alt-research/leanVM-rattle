// CREDIT: https://github.com/binius-zk/binius64, Apache-2.0.
//! The base field `K = GF(2)[x] / (x^64 + x^4 + x^3 + x + 1)`, in which `x` has order `2^64 - 1`.
//!
//! A product is one carry-less 64x64 multiplication followed by a reduction.
//! The reduction folds the high word back with shifts and XORs ([`reduce`]).

use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, Mul, MulAssign};

/// Reduction constant of the base field: `x^64 = x^4 + x^3 + x + 1 = 0x1B`.
pub const R64: u64 = 0x1B;

/// A GF(2^64) element; bit i = coefficient of x^i.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct F64(pub u64);

impl F64 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    /// The generator `g = x`, with `ord(g) = 2^64 - 1`, larger than every index an admissible instance uses (§cpu).
    ///
    /// For `k < 64`, `g^k` is the monomial `x^k` (bit `k`), which the WOTS+C encoding check relies on.
    pub const G: Self = Self(2);

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// `self * g` with `g = x`: a shift, and a fold of bit 64 by `x^64 = x^4 + x^3 + x + 1`.
    ///
    /// `const`, so a table of `g^k` can be built at compile time.
    #[inline]
    #[must_use]
    pub const fn mul_by_g(self) -> Self {
        let carry = self.0 >> 63;
        Self((self.0 << 1) ^ (R64 * carry))
    }

    /// `self / g` with `g = x`, the inverse of the product by `g`.
    ///
    /// Bit 0 says whether that product folded: if so, unfold it and set bit 63.
    #[inline(always)]
    #[must_use]
    pub const fn div_by_g(self) -> Self {
        Self(if self.0 & 1 == 1 {
            (self.0 ^ R64) >> 1 | 1 << 63
        } else {
            self.0 >> 1
        })
    }

    /// Squaring, as a bit spread followed by one reduction.
    ///
    /// Cross terms vanish in characteristic 2, so the square moves bit `i` to bit `2i`.
    #[inline]
    pub fn square(self) -> Self {
        Self(reduce(square_wide(self.0)))
    }

    /// `self^e` by square-and-multiply, low bit first: `O(log e)` products.
    ///
    /// The exponent is wider than the order `2^64 - 1`, so a caller need not reduce it first.
    #[inline]
    #[must_use]
    pub fn pow(self, mut e: u128) -> Self {
        let (mut result, mut base) = (Self::ONE, self);
        while e > 0 {
            if e & 1 == 1 {
                result *= base;
            }
            base = base.square();
            e >>= 1;
        }
        result
    }

    /// Multiplicative inverse `x^(2^64 - 2)`, mapping zero to zero.
    ///
    /// Itoh-Tsujii: with `t_k = x^(2^k - 1)`, the inverse is `t_63^2`.
    /// Step `t_(a+b) = t_a^(2^b) * t_b` costs `b` squarings and one multiply.
    /// The addition chain 1, 2, 3, 6, 12, 24, 48, 60, 63 spends 63 squarings and 8 multiplies.
    /// The runs of 6, 12 and 24 squarings are one nibble-table map each: 16 independent lookups
    /// in place of that many dependent squarings.
    pub fn inv(self) -> Self {
        // Square `v` a total of `n` times.
        let sq = |mut v: Self, n: u32| {
            for _ in 0..n {
                v = v.square();
            }
            v
        };
        let [sq6, sq12, sq24] = &FROBENIUS;
        // Each step reads t_k = x^(2^k - 1).
        let t1 = self;
        let t2 = sq(t1, 1) * t1;
        let t3 = sq(t2, 1) * t1;
        let t6 = sq(t3, 3) * t3;
        let t12 = frobenius(t6, sq6) * t6;
        let t24 = frobenius(t12, sq12) * t12;
        let t48 = frobenius(t24, sq24) * t24;
        let t60 = frobenius(t48, sq12) * t12;
        let t63 = sq(t60, 3) * t3;
        // (x^(2^63 - 1))^2 = x^(2^64 - 2).
        sq(t63, 1)
    }
}

/// `v^(2^k)` for `k` = 6, 12, 24: squaring is GF(2)-linear, so its `k`-fold power is too, and
/// `FROBENIUS[_][p][n]` is the image of nibble value `n` at nibble `p`.
static FROBENIUS: [[[u64; 16]; 16]; 3] = [frobenius_table(6), frobenius_table(12), frobenius_table(24)];

const fn frobenius_table(k: u32) -> [[u64; 16]; 16] {
    let mut basis = [0u64; 64];
    let mut i = 0;
    while i < 64 {
        let mut v = 1u64 << i;
        let mut s = 0;
        while s < k {
            v = reduce(clmul(v, v));
            s += 1;
        }
        basis[i] = v;
        i += 1;
    }
    let mut table = [[0u64; 16]; 16];
    let mut p = 0;
    while p < 16 {
        let mut n = 1;
        while n < 16 {
            let mut b = 0;
            while b < 4 {
                if (n >> b) & 1 != 0 {
                    table[p][n] ^= basis[4 * p + b];
                }
                b += 1;
            }
            n += 1;
        }
        p += 1;
    }
    table
}

/// The linear map `table` holds, applied to `v`: one lookup per nibble.
#[inline]
fn frobenius(v: F64, table: &[[u64; 16]; 16]) -> F64 {
    let mut acc = 0;
    for (p, images) in table.iter().enumerate() {
        acc ^= images[(v.0 >> (4 * p)) as usize & 15];
    }
    F64(acc)
}

/// The products by one fixed element, a row of 16 for each of the other factor's 16 nibbles: 2 KiB.
///
/// A product is then 16 lookups, so the table pays from about ten products on.
#[derive(Clone, Debug)]
pub struct NibbleProducts([[u64; 16]; 16]);

impl NibbleProducts {
    pub fn new(factor: F64) -> Self {
        let mut rows = [[0u64; 16]; 16];
        // `factor * x^(4p + b)`, for each nibble `p` and its bit `b` in turn.
        let mut shifted = factor;
        for row in &mut rows {
            for b in 0..4 {
                let bit = 1 << b;
                for n in 0..bit {
                    row[bit + n] = row[n] ^ shifted.0;
                }
                shifted = shifted.mul_by_g();
            }
        }
        Self(rows)
    }

    #[inline]
    pub fn mul(&self, v: F64) -> F64 {
        let mut acc = 0;
        for (p, row) in self.0.iter().enumerate() {
            acc ^= row[(v.0 >> (4 * p)) as usize & 15];
        }
        F64(acc)
    }
}

/// The same with a row of 256 for each of the 8 bytes: 16 KiB, and 8 lookups a product. It pays from a few hundred
/// products on.
#[derive(Clone, Debug)]
pub struct ByteProducts(Vec<[u64; 256]>);

impl ByteProducts {
    pub fn new(factor: F64) -> Self {
        let mut rows = vec![[0u64; 256]; 8];
        let mut shifted = factor;
        for row in &mut rows {
            for b in 0..8 {
                let bit = 1 << b;
                for n in 0..bit {
                    row[bit + n] = row[n] ^ shifted.0;
                }
                shifted = shifted.mul_by_g();
            }
        }
        Self(rows)
    }

    #[inline]
    pub fn mul(&self, v: F64) -> F64 {
        let mut acc = 0;
        for (p, row) in self.0.iter().enumerate() {
            acc ^= row[(v.0 >> (8 * p)) as usize & 255];
        }
        F64(acc)
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl Add for F64 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

#[allow(clippy::suspicious_op_assign_impl)]
impl AddAssign for F64 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Mul for F64 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(reduce(mul_wide(self.0, rhs.0)))
    }
}

impl MulAssign for F64 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Sum for F64 {
    #[inline]
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |acc, x| acc + x)
    }
}

impl<'a> Sum<&'a F64> for F64 {
    #[inline]
    fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for F64 {
    #[inline]
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |acc, x| acc * x)
    }
}

impl<'a> Product<&'a F64> for F64 {
    #[inline]
    fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.copied().product()
    }
}

/// The carry-less product of two 64-bit polynomials, as a 128-bit polynomial.
#[inline]
pub fn mul_wide(a: u64, b: u64) -> u128 {
    verifier::fast_clmul(a, b)
}

/// The carry-less square of a 64-bit polynomial: bit `i` moves to bit `2i`.
#[inline]
pub fn square_wide(a: u64) -> u128 {
    mul_wide(a, a)
}

/// Reduce a 128-bit carry-less product modulo `x^64 + x^4 + x^3 + x + 1`.
///
/// Write the product as `lo + hi * x^64` and substitute `x^64 = x^4 + x^3 + x + 1`:
///
/// ```text
///     hi * x^64  =  hi ^ hi<<1 ^ hi<<3 ^ hi<<4        (a 68-bit value)
///     spill      =  hi>>63 ^ hi>>61 ^ hi>>60          (its 4 bits past x^63)
///     spill * x^64 fits in 8 bits, so a second fold is exact and final.
///
///     result = lo ^ f(hi ^ spill),   f(v) = v ^ v<<1 ^ v<<3 ^ v<<4  (mod 2^64)
/// ```
///
/// The two folds merge into one because the truncated map `f` is GF(2)-linear.
#[inline]
pub const fn reduce(p: u128) -> u64 {
    // Split the product into its low and high words.
    let (lo, hi) = (p as u64, (p >> 64) as u64);
    // The bits of `hi * 0x1B` shifted past x^63, which wrap around as `spill * 0x1B`.
    let spill = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
    // Fold `hi` and `spill` together: both are multiplied by the same constant.
    let v = hi ^ spill;
    lo ^ v ^ (v << 1) ^ (v << 3) ^ (v << 4)
}

/// The 64x64 carry-less product: the verifier's, by integer multiplication.
pub use verifier::clmul;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::StdRng;

    /// Independent Python reference vectors: (a, b, a * b).
    const VECTORS: [(u64, u64, u64); 3] = [
        (0x01090913877ed8ed, 0x66ab35ac2768468f, 0x50c4519dc383744a),
        (0xa7715ae18f12a3b5, 0x05743059f43fa4f5, 0xeb64cd9cd9cda6df),
        (0xbd3efb4705e79ddd, 0x3aff618604de4ae0, 0xc3d7a95fa9cb59bb),
    ];

    /// Operands that exercise the reduction's spill: the top bits set, all bits set, and the identities.
    const CORNERS: [u64; 6] = [0, 1, u64::MAX, 1 << 63, 0xF000_0000_0000_0000, R64];

    /// Reference product: schoolbook multiply, then bit-by-bit long division by the modulus.
    fn reference_mul(a: u64, b: u64) -> u64 {
        let mut p = (0..64)
            .filter(|i| (a >> i) & 1 != 0)
            .fold(0u128, |p, i| p ^ (b as u128) << i);
        // Clear bits 127..64 from the top, each with one shifted copy of x^64 + 0x1B.
        for bit in (64..128).rev() {
            if (p >> bit) & 1 != 0 {
                p ^= ((1u128 << 64) | R64 as u128) << (bit - 64);
            }
        }
        p as u64
    }

    #[test]
    fn python_vectors() {
        for (a, b, c) in VECTORS {
            assert_eq!(F64(a) * F64(b), F64(c));
            assert_eq!(reference_mul(a, b), c);
        }
    }

    #[test]
    fn mul_and_square_match_the_reference() {
        let mut rng = StdRng::seed_from_u64(1);
        // Random operands, then every pair of corners.
        let random = (0..10_000).map(|_| rng.random());
        let corners = CORNERS.iter().flat_map(|&a| CORNERS.iter().map(move |&b| (a, b)));
        for (a, b) in random.chain(corners) {
            let want = reference_mul(a, b);
            assert_eq!((F64(a) * F64(b)).0, want);
            assert_eq!(F64(a).square(), F64(reference_mul(a, a)));
        }
    }

    /// The carry-less product against shifts and XORs, also with every class of bit positions full.
    #[test]
    fn wide_products_match_shifts() {
        let mut rng = StdRng::seed_from_u64(5);
        let full = [
            u64::MAX,
            u64::MAX >> 4,
            0x1111_1111_1111_1111,
            0x8888_8888_8888_8888,
            0xF << 60,
            1 << 63,
        ];
        let corners = full.iter().flat_map(|&a| full.iter().map(move |&b| (a, b)));
        for (a, b) in (0..10_000).map(|_| rng.random()).chain(corners) {
            let want = (0..64)
                .filter(|i| (a >> i) & 1 != 0)
                .fold(0u128, |p, i| p ^ (b as u128) << i);
            assert_eq!(mul_wide(a, b), want, "{a:#x} {b:#x}");
        }
    }

    /// Both tables of a factor's products give its products.
    #[test]
    fn tables_give_the_products() {
        let mut rng = StdRng::seed_from_u64(6);
        let mut elements = |n| -> Vec<F64> { (0..n).map(|_| rng.random()).chain(CORNERS.map(F64)).collect() };
        let (factors, values) = (elements(20), elements(200));
        for factor in factors {
            let (nibbles, bytes) = (NibbleProducts::new(factor), ByteProducts::new(factor));
            for &v in &values {
                assert_eq!(nibbles.mul(v), factor * v);
                assert_eq!(bytes.mul(v), factor * v);
            }
        }
    }

    #[test]
    fn inverses() {
        let mut rng = StdRng::seed_from_u64(2);
        // Random elements, then the nonzero corners.
        let elements = (0..200).map(|_| rng.random()).chain(CORNERS.into_iter().skip(1));
        for a in elements.map(F64) {
            assert_eq!(a * a.inv(), F64::ONE);
        }
        // Zero has no inverse and maps to zero by convention.
        assert_eq!(F64::ZERO.inv(), F64::ZERO);
    }

    #[test]
    fn pow_matches_repeated_products() {
        let mut rng = StdRng::seed_from_u64(3);
        let a: F64 = rng.random();
        // Small exponents against a running product: 0 gives one, 1 gives `a`.
        let mut want = F64::ONE;
        for e in 0..70u128 {
            assert_eq!(a.pow(e), want, "a^{e}");
            want *= a;
        }
        // Exponents past 64 bits: `a^(2^64) = a` in GF(2^64), and the order `2^64 - 1` wraps.
        let order: u128 = (1 << 64) - 1;
        assert_eq!(a.pow(1 << 64), a);
        assert_eq!(a.pow(order + 5), a.pow(5));
        assert_eq!(a.pow(u128::MAX), a.pow(u128::MAX % order));
        // Zero to a positive power stays zero.
        assert_eq!(F64::ZERO.pow(order), F64::ZERO);
    }

    /// x is primitive: x^((2^64−1)/q) ≠ 1 for every prime q | 2^64 − 1.
    #[test]
    fn x_is_primitive() {
        let n: u128 = (1 << 64) - 1;
        for q in [3u128, 5, 17, 257, 641, 65537, 6700417] {
            assert_ne!(F64::G.pow(n / q), F64::ONE, "x^((2^64-1)/{q}) == 1");
        }
        // The full order closes the cycle.
        assert_eq!(F64::G.pow(n), F64::ONE);
    }

    /// The shift by `g` is the product by `g`, and the shift back undoes it, on both sides of the fold.
    #[test]
    fn mul_by_g_is_the_product_and_div_by_g_inverts_it() {
        let mut rng = StdRng::seed_from_u64(4);
        let corners = [0, 1, u64::MAX, 1 << 63, (1 << 63) | 1, R64].map(F64);
        for a in (0..200).map(|_| rng.random()).chain(corners) {
            assert_eq!(a.mul_by_g(), a * F64::G, "{a:?}");
            assert_eq!(a.mul_by_g().div_by_g(), a, "{a:?}");
            assert_eq!(a.div_by_g().mul_by_g(), a, "{a:?}");
        }
    }
}
