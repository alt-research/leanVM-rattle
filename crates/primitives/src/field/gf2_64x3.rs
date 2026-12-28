//! The extension field `F192 = K[y] / (y^3 + y + 1)` over the base field `K = GF(2^64)`.
//!
//! An element is `c0 + c1*y + c2*y^2`, each coefficient a base-field element.
//! A product runs in three stages:
//!
//! ```text
//!     products    carry-less 64x64 products    ->  5 coefficients of y^0..y^4, 128 bits each
//!     y-fold      y^3 = y + 1, y^4 = y^2 + y   ->  3 coefficients of y^0..y^2, 128 bits each
//!     reduce      x^64 = x^4 + x^3 + x + 1     ->  3 coefficients of y^0..y^2,  64 bits each
//! ```
//!
//! Karatsuba spends 6 products.
//!
//! Both folds are GF(2)-linear, so they commute with XOR.
//! A sum of products therefore accumulates after the y-fold and reduces once.

use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, BitXor, BitXorAssign, Mul, MulAssign};

use super::gf2_64::F64;
use super::gf2_64::mul_wide;
use super::gf2_64::{reduce, square_wide};

/// An element `c0 + c1*y + c2*y^2`; bit `i` of each coefficient is its coefficient of `x^i`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct F192 {
    /// The coefficient of `y^0`.
    pub c0: u64,
    /// The coefficient of `y^1`.
    pub c1: u64,
    /// The coefficient of `y^2`.
    pub c2: u64,
}

impl F192 {
    pub const ZERO: Self = Self { c0: 0, c1: 0, c2: 0 };
    pub const ONE: Self = Self { c0: 1, c1: 0, c2: 0 };
    /// The element `y` (root of y^3 + y + 1 over the base field).
    pub const Y: Self = Self { c0: 0, c1: 1, c2: 0 };

    #[inline]
    pub const fn new(c0: u64, c1: u64, c2: u64) -> Self {
        Self { c0, c1, c2 }
    }

    /// The coefficients of `y^0`, `y^1` and `y^2`, in that order.
    #[inline]
    pub const fn to_limbs(self) -> [u64; 3] {
        [self.c0, self.c1, self.c2]
    }

    /// The element whose coefficients of `y^0`, `y^1` and `y^2` are `limbs`, in that order.
    #[inline]
    pub const fn from_limbs(limbs: [u64; 3]) -> Self {
        let [c0, c1, c2] = limbs;
        Self { c0, c1, c2 }
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.c0 == 0 && self.c1 == 0 && self.c2 == 0
    }

    /// The base-field element this is, or `None` when a `y` coefficient is nonzero.
    #[inline]
    #[must_use]
    pub const fn as_base(self) -> Option<F64> {
        if self.c1 == 0 && self.c2 == 0 {
            Some(F64(self.c0))
        } else {
            None
        }
    }

    /// Product without the base-field reduction, for XOR accumulation.
    #[inline]
    pub fn mul_unreduced(self, rhs: Self) -> F192Unreduced {
        // Karatsuba: six base products into the five coefficients of y^0..y^4, then the y-fold (y^3 = y + 1,
        // y^4 = y^2 + y).
        let ([a0, a1, a2], [b0, b1, b2]) = (self.to_limbs(), rhs.to_limbs());
        let (p0, p1, p2) = (mul_wide(a0, b0), mul_wide(a1, b1), mul_wide(a2, b2));
        let e1 = mul_wide(a0 ^ a1, b0 ^ b1) ^ p0 ^ p1;
        let e2 = mul_wide(a0 ^ a2, b0 ^ b2) ^ p0 ^ p1 ^ p2;
        let e3 = mul_wide(a1 ^ a2, b1 ^ b2) ^ p1 ^ p2;
        F192Unreduced::from_wide([p0 ^ e3, e1 ^ e3 ^ p2, e2 ^ p2])
    }

    /// Mixed product by a base-field scalar.
    ///
    /// The scalar has no `y` component, so the three coefficients multiply independently in `K`.
    #[inline]
    pub fn mul_base(self, k: F64) -> Self {
        self.mul_base_unreduced(k).reduce()
    }

    /// Mixed product by a base-field scalar without the reduction, for XOR accumulation.
    #[inline]
    pub fn mul_base_unreduced(self, k: F64) -> F192Unreduced {
        F192Unreduced::from_wide(self.to_limbs().map(|c| mul_wide(c, k.0)))
    }

    /// Squaring, with 3 base-field squarings instead of 6 products.
    ///
    /// Cross terms vanish in characteristic 2:
    ///
    /// ```text
    ///     (c0 + c1*y + c2*y^2)^2 = c0^2 + c1^2*y^2 + c2^2*y^4
    ///                            = c0^2 + c2^2*y + (c1^2 + c2^2)*y^2     (y^4 = y^2 + y)
    /// ```
    #[inline]
    pub fn square(self) -> Self {
        // Square each coefficient as a 128-bit polynomial.
        let [s0, s1, s2] = self.to_limbs().map(square_wide);
        // Fold y^4 back onto y^2 and y, then reduce each coefficient once. The spreads come out of integer
        // registers, so the reduction stays in them.
        Self {
            c0: reduce(s0),
            c1: reduce(s2),
            c2: reduce(s1 ^ s2),
        }
    }

    /// The Frobenius `self^(2^64)`. Free: `K` is fixed elementwise, and
    /// `y^(2^64) = y²` (with `y⁴ = y² + y` from `y³ = y + 1`), so
    /// `c0 + c1·y + c2·y² ↦ c0 + c2·y + (c1 + c2)·y²` is a coefficient shuffle
    /// and one XOR.
    #[inline]
    pub const fn frobenius(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c2,
            c2: self.c1 ^ self.c2,
        }
    }

    /// Multiplicative inverse: `self^(2^192 − 2)`. `ZERO.inv() == ZERO`.
    ///
    /// Via the norm to the base field. With `φ` the Frobenius and
    /// `m = φ(self)·φ²(self)`, the product `self·m` is the norm `N(self) ∈ K`,
    /// so `self⁻¹ = m·N(self)⁻¹` needs two extension multiplies, one base-field
    /// inverse and one base-field scaling. The Fermat ladder it replaces spent
    /// 190 squarings and 190 multiplies, an order of magnitude more.
    pub fn inv(self) -> Self {
        let m = self.frobenius() * self.frobenius().frobenius();
        let norm = self * m;
        debug_assert!(norm.as_base().is_some(), "the norm of an F192 element must lie in K");
        m.mul_base(F64(norm.c0).inv())
    }
}

impl Add for F192 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 ^ rhs.c0,
            c1: self.c1 ^ rhs.c1,
            c2: self.c2 ^ rhs.c2,
        }
    }
}

impl AddAssign for F192 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.c0 ^= rhs.c0;
        self.c1 ^= rhs.c1;
        self.c2 ^= rhs.c2;
    }
}

impl From<F64> for F192 {
    #[inline]
    fn from(k: F64) -> Self {
        Self { c0: k.0, c1: 0, c2: 0 }
    }
}

/// The verifier's element with the same coefficients.
impl From<F192> for verifier::E {
    #[inline]
    fn from(v: F192) -> Self {
        Self::new(v.c0, v.c1, v.c2)
    }
}

/// The element with the verifier's element's coefficients.
impl From<verifier::E> for F192 {
    #[inline]
    fn from(v: verifier::E) -> Self {
        Self::new(v.c0, v.c1, v.c2)
    }
}

impl Mul for F192 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_unreduced(rhs).reduce()
    }
}

impl MulAssign for F192 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Sum for F192 {
    #[inline]
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |acc, x| acc + x)
    }
}

impl<'a> Sum<&'a F192> for F192 {
    #[inline]
    fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.copied().sum()
    }
}

impl Product for F192 {
    #[inline]
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |acc, x| acc * x)
    }
}

impl<'a> Product<&'a F192> for F192 {
    #[inline]
    fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.copied().product()
    }
}

// Batched products, which the original computes in vector registers.

/// Two independent products.
#[inline(always)]
pub fn mul2(a: [F192; 2], b: [F192; 2]) -> [F192; 2] {
    [a[0] * b[0], a[1] * b[1]]
}

/// Four independent products.
#[inline(always)]
pub fn mul4(a: [F192; 4], b: [F192; 4]) -> [F192; 4] {
    let lo = mul2([a[0], a[1]], [b[0], b[1]]);
    let hi = mul2([a[2], a[3]], [b[2], b[3]]);
    [lo[0], lo[1], hi[0], hi[1]]
}

/// Four independent products without the reduction, for a caller XOR-accumulating many products.
#[inline(always)]
pub fn mul_unreduced4(a: [F192; 4], b: [F192; 4]) -> [F192Unreduced; 4] {
    std::array::from_fn(|i| a[i].mul_unreduced(b[i]))
}

/// Eight `E` weights of a [`dot_base`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Weights8([F192; 8]);

impl Weights8 {
    /// Pack eight weights.
    pub fn new(w: &[F192; 8]) -> Self {
        Self(*w)
    }

    /// Weight `i`, unpacked.
    #[inline]
    pub fn get(&self, i: usize) -> F192 {
        self.0[i]
    }
}

/// The mixed inner product `sum_i w_i * k_i`, unreduced.
///
/// `k.len()` must be `8 * w.len()`.
#[inline]
pub fn dot_base(w: &[Weights8], k: &[F64]) -> F192Unreduced {
    assert_eq!(k.len(), 8 * w.len());
    w.iter()
        .zip(k.as_chunks::<8>().0)
        .fold(F192Unreduced::ZERO, |acc, (w, k)| {
            (0..8).fold(acc, |acc, i| acc ^ w.get(i).mul_base_unreduced(k[i]))
        })
}

/// One fixed element as a factor of many products.
///
/// From [`Factor::TABLE_FROM`] products on, it holds its product by every value of each byte of a base-field scalar:
/// 8 rows of 256 elements, 48 KiB. A product is then 24 lookups in place of six carry-less products, since a product
/// by `y` only moves and adds coefficients.
#[derive(Clone, Debug)]
pub struct Factor {
    factor: F192,
    /// Row `k` holds `factor * (b * x^(8k))` at each byte `b`, or there are no rows.
    rows: Vec<[[u64; 3]; 256]>,
}

impl Factor {
    /// The products from which the table pays for itself.
    pub const TABLE_FROM: usize = 256;

    /// `factor`, to multiply about `uses` elements.
    pub fn new(factor: F192, uses: usize) -> Self {
        let mut rows = Vec::new();
        if uses >= Self::TABLE_FROM {
            rows = vec![[[0u64; 3]; 256]; 8];
            // `factor * x^i`, for each bit `i` of the scalar in turn.
            let mut shifted = factor.to_limbs().map(F64);
            for row in &mut rows {
                for b in 0..8 {
                    let bit = 1 << b;
                    for n in 0..bit {
                        row[bit + n] = std::array::from_fn(|c| row[n][c] ^ shifted[c].0);
                    }
                    shifted = shifted.map(F64::mul_by_g);
                }
            }
        }
        Self { factor, rows }
    }

    /// `factor * scalar`, for a scalar of the base field, from the table.
    #[inline]
    fn by_scalar(rows: &[[[u64; 3]; 256]], scalar: u64) -> [u64; 3] {
        let mut acc = [0u64; 3];
        for (k, row) in rows.iter().enumerate() {
            let product = &row[(scalar >> (8 * k)) as usize & 255];
            acc = [acc[0] ^ product[0], acc[1] ^ product[1], acc[2] ^ product[2]];
        }
        acc
    }

    /// `factor * v`.
    #[inline]
    pub fn mul(&self, v: F192) -> F192 {
        if self.rows.is_empty() {
            return self.factor * v;
        }
        // `v = v0 + v1 y + v2 y^2`, and `y (c0, c1, c2) = (c2, c0 + c2, c1)`, as `y^3 = y + 1`.
        let [p, q, r] = v.to_limbs().map(|scalar| Self::by_scalar(&self.rows, scalar));
        F192::new(
            p[0] ^ q[2] ^ r[1],
            p[1] ^ q[0] ^ q[2] ^ r[1] ^ r[2],
            p[2] ^ q[1] ^ r[0] ^ r[2],
        )
    }

    /// `lo + factor * (lo + hi)`: the line through `lo` at 0 and `hi` at 1, at the factor.
    #[inline]
    pub fn interp(&self, lo: F192, hi: F192) -> F192 {
        lo + self.mul(lo + hi)
    }
}

/// An F192 value whose coefficients are not yet reduced modulo the base polynomial.
///
/// Coefficient `k` is the 128-bit carry-less polynomial multiplying `y^k`, for `k < 3`.
/// Products land here already folded by `y^3 = y + 1`, so a sum of them is a plain XOR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct F192Unreduced {
    /// The 128-bit coefficients of `y^0`, `y^1`, `y^2`.
    coeffs: [u128; 3],
}

impl F192Unreduced {
    pub const ZERO: Self = Self { coeffs: [0; 3] };

    /// Build from three 128-bit coefficients.
    #[inline]
    fn from_wide(coeffs: [u128; 3]) -> Self {
        Self { coeffs }
    }

    /// Reduce each coefficient modulo the base polynomial.
    #[inline]
    pub fn reduce(self) -> F192 {
        let [c0, c1, c2] = self.coeffs.map(reduce);
        F192 { c0, c1, c2 }
    }
}

impl From<F192> for F192Unreduced {
    /// Embed a reduced element: each coefficient is its own 128-bit polynomial.
    #[inline]
    fn from(e: F192) -> Self {
        Self {
            coeffs: e.to_limbs().map(u128::from),
        }
    }
}

impl BitXor for F192Unreduced {
    type Output = Self;
    #[inline]
    fn bitxor(mut self, rhs: Self) -> Self {
        self ^= rhs;
        self
    }
}

impl BitXorAssign for F192Unreduced {
    #[inline]
    fn bitxor_assign(&mut self, rhs: Self) {
        for (acc, x) in self.coeffs.iter_mut().zip(rhs.coeffs) {
            *acc ^= x;
        }
    }
}

// Tests: a schoolbook reference, independent Python vectors, field axioms,
// and computational irreducibility proofs for both moduli.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::gf2_64::R64;
    use crate::rng::StdRng;

    /// Schoolbook: nine base products, then `y^3 = y + 1` and `y^4 = y^2 + y`.
    fn reference_mul(a: F192, b: F192) -> F192 {
        let (a, b) = (a.to_limbs().map(F64), b.to_limbs().map(F64));
        let mut c = [F64::ZERO; 5];
        for i in 0..3 {
            for j in 0..3 {
                c[i + j] += a[i] * b[j];
            }
        }
        F192::new((c[0] + c[3]).0, (c[1] + c[3] + c[4]).0, (c[2] + c[4]).0)
    }

    /// Vectors generated by an independent Python implementation: (a, b, a·b, a·a).
    type ReferenceVector = ([u64; 3], [u64; 3], [u64; 3], [u64; 3]);
    const VECTORS: [ReferenceVector; 4] = [
        (
            [0x950e87d7f5606615, 0x2c61275c9e6b6cf8, 0x1f00bca0042db923],
            [0x6dbca290a9eab706, 0x4c10a4fe30cffdda, 0xf26fff4cc4fd394d],
            [0x888a0fc35abaf5f6, 0x68a84cbc132b0649, 0x9fdeaf613003cabe],
            [0x8fba131ad5d46b8c, 0x1c170457f537a805, 0x3632cc098ca15135],
        ),
        (
            [0x6814a2bc786a6d2d, 0xa26b351e6c8042c5, 0x54760e7fbc051c6c],
            [0xd4c08880a5a4666d, 0x29610ae0eed8f1e7, 0xc34bd8e2fe5213e5],
            [0x2ad322ebf2f9043b, 0x8ac800aa67154c80, 0x6d0f76651d3c4d0c],
            [0xcf800ef2b83bb43a, 0xefe1c6cd064dd44c, 0x57dc5c7a60e2981b],
        ),
        (
            [0x6c50afb6e9fb123d, 0x6f28d015a2aa0b9d, 0x4e385994ebac94af],
            [0x194f9545adba52ce, 0xc675ce05588f882f, 0x57de8c051d4b7ef2],
            [0xea6b9f9d23d4a1ff, 0xd82aa6058c431457, 0x5fd4d8fda2f1e74a],
            [0x8f30fe43aa05b396, 0xe3593591eccd9efe, 0x7c5a1b128788c51f],
        ),
        (
            [0xd998efd82733e933, 0x6df216c33f8f3201, 0x11dc6f3fcb57d5d8],
            [0x8860a84722025e05, 0x33176469aa6ef630, 0x607507ebc5b864d7],
            [0xfa3a0d66cdfbc1b3, 0xbd47bd3343aad307, 0xdaf50186477f6a77],
            [0x69c8d8c24f416884, 0x4b597d648a162147, 0x95603a5d95c9512a],
        ),
    ];

    /// Elements whose products drive every reduction spill: all-ones, top bits only, identities.
    const CORNERS: [F192; 5] = [
        F192::ZERO,
        F192::ONE,
        F192::Y,
        F192::new(u64::MAX, u64::MAX, u64::MAX),
        F192::new(1 << 63, 1 << 63, 1 << 63),
    ];

    /// Random pairs followed by every pair of corners.
    fn operand_pairs(seed: u64) -> Vec<(F192, F192)> {
        let mut rng = StdRng::seed_from_u64(seed);
        let random = (0..10_000).map(|_| rng.random());
        let corners = CORNERS.iter().flat_map(|&a| CORNERS.iter().map(move |&b| (a, b)));
        random.chain(corners).collect()
    }

    #[test]
    fn python_vectors_and_modulus() {
        for (a, b, c, s) in VECTORS {
            let (a, b) = (F192::from_limbs(a), F192::from_limbs(b));
            assert_eq!(a * b, F192::from_limbs(c));
            assert_eq!(a.square(), F192::from_limbs(s));
            assert_eq!(reference_mul(a, b), F192::from_limbs(c));
        }
        assert_eq!(F192::Y * F192::Y * F192::Y, F192::Y + F192::ONE);
    }

    #[test]
    fn products_match_the_reference() {
        for (a, b) in operand_pairs(2) {
            let want = reference_mul(a, b);
            // The product, its unreduced form, and squaring.
            assert_eq!(a * b, want);
            assert_eq!(a.mul_unreduced(b).reduce(), want);
            assert_eq!(a.square(), reference_mul(a, a));
            // A mixed product is a full product by an element with no y part.
            let k = F64(b.c1);
            let want = reference_mul(a, F192::from(k));
            assert_eq!(a.mul_base(k), want);
            assert_eq!(a.mul_base_unreduced(k).reduce(), want);
        }
    }

    #[test]
    fn batched_products_match_the_reference() {
        // Four consecutive pairs per batch.
        let pairs = operand_pairs(6);
        for batch in pairs.as_chunks::<4>().0 {
            let a = batch.map(|(a, _)| a);
            let b = batch.map(|(_, b)| b);
            let want: [F192; 4] = std::array::from_fn(|i| reference_mul(a[i], b[i]));
            assert_eq!(mul4(a, b), want);
            assert_eq!(mul_unreduced4(a, b).map(F192Unreduced::reduce), want);
            assert_eq!(mul2([a[0], a[1]], [b[0], b[1]]), [want[0], want[1]]);
        }
    }

    /// A factor's table gives its products, as the factor alone does.
    #[test]
    fn factors_give_the_products() {
        for (a, b) in operand_pairs(77) {
            let (plain, table) = (Factor::new(a, 0), Factor::new(a, Factor::TABLE_FROM));
            assert!(plain.rows.is_empty() && !table.rows.is_empty());
            for v in [b, a, F192::ZERO, F192::ONE, F192::new(u64::MAX, u64::MAX, u64::MAX)] {
                assert_eq!(plain.mul(v), a * v);
                assert_eq!(table.mul(v), a * v);
                assert_eq!(table.interp(v, b), v + a * (v + b));
            }
        }
    }

    #[test]
    fn square_and_inv() {
        let mut rng = StdRng::seed_from_u64(4);
        for _ in 0..1000 {
            let a: F192 = rng.random();
            assert_eq!(a.square(), a * a);
            if !a.is_zero() {
                assert_eq!(a * a.inv(), F192::ONE);
            }
            // K-valued elements are the cases `inv`'s norm path is most likely to get wrong, and the
            // interpreter's MUL back-solve inverts K-valued words exclusively.
            let k = F192::from(rng.random::<F64>());
            if !k.is_zero() {
                assert_eq!(k * k.inv(), F192::ONE);
                assert_eq!(k.inv(), F192::from(F64(k.c0).inv()));
            }
        }
        assert_eq!(F192::ZERO.inv(), F192::ZERO);
    }

    #[test]
    fn batched_mixed_products_match_scalar() {
        let mut rng = StdRng::seed_from_u64(9);
        for _ in 0..200 {
            let w: [F192; 16] = rng.random();
            let packed = [
                Weights8::new(w[..8].try_into().unwrap()),
                Weights8::new(w[8..].try_into().unwrap()),
            ];
            assert!((0..16).all(|i| packed[i / 8].get(i % 8) == w[i]));
            let k: [F64; 16] = rng.random();
            let want = (0..16).map(|i| w[i].mul_base(k[i])).sum();
            assert_eq!(dot_base(&packed, &k).reduce(), want);
        }
    }

    /// `frobenius` is the shuffle form of `self^(2^64)`, which `inv` relies on.
    #[test]
    fn frobenius_is_the_64th_squaring() {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..200 {
            let a: F192 = rng.random();
            let mut want = a;
            for _ in 0..64 {
                want = want.square();
            }
            assert_eq!(a.frobenius(), want);
            // Three applications return the element (Gal(F192/K) has order 3),
            // and the norm a·φ(a)·φ²(a) lands in K.
            assert_eq!(a.frobenius().frobenius().frobenius(), a);
            let n = a * a.frobenius() * a.frobenius().frobenius();
            assert_eq!((n.c1, n.c2), (0, 0));
        }
    }

    #[test]
    fn unreduced_accumulation_matches_reduced_sum() {
        let mut rng = StdRng::seed_from_u64(5);
        for _ in 0..100 {
            // Start from an embedded element: its unreduced form reduces to itself.
            let start = rng.random();
            let mut acc = F192Unreduced::from(start);
            let mut want = start;
            // Sixteen full products and sixteen mixed products, summed both ways.
            for _ in 0..16 {
                let (a, b): (F192, F192) = rng.random();
                let k: F64 = rng.random();
                acc ^= a.mul_unreduced(b) ^ a.mul_base_unreduced(k);
                want += a * b + a.mul_base(k);
            }
            assert_eq!(acc.reduce(), want);
        }
    }

    // GF(2)[x] helpers on u128 for the base-polynomial irreducibility test.

    fn gf2_mod(mut a: u128, m: u128) -> u128 {
        let dm = 127 - m.leading_zeros();
        while a != 0 {
            let da = 127 - a.leading_zeros();
            if da < dm {
                break;
            }
            a ^= m << (da - dm);
        }
        a
    }

    fn gf2_gcd(mut a: u128, mut b: u128) -> u128 {
        while b != 0 {
            let r = gf2_mod(a, b);
            a = b;
            b = r;
        }
        a
    }

    /// Rabin: p64 (degree 64 = 2^6) is irreducible iff x^(2^64) ≡ x mod p64
    /// and gcd(x^(2^32) − x, p64) = 1.
    #[test]
    fn base_poly_irreducible() {
        const P64: u128 = (1u128 << 64) | (R64 as u128);
        let mut t = F64::G;
        for _ in 0..32 {
            t = t.square();
        }
        assert_eq!(gf2_gcd((t.0 as u128) ^ 2, P64), 1, "factor of degree | 32");
        for _ in 0..32 {
            t = t.square();
        }
        assert_eq!(t, F64::G, "x^(2^64) != x mod p64");
    }

    // K[y] gcd for the extension-polynomial irreducibility test.

    fn pdeg(p: &[u64]) -> Option<usize> {
        p.iter().rposition(|&c| c != 0)
    }

    fn poly_mod(mut a: Vec<u64>, b: &[u64]) -> Vec<u64> {
        let db = pdeg(b).expect("mod by zero poly");
        let lead_inv = F64(b[db]).inv();
        while let Some(da) = pdeg(&a) {
            if da < db {
                break;
            }
            let q = F64(a[da]) * lead_inv;
            for i in 0..=db {
                a[da - db + i] ^= (q * F64(b[i])).0;
            }
        }
        a
    }

    fn poly_gcd(mut a: Vec<u64>, mut b: Vec<u64>) -> Vec<u64> {
        while pdeg(&b).is_some() {
            let r = poly_mod(a, &b);
            a = b;
            b = r;
        }
        a
    }

    /// Checks `gcd(y^|K| - y, y^3+y+1) = 1`; computes `y^(2^64)` by 64
    /// squarings.
    #[test]
    fn extension_poly_irreducible_over_base() {
        let mut t = F192::Y;
        for _ in 0..64 {
            t = t.square();
        }
        let d = t + F192::Y; // y^(2^64) − y as a deg ≤ 2 poly over K
        assert!(!d.is_zero());
        let f = vec![1u64, 1, 0, 1]; // y^3 + y + 1
        let g = poly_gcd(f, d.to_limbs().to_vec());
        assert_eq!(pdeg(&g), Some(0), "y^3+y+1 has a root in GF(2^64)");
    }
}
