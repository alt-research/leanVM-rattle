//! Eight-element `F192` kernels: eight lanes at a time, as the original computes them in vector registers.
//!
//! Products accumulate unreduced in [`Acc8`], one reduction per sum rather than per term.

use super::gf2_64::F64;
use super::gf2_64x3::{F192, F192Unreduced};
pub use lanes::{F64x8, F192x8, Prod8};
pub use sum::Acc8;

/// The eight-lane types.
mod lanes {
    use super::sum::halves;
    use super::{F64, F192, F192Unreduced};
    use crate::field::gf2_64x3::{mul_unreduced4, mul4};

    #[inline(always)]
    fn join<T: Copy>(a: [T; 4], b: [T; 4]) -> [T; 8] {
        [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
    }

    /// The even lanes of `a` then of `b`, and the odd ones.
    fn even_odd<T: Copy>(a: &[T; 8], b: &[T; 8]) -> ([T; 8], [T; 8]) {
        let pick = |parity: usize| {
            core::array::from_fn(|i| {
                if i < 4 {
                    a[2 * i + parity]
                } else {
                    b[2 * (i - 4) + parity]
                }
            })
        };
        (pick(0), pick(1))
    }

    /// Eight elements.
    #[derive(Clone, Copy, Debug)]
    pub struct F192x8([F192; 8]);

    impl F192x8 {
        #[inline]
        pub fn splat(r: F192) -> Self {
            Self([r; 8])
        }

        #[inline]
        pub fn from_array(e: &[F192; 8]) -> Self {
            Self(*e)
        }

        #[inline]
        pub fn to_array(self) -> [F192; 8] {
            self.0
        }

        #[inline(always)]
        pub fn mul_unreduced(self, rhs: Self) -> Prod8 {
            let ((x0, x1), (y0, y1)) = (halves(&self.0), halves(&rhs.0));
            Prod8(join(mul_unreduced4(x0, y0), mul_unreduced4(x1, y1)))
        }

        /// `([a0, a2, a4, a6, b0, b2, b4, b6], [a1, a3, a5, a7, b1, b3, b5, b7])`.
        #[inline]
        pub fn even_odd(a: Self, b: Self) -> (Self, Self) {
            let (even, odd) = even_odd(&a.0, &b.0);
            (Self(even), Self(odd))
        }
    }

    impl core::ops::Mul for F192x8 {
        type Output = Self;

        #[inline(always)]
        fn mul(self, rhs: Self) -> Self {
            let ((x0, x1), (y0, y1)) = (halves(&self.0), halves(&rhs.0));
            Self(join(mul4(x0, y0), mul4(x1, y1)))
        }
    }

    impl core::ops::Add for F192x8 {
        type Output = Self;

        #[inline]
        fn add(self, rhs: Self) -> Self {
            Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
        }
    }

    /// Eight base-field elements.
    #[derive(Clone, Copy, Debug)]
    pub struct F64x8([F64; 8]);

    impl F64x8 {
        #[inline]
        pub fn from_array(k: &[F64; 8]) -> Self {
            Self(*k)
        }
    }

    impl core::ops::Add for F64x8 {
        type Output = Self;

        #[inline]
        fn add(self, rhs: Self) -> Self {
            Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
        }
    }

    impl F192x8 {
        /// The eight mixed products `self_i * k_i`, unreduced.
        #[inline]
        pub fn mul_base_unreduced(self, k: F64x8) -> Prod8 {
            Prod8(core::array::from_fn(|i| self.0[i].mul_base_unreduced(k.0[i])))
        }
    }

    /// The embedding of the base field.
    impl From<F64x8> for F192x8 {
        #[inline]
        fn from(k: F64x8) -> Self {
            Self(k.0.map(F192::from))
        }
    }

    /// The unreduced products of eight elements, lane by lane.
    #[derive(Clone, Copy, Debug)]
    pub struct Prod8([F192Unreduced; 8]);

    impl Prod8 {
        pub const ZERO: Self = Self([F192Unreduced::ZERO; 8]);

        /// The sum of the eight lanes, reduced.
        #[inline]
        pub fn reduce(self) -> F192 {
            self.0
                .into_iter()
                .fold(F192Unreduced::ZERO, |sum, lane| sum ^ lane)
                .reduce()
        }

        /// Every lane reduced on its own.
        #[inline]
        pub fn reduce_lanes(self) -> F192x8 {
            F192x8(self.0.map(F192Unreduced::reduce))
        }
    }

    impl core::ops::BitXorAssign for Prod8 {
        #[inline]
        fn bitxor_assign(&mut self, rhs: Self) {
            for (a, b) in self.0.iter_mut().zip(rhs.0) {
                *a ^= b;
            }
        }
    }

    impl core::ops::BitXor for Prod8 {
        type Output = Self;

        #[inline]
        fn bitxor(mut self, rhs: Self) -> Self {
            self ^= rhs;
            self
        }
    }
}

/// The dot-product accumulator.
mod sum {
    use super::{F192, F192Unreduced};
    use crate::field::gf2_64x3::mul_unreduced4;

    /// The two quads of eight lanes.
    #[inline(always)]
    pub(super) fn halves<T: Copy>(x: &[T; 8]) -> ([T; 4], [T; 4]) {
        ([x[0], x[1], x[2], x[3]], [x[4], x[5], x[6], x[7]])
    }

    /// The unreduced sum of eight-element products: one sum, where [`Prod8`](super::Prod8) keeps eight.
    #[derive(Clone, Copy, Debug)]
    pub struct Acc8(F192Unreduced);

    impl Acc8 {
        pub const ZERO: Self = Self(F192Unreduced::ZERO);

        #[inline]
        pub fn reduce(self) -> F192 {
            self.0.reduce()
        }
    }

    impl From<F192Unreduced> for Acc8 {
        #[inline]
        fn from(u: F192Unreduced) -> Self {
            Self(u)
        }
    }

    impl core::ops::BitXorAssign for Acc8 {
        #[inline]
        fn bitxor_assign(&mut self, rhs: Self) {
            self.0 ^= rhs.0;
        }
    }

    #[inline(always)]
    pub(super) fn dot_ext(x: &[F192; 8], y: &[F192; 8]) -> Acc8 {
        let ((x0, x1), (y0, y1)) = (halves(x), halves(y));
        let sum = mul_unreduced4(x0, y0)
            .into_iter()
            .chain(mul_unreduced4(x1, y1))
            .fold(F192Unreduced::ZERO, |sum, p| sum ^ p);
        Acc8(sum)
    }
}

/// `x0 + r * (x0 + x1)`, elementwise.
#[inline(always)]
pub fn fold_pairs8_ext(x0: &[F192; 8], x1: &[F192; 8], r: F192) -> [F192; 8] {
    let a = F192x8::from_array(x0);
    (a + F192x8::splat(r) * (a + F192x8::from_array(x1))).to_array()
}

/// `(sum x0*y0, sum (x0+x1)*(y0+y1))` over eight terms.
#[inline(always)]
pub fn msg_terms8_ext(x0: &[F192; 8], x1: &[F192; 8], y0: &[F192; 8], y1: &[F192; 8]) -> (Acc8, Acc8) {
    let xs: [F192; 8] = core::array::from_fn(|j| x0[j] + x1[j]);
    let ys: [F192; 8] = core::array::from_fn(|j| y0[j] + y1[j]);
    (sum::dot_ext(x0, y0), sum::dot_ext(&xs, &ys))
}

/// `sum x0*y0` over eight terms.
#[inline(always)]
pub fn msg_lone8_ext(x0: &[F192; 8], y0: &[F192; 8]) -> Acc8 {
    sum::dot_ext(x0, y0)
}

/// The eight mixed products `c * k_i`, unreduced.
#[inline]
pub fn mul_base_splat8(c: F192, k: &[F64; 8]) -> Prod8 {
    F192x8::splat(c).mul_base_unreduced(F64x8::from_array(k))
}

/// `out[i] += add[i]` over eight elements.
#[inline]
pub fn xor_into8(out: &mut [F192; 8], add: &[F192; 8]) {
    for (o, a) in out.iter_mut().zip(add) {
        *o += *a;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::StdRng;

    #[test]
    fn kernels_match_the_scalar_forms() {
        let mut rng = StdRng::seed_from_u64(0xF192_0008);
        for _ in 0..200 {
            let x0: [F192; 8] = rng.random();
            let x1: [F192; 8] = rng.random();
            let y0: [F192; 8] = rng.random();
            let y1: [F192; 8] = rng.random();
            let k0: [F64; 8] = rng.random();
            let k1: [F64; 8] = rng.random();
            let r = rng.random();

            assert_eq!(
                fold_pairs8_ext(&x0, &x1, r),
                core::array::from_fn(|j| crate::multilinear::interp(x0[j], x1[j], r))
            );

            let dot = |x: &[F192; 8], y: &[F192; 8]| (0..8).map(|j| x[j] * y[j]).sum();
            let (u0, u2) = msg_terms8_ext(&x0, &x1, &y0, &y1);
            assert_eq!(u0.reduce(), dot(&x0, &y0));
            let xs: [F192; 8] = core::array::from_fn(|j| x0[j] + x1[j]);
            let ys: [F192; 8] = core::array::from_fn(|j| y0[j] + y1[j]);
            assert_eq!(u2.reduce(), dot(&xs, &ys));
            assert_eq!(msg_lone8_ext(&x0, &y0).reduce(), dot(&x0, &y0));

            let mut per: Prod8 = mul_base_splat8(r, &k0);
            per ^= mul_base_splat8(x0[0], &k1);
            assert_eq!(
                per.reduce_lanes().to_array(),
                core::array::from_fn(|j| r.mul_base(k0[j]) + x0[0].mul_base(k1[j]))
            );
            let mut sum = x0;
            xor_into8(&mut sum, &x1);
            assert_eq!(sum, core::array::from_fn(|j| x0[j] + x1[j]));

            let (xa, xb, xc) = (
                F192x8::from_array(&x0),
                F192x8::from_array(&x1),
                F192x8::from_array(&y0),
            );
            assert_eq!(xa.to_array(), x0);
            assert_eq!(F192x8::splat(r).to_array(), [r; 8]);
            assert_eq!((xa + xb).to_array(), core::array::from_fn(|j| x0[j] + x1[j]));
            assert_eq!((xa * xb).to_array(), core::array::from_fn(|j| x0[j] * x1[j]));
            let sum = (xa.mul_unreduced(xb) ^ xc.mul_unreduced(xa)).reduce_lanes();
            assert_eq!(sum.to_array(), core::array::from_fn(|j| x0[j] * x1[j] + y0[j] * x0[j]));
            assert_eq!(xa.mul_unreduced(xb).reduce(), dot(&x0, &x1));
            let (even, odd) = F192x8::even_odd(xa, xb);
            assert_eq!(
                even.to_array(),
                core::array::from_fn(|j| if j < 4 { x0[2 * j] } else { x1[2 * (j - 4)] })
            );
            assert_eq!(
                odd.to_array(),
                core::array::from_fn(|j| if j < 4 { x0[2 * j + 1] } else { x1[2 * (j - 4) + 1] })
            );

            let (ka, kb) = (F64x8::from_array(&k0), F64x8::from_array(&k1));
            assert_eq!(
                F192x8::from(ka + kb).to_array(),
                core::array::from_fn(|j| F192::from(k0[j] + k1[j]))
            );
            assert_eq!(F192x8::from(ka).to_array(), k0.map(F192::from));
            assert_eq!(
                xa.mul_base_unreduced(ka).reduce_lanes().to_array(),
                core::array::from_fn(|j| x0[j].mul_base(k0[j]))
            );

            // Accumulation across calls sums before the one reduction.
            let mut acc = Acc8::from(x0[0].mul_unreduced(y1[0]));
            acc ^= msg_lone8_ext(&x0, &y0);
            acc ^= msg_lone8_ext(&x1, &y1);
            assert_eq!(acc.reduce(), x0[0] * y1[0] + dot(&x0, &y0) + dot(&x1, &y1));
        }
    }
}
