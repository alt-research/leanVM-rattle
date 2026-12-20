// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
//! `K = F64 = GF(2)[x]/(x^64 + x^4 + x^3 + x + 1)` and
//! `E = F192 = K[y]/(y^3 + y + 1)`. Addresses, pc/fp, counters, and physical
//! committed columns are K-valued. A machine word is `c0 + c1*y + c2*y² ∈ E`
//! with `c0,c1,c2 ∈ K`; challenges, sumcheck/GKR values, and transcript scalars
//! are E-valued.
//!
//! - [`F64`]: GF(2^64), polynomial x^64 + x^4 + x^3 + x + 1
//! - [`F192`]: `K[y]/(y^3 + y + 1)`
//! - [`F192Unreduced`]: its deferred-reduction accumulator, for full and mixed products alike

pub mod f192x8;
pub mod gf2_64;
pub mod gf2_64x3;

pub use f192x8::{
    Acc8, F64x8, F192x8, Prod8, fold_pairs8_ext, msg_lone8_ext, msg_terms8_ext, mul_base_splat8, xor_into8,
};
pub use gf2_64::F64;
pub use gf2_64x3::{F192, F192Unreduced, Factor, Weights8, dot_base, mul_unreduced4, mul2, mul4};

// ---------------------------------------------------------------------------
// leanVM g-power helpers: domain separators / opcodes as x^k, and the g-power
// index encoding (§sec:vm, §sec:e2e-bc).
// ---------------------------------------------------------------------------

/// `[x^0, x^1, …, x^{n-1}]`: the weights of a random linear combination batched
/// with the powers of one challenge, rather than `n` independent ones.
pub fn powers(x: F192, n: usize) -> Vec<F192> {
    let mut out = Vec::with_capacity(n);
    let mut p = F192::ONE;
    for _ in 0..n {
        out.push(p);
        p *= x;
    }
    out
}

/// `[g^0, g^1, ..., g^(n-1)]`, one shift per power.
pub fn g_powers(n: usize) -> Vec<F64> {
    let mut acc = F64::ONE;
    let next = |_| {
        let power = acc;
        acc = acc.mul_by_g();
        power
    };
    (0..n).map(next).collect()
}

/// `g^i = x^i` in the monomial basis of `K` by square-and-multiply (`O(log i)`):
/// domain separators, opcodes, and the g-power encoding of index `i` (§sec:vm).
#[inline]
pub fn g_pow(i: usize) -> F64 {
    F64::G.pow(i as u128)
}
