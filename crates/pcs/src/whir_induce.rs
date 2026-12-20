// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
// Copyright (c) 2026 Bain Capital Crypto, LP and Ron Rothblum
// Modifications copyright 2026 Succinct Labs, Benedikt Bunz, William Wang
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! LCH novel-basis induction of the per-level sumcheck basis polynomial: the column weights of a level's queries,
//! batched into one vector over the message domain.

use crate::ntt::AdditiveNttF64;
use primitives::field::{F64, F192};

// ===================================================================
// LCH novel-basis evaluations over K (mirror of whir's extension-field block)
// ===================================================================
//
// The subspace-polynomial recurrence runs entirely over the K evaluation
// domain (F64 values); results are lifted into E with `mul_base` only where
// they scale E-accumulators. Standard basis only (v_i = x^i = F64(1 << i)).

#[inline]
fn next_s(s: F64, s_at_root: F64) -> F64 {
    s * s + s_at_root * s
}

/// `sks_vks[k] = s_k(v_k)` for `k = 0..=log_n`, over K. Public for the recursion harness, which dumps
/// these vanishing-polynomial values as guest hints (base-field, embedded into
/// `E` with its `y` limb zero).
pub fn eval_sk_at_vks(log_n: usize) -> Vec<F64> {
    let mut sks_vks = vec![F64::ZERO; log_n + 1];
    sks_vks[0] = F64::ONE;
    if log_n == 0 {
        return sks_vks;
    }
    let mut layer: Vec<F64> = (1..=log_n).map(|i| F64(1u64 << i)).collect();
    let mut cur_len = log_n;
    for i in 0..log_n {
        for j in 0..cur_len {
            let sk_at_vk = next_s(layer[j], sks_vks[i]);
            if j == 0 {
                sks_vks[i + 1] = sk_at_vk;
            } else {
                layer[j - 1] = sk_at_vk;
            }
        }
        cur_len -= 1;
    }
    sks_vks
}

/// `out[i] = W-hat_i(x) = s_i(x) / s_i(v_i)`, the normalized LCH basis
/// exponents at the K point `x`. Stays entirely in K.
fn normalized_sks_at(x: F64, sks_vks: &[F64], out: &mut [F64]) {
    if out.is_empty() {
        return;
    }
    out[0] = x;
    for i in 1..out.len() {
        out[i] = next_s(out[i - 1], sks_vks[i - 1]);
    }
    for (v, &at_root) in out.iter_mut().zip(sks_vks) {
        *v *= if at_root.is_zero() { F64::ZERO } else { at_root.inv() };
    }
}

/// `basis_poly[j] = Σ_i w_i · X_j(q_i)` for `j < 2^log_msg_cols`, the queries' column weights batched by `weights`.
///
/// `X_j(q)` is the codeword's entry at `q` of the message with a one at `j`, so this is the transpose of the encode,
/// applied to the weights scattered over the codeword's positions. An encode copies the message into `2^log_inv_rate`
/// replicas and transforms each from layer `log_inv_rate` on. So its transpose runs each replica's layers backwards,
/// and sums the replicas.
pub(crate) fn induce_basis(log_msg_cols: usize, log_inv_rate: usize, queries: &[usize], weights: &[F192]) -> Vec<F192> {
    assert_eq!(queries.len(), weights.len());
    let ntt = AdditiveNttF64::standard(log_msg_cols + log_inv_rate);
    let mut nonzeros: Vec<(usize, F192)> = queries.iter().copied().zip(weights.iter().copied()).collect();
    nonzeros.sort_unstable_by_key(|&(q, _)| q);
    let len = 1usize << log_msg_cols;
    parallel::fold(
        0..1usize << log_inv_rate,
        || vec![F192::ZERO; len],
        |sum, block| {
            let (from, to) = (
                nonzeros.partition_point(|&(q, _)| q < block * len),
                nonzeros.partition_point(|&(q, _)| q < (block + 1) * len),
            );
            if from < to {
                let mut replica = vec![F192::ZERO; len];
                transpose_block(&ntt, &nonzeros[from..to], &mut replica, log_inv_rate, block);
                sum.iter_mut().zip(&replica).for_each(|(s, &v)| *s += v);
            }
        },
        |mut a, b| {
            a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
            a
        },
    )
}

/// The transposed layers from the last to `layer` of one block of `layer`, into `out`, which comes in as zeros. The
/// `nonzeros` are the block's, sorted by position. A block without any stays zero.
///
/// The forward butterfly is `M = [[1, t], [1, t+1]]`, so `M^T = [[1, 1], [t, t+1]]`
/// is `s = a + b; top = s; bot = t*s + b`.
fn transpose_block(ntt: &AdditiveNttF64, nonzeros: &[(usize, F192)], out: &mut [F192], layer: usize, block: usize) {
    if nonzeros.is_empty() {
        return;
    }
    if out.len() == 1 {
        out[0] = nonzeros.iter().map(|&(_, w)| w).sum();
        return;
    }
    let half = out.len() / 2;
    let middle = (2 * block + 1) * half;
    let (low, high) = nonzeros.split_at(nonzeros.partition_point(|&(q, _)| q < middle));
    let (top, bot) = out.split_at_mut(half);
    transpose_block(ntt, low, top, layer + 1, 2 * block);
    transpose_block(ntt, high, bot, layer + 1, 2 * block + 1);
    let twiddle = ntt.twiddle(layer, block);
    for (a, b) in top.iter_mut().zip(bot) {
        *a += *b;
        *b += a.mul_base(twiddle);
    }
}

/// `sum_j p[j] X_j(x)`: the polynomial of novel-basis coefficients `p`, a power of two of them, at `x`.
pub(crate) fn novel_eval(p: &[F192], x: F64) -> F192 {
    let mu = p.len().ilog2() as usize;
    // `W-hat_i(x)` for `i <= mu`, and `X_j(x)` the product of those at the bits `i` of `j`.
    let mut what = vec![F64::ZERO; mu + 1];
    normalized_sks_at(x, &eval_sk_at_vks(mu), &mut what);
    let x_j = |j: usize| (0..mu).filter(|&i| (j >> i) & 1 == 1).map(|i| what[i]).product::<F64>();
    p.iter().enumerate().map(|(j, &v)| v.mul_base(x_j(j))).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::field::powers;
    use primitives::rng::StdRng;

    /// The transposed encode against the definition, one novel-basis polynomial per output, with a repeated query.
    #[test]
    fn induced_basis_matches_its_definition() {
        let mut rng = StdRng::seed_from_u64(9);
        for (log_msg_cols, log_inv_rate, n_queries) in [(0usize, 2usize, 3usize), (3, 1, 5), (6, 2, 40), (7, 3, 40)] {
            let mut queries: Vec<usize> = (0..n_queries)
                .map(|_| rng.random_range(0..1 << (log_msg_cols + log_inv_rate)))
                .collect();
            queries.push(queries[0]);
            let weights = powers(rng.random(), queries.len());
            let want: Vec<F192> = (0..1 << log_msg_cols)
                .map(|j| {
                    let mut unit = vec![F192::ZERO; 1 << log_msg_cols];
                    unit[j] = F192::ONE;
                    let at = |&q: &usize| novel_eval(&unit, F64(q as u64));
                    queries.iter().zip(&weights).map(|(q, &w)| w * at(q)).sum()
                })
                .collect();
            assert_eq!(induce_basis(log_msg_cols, log_inv_rate, &queries, &weights), want);
        }
    }
}
