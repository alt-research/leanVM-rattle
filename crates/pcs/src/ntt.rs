// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
// Copyright (c) 2026 Bain Capital Crypto, LP and Ron Rothblum
// Modifications copyright 2026 Succinct Labs, Benedikt Bunz, William Wang
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Additive NTT over `K = GF(2^64)`, and the Reed-Solomon encode that it gives.
//!
//! The evaluation domain is the integers `0..2^l` under their natural encoding: the span of `{1, x, x^2, ...}`.
//! Coefficients are in the novel polynomial basis of Lin, Chung and Han. A buffer is row-major, with any number of
//! interleaved lanes that transform alike.
//!
//! ```text
//!     layer 0          one block of 2^l rows
//!     layer i          2^i blocks of 2^(l - i) rows, one twiddle t each
//!     butterfly        u' = u + t v,   v' = v + u'     u in a block's top half, v in its bottom half
//! ```
//!
//! A message shorter than the domain by `2^r` has zeros for its upper coefficients, so the first `r` layers only copy
//! it: the encode starts from `2^r` copies at layer `r`.
//!
//! The original runs the layers in passes sized to the caches, on many threads and in vector registers. This is the
//! plain transform: on many threads a layer at a time until the blocks are many, then each block alone, its two halves
//! one after the other, so a small block's layers run while it is in cache.

use primitives::field::F64;
use primitives::field::gf2_64::{ByteProducts, NibbleProducts};
use primitives::log2_strict_usize;

/// Blocks enough for the threads, so that a task is whole blocks from the layer that has so many on.
const BLOCKS: usize = 64;
/// The words that one task has at least, if there are so many.
const GRAIN: usize = 1 << 12;

/// Table of the normalized subspace polynomials at the basis, rows end to end.
///
/// - Row `i` holds `s_i(b_j)` for every basis element `b_j` with `j >= i`, so `l - i` values.
/// - Each row is scaled so that its first entry is one.
fn generate_evals_from_subspace(basis: &[F64]) -> Vec<F64> {
    let l = basis.len();
    let mut evals = Vec::with_capacity(l * (l + 1) / 2);
    evals.extend_from_slice(basis);
    let mut prev = 0;
    for i in 1..l {
        for k in 1..=l - i {
            let (v, first) = (evals[prev + k], evals[prev]);
            evals.push(v * (v + first));
        }
        prev += l - i + 1;
    }
    let mut start = 0;
    for i in 0..l {
        let row = &mut evals[start..start + l - i];
        let inv = row[0].inv();
        row.iter_mut().for_each(|v| *v *= inv);
        start += l - i;
    }
    evals
}

/// `Σ_j bit_j(idx) · basis[j]`.
#[inline]
fn span_get(basis: &[F64], idx: usize) -> F64 {
    let mut acc = F64::ZERO;
    for (j, &b) in basis.iter().enumerate() {
        if (idx >> j) & 1 == 1 {
            acc += b;
        }
    }
    acc
}

/// The butterflies from which a table of the twiddle's products by nibble pays, and by byte.
const NIBBLES_FROM: usize = 16;
const BYTES_FROM: usize = 512;

/// A layer's butterflies on part of a block's top half and the same part of its bottom half.
///
/// They all multiply by the one twiddle, so many of them look its products up.
fn forward_butterflies(top: &mut [F64], bot: &mut [F64], twiddle: F64) {
    if top.len() >= BYTES_FROM {
        let products = ByteProducts::new(twiddle);
        for (u, v) in top.iter_mut().zip(bot) {
            *u += products.mul(*v);
            *v += *u;
        }
    } else if top.len() >= NIBBLES_FROM {
        let products = NibbleProducts::new(twiddle);
        for (u, v) in top.iter_mut().zip(bot) {
            *u += products.mul(*v);
            *v += *u;
        }
    } else {
        for (u, v) in top.iter_mut().zip(bot) {
            *u += *v * twiddle;
            *v += *u;
        }
    }
}

/// Additive NTT over F_{2^64} on the standard polynomial-basis subspace `{1, x, x^2, ...}`: the integers under
/// their natural encoding.
#[derive(Clone, Debug)]
pub struct AdditiveNttF64 {
    /// The rows of [`generate_evals_from_subspace`], end to end.
    evals: Vec<F64>,
    log_d: usize,
}

impl AdditiveNttF64 {
    /// Standard NTT with basis `{1, x, …, x^(dim-1)}`. Requires `dim ≤ 63` so
    /// the evaluation domain (and the twiddles) stay inside F_{2^64} without
    /// wrap; far beyond any codeword size in use.
    pub fn standard(dim: usize) -> Self {
        assert!(dim <= 63, "standard NTT requires dim ≤ 63");
        let basis: Vec<F64> = (0..dim).map(|i| F64(1u64 << i)).collect();
        Self {
            evals: generate_evals_from_subspace(&basis),
            log_d: dim,
        }
    }

    /// Row `i`, which starts after `l + (l - 1) + ... + (l - i + 1)` values.
    fn row(&self, i: usize) -> &[F64] {
        let l = self.log_d;
        let start = i * l - i * i.saturating_sub(1) / 2;
        &self.evals[start..start + l - i]
    }

    /// Twiddle of one block at one layer.
    ///
    /// - It is `s_i(sum_j bit_j(block) * b_(i+1+j))`, with `i = log_domain_size - layer - 1`.
    /// - The normalized `s_i` is F_2-linear, so this is a subset sum of row `i` of the table.
    #[inline]
    pub fn twiddle(&self, layer: usize, block: usize) -> F64 {
        span_get(&self.row(self.log_d - layer - 1)[1..], block)
    }

    /// The log of the rows of `data`. A table transforms exactly its own domain: a smaller one has other twiddles.
    fn check_domain(&self, data: &[F64], num_ntts: usize) {
        assert_eq!(data.len() % num_ntts, 0, "whole rows");
        assert_eq!(log2_strict_usize(data.len() / num_ntts), self.log_d);
    }

    /// The layers from `layer` on of all of `data`.
    fn forward_layers(&self, data: &mut [F64], mut layer: usize) {
        while layer < self.log_d && 1 << layer < BLOCKS && data.len() >> layer > GRAIN {
            let blocks = data.chunks_exact_mut(data.len() >> layer).enumerate();
            let tasks = blocks.flat_map(|(block, data)| {
                let twiddle = self.twiddle(layer, block);
                let (top, bot) = data.split_at_mut(data.len() / 2);
                let halves = top.chunks_mut(GRAIN).zip(bot.chunks_mut(GRAIN));
                halves.map(move |(top, bot)| (top, bot, twiddle))
            });
            let tasks: Vec<_> = tasks.collect();
            parallel::for_each(tasks.into_iter(), |(top, bot, twiddle)| {
                forward_butterflies(top, bot, twiddle);
            });
            layer += 1;
        }
        let len = data.len() >> layer;
        let blocks = GRAIN.div_ceil(len);
        parallel::for_each(data.chunks_mut(blocks * len).enumerate(), |(task, data)| {
            for (block, data) in (task * blocks..).zip(data.chunks_exact_mut(len)) {
                self.forward_block(data, layer, block);
            }
        });
    }

    /// The layers from `layer` on of one block of it.
    fn forward_block(&self, data: &mut [F64], layer: usize, block: usize) {
        if layer == self.log_d {
            return;
        }
        let (top, bot) = data.split_at_mut(data.len() / 2);
        forward_butterflies(top, bot, self.twiddle(layer, block));
        self.forward_block(top, layer + 1, 2 * block);
        self.forward_block(bot, layer + 1, 2 * block + 1);
    }

    /// Evaluate novel-basis coefficients on the whole domain, `num_ntts` lanes a row: the inverse of
    /// [`Self::inverse_transform`].
    pub fn forward_transform(&self, data: &mut [F64], num_ntts: usize) {
        self.check_domain(data, num_ntts);
        self.forward_layers(data, 0);
    }

    /// Recover novel-basis coefficients from evaluations, `num_ntts` lanes a row.
    pub fn inverse_transform(&self, data: &mut [F64], num_ntts: usize) {
        self.check_domain(data, num_ntts);
        for layer in (0..self.log_d).rev() {
            let half = num_ntts << (self.log_d - layer - 1);
            for (block, chunk) in data.chunks_exact_mut(2 * half).enumerate() {
                let twiddle = self.twiddle(layer, block);
                let (top, bot) = chunk.split_at_mut(half);
                for (u, v) in top.iter_mut().zip(bot) {
                    *v += *u;
                    *u += *v * twiddle;
                }
            }
        }
    }

    /// RS-encode a row-major message of `num_ntts` interleaved lanes: `2^log_inv_rate` copies of it, each transformed
    /// from layer `log_inv_rate` on.
    pub(crate) fn encode_interleaved(&self, msg: &[F64], num_ntts: usize, log_inv_rate: usize) -> Vec<F64> {
        let mut data = Vec::with_capacity(msg.len() << log_inv_rate);
        for _ in 0..1usize << log_inv_rate {
            data.extend_from_slice(msg);
        }
        self.check_domain(&data, num_ntts);
        self.forward_layers(&mut data, log_inv_rate);
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::rng::StdRng;

    /// Reference: one layer at a time over the whole buffer, one butterfly at a time.
    fn forward_by_layers(ntt: &AdditiveNttF64, data: &mut [F64], num_ntts: usize) {
        let log_d = ntt.log_d;
        for layer in 0..log_d {
            let half = 1usize << (log_d - layer - 1);
            for block in 0..1usize << layer {
                let twiddle = ntt.twiddle(layer, block);
                for row in block * 2 * half..block * 2 * half + half {
                    for lane in 0..num_ntts {
                        let (top, bot) = (row * num_ntts + lane, (row + half) * num_ntts + lane);
                        let u = data[top] + data[bot] * twiddle;
                        data[top] = u;
                        data[bot] += u;
                    }
                }
            }
        }
    }

    #[test]
    fn transforms_match_the_reference_and_invert() {
        let mut rng = StdRng::seed_from_u64(1);
        for (log_d, lanes) in [
            (0usize, 3usize),
            (1, 1),
            (3, 2),
            (6, 1),
            (7, 3),
            (10, 5),
            (13, 1),
            (13, 7),
            (14, 37),
        ] {
            let ntt = AdditiveNttF64::standard(log_d);
            let orig: Vec<F64> = (0..lanes << log_d).map(|_| rng.random()).collect();
            let (mut got, mut want) = (orig.clone(), orig.clone());
            ntt.forward_transform(&mut got, lanes);
            forward_by_layers(&ntt, &mut want, lanes);
            assert_eq!(got, want, "forward at log_d={log_d}, lanes={lanes}");
            ntt.inverse_transform(&mut got, lanes);
            assert_eq!(got, orig, "inverse at log_d={log_d}, lanes={lanes}");
        }
    }

    /// The encode is the transform of the message's coefficients extended by zeros.
    #[test]
    fn encode_matches_the_zero_extended_transform() {
        let mut rng = StdRng::seed_from_u64(2);
        for (log_d, lanes, log_inv_rate) in [(4usize, 2usize, 4usize), (5, 1, 1), (8, 3, 2), (10, 7, 3), (14, 37, 2)] {
            let ntt = AdditiveNttF64::standard(log_d);
            let msg: Vec<F64> = (0..(lanes << log_d) >> log_inv_rate).map(|_| rng.random()).collect();
            let mut want = msg.clone();
            want.resize(lanes << log_d, F64::ZERO);
            forward_by_layers(&ntt, &mut want, lanes);
            assert_eq!(ntt.encode_interleaved(&msg, lanes, log_inv_rate), want);
        }
    }
}
