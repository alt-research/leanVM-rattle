// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
// Copyright (c) 2026 Bain Capital Crypto, LP and Ron Rothblum
// Modifications copyright 2026 Succinct Labs, Benedikt Bunz, William Wang
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WHIR with `K = GF(2)[x]/(x^64+x^4+x^3+x+1)` and
//! `E = K[y]/(y^3+y+1)`.
//!
//! The committed message is a
//! vector of [`F64`] values; every verifier challenge, fold-round message, weight,
//! and post-fold witness is [`F192`]-valued. A level's fold rounds are sumcheck rounds that fold its lanes
//! multilinearly.
//!
//! Representations:
//! - committed message / L0 codeword / L0 opened rows: `F64` (8 bytes)
//! - challenges, sumcheck messages, folded witnesses, deeper-level codewords
//!   and opened rows, `b_initial`, fold challenges: `F192` (24 bytes)
//! - the RS-encoding evaluation domain and all LCH twiddles stay in K, so the
//!   deeper-level (E-valued) encodes use K-twiddles via the mixed product
//!   [`F192::mul_base`] (3 carry-less products) instead of a full E multiplication.
//!
//! Soundness note: the parameter search (`crates/verifier/tests/whir_table`) analyzes the challenge field
//! `E`; the committed alphabet remains `K = GF(2^64)`.

use crate::merkle::MerkleTree;
pub use crate::merkle::{Keccak256, SHAKE_320_LEN, Shake256_320, TreeHash};
use crate::ntt::AdditiveNttF64;
use crate::stack_open::Terms;
use crate::whir_lanes::LaneRounds;
use fiat_shamir_prover::merkle::Hash;
use fiat_shamir_prover::{GrindFailed, ProverState};
use primitives::field::{F64, F192, F192Unreduced, Factor, powers};
use primitives::hash::OUT_LEN;
use primitives::multilinear::{eq_table, interp};
use std::marker::PhantomData;

use verifier::{INITIAL_FOLDING_FACTOR, QUERY_GRINDING_BITS, WhirConfig};

/// The elements that one task takes in this module's kernels, a multiplication or two each.
pub(crate) const GRAIN: usize = 1 << 11;

pub use crate::whir_induce::eval_sk_at_vks;
use crate::whir_induce::{induce_basis, novel_eval};

// ===================================================================
// Multilinear helpers over E
// ===================================================================

/// Mixed inner product `Σ_i b[i] · witness[i]` (E x K via `mul_base`). The
/// evaluation-claim `target` for a K-witness against an E-basis.
pub fn inner_product_base_ext(witness: &[F64], b: &[F192]) -> F192 {
    assert_eq!(witness.len(), b.len());
    witness.iter().zip(b.iter()).map(|(&w, &e)| e.mul_base(w)).sum()
}

/// `sum_i a[i] * b[i]`.
fn inner_product(a: &[F192], b: &[F192]) -> F192 {
    assert_eq!(a.len(), b.len());
    parallel::fold(
        a.chunks(GRAIN).zip(b.chunks(GRAIN)),
        || F192Unreduced::ZERO,
        |sum, (a, b)| a.iter().zip(b).for_each(|(a, &b)| *sum ^= a.mul_unreduced(b)),
        |a, b| a ^ b,
    )
    .reduce()
}

// ===================================================================
// Commit: F64 message -> interleaved RS codeword -> Merkle root
// ===================================================================

/// Public commitment for an `F64` message: the L0 Merkle root.
#[derive(Clone, Debug)]
pub struct Commitment {
    pub root: Hash,
}

/// Prover-side state retained after commit for the opening phase. The message
/// itself is not stored; the caller retains it for opening.
///
/// The tree has `N`-byte digests of the hash `H`, leanVM's being Keccak-256.
pub struct ProverData<const N: usize = OUT_LEN, H = Keccak256> {
    /// One row of `row_words` per codeword position.
    codeword: Vec<F64>,
    /// Words per codeword row: the committed lanes.
    row_words: usize,
    merkle_tree: MerkleTree<N>,
    hash: PhantomData<H>,
}

impl<const N: usize, H> ProverData<N, H> {
    /// The root of the committed oracle.
    pub fn root(&self) -> [u8; N] {
        self.merkle_tree.root()
    }
}

/// Commit to the `F64` message of a `2^log_n`-word witness: the message is its
/// leading `n_lanes` lane blocks of `2^(log_n - INITIAL_FOLDING_FACTOR)` words each, one
/// RS codeword per lane, Merkle-committed one leaf per codeword position, the
/// leaf being that position across all `2^INITIAL_FOLDING_FACTOR` lanes.
///
/// `n_lanes` is read off the message length, and `n_lanes < 2^INITIAL_FOLDING_FACTOR` is
/// the padding-free case: the stacked witness's zero tail is whole lanes, so those
/// lanes are never encoded. Their codeword is zero (the encoding is linear), so the
/// leaf image is the one a full-width commitment would have hashed, with those
/// zeros LEADING it: lane `t` of the codeword is message block `n_lanes-1-t`, which
/// puts them at the front of the image where their whole chunks are one sponge
/// state every leaf shares. Only the image's tail, the committed lanes, rides
/// the proof.
pub fn commit(message: &[F64], log_n: usize, log_inv_rate: usize) -> (Commitment, ProverData) {
    let oracle = commit_oracle(message, log_n, log_inv_rate);
    (Commitment { root: oracle.root() }, oracle)
}

/// [`commit`] in the trees of the hash `H`, of `N`-byte digests.
pub fn commit_oracle<const N: usize, H: TreeHash<N>>(
    message: &[F64],
    log_n: usize,
    log_inv_rate: usize,
) -> ProverData<N, H> {
    assert!(log_inv_rate >= 1, "log_inv_rate must be >= 1 for a non-trivial RS code");
    assert!(
        log_n > INITIAL_FOLDING_FACTOR,
        "witness must be wider than the interleaving"
    );
    let log_rows = log_n - INITIAL_FOLDING_FACTOR;
    let n_lanes = message.len() >> log_rows;
    assert_eq!(message.len(), n_lanes << log_rows, "message is whole lane blocks");
    assert!(
        (1..=1usize << INITIAL_FOLDING_FACTOR).contains(&n_lanes),
        "at most 2^INITIAL_FOLDING_FACTOR lanes carry data"
    );
    // The message row by row, the last lane block first.
    let mut rows = vec![F64::ZERO; message.len()];
    let tasks = rows.chunks_mut(GRAIN * n_lanes).enumerate();
    parallel::for_each(tasks, |(task, rows)| {
        for (row, out) in (task * GRAIN..).zip(rows.chunks_exact_mut(n_lanes)) {
            for (block, out) in out.iter_mut().rev().enumerate() {
                *out = message[(block << log_rows) + row];
            }
        }
    });
    let codeword = AdditiveNttF64::standard(log_rows + log_inv_rate).encode_interleaved(&rows, n_lanes, log_inv_rate);
    let merkle_tree = MerkleTree::new::<H>(&codeword, n_lanes, 1usize << INITIAL_FOLDING_FACTOR);
    ProverData {
        codeword,
        row_words: n_lanes,
        merkle_tree,
        hash: PhantomData,
    }
}

/// Codeword + Merkle tree for one deeper WHIR commitment level: a row is one position across the
/// `num_interleaved` lanes, one Merkle leaf of `num_interleaved * 24` bytes.
pub(crate) struct LigeroWitness<const N: usize> {
    /// An E element is its three K coefficients, one after the other, so a row is `3 * num_interleaved` words.
    codeword: Vec<F64>,
    pub tree: MerkleTree<N>,
    pub block_len: usize,
    pub num_interleaved: usize,
}

impl<const N: usize> LigeroWitness<N> {
    /// The K words of the row at `q`.
    fn row(&self, q: usize) -> &[F64] {
        &self.codeword[q * 3 * self.num_interleaved..][..3 * self.num_interleaved]
    }

    /// The rows at `queries`, in order and back to back, and their opening.
    fn open(&self, queries: &[usize]) -> (Vec<F192>, Vec<u8>) {
        let mut rows = Vec::with_capacity(queries.len() * self.num_interleaved);
        for &q in queries {
            rows.extend(self.row(q).chunks_exact(3).map(|w| F192::new(w[0].0, w[1].0, w[2].0)));
        }
        (rows, self.tree.open(queries, |q| self.row(q)))
    }

    #[inline]
    pub fn root(&self) -> [u8; N] {
        self.tree.root()
    }
}

/// Commit an extension-field polynomial at one recursive WHIR level.
///
/// - Each lane of the row-major message is RS-encoded with base-field twiddles. A twiddle multiplies each of the three
///   K coefficients of an E element alone, so one E lane is three K lanes.
/// - The codeword is then Merkle-committed, one leaf per row.
pub(crate) fn ligero_commit_ext<const N: usize, H: TreeHash<N>>(
    poly: &[F192],
    log_msg_cols: usize,
    log_num_interleaved: usize,
    log_inv_rate: usize,
) -> LigeroWitness<N> {
    let num_interleaved = 1usize << log_num_interleaved;
    assert_eq!(poly.len(), num_interleaved << log_msg_cols);
    let row_words = 3 * num_interleaved;
    let words: Vec<F64> = poly.iter().flat_map(|e| e.to_limbs().map(F64)).collect();
    let ntt = AdditiveNttF64::standard(log_msg_cols + log_inv_rate);
    let codeword = ntt.encode_interleaved(&words, row_words, log_inv_rate);
    LigeroWitness {
        tree: MerkleTree::new::<H>(&codeword, row_words, row_words),
        codeword,
        block_len: 1 << (log_msg_cols + log_inv_rate),
        num_interleaved,
    }
}

// ===================================================================
// The final level's sumcheck over E
// ===================================================================
//
// Each round sends (u_0, u_2) of the quadratic
// q(X) = u_0 + u_1 X + u_2 X^2 with q(0) + q(1) = T_r, verifier derives
// u_1 = T_r + u_2 (char 2), round eval q(r) = u_0 + r T_r + (r + r^2) u_2.

/// (u_0, u_2) per round in E.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SumcheckMessage {
    pub(crate) u_0: F192,
    pub(crate) u_2: F192,
}

/// Transmit the constant and quadratic coefficients (the claim fixes the linear one).
fn send_msg(ps: &mut ProverState, m: SumcheckMessage) {
    ps.add_round_poly(&[m.u_0, F192::ZERO, m.u_2], false);
}

/// Round-quadratic in coefficient form `c + b X + a X^2`.
#[derive(Clone, Copy, Debug)]
struct RoundQuad {
    c: F192, // u_0
    b: F192, // u_1 (X coeff), derived from T_r and u_2
    a: F192, // u_2 (X^2 coeff)
}

impl RoundQuad {
    /// The quadratic a round message stands for, given the claim it answers:
    /// `h(0) + h(1) = claim` fixes the linear coefficient.
    #[inline]
    fn from_msg(msg: SumcheckMessage, t_r: F192) -> Self {
        Self {
            c: msg.u_0,
            b: t_r + msg.u_2,
            a: msg.u_2,
        }
    }
    #[inline]
    fn eval(&self, r: F192) -> F192 {
        (self.a * r + self.b) * r + self.c
    }
}

/// The round message of `f` against `b`, over the adjacent pairs of each: `u_0 = sum f0 * b0` and
/// `u_2 = sum (f0 + f1) * (b0 + b1)`.
fn round_msg_lsb(f: &[F192], b: &[F192]) -> SumcheckMessage {
    assert_eq!(f.len(), b.len());
    let (u_0, u_2) = parallel::fold(
        f.chunks(GRAIN).zip(b.chunks(GRAIN)),
        || (F192Unreduced::ZERO, F192Unreduced::ZERO),
        |(u_0, u_2), (f, b)| {
            for (p, q) in f.chunks_exact(2).zip(b.chunks_exact(2)) {
                *u_0 ^= p[0].mul_unreduced(q[0]);
                *u_2 ^= (p[0] + p[1]).mul_unreduced(q[0] + q[1]);
            }
        },
        |a, b| (a.0 ^ b.0, a.1 ^ b.1),
    );
    SumcheckMessage {
        u_0: u_0.reduce(),
        u_2: u_2.reduce(),
    }
}

/// `x`'s adjacent pairs folded at `r`.
fn fold_lsb(x: &[F192], r: F192) -> Vec<F192> {
    let r = Factor::new(r, x.len() / 2);
    parallel::map_collect(x.len() / 2, GRAIN, |i| r.interp(x[2 * i], x[2 * i + 1]))
}

/// An opened row's lanes, in fold order, folded by the level's challenges: round `j` takes lanes `2m` and `2m + 1`
/// to `interp(v_2m, v_2m+1, r_j)`.
pub(crate) fn fold_row(row: impl IntoIterator<Item = F192>, rs: &[F192]) -> F192 {
    let mut vals: Vec<F192> = row.into_iter().collect();
    assert_eq!(vals.len(), 1 << rs.len(), "a row holds one value per lane");
    for &r in rs {
        let half = vals.len() / 2;
        for i in 0..half {
            vals[i] = interp(vals[2 * i], vals[2 * i + 1], r);
        }
        vals.truncate(half);
    }
    vals[0]
}

/// The weight the opening starts from, as terms: the table `A`, one row of [`Terms::n_terms`] per lane, and the
/// terms themselves, which project lanes onto them and lift a row of `A` over a lane.
pub(crate) struct InitialBasis {
    pub(crate) a: Vec<F192>,
    pub(crate) terms: Terms,
}

/// `count` query positions in transcript order, duplicates kept, for `count >= 1`. `block_len = 2^d`; each squeezed
/// element yields `⌊192/d⌋` positions as its disjoint d-bit chunks, low bits first and possibly straddling two limbs,
/// as `verifier`'s `whir.rs` reads them. The opening carries a repeated position once.
fn sample_queries_ordered(ch: &mut ProverState, block_len: usize, count: usize) -> Vec<usize> {
    let d = block_len.trailing_zeros() as usize;
    let per = 192 / d;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let [c0, c1, c2] = ch.sample().to_limbs();
        let limbs = [c0, c1, c2, 0];
        for j in 0..per.min(count - out.len()) {
            let (limb, shift) = (j * d / 64, j * d % 64);
            let window = (limbs[limb] as u128 | (limbs[limb + 1] as u128) << 64) >> shift;
            out.push(window as usize & (block_len - 1));
        }
    }
    out
}

/// One level's claims batched into the running one with powers of the level's challenge `lambda`, the running claim
/// keeping `lambda^0 = 1`: claim `tau` (counting from 1) adds `lambda^tau` times its weight and its value.
fn glue<const N: usize>(w: &mut [F192], claim: &mut F192, pending: [(Vec<F192>, F192); N], lambda: F192) {
    let scalars = &powers(lambda, N + 1)[1..];
    for ((b_new, value), &scalar) in pending.iter().zip(scalars) {
        assert_eq!(b_new.len(), w.len());
        *claim += scalar * *value;
    }
    parallel::for_each(w.chunks_mut(GRAIN).enumerate(), |(task, w)| {
        for (j, w) in (task * GRAIN..).zip(w) {
            *w += pending
                .iter()
                .zip(scalars)
                .fold(F192Unreduced::ZERO, |acc, ((b_new, _), &s)| {
                    acc ^ s.mul_unreduced(b_new[j])
                })
                .reduce();
        }
    });
}

/// The tail sumcheck on `<w, f> = claim` over the low variables first, each round's message sent before its
/// challenge. Returns the claim it ends on, with `f` and `w` folded to one value each.
fn tail_sumcheck(ps: &mut ProverState, mut f: Vec<F192>, mut w: Vec<F192>, mut claim: F192) -> (F192, F192, F192) {
    while f.len() > 1 {
        let msg = round_msg_lsb(&f, &w);
        send_msg(ps, msg);
        let r = ps.sample();
        claim = RoundQuad::from_msg(msg, claim).eval(r);
        (f, w) = (fold_lsb(&f, r), fold_lsb(&w, r));
    }
    (claim, f[0], w[0])
}

/// Run one level's `k` fold rounds on `p` and `w` from `claim`: each sends its message, grinds `grinding_bits` bits,
/// draws its challenge and folds the low variable. Returns the challenges and the claim they end on.
fn fold_rounds(
    ps: &mut ProverState,
    p: &mut Vec<F192>,
    w: &mut Vec<F192>,
    mut claim: F192,
    k: usize,
    grinding_bits: u32,
) -> Result<(Vec<F192>, F192), GrindFailed> {
    let mut rs = Vec::with_capacity(k);
    for _ in 0..k {
        let msg = round_msg_lsb(p, w);
        send_msg(ps, msg);
        ps.grind(grinding_bits)?;
        let r = ps.sample();
        claim = RoundQuad::from_msg(msg, claim).eval(r);
        (*p, *w) = (fold_lsb(p, r), fold_lsb(w, r));
        rs.push(r);
    }
    Ok((rs, claim))
}

/// Prove `Σ_x witness(x) · b_initial(x) = target` against the L0 commitment
/// produced by [`commit`] at `log_inv_rate = config.log_inv_rates[0]`.
///
/// `witness` is owned: the last level-0 round reads it last, and the large committed stack is gone before the level-1
/// commit allocates.
///
/// `witness` may be shorter than `2^log_n`: it is a whole number of lane blocks, zero past them. The level-0 rounds
/// project only those, while `b_initial` keeps the weight over every lane.
///
/// Every level's fold rounds are degree-2 sumcheck rounds on the folded polynomial against the running weight, each
/// folding one lane variable. A non-final level then commits the whole folded polynomial as the next level's message,
/// binds it with one OOD point, then opens its own oracle at its queries, whose folded rows and column weights are
/// glued into the running claim. The final level sends its folded polynomial and closes with a sumcheck over it.
///
/// Scalars enter the shared transcript as they are transmitted. The caller has already bound the initial commitment
/// and target.
pub(crate) fn recursive_prover_with_prepared_basis<const N: usize, H: TreeHash<N>>(
    config: &WhirConfig,
    witness: Vec<F64>,
    b_initial: InitialBasis,
    target: F192,
    prover_data: ProverData<N, H>,
    ps: &mut ProverState,
) -> Result<(), GrindFailed> {
    let r = config.folds.len() - 1;
    let initial_k = config.folds[0];

    let log_msg_cols_0 = config.log_n - initial_k;
    let block_len_0 = 1usize << (log_msg_cols_0 + config.log_inv_rates[0]);
    let num_interleaved_0 = 1usize << initial_k;
    // The committed lanes: only the ones that carry data, so the witness is a
    // whole number of lane blocks but generally NOT `2^log_n` words.
    let lane_block = 1usize << log_msg_cols_0;
    let n_lanes = witness.len() / lane_block;
    assert_eq!(witness.len(), n_lanes * lane_block, "witness is whole lane blocks");
    assert!(
        n_lanes >= 1 && n_lanes <= num_interleaved_0,
        "at most 2^initial_k lanes"
    );
    assert_eq!(prover_data.row_words, n_lanes);
    assert_eq!(prover_data.codeword.len(), block_len_0 * n_lanes);

    // Nothing is absorbed on entry. The commitment was bound by the `add_root` that
    // transmitted it, and the target is `sum_i lambda^i * claim_i` over claim values bound by their
    // own reads, with lambda drawn from the state: the state already determines both. Every caller
    // must therefore have transmitted its root before opening against it, which is what makes the
    // fold challenges depend on the commitment.
    //
    // The prover's messages never depend on the running claim; it is tracked only to check, in tests, that the
    // rounds keep it.
    let mut claim = target;

    // Level 0: its rounds run on the weight's terms.
    let mut lanes = LaneRounds::new(witness, b_initial, lane_block);
    let mut rs = Vec::with_capacity(initial_k);
    for _ in 0..initial_k {
        let msg = lanes.message();
        send_msg(ps, msg);
        ps.grind(config.fold_grinding_bits[0])?;
        let r = ps.sample();
        claim = RoundQuad::from_msg(msg, claim).eval(r);
        lanes.fold(r);
        rs.push(r);
    }
    let (mut p, mut w) = lanes.finish();
    let mut prover_data = Some(prover_data);
    let mut wtns_prev: Option<LigeroWitness<N>> = None;

    for level in 0..=r {
        if level > 0 {
            let bits = config.fold_grinding_bits[level];
            (rs, claim) = fold_rounds(ps, &mut p, &mut w, claim, config.folds[level], bits)?;
        }
        let mu = p.len().ilog2() as usize;
        assert_eq!(w.len(), p.len());
        let block_len = wtns_prev.as_ref().map_or(block_len_0, |wt| wt.block_len);

        if level == r {
            ps.add_scalars(&p);
            ps.grind(QUERY_GRINDING_BITS)?;
            let queries = sample_queries_ordered(ps, block_len, config.queries[level]);
            let wtns = wtns_prev.as_ref().expect("the final level is not level 0");
            let (rows, opening) = wtns.open(&queries);
            ps.add_merkle_opening(opening);
            if cfg!(test) {
                for (row, &q) in rows.chunks_exact(wtns.num_interleaved).zip(&queries) {
                    let at = novel_eval(&p, F64(q as u64));
                    assert_eq!(fold_row(row.iter().copied(), &rs), at, "final row {q}");
                }
            }
            let (end, f, b) = tail_sumcheck(ps, p, w, claim);
            if cfg!(test) {
                assert_eq!(end, f * b, "the rounds keep the running claim");
            }
            return Ok(());
        }

        // Commit the folded polynomial as the next level's message.
        let k_next = config.folds[level + 1];
        assert!(mu >= k_next);
        let wtns_next = ligero_commit_ext::<N, H>(&p, mu - k_next, k_next, config.log_inv_rates[level + 1]);
        H::add_root(ps, &wtns_next.root());

        // Bind the next level's list before drawing this level's queries: one OOD point, then its value. The claim
        // stays pending until the level's batching challenge, which the query message draws last.
        let eq = eq_table(&ps.sample_vec(mu));
        let y = inner_product(&p, &eq);
        ps.add_scalar(y);

        ps.grind(QUERY_GRINDING_BITS)?;
        let queries = sample_queries_ordered(ps, block_len, config.queries[level]);
        let lambda = ps.sample();
        let weights = powers(lambda, queries.len());

        // The rows at the queries, lanes in fold order.
        let rows: Vec<F192> = match prover_data.take() {
            Some(data) => {
                let row = |q: usize| &data.codeword[q * n_lanes..][..n_lanes];
                // Lane `t` of the codeword is stack block `n_lanes-1-t`: reversing the row puts block `b` at index
                // `b`, and the absent lanes' zeros at the end.
                let mut rows = Vec::with_capacity(queries.len() * num_interleaved_0);
                for (i, &q) in queries.iter().enumerate() {
                    rows.extend(row(q).iter().rev().map(|&k| F192::from(k)));
                    rows.resize((i + 1) * num_interleaved_0, F192::ZERO);
                }
                ps.add_merkle_opening(data.merkle_tree.open(&queries, row));
                rows
            }
            None => {
                let (rows, opening) = wtns_prev.as_ref().expect("a committed level").open(&queries);
                ps.add_merkle_opening(opening);
                rows
            }
        };

        // Each query claims the folded polynomial at its point, its row folded by the level's challenges.
        let values: Vec<F192> = rows
            .chunks_exact(1 << rs.len())
            .zip(&queries)
            .map(|(row, &q)| {
                let value = fold_row(row.iter().copied(), &rs);
                if cfg!(test) {
                    let at = novel_eval(&p, F64(q as u64));
                    assert_eq!(value, at, "level {level}, row {q}");
                }
                value
            })
            .collect();
        let enforced = values.iter().zip(&weights).map(|(&v, &wt)| v * wt).sum();
        let basis = induce_basis(mu, block_len.ilog2() as usize - mu, &queries, &weights);
        let pending = [(eq, y), (basis, enforced)];
        glue(&mut w, &mut claim, pending, lambda);
        if cfg!(test) {
            assert_eq!(
                claim,
                p.iter().zip(&w).map(|(&a, &b)| a * b).sum(),
                "level {level} keeps the claim"
            );
        }

        wtns_prev = Some(wtns_next);
    }
    unreachable!("the final level returns")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::stack_open::{RingSwitchOpen, StackClaim, open_batch_mixed_whir_stacked};
    use primitives::rng::StdRng;
    use verifier::MIN_LOG_INV_RATE;

    /// Committing only the lanes that carry data must be indistinguishable from
    /// committing the whole `2^log_n` witness with an explicit zero tail: same
    /// root and the same transcript. Only the level-0 rows differ, by those
    /// lanes. The prover's own checks run on the way: every
    /// query value is the folded lane's, and every level keeps the running claim.
    #[test]
    fn truncated_lanes_match_an_explicit_zero_tail() {
        for (log_n, lanes) in [(16usize, &[1usize, 5, 64][..]), (18, &[5, 64][..])] {
            let pc = verifier::derive_config(log_n, MIN_LOG_INV_RATE).unwrap();
            let lane_block = 1usize << (log_n - pc.folds[0]);
            for &n_lanes in lanes {
                let mut rng = StdRng::seed_from_u64(0x5AFE + n_lanes as u64);
                let used = n_lanes * lane_block;
                let mut witness: Vec<F64> = (0..1usize << log_n).map(|_| rng.random()).collect();
                witness[used..].fill(F64::ZERO);
                // The first and the last committed lane, and the whole stack, whose weight reaches past them.
                let lane_vars = log_n - pc.folds[0];
                let claims: Vec<_> = [(0, lane_vars), (used - lane_block, lane_vars), (0, log_n)]
                    .into_iter()
                    .map(|(offset, vars)| {
                        let low_point: Vec<F192> = (0..vars).map(|_| rng.random()).collect();
                        let value = inner_product_base_ext(
                            &witness[offset..offset + (1 << vars)],
                            &primitives::multilinear::eq_table(&low_point),
                        );
                        StackClaim::Point {
                            offset,
                            low_point,
                            value,
                        }
                    })
                    .collect();
                let ring = RingSwitchOpen {
                    offset: 0,
                    claims: Vec::new(),
                };

                let prove = |msg: &[F64]| {
                    let (cm, pd) = commit(msg, log_n, pc.log_inv_rates[0]);
                    let mut ps = fiat_shamir_prover::ProverState::from_label(b"whir-test");
                    open_batch_mixed_whir_stacked(&mut ps, msg.to_vec(), pd, &pc, &claims, &ring).unwrap();
                    (cm.root, ps.sample())
                };
                assert_eq!(prove(&witness[..used]), prove(&witness), "n_lanes = {n_lanes}");
            }
        }
    }

    /// After a level's folds, the folded polynomial at a domain point is the opened codeword row there folded by the
    /// level's challenges.
    #[test]
    fn folded_polynomial_matches_the_folded_codeword_rows() {
        let mut rng = StdRng::seed_from_u64(0xC0DE);
        for (k, mu, log_inv_rate) in [(1usize, 4usize, 1usize), (2, 6, 2), (4, 8, 1), (4, 10, 3)] {
            let f: Vec<F192> = (0..1 << (mu + k)).map(|_| rng.random()).collect();
            let wtns = ligero_commit_ext::<OUT_LEN, Keccak256>(&f, mu, k, log_inv_rate);
            let rs: Vec<F192> = (0..k).map(|_| rng.random()).collect();
            let p = rs.iter().fold(f, |p, &r| fold_ref(&p, r));
            let queries: Vec<usize> = (0..20).map(|_| rng.random_range(0..wtns.block_len)).collect();
            let (rows, _) = wtns.open(&queries);
            for (row, &q) in rows.chunks_exact(1 << k).zip(&queries) {
                let at = novel_eval(&p, F64(q as u64));
                assert_eq!(fold_row(row.iter().copied(), &rs), at, "k {k}, mu {mu}, position {q}");
            }
        }
    }

    /// Scalar `(u_0, u_2)` over adjacent pairs; a trailing odd element is ignored.
    pub(crate) fn msg_ref(f: &[F192], b: &[F192]) -> SumcheckMessage {
        let (mut u_0, mut u_2) = (F192::ZERO, F192::ZERO);
        for (p, q) in f.as_chunks::<2>().0.iter().zip(b.as_chunks::<2>().0.iter()) {
            u_0 += p[0] * q[0];
            u_2 += (p[0] + p[1]) * (q[0] + q[1]);
        }
        SumcheckMessage { u_0, u_2 }
    }

    /// Scalar fold of the adjacent pairs at `r`.
    pub(crate) fn fold_ref(x: &[F192], r: F192) -> Vec<F192> {
        x.as_chunks::<2>().0.iter().map(|&[a, b]| interp(a, b, r)).collect()
    }

    /// The round message and the fold agree with the references.
    #[test]
    fn round_kernels_match_the_references() {
        let mut rng = StdRng::seed_from_u64(0xADD);
        for log in [1usize, 2, 5, 8] {
            let f: Vec<F192> = (0..1 << log).map(|_| rng.random()).collect();
            let b: Vec<F192> = (0..1 << log).map(|_| rng.random()).collect();
            let r = rng.random();
            assert_eq!(round_msg_lsb(&f, &b), msg_ref(&f, &b));
            assert_eq!(fold_lsb(&f, r), fold_ref(&f, r));
        }
    }
}
