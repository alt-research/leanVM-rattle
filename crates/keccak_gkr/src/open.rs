//! From the claims the layers leave to one opening of the commitment.
//!
//! A claim weighs every bit of the committed states it speaks of. The commitment holds those
//! bits as lanes, 64 positions to a word, so an opening is the 64 partial evaluations along `z`
//! at one point of the word index, a step then a slot. Three claims meet there: the inputs' the
//! layers leave, and at the caller's instance point the committed outputs' part of the first
//! claim and the caller's own claim on the block. Batched, one sumcheck over the step and then
//! the slot takes them to one point.
//!
//! The step sumcheck runs on each step's weighted sum of the block's bits ([`step_sums`]), the
//! slot sumcheck on the slices at the step point ([`slot_slices`]).

use fiat_shamir_prover::ProverState;
use pcs::stack_open::{RingSwitchClaim, RingSwitchOpen};
use primitives::bit_fold::{BLOCK as ROWS, BitFold};
use primitives::bits::bit_transpose_64bytes;
use primitives::field::{F64, F192, F192Unreduced};
use primitives::hash::STATE_LANES;
use primitives::multilinear::{eq_table, interp};
use verifier::keccak::BITS;

use crate::protocol::Claim;
use crate::witness::Shape;

/// The 64 slices of the committed block at `point`, sent: bit `z` of every word, as a multilinear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub point: Vec<F192>,
    pub slices: Vec<F192>,
}

impl Opening {
    /// The opening as a ring-switched claim on the committed block, placed at `offset` of the stack.
    pub fn into_pcs_claims(self, offset: usize) -> RingSwitchOpen {
        RingSwitchOpen {
            offset,
            claims: vec![RingSwitchClaim {
                suffix_point: self.point,
                s_hat_v: Some(self.slices),
            }],
        }
    }
}

/// The weight a claim puts on each `(slot, z)`: its position weights, on the slots of the states
/// it speaks of, scaled by the segment. `first` is the state segment 0 claims, and only the first
/// `count` segments' states are committed.
pub fn slot_weights(shape: Shape, claim: &Claim, first: usize, count: usize) -> Vec<F192> {
    let segments = eq_table(&claim.point[shape.pack_vars()..]);
    let mut out = vec![F192::ZERO; 64 << shape.slot_log()];
    for segment in 0..count {
        let base = 64 * STATE_LANES * (first + segment);
        for j in 0..BITS {
            out[base + j] = segments[segment] * claim.weights[j];
        }
    }
    out
}

/// The sums of 64 words' bits under the weights of `fold`, one sum per bit index of a word: entry `z` is
/// `sum_x weights[x] * bit z of words[x]` for the `8 * CHUNKS` words of `words`.
fn fold_bits<const CHUNKS: usize>(fold: &BitFold, words: &[F64], out: &mut [F192; ROWS]) {
    let mut cols = [[0u8; ROWS]; CHUNKS];
    for (col, words) in cols.iter_mut().zip(words.chunks_exact(8)) {
        // Column `g` gathers bit `z` of the eight words `8 * g ..` at byte `z`.
        let bytes = std::array::from_fn(|i| words[i / 8].0.to_le_bytes()[i % 8]);
        bit_transpose_64bytes(&bytes, col);
    }
    fold.fold_columns(&cols, out);
}

/// Each step's sum of the committed block's bits under `weights`, which weighs bit `z` of slot `s` at `64 s + z`.
fn step_sums(shape: Shape, committed: &[F64], weights: &[F192]) -> Vec<F192> {
    let n = shape.n();
    let add_slot = |out: &mut Vec<F192>, (slot, weights): (usize, &[F192])| {
        if weights.iter().all(|&w| w == F192::ZERO) {
            return;
        }
        let (mut cols, mut folded) = ([[0u8; ROWS]; 8], [F192::ZERO; ROWS]);
        let fold = BitFold::new(weights);
        for (words, sums) in committed[slot * n..][..n]
            .chunks_exact(ROWS)
            .zip(out.chunks_exact_mut(ROWS))
        {
            for (q, word) in words.iter().enumerate() {
                for (col, byte) in cols.iter_mut().zip(word.0.to_le_bytes()) {
                    col[q] = byte;
                }
            }
            fold.fold_columns(&cols, &mut folded);
            for (sum, &f) in sums.iter_mut().zip(&folded) {
                *sum += f;
            }
        }
    };
    parallel::fold(
        weights.chunks_exact(64).enumerate(),
        || vec![F192::ZERO; n],
        add_slot,
        |mut a, b| {
            a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
            a
        },
    )
}

/// The two claims at the instance point, per step: the committed outputs' part of the first claim and the caller's
/// claim on the block, each with its weights on the block's bits.
pub struct AtInstance {
    committed_sums: Vec<F192>,
    block_sums: Vec<F192>,
    committed_weights: Vec<F192>,
    block_weights: Vec<F192>,
}

impl AtInstance {
    pub fn new(shape: Shape, committed: &[F64], first: &Claim, block_weights: &[F192]) -> Self {
        let committed_weights = slot_weights(shape, first, 1, shape.segments() - 1);
        Self {
            committed_sums: step_sums(shape, committed, &committed_weights),
            block_sums: step_sums(shape, committed, block_weights),
            committed_weights,
            block_weights: block_weights.to_vec(),
        }
    }

    /// The committed outputs' part of the first claim: its step sums at the instance, whose `eq` table is `eq`.
    pub fn value(&self, eq: &[F192]) -> F192 {
        dot(eq, &self.committed_sums)
    }
}

fn dot(a: &[F192], b: &[F192]) -> F192 {
    a.iter()
        .zip(b)
        .fold(F192Unreduced::ZERO, |acc, (&a, &b)| acc ^ a.mul_unreduced(b))
        .reduce()
}

/// Open the claim on the inputs, `claim`, with the two at the instance point, whose `eq` table is `eq`: batched by the
/// powers of `gamma`, a sumcheck over the step, then over the slot of the slices there.
pub fn open(
    ps: &mut ProverState,
    shape: Shape,
    committed: &[F64],
    claim: &Claim,
    eq: &[F192],
    at_instance: AtInstance,
) -> Opening {
    let gamma = ps.sample();
    let inputs = slot_weights(shape, claim, 0, shape.segments());
    let AtInstance {
        committed_sums,
        block_sums,
        committed_weights,
        block_weights,
    } = at_instance;
    // Rows of two per step: the inputs' step weight and the instance's, against each one's sum.
    let input_sums = step_sums(shape, committed, &inputs);
    let pack = eq_table(&claim.point[..shape.pack_vars()]);
    let rows = (0..shape.n())
        .map(|t| {
            [
                claim.mu[t % 16] * pack[t / 16],
                eq[t],
                input_sums[t],
                gamma * (committed_sums[t] + gamma * block_sums[t]),
            ]
        })
        .collect();
    let (at_step, step) = step_sumcheck(ps, rows);
    let slices = slot_slices(shape, committed, &step);
    let weights = (0..inputs.len())
        .map(|k| at_step[0] * inputs[k] + at_step[1] * gamma * (committed_weights[k] + gamma * block_weights[k]))
        .collect();
    let (slices, slot) = slot_sumcheck(ps, slices, weights);
    ps.add_scalars(&slices);
    Opening {
        point: [step, slot].concat(),
        slices,
    }
}

/// The sumcheck over the step of the `rows` `[a_0, a_1, b_0, b_1]`, binding `sum a_0 b_0 + a_1 b_1` from the low
/// variable up: a round sends its value at 0 and its coefficient of `X^2`, the linear one following from the claim.
/// Returns the `a` of the one row left and the point.
fn step_sumcheck(ps: &mut ProverState, mut rows: Vec<[F192; 4]>) -> ([F192; 2], Vec<F192>) {
    let mut point = Vec::with_capacity(rows.len().ilog2() as usize);
    while rows.len() > 1 {
        let (mut zero, mut infinity) = (F192Unreduced::ZERO, F192Unreduced::ZERO);
        for pair in rows.chunks_exact(2) {
            let (a, b) = (pair[0], pair[1]);
            let d: [F192; 4] = std::array::from_fn(|k| a[k] + b[k]);
            zero ^= a[0].mul_unreduced(a[2]) ^ a[1].mul_unreduced(a[3]);
            infinity ^= d[0].mul_unreduced(d[2]) ^ d[1].mul_unreduced(d[3]);
        }
        ps.add_round_poly(&[zero.reduce(), F192::ZERO, infinity.reduce()], false);
        let c = ps.sample();
        point.push(c);
        rows = rows
            .chunks_exact(2)
            .map(|pair| std::array::from_fn(|k| interp(pair[0][k], pair[1][k], c)))
            .collect();
    }
    ([rows[0][0], rows[0][1]], point)
}

/// The sumcheck over the slot of `sum a b`, `a` and `b` of 64 entries a slot: binds the slot's variables from the low
/// one up. Returns the 64 entries of `a` left and the point.
fn slot_sumcheck(ps: &mut ProverState, mut a: Vec<F192>, mut b: Vec<F192>) -> (Vec<F192>, Vec<F192>) {
    const WIDTH: usize = 64;
    let fold = |table: &[F192], c: F192| -> Vec<F192> {
        table
            .as_chunks::<{ 2 * WIDTH }>()
            .0
            .iter()
            .flat_map(|pair| (0..WIDTH).map(move |z| interp(pair[z], pair[WIDTH + z], c)))
            .collect()
    };
    let mut point = Vec::new();
    while a.len() > WIDTH {
        let (mut zero, mut infinity) = (F192Unreduced::ZERO, F192Unreduced::ZERO);
        for (a, b) in a
            .as_chunks::<{ 2 * WIDTH }>()
            .0
            .iter()
            .zip(b.as_chunks::<{ 2 * WIDTH }>().0)
        {
            for z in 0..WIDTH {
                zero ^= a[z].mul_unreduced(b[z]);
                infinity ^= (a[z] + a[WIDTH + z]).mul_unreduced(b[z] + b[WIDTH + z]);
            }
        }
        ps.add_round_poly(&[zero.reduce(), F192::ZERO, infinity.reduce()], false);
        let c = ps.sample();
        point.push(c);
        a = fold(&a, c);
        b = fold(&b, c);
    }
    (a, point)
}

/// Step variables of a [`slot_slices`] chunk.
const CHUNK_VARS: usize = 8;

/// Every slot of the committed block as its 64 bit slices at a step point: entry `64 * slot + z` is
/// `sum_step eq(point, step) bit z of committed[slot n + step]`. An opening is of the whole block, so the slots no
/// claim weighs are evaluated too: the spare ones past [`Shape::slots`] carry other columns (§cpu), and the fold that
/// follows must see them.
///
/// The `eq` table is the product of one on the low [`CHUNK_VARS`] step variables and one on the rest, so a chunk of
/// steps is one [`BitFold`] by the low table, row `z` being the chunk's bits `z` read off their transposed bytes, and
/// only the chunk's 64 sums meet the high table.
pub fn slot_slices(shape: Shape, committed: &[F64], point: &[F192]) -> Vec<F192> {
    let (n, slots) = (shape.n(), 1usize << shape.slot_log());
    assert_eq!(committed.len(), slots * n);
    // A step point has `Shape::n_log` variables, at least nine.
    let (low, high) = point.split_at(CHUNK_VARS);
    let (fold, high) = (BitFold::new(&eq_table(low)), eq_table(high));
    let mut slices = vec![F192::ZERO; 64 * slots];
    parallel::for_each(
        committed.chunks_exact(n).zip(slices.chunks_exact_mut(64)),
        |(column, out)| {
            let mut acc = [F192Unreduced::ZERO; ROWS];
            let mut sums = [F192::ZERO; ROWS];
            for (steps, &high) in column.chunks_exact(1 << CHUNK_VARS).zip(&high) {
                fold_bits::<{ (1 << CHUNK_VARS) / 8 }>(&fold, steps, &mut sums);
                for (acc, sum) in acc.iter_mut().zip(sums) {
                    *acc ^= high.mul_unreduced(sum);
                }
            }
            for (out, acc) in out.iter_mut().zip(&acc) {
                *out = acc.reduce();
            }
        },
    );
    slices
}
