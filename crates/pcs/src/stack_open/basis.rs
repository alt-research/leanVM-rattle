//! The opening's weight as terms, and the projection of lanes onto them.
//!
//! A claim's weight is a product over the bits of the stack index `y = l * 2^lane_vars + x`, each bit
//! carrying a [`Factor`]. Splitting `x` into a low part `x_lo` of `m = min(10, lane_vars)` bits and a
//! block index `h` gives
//!
//! ```text
//!     claim:  lambda * L(l) * gamma(h) * pi(x_lo)
//!     ring:   Phi(e(x) * s(l)),   e(x) = e_lo(x_lo) * e_hi(h)
//! ```
//!
//! `Phi` is F2-linear, so a ring claim is `sum_w bit_w(e(x)) * Phi(basis_w * s(l))`. The weight is then
//! `b(l, x) = sum_t A(l, t) * K_t(x)` over one term per claim and 192 per ring claim, and the table
//! `P(l, t) = sum_x lane(l, x) * K_t(x)` of the stack's lanes takes their place in level 0's fold rounds.

use primitives::bit_fold::BitFold;
use primitives::bits::bit_transpose_64bytes;
use primitives::field::{F64, F192, F192Unreduced};

use super::{RingSwitchOpen, StackClaim};
use crate::ring_switch::{RingWeight, coordinate_basis};
use crate::tensor_algebra::{DEGREE_E, transpose_s_hat};
use crate::whir::InitialBasis;

/// Bits of a block's low part.
const LOW_VARS: usize = 10;
/// Packing width: the bit rows of a block of words.
const ROWS: usize = 64;

/// What a weight does to one bit of the stack index.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Factor {
    /// The bit must take this value.
    Fixed(bool),
    /// `eq(p, bit)`.
    Eq(F192),
}

/// Appends `prod_i factors[i](bit i of x)` for every `x` to `out`.
fn extend_table(out: &mut Vec<F192>, factors: &[Factor]) {
    let start = out.len();
    out.reserve(1 << factors.len());
    out.push(F192::ONE);
    for &factor in factors {
        let len = out.len() - start;
        out.resize(start + 2 * len, F192::ZERO);
        for i in start..start + len {
            let v = out[i];
            match factor {
                Factor::Eq(p) => {
                    let high = v * p;
                    out[i + len] = high;
                    out[i] = v + high;
                }
                Factor::Fixed(true) => {
                    out[i + len] = v;
                    out[i] = F192::ZERO;
                }
                Factor::Fixed(false) => {}
            }
        }
    }
}

/// `prod_i factors[i](bit i of x)` for every `x`.
fn table(factors: &[Factor]) -> Vec<F192> {
    let mut out = Vec::new();
    extend_table(&mut out, factors);
    out
}

/// The factors on the low `bits` bits of the stack index of a claim at `point`, placed at `offset`.
fn point_factors(point: &[F192], offset: usize, bits: usize) -> Vec<Factor> {
    (0..bits)
        .map(|b| match point.get(b) {
            Some(&p) => Factor::Eq(p),
            None => Factor::Fixed((offset >> b) & 1 == 1),
        })
        .collect()
}

/// The claims that share one low factor list `pi`, and the table of `pi`.
struct Pattern {
    factors: Vec<Factor>,
    claims: Vec<usize>,
    table: Vec<F192>,
}

/// A ring claim's block structure and where its terms sit.
struct Ring {
    /// Folds a bit row of a block against `e_lo`.
    fold: BitFold,
    /// `e_hi(h)` for every block.
    e_hi: Vec<F192>,
    point: Vec<F192>,
    /// Where `e` starts inside a lane block.
    x_offset: usize,
    /// The first of its 192 terms.
    first: usize,
}

/// The factored terms of the opening's weight.
pub(crate) struct Terms {
    /// Bits of a lane block.
    lane_vars: usize,
    /// Bits of a block's low part.
    low_vars: usize,
    /// The point claims.
    n_claims: usize,
    /// `gamma(h)` of every claim, `1 << (lane_vars - low_vars)` blocks each.
    gamma: Vec<F192>,
    patterns: Vec<Pattern>,
    rings: Vec<Ring>,
}

/// `P(l, .)` of one lane.
fn project_lane(terms: &Terms, lane: &[F64], row: &mut [F192]) {
    match terms.low_vars {
        6 => project_blocks::<8>(terms, lane, row),
        7 => project_blocks::<16>(terms, lane, row),
        8 => project_blocks::<32>(terms, lane, row),
        9 => project_blocks::<64>(terms, lane, row),
        _ => project_blocks::<128>(terms, lane, row),
    }
}

/// [`project_lane`] for blocks of `8 * CHUNKS` words. A block of zeros, padding's, adds nothing and is skipped.
fn project_blocks<const CHUNKS: usize>(terms: &Terms, lane: &[F64], row: &mut [F192]) {
    let mut sigmas = vec![[F192::ZERO; ROWS]; terms.rings.len()];
    let (mut cols, mut folded) = ([[0u8; ROWS]; CHUNKS], [F192::ZERO; ROWS]);
    for (h, block) in lane.chunks_exact(8 * CHUNKS).enumerate() {
        if block.iter().all(|word| word.is_zero()) {
            continue;
        }
        for pattern in &terms.patterns {
            if pattern.claims.iter().all(|&c| terms.gamma(c)[h] == F192::ZERO) {
                continue;
            }
            let dot = pattern
                .table
                .iter()
                .zip(block)
                .fold(F192Unreduced::ZERO, |acc, (pi, &word)| {
                    acc ^ pi.mul_base_unreduced(word)
                })
                .reduce();
            for &c in &pattern.claims {
                row[c] += terms.gamma(c)[h] * dot;
            }
        }
        if terms.rings.iter().all(|ring| ring.e_hi[h] == F192::ZERO) {
            continue;
        }
        for (col, group) in cols.iter_mut().zip(block.chunks_exact(8)) {
            let bytes = std::array::from_fn(|i| group[i / 8].0.to_le_bytes()[i % 8]);
            bit_transpose_64bytes(&bytes, col);
        }
        for (ring, sigma) in terms.rings.iter().zip(&mut sigmas) {
            let e_hi = ring.e_hi[h];
            if e_hi != F192::ZERO {
                ring.fold.fold_columns(&cols, &mut folded);
                for (s, &v) in sigma.iter_mut().zip(&folded) {
                    *s += e_hi * v;
                }
            }
        }
    }
    for (ring, sigma) in terms.rings.iter().zip(&sigmas) {
        for (slot, k) in row[ring.first..].iter_mut().zip(transpose_s_hat(sigma)) {
            *slot = F192::from(k);
        }
    }
}

impl Terms {
    /// `gamma(h)` of claim `c` for every block.
    fn gamma(&self, c: usize) -> &[F192] {
        let n_blocks = 1 << (self.lane_vars - self.low_vars);
        &self.gamma[c * n_blocks..][..n_blocks]
    }

    /// One term per claim, then [`DEGREE_E`] per ring claim.
    pub(crate) fn n_terms(&self) -> usize {
        self.n_claims + DEGREE_E * self.rings.len()
    }

    /// `P(l, .)` of every lane of `stack`, a row of [`Self::n_terms`] each.
    pub(crate) fn project(&self, stack: &[F64]) -> Vec<F192> {
        let (n_terms, lane_block) = (self.n_terms(), 1usize << self.lane_vars);
        assert!(stack.len().is_multiple_of(lane_block), "the stack is whole lane blocks");
        let mut rows = vec![F192::ZERO; stack.len() / lane_block * n_terms];
        let lanes = stack.chunks_exact(lane_block).zip(rows.chunks_exact_mut(n_terms));
        parallel::for_each(lanes, |(lane, row)| project_lane(self, lane, row));
        rows
    }

    /// Bits of a lane block.
    pub(crate) fn lane_vars(&self) -> usize {
        self.lane_vars
    }

    /// The weight over one lane block after level 0's rounds, rebuilt from the term table's last row `a`.
    ///
    /// `b[h * 2^m + x] = sum_claims A[c] * gamma_c(h) * pi_c(x) + sum_rings Phi'(e(x))`, where
    /// `Phi'` weighs the ring's coordinates by its 192 terms of `a`.
    ///
    /// A block is built at a time. The dense patterns share one reduction per entry.
    pub(crate) fn lift(&self, a: &[F192]) -> Vec<F192> {
        let block = 1usize << self.low_vars;
        let rings: Vec<_> = self
            .rings
            .iter()
            .map(|ring| {
                let vars = ring.point.len().min(self.lane_vars);
                let weights = *a[ring.first..]
                    .first_chunk::<DEGREE_E>()
                    .expect("a ring claim has one term per coordinate");
                let weight = RingWeight::new(weights, ring.point[..vars].to_vec()).fold();
                (weight, ring.x_offset, 1usize << vars)
            })
            .collect();
        let mut b = vec![F192::ZERO; 1 << self.lane_vars];
        parallel::for_each(b.chunks_mut(block).enumerate(), |(h, out)| {
            let mut live: Vec<(&[F192], F192)> = Vec::with_capacity(self.patterns.len());
            for pattern in &self.patterns {
                let g: F192 = pattern.claims.iter().map(|&c| a[c] * self.gamma(c)[h]).sum();
                if g != F192::ZERO {
                    live.push((&pattern.table, g));
                }
            }
            for (x, o) in out.iter_mut().enumerate() {
                *o = live
                    .iter()
                    .fold(F192Unreduced::ZERO, |acc, &(table, g)| acc ^ table[x].mul_unreduced(g))
                    .reduce();
            }
            for (weight, offset, len) in &rings {
                let (lo, hi) = ((h * block).max(*offset), ((h + 1) * block).min(offset + len));
                if lo < hi {
                    weight.add_chunk(lo - offset, &mut out[lo - h * block..hi - h * block]);
                }
            }
        });
        b
    }
}

/// The opening's weight as terms: its table `A`, a row for each of the `2^(log_n - lane_vars)` lanes, and the terms,
/// which project lanes onto them and lift a row of `A`.
///
/// `stack` is the committed lanes, `lane_vars` must be at least 6, and every claim must lie inside `2^log_n` words.
pub(super) fn initial_basis(
    stack: &[F64],
    log_n: usize,
    lane_vars: usize,
    claims: &[StackClaim],
    lambdas: &[F192],
    ring: &RingSwitchOpen,
    rings: &[RingWeight],
) -> InitialBasis {
    assert_eq!(claims.len(), lambdas.len());
    assert_eq!(rings.len(), ring.claims.len());
    assert!(
        lane_vars >= ROWS.ilog2() as usize,
        "a lane block holds at least one row of bits"
    );
    let block = 1usize << lane_vars;
    assert!(stack.len().is_multiple_of(block), "the stack is whole lane blocks");
    let (low_vars, lane_bits, bits) = (lane_vars.min(LOW_VARS), log_n - lane_vars, log_n);
    let n_lanes = 1usize << lane_bits;

    // Claim terms: A(l, c) = lambda_c * L_c(l), and the pattern each claim's low factors fall in.
    let mut terms = Terms {
        lane_vars,
        low_vars,
        n_claims: claims.len(),
        gamma: Vec::new(),
        patterns: Vec::new(),
        rings: Vec::new(),
    };
    // The claims' lane weights, then the rings', each `1 << lane_bits` long.
    let mut lanes: Vec<F192> = Vec::new();
    for (c, claim) in claims.iter().enumerate() {
        let StackClaim::Point { offset, low_point, .. } = claim;
        let factors = point_factors(low_point, *offset, bits);
        let (low, rest) = factors.split_at(low_vars);
        let (mid, lane) = rest.split_at(lane_vars - low_vars);
        extend_table(&mut terms.gamma, mid);
        let at = lanes.len();
        extend_table(&mut lanes, lane);
        lanes[at..].iter_mut().for_each(|l| *l *= lambdas[c]);
        match terms.patterns.iter_mut().find(|p| p.factors == low) {
            Some(pattern) => pattern.claims.push(c),
            None => terms.patterns.push(Pattern {
                table: table(low),
                factors: low.to_vec(),
                claims: vec![c],
            }),
        }
    }
    for (i, weight) in rings.iter().enumerate() {
        let factors = point_factors(weight.point(), ring.offset, bits);
        let (low, rest) = factors.split_at(low_vars);
        let (mid, lane) = rest.split_at(lane_vars - low_vars);
        terms.rings.push(Ring {
            fold: BitFold::new(&table(low)),
            e_hi: table(mid),
            point: weight.point().to_vec(),
            x_offset: ring.offset & (block - 1),
            first: claims.len() + DEGREE_E * i,
        });
        extend_table(&mut lanes, lane);
    }

    let n_terms = terms.n_terms();
    let mut a = vec![F192::ZERO; n_lanes * n_terms];
    for (l, row) in a.chunks_exact_mut(n_terms).enumerate() {
        let weight_of = |t: usize| lanes[(t << lane_bits) + l];
        for (c, slot) in row[..claims.len()].iter_mut().enumerate() {
            *slot = weight_of(c);
        }
        for (i, (weight, ring)) in rings.iter().zip(&terms.rings).enumerate() {
            let s = weight_of(claims.len() + i);
            if s != F192::ZERO {
                for (w, slot) in row[ring.first..ring.first + DEGREE_E].iter_mut().enumerate() {
                    *slot = weight.apply(coordinate_basis(w) * s);
                }
            }
        }
    }
    InitialBasis { a, terms }
}
