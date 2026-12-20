//! Level 0's fold rounds, on the weight's terms and the lanes' projections onto them.
//!
//! The weight is never written out over the stack: it stays `b(l, x) = sum_t A(l, t) K_t(x)`, and a round's message
//! is the rows of `A` against the projections `P(l, t) = sum_x lane(l, x) K_t(x)` of the stack's lanes (see the
//! `basis` module of `stack_open`). A round folds lanes `2m` and `2m + 1` multilinearly, so it folds the rows of `A`
//! and of `P` the same way. After the last round the one folded lane `sum_l eq(rs, l) lane_l` is written out, and the
//! weight is lifted from the last row of `A`.
//!
//! Every lane projects every term: a round pairs a lane's projection with the other lanes' rows of `A`. The stack's
//! absent lanes are zero, so they take no projection, but `A` keeps a row for every lane: a claim's weight may reach
//! past the committed lanes.

use primitives::field::{F64, F192, F192Unreduced, Factor};
use primitives::multilinear::eq_table;

use crate::stack_open::Terms;
use crate::whir::{InitialBasis, SumcheckMessage};

/// Rows of `width` folded pairwise at `r`, a row without a partner against zero.
fn fold_rows(rows: &[F192], width: usize, r: F192) -> Vec<F192> {
    let mut out = Vec::with_capacity(rows.len().div_ceil(2 * width) * width);
    let r = Factor::new(r, rows.len() / 2);
    for pair in rows.chunks(2 * width) {
        let (lo, hi) = pair.split_at(width);
        out.extend((0..width).map(|t| r.interp(lo[t], hi.get(t).copied().unwrap_or(F192::ZERO))));
    }
    out
}

/// `sum_l weights[l] * lane_l` over the stack's lanes, `lane_block` words each.
fn fold_lanes(stack: &[F64], lane_block: usize, weights: &[F192]) -> Vec<F192> {
    /// Words accumulated unreduced while the lanes are swept.
    const CHUNK: usize = 512;
    let mut out = vec![F192::ZERO; lane_block];
    parallel::for_each(out.chunks_mut(CHUNK).enumerate(), |(c, out)| {
        let mut acc = [F192Unreduced::ZERO; CHUNK];
        for (lane, &w) in stack.chunks_exact(lane_block).zip(weights) {
            for (a, &word) in acc.iter_mut().zip(&lane[CHUNK * c..][..out.len()]) {
                *a ^= w.mul_base_unreduced(word);
            }
        }
        for (o, a) in out.iter_mut().zip(&acc) {
            *o = a.reduce();
        }
    });
    out
}

pub(crate) struct LaneRounds {
    /// The committed lanes, read by the projection and the last fold.
    stack: Vec<F64>,
    lane_block: usize,
    terms: Terms,
    n_terms: usize,
    /// The rows of `A`, one per lane, and of `P`, one per lane that carries data, both folded by the rounds so far.
    a: Vec<F192>,
    p: Vec<F192>,
    /// The rounds' challenges.
    rs: Vec<F192>,
}

impl LaneRounds {
    pub(crate) fn new(stack: Vec<F64>, basis: InitialBasis, lane_block: usize) -> Self {
        let InitialBasis { a, terms } = basis;
        let p = terms.project(&stack);
        let n_terms = terms.n_terms();
        assert!(lane_block > 0 && stack.len().is_multiple_of(lane_block));
        assert_eq!(lane_block, 1 << terms.lane_vars());
        let n_lanes = stack.len() / lane_block;
        assert!(a.len().is_multiple_of(n_terms) && a.len() >= n_lanes * n_terms);
        assert_eq!(p.len(), n_lanes * n_terms, "each lane projects every term");
        Self {
            stack,
            lane_block,
            terms,
            n_terms,
            a,
            p,
            rs: Vec::new(),
        }
    }

    /// The round's message: `u_0 = sum_m <P_2m, A_2m>` and `u_2 = sum_m <P_2m + P_2m+1, A_2m + A_2m+1>`.
    pub(crate) fn message(&self) -> SumcheckMessage {
        let n = self.n_terms;
        let (mut u_0, mut u_2) = (F192Unreduced::ZERO, F192Unreduced::ZERO);
        for (a, p) in self.a.chunks_exact(2 * n).zip(self.p.chunks(2 * n)) {
            let ((a0, a1), (p0, p1)) = (a.split_at(n), p.split_at(n));
            for t in 0..n {
                let p1 = p1.get(t).copied().unwrap_or(F192::ZERO);
                u_0 ^= p0[t].mul_unreduced(a0[t]);
                u_2 ^= (p0[t] + p1).mul_unreduced(a0[t] + a1[t]);
            }
        }
        SumcheckMessage {
            u_0: u_0.reduce(),
            u_2: u_2.reduce(),
        }
    }

    /// Fold lanes `2m` and `2m + 1` at `r`.
    pub(crate) fn fold(&mut self, r: F192) {
        self.a = fold_rows(&self.a, self.n_terms, r);
        self.p = fold_rows(&self.p, self.n_terms, r);
        self.rs.push(r);
    }

    /// The folded lane and its weight once the rounds are done.
    pub(crate) fn finish(self) -> (Vec<F192>, Vec<F192>) {
        assert_eq!(self.a.len(), self.n_terms, "the rounds fold every lane");
        let w = self.terms.lift(&self.a);
        (fold_lanes(&self.stack, self.lane_block, &eq_table(&self.rs)), w)
    }
}
