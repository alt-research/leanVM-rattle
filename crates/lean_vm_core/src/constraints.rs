//! The tables' local constraints (§sec:air), proven by one sumcheck for all tables.
//!
//! Each table folds its identities with a DISJOINT range of one `ξ`'s powers, so
//! the batch is a polynomial in `ξ` whose coefficients are the individual sums and
//! matching the batch's target still pins each one. The bus forms, one per bus tree,
//! are the exception: they SHARE their powers across tables
//! ([`verifier::xi_form_base`]), so those coefficients are per-tree totals and
//! the target pins the total, which is all the bus needs. The identities vanish on a
//! valid row, but a table also attaches its bus forms, whose sums are the
//! values the bus is owed, so the target is those rather than zero. It is
//! derived from the bus's leaf claims, never read from the proof.
//!
//! Tables of different heights are combined by back-loaded batching: table `t`'s
//! summand is lifted onto the common `n`-cube by `∏_{i ≥ τ_t} X_i`, which leaves
//! its hypercube sum alone. Rounds bind `X_{n-1}` first, so table `t` sits out the
//! first `n − τ_t` and joins at round `n − τ_t` weighted by the challenges it sat
//! out. Two payoffs: every table active in a round binds the same variable, so one
//! eq table serves the round; and the claims land on nested points `ρ[..τ_t]`.
//!
//! With nonzero sums the waiting tables stop dropping out: in a round it sits out, a
//! table's variable reaches its summand once, through the padding product, so its
//! contribution is degree 1 in that variable and vanishes at 0, and all of them
//! share the same challenge product. The round polynomial is the cubic
//! `eq(ζ_m, Y)·p(Y) + Y·u`. Its constant, quadratic and cubic coefficients are
//! sent; the running claim fixes the linear coefficient. The verifier evaluates
//! it at the challenge. Heights and `ζ` enter only the per-table `weights`, which
//! may be accumulated along the way or deferred to the end, as the recursion guest does.
//!
//! A waiting table adds `Y·k·σ`, `k` the challenges so far and `σ` its sum, so `u = k·Σσ`. The
//! prover takes `σ` from the message of the round the table joins: `eq` factors, so
//! `σ = (1 + ζ_m)·p(0) + ζ_m·p(1)` at `m = τ − 1`. It never needs the target: it keeps the running
//! claim and `Σσ` relative to it.
//!
//! The eq point is the caller's, not a fresh one (the bus's GKR point `ζ`), which
//! is what lets the forms' sums settle the bus. Batching derived in `doc/leanvm/main.tex`
//! §sec:air. Both sides take `n = max τ_t` from the tables' heights; a recursive
//! verifier certifies that maximum with one hinted `g`-power (§recursion), so there
//! are no rounds in which no table has joined.

use crate::leaf::BusForm;
use fiat_shamir_prover::ProverState;
use primitives::field::{F64, F192, F192Unreduced, Factor};
use primitives::multilinear::{eq_table, mle_evals, poly_eval, shrink_eq_high};

/// The rows that one task takes.
const GRAIN: usize = 1 << 10;

/// One table's involved columns' evaluations at its table-sumcheck point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub chi: Vec<F192>,
    pub evals: Vec<F192>,
}

/// One table's place in the shared batch.
pub struct Air<'a> {
    pub tau: usize,
    /// Its committed columns, `2^tau` values each, read in place.
    pub cols: &'a [&'a [F64]],
    /// Its summand, a degree-2 form over `cols`.
    pub form: BusForm,
}

/// A linear form over a table's columns, as `(column, coefficient)` terms.
type Lin = Vec<(usize, F192)>;

/// A table's summand `P(v) = constant + lin(v) + Σ_g v[left_g] · right_g(v)`, its products grouped
/// by a shared column. Its homogeneous quadratic part is `Q(v) = Σ_g v[left_g] · right_g(v)`.
///
/// The `right_g` and `lin` are linear, so an active table folds them as single `E` columns
/// instead of folding every column: its state is `[lin, left_0, right_0, left_1, right_1, ..]`.
struct Form {
    constant: F192,
    lin: Lin,
    groups: Vec<(usize, Lin)>,
}

impl Form {
    /// The summand of `form`, its products grouped by a greedy vertex cover: the column with the most
    /// remaining products becomes a group's left factor.
    fn new(form: &BusForm) -> Self {
        let lin: Lin = form
            .coeffs
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, c)| !c.is_zero())
            .collect();
        let mut edges: Vec<(usize, usize, F192)> = Vec::new();
        for &(a, b, q) in &form.prods {
            let (a, b) = (a.min(b), a.max(b));
            match edges.iter_mut().find(|e| (e.0, e.1) == (a, b)) {
                Some(e) => e.2 += q,
                None => edges.push((a, b, q)),
            }
        }
        edges.retain(|e| !e.2.is_zero());
        let n_cols = form.coeffs.len();
        let mut groups = Vec::new();
        while !edges.is_empty() {
            let mut degree = vec![0usize; n_cols];
            for &(a, b, _) in &edges {
                degree[a] += 1;
                degree[b] += usize::from(a != b);
            }
            let left = (0..n_cols).max_by_key(|&c| degree[c]).unwrap();
            let mut right = Vec::new();
            edges.retain(|&(a, b, q)| {
                let partner = if a == left { b } else { a };
                let mine = a == left || b == left;
                if mine {
                    right.push((partner, q));
                }
                !mine
            });
            groups.push((left, right));
        }
        Self {
            constant: form.constant,
            lin,
            groups,
        }
    }

    /// A table's state over all its rows: the columns `lin`, then `left_g` and `right_g` per group. The linear
    /// forms are mixed dots over the `K` columns, which no later round reads.
    fn expand(&self, cols: &[&[F64]], rows: usize) -> State {
        let dot = |terms: &Lin| -> Vec<F192> {
            parallel::map_collect(rows, GRAIN, |i| {
                let sum = terms.iter().fold(F192Unreduced::ZERO, |acc, &(c, w)| {
                    acc ^ w.mul_base_unreduced(cols[c][i])
                });
                sum.reduce()
            })
        };
        let mut state = vec![dot(&self.lin)];
        for (left, right) in &self.groups {
            state.push(cols[*left].iter().map(|&v| F192::from(v)).collect());
            state.push(dot(right));
        }
        state
    }

    /// `Σ_i eqr[i]·P(v_i)` over the lower half of the state's rows, or with `at_one` the upper: the eq weights sum to
    /// one, so the form's constant enters once.
    fn endpoint(&self, state: &State, eqr: &[F192], at_one: bool) -> F192 {
        let first = if at_one { eqr.len() } else { 0 };
        let sum = weighted_sum(eqr, |i| {
            let i = first + i;
            let mut value = F192Unreduced::ZERO;
            for pair in state[1..].chunks_exact(2) {
                value ^= pair[0][i].mul_unreduced(pair[1][i]);
            }
            value.reduce() + state[0][i]
        });
        sum + self.constant
    }
}

/// `Σ_i eqr[i]·f(i)`.
fn weighted_sum(eqr: &[F192], f: impl Fn(usize) -> F192 + Sync) -> F192 {
    parallel::fold(
        eqr.chunks(GRAIN).enumerate(),
        || F192Unreduced::ZERO,
        |sum, (task, eqr)| {
            for (i, eq) in (task * GRAIN..).zip(eqr) {
                *sum ^= eq.mul_unreduced(f(i));
            }
        },
        |a, b| a ^ b,
    )
    .reduce()
}

/// A table's columns the rounds fold.
type State = Vec<Vec<F192>>;

/// `Σ_i eqr[i]·Q(v_i + v_{half + i})`, the round message's quadratic coefficient.
fn quadratic(state: &State, eqr: &[F192]) -> F192 {
    let half = eqr.len();
    weighted_sum(eqr, |i| {
        let mut value = F192Unreduced::ZERO;
        for pair in state[1..].chunks_exact(2) {
            value ^= (pair[0][i] + pair[0][half + i]).mul_unreduced(pair[1][i] + pair[1][half + i]);
        }
        value.reduce()
    })
}

/// The state folded by `r`, `v[i] = v[i] + r·(v[i] + v[i + half])` in every column, the upper half dropped.
fn fold(state: &mut State, r: F192) {
    let products = Factor::new(r, state.iter().map(Vec::len).sum::<usize>() / 2);
    let parts = state.iter_mut().flat_map(|column| {
        let half = column.len() / 2;
        let (low, high) = column.split_at_mut(half);
        low.chunks_mut(GRAIN).zip(high.chunks(GRAIN))
    });
    parallel::for_each(parts.collect::<Vec<_>>().into_iter(), |(low, high)| {
        for (low, &high) in low.iter_mut().zip(high) {
            *low = products.interp(*low, high);
        }
    });
    for column in state {
        column.truncate(column.len() / 2);
    }
}

/// One table of the batch, and what the rounds have made of it.
struct Table<'a> {
    tau: usize,
    /// Its summand's factor: the challenges it sat out, then the eq factors of the rounds it was active.
    weight: F192,
    form: Form,
    cols: &'a [&'a [F64]],
    /// The state, from the table's first active round: a few `E` columns, the batch's largest transients.
    state: State,
}

fn round_polynomial([endpoint, quadratic]: [F192; 2], zeta: F192, claim: F192, u: F192) -> [F192; 4] {
    let eq_z = F192::ONE + zeta;
    // claim = (1 + zeta) p(0) + zeta p(1) + u.
    let (p0, p1) = if zeta.is_zero() {
        (claim + u, endpoint)
    } else {
        (endpoint, (claim + u + eq_z * endpoint) * zeta.inv())
    };
    let h2 = eq_z * quadratic + p0 + p1 + quadratic;
    [eq_z * p0, claim + h2 + quadratic, h2, quadratic]
}

/// Prove that every table's batched constraint vanishes on all of its rows, as ONE
/// sumcheck over `max τ_t` variables. Returns the per-table claims, in input order, on the
/// nested points `ρ[..τ_t]`.
pub fn prove(airs: &[Air<'_>], zeta: &[F192], ps: &mut ProverState) -> Vec<Claims> {
    let n = airs.iter().map(|a| a.tau).max().unwrap_or(0);
    debug_assert!(zeta.len() >= n, "the eq point must cover the tallest table");
    let mut tables: Vec<Table> = airs
        .iter()
        .map(|air| Table {
            tau: air.tau,
            weight: F192::ONE,
            form: Form::new(&air.form),
            cols: air.cols,
            state: State::new(),
        })
        .collect();
    // ONE eq table over the low (still free) variables serves every active table.
    let mut eqr = eq_table(&zeta[..n.saturating_sub(1)]);
    let mut chi = vec![F192::ZERO; n];
    // `k`, the challenges drawn so far, common to every table that is still waiting.
    let mut k = F192::ONE;
    // `claim` and `waiting` (`Σσ` over the waiting tables) start at zero, not at the target: `claim`
    // then sits `k·target` off, as does `u = k·waiting`, and only `claim + u` reaches a sent
    // coefficient (the linear one is not sent), so the offset cancels.
    let mut claim = F192::ZERO;
    let mut waiting = F192::ZERO;
    for j in 0..n {
        let m = n - 1 - j; // the variable this round binds
        // `msg` is the active tables' degree-2 cofactor, `h`'s multiplicand.
        let mut msg = [F192::ZERO; 2];
        let zeta_m = zeta[m];
        for t in tables.iter_mut().filter(|t| t.tau > m) {
            let endpoint = if t.tau == m + 1 {
                // The table joins: its sum `σ` leaves `waiting`.
                t.state = t.form.expand(t.cols, 1 << t.tau);
                let p0 = t.form.endpoint(&t.state, &eqr, false);
                let p1 = t.form.endpoint(&t.state, &eqr, true);
                waiting += (F192::ONE + zeta_m) * p0 + zeta_m * p1;
                if zeta_m.is_zero() { p1 } else { p0 }
            } else {
                t.form.endpoint(&t.state, &eqr, zeta_m.is_zero())
            };
            msg[0] += t.weight * endpoint;
            msg[1] += t.weight * quadratic(&t.state, &eqr);
        }
        shrink_eq_high(&mut eqr);
        // The waiting tables contribute the line `Y·k·Σσ`, whose slope `u` is all there
        // is to it. It is NOT sent on its own: it folds into `h` below, and only `h`
        // travels.
        let u = k * waiting;
        // The running claim recovers the missing endpoint of the quadratic cofactor.
        let h = round_polynomial(msg, zeta_m, claim, u);
        ps.add_round_poly(&h, false);
        let rk = ps.sample();
        claim = poly_eval(&h, rk);
        chi[m] = rk;
        k *= rk;
        let eq_k = F192::ONE + zeta_m + rk;
        for t in &mut tables {
            if t.tau > m {
                t.weight *= eq_k;
                fold(&mut t.state, rk);
            } else {
                t.weight *= rk;
            }
        }
    }

    // Each column's evaluation at its table's point: the columns were never folded.
    tables
        .iter()
        .map(|t| {
            let chi = &chi[..t.tau];
            let evals = mle_evals(t.cols, chi);
            ps.add_scalars(&evals);
            Claims {
                chi: chi.to_vec(),
                evals,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::multilinear::interp;

    const COLS: usize = 6;

    /// Products sharing column 0, one of them named twice and either way round, a square, linear
    /// terms and a constant.
    fn synth(pows: &[F192]) -> BusForm {
        let mut form = BusForm::new(COLS);
        form.constant = F192::ONE;
        (form.coeffs[2], form.coeffs[1], form.coeffs[4]) = (pows[0], pows[1], pows[2]);
        form.prods = vec![
            (0, 1, pows[0]),
            (3, 0, pows[1]),
            (0, 4, pows[1]),
            (5, 5, pows[2]),
            (1, 0, pows[2]),
        ];
        form
    }

    fn splitmix(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn random_e(state: &mut u64) -> F192 {
        F192::new(splitmix(state), splitmix(state), splitmix(state))
    }

    fn random_columns(state: &mut u64, rows: usize) -> Vec<Vec<F64>> {
        (0..COLS)
            .map(|_| (0..rows).map(|_| F64(splitmix(state))).collect())
            .collect()
    }

    #[test]
    fn grouped_form_reproduces_the_summand() {
        let mut s = 1;
        let pows: Vec<F192> = (0..3).map(|_| random_e(&mut s)).collect();
        let form = Form::new(&synth(&pows));
        assert_eq!(
            form.groups.len(),
            2,
            "column 0 covers three products, the square is the other group"
        );
        for _ in 0..4 {
            let v: Vec<F192> = (0..COLS).map(|_| random_e(&mut s)).collect();
            let dot = |terms: &Lin| terms.iter().map(|&(c, w)| w * v[c]).sum();
            let quad = form.groups.iter().map(|(l, right)| v[*l] * dot(right)).sum();
            assert_eq!(quad, synth(&pows).eval(&v, true));
            assert_eq!(form.constant + dot(&form.lin) + quad, synth(&pows).eval(&v, false));
        }
    }

    /// `[Σ eqr·P(end), Σ eqr·Q(lo + hi)]` by evaluating the summand row by row.
    fn naive_message(pows: &[F192], cols: &[Vec<F192>], eqr: &[F192], half: usize, at_one: bool) -> [F192; 2] {
        (0..half).fold([F192::ZERO; 2], |acc, i| {
            let row = |off: usize| -> Vec<F192> { cols.iter().map(|c| c[i + off]).collect() };
            let (lo, hi) = (row(0), row(half));
            let sum: Vec<F192> = lo.iter().zip(&hi).map(|(&a, &b)| a + b).collect();
            let end = if at_one { &hi } else { &lo };
            [
                acc[0] + eqr[i] * synth(pows).eval(end, false),
                acc[1] + eqr[i] * synth(pows).eval(&sum, true),
            ]
        })
    }

    /// Every round of a table's life, at both endpoints, against the naive formula.
    #[test]
    fn round_messages_match_naive_evaluation() {
        let mut s = 7;
        let pows: Vec<F192> = (0..3).map(|_| random_e(&mut s)).collect();
        let form = Form::new(&synth(&pows));
        for m in [0usize, 1, 3, 8] {
            let kcols = random_columns(&mut s, 2 << m);
            let views: Vec<&[F64]> = kcols.iter().map(|c| &c[..]).collect();
            let mut naive_cols: Vec<Vec<F192>> = kcols
                .iter()
                .map(|c| c.iter().map(|&x| F192::from(x)).collect())
                .collect();
            let mut eqr = eq_table(&(0..m).map(|_| random_e(&mut s)).collect::<Vec<_>>());
            let mut state = form.expand(&views, 2 << m);
            loop {
                let half = eqr.len();
                for at_one in [false, true] {
                    let message = [form.endpoint(&state, &eqr, at_one), quadratic(&state, &eqr)];
                    let want = naive_message(&pows, &naive_cols, &eqr, half, at_one);
                    assert_eq!(message, want, "m {m} half {half}");
                }
                if half == 1 {
                    break;
                }
                let r = random_e(&mut s);
                shrink_eq_high(&mut eqr);
                fold(&mut state, r);
                for c in &mut naive_cols {
                    *c = (0..half).map(|i| interp(c[i], c[i + half], r)).collect();
                }
            }
        }
    }
}
