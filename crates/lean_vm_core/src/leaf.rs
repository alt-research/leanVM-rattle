//! The bus: a single shared channel balanced by a grand product (§sec:gp through §sec:leafstack). Each
//! interaction wires a table's columns into width-`m` tuples and flushes them in a
//! direction; the bus balances when pushed and pulled tuples form the same
//! multiset, proven by grand products over the leaf vectors `β − π_α(σ)` under one
//! fingerprint `(α⃗, β)`, `α⃗` a weight per tuple slot, plus the count tree. One
//! batched GKR reduces the three trees to leaf claims `Ṽ₀(ζ)` at one point,
//! decomposed into evaluation claims on the committed columns. Tuple coordinates
//! `σ_i` are `K`-valued (column entries, g-powers, separators); the fingerprint
//! challenges `α, β` are `E`-valued, so a leaf accumulates via the mixed `mul_base`
//! product.

use crate::gkr;
use fiat_shamir_prover::ProverState;
use primitives::field::{F64, F192, F192Unreduced, g_pow};
use primitives::multilinear::{eq_eval, interp, mle_eval};
use verifier::N_BUS_TREES;
use verifier::layout::BUS_BITS;

/// One tuple coordinate as a function of the block's row `z`.
#[derive(Clone, Debug)]
pub enum Coord {
    /// A public constant (domain separator, opcode, the seed count `1`).
    Const(F64),
    /// A committed column, value `col[z]`.
    Col(usize),
    /// `c · col[z]` for a constant `c`: a virtual column (§sec:vm), such as a count's increment `g·count`.
    Scaled(usize, F64),
    /// The product `c · col_a[z] · col_b[z]` of two committed columns. An address
    /// is `fp·g^o`, so this carries one on the bus without committing it: the
    /// coordinate IS the product, so no column can disagree with it (§sec:m3).
    Prod(usize, usize, F64),
    /// The index column `g^z` (§sec:idxcol), free via the factored MLE.
    Index,
    /// Column `s` of the stacked bytecode (§sec:e2e-bc, [`isa::Program::stacked_bytecode`]): public, not committed,
    /// both parties form its MLE.
    Public(usize),
    /// A sum of `Const`/`Col`/`Scaled`/`Prod` terms: any degree-2 form over the
    /// table's columns, which is all §sec:m3 asks of a coordinate. This is what
    /// carries a value a row DERIVES from its columns (an `XOR`/`MUL` result, a
    /// `DEREF` store, a `JUMP` successor) without committing a column for it, and
    /// with it the identity that would have tied the two. Like [`Coord::Prod`],
    /// only a table's blocks may carry one: the table sumcheck settles them,
    /// while a framework block has to split into per-column openings.
    Sum(Vec<Coord>),
}

impl Coord {
    /// A table coordinate's value on a row whose column `i` is `col(i)`.
    pub fn value(&self, col: &impl Fn(usize) -> F64) -> F64 {
        match self {
            Coord::Const(v) => *v,
            Coord::Col(i) => col(*i),
            Coord::Scaled(i, k) => *k * col(*i),
            Coord::Prod(i, j, k) => *k * col(*i) * col(*j),
            Coord::Sum(cs) => cs.iter().map(|c| c.value(col)).sum(),
            Coord::Index | Coord::Public(_) => unreachable!("a table's bus block carries no virtual coordinate"),
        }
    }
}

/// The leaves that one task computes.
const GRAIN: usize = 1 << 11;

/// A flushing rule: `2^kappa` rows, each a tuple of coordinates. The first `rows` flush;
/// the rest are a table's padding rows (§sec:e2e-pad), whose leaves are `1`.
#[derive(Clone, Debug)]
pub struct Block {
    pub kappa: usize,
    pub rows: usize,
    pub coords: Vec<Coord>,
}

impl Block {
    /// A block every row of which flushes.
    pub fn full(kappa: usize, coords: Vec<Coord>) -> Self {
        Self {
            kappa,
            rows: 1 << kappa,
            coords,
        }
    }
}

/// Placement of each block in the stacked leaf vector (input order).
#[derive(Clone, Debug)]
pub struct Layout {
    pub mu: usize,
    pub offsets: Vec<usize>,
}

/// An evaluation claim on a committed column, settled against the witness.
/// Reconstructed identically by both sides (its value is in the proof).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnClaim {
    pub col: usize,
    pub point: Vec<F192>,
    pub value: F192,
}

/// The count tree's weights: the count alone, in slot `0` (`α⃗ = (1, 0, …, 0)`, `β = 0`).
fn count_weights() -> Vec<F192> {
    let mut w = vec![F192::ZERO; 1 << BUS_BITS];
    w[0] = F192::ONE;
    w
}

/// Check the bus layout's shape. Push and pull have the same logical height, and the count
/// product is checked by the same GKR rather than by a separate root-at-random test.
fn check_bus_shape(push_blocks: &[Block], pull_blocks: &[Block], push: &Layout, pull: &Layout, count: &Layout) {
    assert_eq!(
        push.mu, pull.mu,
        "push/pull bus blocks are paired, so their layouts match"
    );
    assert!(count.mu <= push.mu, "count sums fewer bus messages than push");
    let widest = push_blocks
        .iter()
        .chain(pull_blocks)
        .map(|block| block.coords.len())
        .max()
        .unwrap_or(0);
    assert!(widest <= 1 << BUS_BITS, "a tuple's coordinates index its slots");
}

/// Stack blocks largest-first at aligned offsets; `μ = ⌈log2 Σ 2^{κ_b}⌉`.
pub fn layout(blocks: &[Block]) -> Layout {
    let kappas: Vec<usize> = blocks.iter().map(|b| b.kappa).collect();
    let (offsets, mu) = verifier::stack_offsets(&kappas);
    Layout {
        mu,
        offsets: offsets.into_iter().map(|offset| offset as usize).collect(),
    }
}

/// What a leaf term reads at row `z`, in `K`: a column (the stacked bytecode's numbered after
/// the committed ones), the product of two, or the index column `g^z`.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    Col(usize),
    Prod(usize, usize),
    Index,
}

/// A non-constant coordinate as `(source, coefficient)`: its leaf contribution is
/// the mixed product `coeff · source(z)` with `coeff ∈ E`.
/// `Scaled` and `Prod` fold their constant into the coefficient.
type Term = (Source, F192);

/// Add a term to a formula's, summed into the one of the same source, which a zero sum drops.
fn add_term(terms: &mut Vec<Term>, (source, coeff): Term) {
    match terms.iter().position(|t| t.0 == source) {
        Some(i) => {
            terms[i].1 += coeff;
            if terms[i].1 == F192::ZERO {
                terms.swap_remove(i);
            }
        }
        None => terms.push((source, coeff)),
    }
}

/// Flatten one coordinate into leaf terms at coefficient `w`, the stacked bytecode's
/// columns numbered from `public`. A [`Coord::Sum`] spreads its children over the
/// SAME `w`: they are one coordinate, so they share its `α`-power.
fn push_terms(c: &Coord, w: F192, public: usize, terms: &mut Vec<Term>, constant: &mut F192) {
    match *c {
        Coord::Const(v) => *constant += w.mul_base(v),
        Coord::Col(i) => add_term(terms, (Source::Col(i), w)),
        Coord::Scaled(i, k) => add_term(terms, (Source::Col(i), w.mul_base(k))),
        Coord::Prod(i, j, k) => add_term(terms, (Source::Prod(i, j), w.mul_base(k))),
        Coord::Index => add_term(terms, (Source::Index, w)),
        Coord::Public(s) => add_term(terms, (Source::Col(public + s), w)),
        Coord::Sum(ref cs) => {
            for c in cs {
                push_terms(c, w, public, terms, constant);
            }
        }
    }
}

/// One block's leaf formula: `const_part + Σ terms(z)` on its real rows, the identity
/// on its padding rows.
struct LeafBlock {
    const_part: F192,
    terms: Vec<Term>,
}

impl LeafBlock {
    /// The leaf of real row `z`, whose index column value `g^z` is `index`.
    fn leaf(&self, z: usize, cols: &[&[F64]], index: F64) -> F192 {
        // The α-weighted coordinate sum reduces once per row.
        let mut acc = F192Unreduced::ZERO;
        for &(source, c) in &self.terms {
            acc ^= c.mul_base_unreduced(match source {
                Source::Col(i) => cols[i][z],
                Source::Prod(i, j) => cols[i][z] * cols[j][z],
                Source::Index => index,
            });
        }
        self.const_part + acc.reduce()
    }
}

/// Build every tree's leaves: block `b` row `z` holds `β − Σ_i w_i c_i(z)` for the
/// tree's fingerprint weights `w`, followed implicitly by the identity `1`
/// up to `2^μ`. The row-invariant weights and constant coordinates are folded once
/// per block into its `const_part`.
pub(crate) fn build_leaves(
    sides: [Side<'_>; N_BUS_TREES],
    cols: &[&[F64]],
    public: &[&[F64]],
) -> [Vec<F192>; N_BUS_TREES] {
    // A term reads the stacked bytecode's columns after the committed ones.
    let committed = cols.len();
    let cols = [cols, public].concat();
    sides.map(|(blocks, lay, w, beta)| {
        // `verifier::stack_offsets` packs the power-of-two blocks contiguously from zero,
        // largest first, so they tile `0..len`. A side without blocks has one identity leaf.
        let len = blocks.iter().map(|blk| 1usize << blk.kappa).sum::<usize>().max(1);
        assert!(len <= 1 << lay.mu);
        let mut leaves = vec![F192::ONE; len];
        for (blk, &offset) in blocks.iter().zip(&lay.offsets) {
            let mut formula = LeafBlock {
                const_part: beta,
                terms: Vec::with_capacity(blk.coords.len()),
            };
            for (c, &w) in blk.coords.iter().zip(w) {
                push_terms(c, w, committed, &mut formula.terms, &mut formula.const_part);
            }
            // A padding row's leaf is the identity, so it leaves the product alone.
            let rows = &mut leaves[offset..][..1 << blk.kappa][..blk.rows];
            parallel::for_each(rows.chunks_mut(GRAIN).enumerate(), |(task, rows)| {
                let first = task * GRAIN;
                let mut index = g_pow(first);
                for (z, leaf) in (first..).zip(rows) {
                    *leaf = formula.leaf(z, &cols, index);
                    index = index.mul_by_g();
                }
            });
        }
        leaves
    })
}

/// One table's bus contribution on one side, as a form over that table's committed
/// columns: `Σ_c coeffs[c]·col_c(z) + Σ (a,b,c) c·col_a(z)·col_b(z) + constant`.
/// Every coefficient is a public function of `α`, `β` and the block selectors at
/// `ζ`, because a table's bus blocks carry only `Const`/`Col`/`Scaled`/`Prod`
/// coordinates. The table sumcheck sums this against `eq(ζ[..τ], ·)` instead of
/// opening each column at `ζ`, which is why those per-column claims no longer reach
/// the PCS.
///
/// The quadratic part comes from [`Coord::Prod`] and is free: the AIR identities are
/// already degree 2, so a degree-2 form does not raise the round-polynomial degree
/// the batch pays for.
#[derive(Clone, Debug)]
pub struct BusForm {
    pub coeffs: Vec<F192>,
    /// `(col_a, col_b, coeff)` in LOCAL column indices.
    pub(crate) prods: Vec<(usize, usize, F192)>,
    pub constant: F192,
}

impl BusForm {
    /// The zero form over `n_cols` columns.
    pub(crate) fn new(n_cols: usize) -> Self {
        Self {
            coeffs: vec![F192::ZERO; n_cols],
            prods: Vec::new(),
            constant: F192::ZERO,
        }
    }

    /// The same form scaled by `w`. Every coefficient is `E`-valued already, so
    /// folding the side's `ξ`-power in here costs three multiplies once per table
    /// instead of one per row and round of the zerocheck.
    pub fn scaled(&self, w: F192) -> Self {
        Self {
            coeffs: self.coeffs.iter().map(|&c| c * w).collect(),
            prods: self.prods.iter().map(|&(a, b, c)| (a, b, c * w)).collect(),
            constant: self.constant * w,
        }
    }

    /// The pointwise sum of several forms over the same columns. Their products are
    /// listed together, a pair named in two forms twice.
    pub fn sum(forms: impl IntoIterator<Item = Self>) -> Self {
        let mut forms = forms.into_iter();
        let mut out = forms.next().expect("a table has at least one bus form");
        for form in forms {
            assert_eq!(out.coeffs.len(), form.coeffs.len(), "forms over the same columns");
            for (slot, c) in out.coeffs.iter_mut().zip(form.coeffs) {
                *slot += c;
            }
            out.constant += form.constant;
            out.prods.extend(form.prods);
        }
        out
    }

    /// The form at one point, `evals` the columns' values there; only its degree-two terms when `quadratic`.
    #[cfg(test)]
    pub(crate) fn eval(&self, evals: &[F192], quadratic: bool) -> F192 {
        let linear = if quadratic { F192::ZERO } else { self.linear(evals) };
        self.prods
            .iter()
            .fold(linear, |acc, &(a, b, c)| acc + evals[a] * evals[b] * c)
    }

    /// `constant + Σ coeffs[i]·evals[i]`.
    #[cfg(test)]
    fn linear(&self, evals: &[F192]) -> F192 {
        self.coeffs
            .iter()
            .zip(evals)
            .fold(self.constant, |acc, (&w, &v)| acc + w * v)
    }
}

/// Accumulate one coordinate of a table's block into that table's form, at
/// coefficient `w`. A [`Coord::Sum`]'s children share `w`, so a derived value
/// lands as the several coefficients and products it is made of.
fn accumulate_form(c: &Coord, w: F192, base: usize, form: &mut BusForm) {
    match c {
        Coord::Const(v) => form.constant += w.mul_base(*v),
        Coord::Col(i) => form.coeffs[*i - base] += w,
        Coord::Scaled(i, k) => form.coeffs[*i - base] += w.mul_base(*k),
        Coord::Prod(i, j, k) => form.prods.push((*i - base, *j - base, w.mul_base(*k))),
        Coord::Sum(cs) => {
            for c in cs {
                accumulate_form(c, w, base, form);
            }
        }
        Coord::Index | Coord::Public(_) => {
            unreachable!("a table's bus block carries no virtual coordinate")
        }
    }
}

/// Look up an already-recorded claim on `(col, point)`. Push and pull share
/// their GKR point, so a column read by both sides (or by two same-κ blocks of
/// one side) is streamed and opened ONCE.
fn known_claim(claims: &[ColumnClaim], col: usize, point: &[F192]) -> bool {
    claims.iter().any(|c| c.col == col && c.point == point)
}

/// Walk one side's blocks. A block owned by table `t` (with column base `base`)
/// accumulates into `forms[t]`, for the table sumcheck to settle; a framework block's
/// committed columns are evaluated at `ζ[..κ]` and each FRESH value is written onto the
/// stream and recorded as a claim, in block/coord order.
fn decompose_prove(
    blocks: &[Block],
    lay: &Layout,
    cols: &[&[F64]],
    zeta: &[F192],
    w: &[F192],
    beta: F192,
    owners: &[Option<(usize, usize)>],
    forms: &mut [BusForm],
    claims: &mut Vec<ColumnClaim>,
    ps: &mut ProverState,
) {
    assert_eq!(zeta.len(), lay.mu);
    let mut jobs: Vec<(usize, usize)> = Vec::new();
    for (b, blk) in blocks.iter().enumerate() {
        let kappa = blk.kappa;
        if let Some((t, base)) = owners[b] {
            let sel = lay.offsets[b] >> kappa;
            let sel_bits: Vec<F192> = (0..(lay.mu - kappa))
                .map(|k| F192::from(F64(((sel >> k) & 1) as u64)))
                .collect();
            let eq_hi = eq_eval(&sel_bits, &zeta[kappa..]);
            let form = &mut forms[t];
            form.constant += eq_hi * beta;
            for (i, c) in blk.coords.iter().enumerate() {
                accumulate_form(c, eq_hi * w[i], base, form);
            }
            continue;
        }
        for c in &blk.coords {
            if let Coord::Col(i) | Coord::Scaled(i, _) = c
                && !known_claim(claims, *i, &zeta[..kappa])
                && !jobs.contains(&(*i, kappa))
            {
                jobs.push((*i, kappa));
            }
        }
    }
    for (col, kappa) in jobs {
        let point = zeta[..kappa].to_vec();
        let value = mle_eval(cols[col], &point);
        ps.add_scalar(value);
        claims.push(ColumnClaim { col, point, value });
    }
}

/// One bus tree: its blocks, their layout, the fingerprint weights and `β`.
type Side<'a> = (&'a [Block], &'a Layout, &'a [F192], F192);

/// The bus trees in GKR order (push, pull, count), each its blocks, layout, fingerprint
/// weights and `β`. The count channel's leaf is the count itself (a single `Col`), so it
/// runs at [`count_weights`], `β = 0`, and its GKR root is the product of all counts.
fn sides<'a>(
    blocks: [&'a [Block]; N_BUS_TREES],
    lays: [&'a Layout; N_BUS_TREES],
    w: &'a [F192],
    count_w: &'a [F192],
    beta: F192,
) -> [Side<'a>; N_BUS_TREES] {
    [
        (blocks[0], lays[0], w, beta),
        (blocks[1], lays[1], w, beta),
        (blocks[2], lays[2], count_w, F192::ZERO),
    ]
}

/// The program's share of a bytecode leaf, `S = Σ_x α_x·P(ζ_lo, x)` over the slots `x` of the
/// stacked bytecode `P` (§sec:e2e-bc), reduced to one evaluation of `P`. The proof carries: `S`, a
/// sumcheck of [`BUS_BITS`] degree-two rounds over `x`, the low bit bound first, ending at
/// `r⃗`, then `P(ζ_lo, r⃗)`, whose product with `α̃(r⃗)` the verifier checks against the last round.
fn prove_bytecode_share(push: &[Block], zeta: &[F192], w: &[F192], public: &[&[F64]], ps: &mut ProverState) {
    let block = push
        .iter()
        .find(|blk| blk.coords.iter().any(|c| matches!(c, Coord::Public(_))))
        .expect("the push side seeds the bytecode");
    let zeta_lo = &zeta[..block.kappa];
    let mut slots: Vec<F192> = (0..1 << BUS_BITS)
        .map(|x| match block.coords.get(x) {
            Some(Coord::Public(s)) => mle_eval(public[*s], zeta_lo),
            _ => F192::ZERO,
        })
        .collect();
    let mut weights = w.to_vec();
    ps.add_scalar(weights.iter().zip(&slots).map(|(&a, &p)| a * p).sum());
    for _ in 0..BUS_BITS {
        let pairs = || weights.chunks_exact(2).zip(slots.chunks_exact(2));
        let c0: F192 = pairs().map(|(a, p)| a[0] * p[0]).sum();
        let c2: F192 = pairs().map(|(a, p)| (a[0] + a[1]) * (p[0] + p[1])).sum();
        let c1: F192 = pairs().map(|(a, p)| a[0] * (p[0] + p[1]) + (a[0] + a[1]) * p[0]).sum();
        ps.add_round_poly(&[c0, c1, c2], false);
        let r = ps.sample();
        let fold = |v: &[F192]| -> Vec<F192> { v.chunks_exact(2).map(|h| interp(h[0], h[1], r)).collect() };
        (weights, slots) = (fold(&weights), fold(&slots));
    }
    ps.add_scalar(slots[0]);
}

/// Everything the bus hands on: the framework blocks' column claims,
/// the shared GKR point (the table sumcheck's eq point), and
/// per tree the tables' forms.
pub(crate) struct BusProof {
    pub claims: Vec<ColumnClaim>,
    /// The GKR point ζ: the zerocheck reuses it, so no fresh point is sampled.
    pub point: Vec<F192>,
    /// `forms[tree][table]`, in GKR order ([`N_BUS_TREES`]).
    pub forms: [Vec<BusForm>; N_BUS_TREES],
}

/// Prove the bus balances; returns the per-column claims to open (§sec:leafstack). The
/// fingerprint follows the witness commitment (the only ordering the grand product
/// needs), and the block structure is public, so no shape is observed.
///
/// The proof carries, in order: the fingerprint `(α⃗, β)`; the
/// batched GKR ([`gkr::prove_products`]); the framework blocks' fresh column values; the
/// bytecode's share ([`prove_bytecode_share`]).
pub(crate) fn prove_balance(
    push: &[Block],
    pull: &[Block],
    count: &[Block],
    cols: &[&[F64]],
    stacked_bytecode: &[u64],
    owners: &[Vec<Option<(usize, usize)>>; 3],
    tables: &[(usize, usize)],
    ps: &mut ProverState,
) -> BusProof {
    // The columns [`Coord::Public`] names.
    let public: Vec<F64> = stacked_bytecode.iter().map(|&word| F64(word)).collect();
    let public: Vec<&[F64]> = public.chunks_exact(public.len() >> BUS_BITS).collect();
    let push_lay = layout(push);
    let pull_lay = layout(pull);
    let mut count_lay = layout(count);
    check_bus_shape(push, pull, &push_lay, &pull_lay, &count_lay);
    let w = ps.sample_vec(1 << BUS_BITS);
    let beta = ps.sample();
    let count_w = count_weights();
    // The leaves keep the all-one padding implicit; decomposition uses the full logical depth.
    count_lay.mu = push_lay.mu;
    let blocks = [push, pull, count];
    let lays = [&push_lay, &pull_lay, &count_lay];
    let sides = sides(blocks, lays, &w, &count_w, beta);
    let leaves = build_leaves(sides, cols, &public);
    // All three trees run as ONE RLC-batched GKR (equal μ: push/pull match
    // block-for-block, count is padded), so every claim lands on ONE point ζ.
    let bus_gkr = gkr::prove_products(leaves, ps);

    // Framework blocks keep their per-column claims (deduped: push/pull share ζ);
    // every table block becomes a form for the zerocheck instead.
    let mut claims: Vec<ColumnClaim> = Vec::new();
    // No table total travels: the verifier derives each tree's table share as `Ṽ₀(ζ)` less the
    // framework decomposition and the batch settles it. A transmitted total would appear in
    // exactly one check, which it could always be solved to satisfy, and would settle nothing.
    let mut forms = std::array::from_fn(|_| tables.iter().map(|&(_, n)| BusForm::new(n)).collect::<Vec<_>>());
    for (s, &(blocks, lay, a, g)) in sides.iter().enumerate() {
        decompose_prove(
            blocks,
            lay,
            cols,
            &bus_gkr.point,
            a,
            g,
            &owners[s],
            &mut forms[s],
            &mut claims,
            ps,
        );
    }
    prove_bytecode_share(push, &bus_gkr.point, &w, &public, ps);

    BusProof {
        claims,
        point: bus_gkr.point,
        forms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::field::g_pow;
    use primitives::rng::StdRng;

    /// A coordinate's value at row `z`, from its definition.
    fn coord_value(c: &Coord, cols: &[&[F64]], public: &[&[F64]], z: usize) -> F64 {
        match c {
            Coord::Index => g_pow(z),
            Coord::Public(s) => public[*s][z],
            c => c.value(&|i| cols[i][z]),
        }
    }

    /// The leaves by their definition, every block at its offset.
    fn naive_leaves(
        blocks: &[Block],
        lay: &Layout,
        cols: &[&[F64]],
        public: &[&[F64]],
        w: &[F192],
        beta: F192,
    ) -> Vec<F192> {
        let len = blocks.iter().map(|b| 1 << b.kappa).sum::<usize>().max(1);
        let mut leaves = vec![F192::ONE; len];
        for (b, blk) in blocks.iter().enumerate() {
            for z in 0..blk.rows {
                leaves[lay.offsets[b] + z] = blk
                    .coords
                    .iter()
                    .zip(w)
                    .fold(beta, |acc, (c, &wi)| acc + wi.mul_base(coord_value(c, cols, public, z)));
            }
        }
        leaves
    }

    /// The builder's leaves are their definitions.
    #[test]
    fn built_leaves_match_the_definition() {
        let mut rng = StdRng::seed_from_u64(0x9E37_79B9_7F4A_7C15);
        let columns: Vec<Vec<F64>> = (0..6).map(|_| (0..1 << 12).map(|_| rng.random()).collect()).collect();
        let cols: Vec<&[F64]> = columns.iter().map(Vec::as_slice).collect();
        let bytecode: Vec<F64> = (0..1 << 11).map(|_| rng.random()).collect();
        let public = [bytecode.as_slice()];
        let block = |kappa: usize, rows: usize, coords: Vec<Coord>| Block { kappa, rows, coords };
        use Coord::*;
        let wide = |count: Coord| {
            vec![
                Const(F64(5)),
                Index,
                count,
                Prod(0, 2, g_pow(1)),
                Sum(vec![Col(4), Scaled(5, g_pow(3))]),
            ]
        };
        let narrow = |count: Coord| vec![Const(F64(7)), Col(3), count, Public(0)];
        let push = vec![
            block(12, 3001, wide(Scaled(1, F64::G))),
            block(11, 1 << 11, narrow(Col(2))),
            block(2, 3, vec![Const(F64(1)), Col(4)]),
            block(0, 1, vec![Const(F64(2))]),
        ];
        let pull = vec![
            block(12, 3001, wide(Col(1))),
            block(11, 1 << 11, narrow(Scaled(2, F64::G))),
            block(1, 2, vec![Const(F64(3)), Col(0)]),
        ];
        let count = vec![block(12, 3001, vec![Col(1)]), block(11, 1 << 11, vec![Col(2)])];
        let lays = [&push, &pull, &count].map(|b| layout(b));
        let w: Vec<F192> = (0..1 << BUS_BITS).map(|_| rng.random()).collect();
        let count_w = count_weights();
        let beta = F192::new(27, 18, 9);
        let sides = sides(
            [&push, &pull, &count],
            [&lays[0], &lays[1], &lays[2]],
            &w,
            &count_w,
            beta,
        );
        let want = sides.map(|(blocks, lay, w, beta)| naive_leaves(blocks, lay, &cols, &public, w, beta));

        assert!(build_leaves(sides, &cols, &public) == want);
    }
}
