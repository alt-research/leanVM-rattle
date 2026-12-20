//! The layer prover.
//!
//! One layer makes three passes over the bits of the states it reduces to:
//!
//! 1. the product polynomial, before its evaluation point `s` is known;
//! 2. the first sumcheck rounds, over the packs of half a block, as sums of bit-level products;
//! 3. one field element per half block and position, for the rounds that remain.

use fiat_shamir_prover::ProverState;
use primitives::bit_fold::{BLOCK as ROWS, BitFold};
use primitives::field::{F192, F192Unreduced, Factor};
use primitives::multilinear::{eq_table, interp, poly_eval};
use verifier::keccak::{BITS, LOCAL_BITS, PACK, PRODUCT_BITS, along, layer_point, linear_transpose};

use crate::kernels::{
    GROUP, MIXED, MIXED_POINTS, PACKS, SKIP, TERNARY, WeightedBits, chi_product, embed, extend_group, product, ternary,
};
use crate::protocol::{Claim, chi_weights, mu_at};
use crate::witness::{Witness, words};

struct Layer<'a> {
    witness: &'a Witness,
    /// The round whose `chi` each segment's claim is on.
    rounds: Vec<usize>,
}

impl Layer<'_> {
    /// The sums that `f(scratch, sums, block, eq)` adds to, `n` of them, over each segment's written blocks, then its
    /// padding block once, standing for every block after them. `eq` is the block's entries in `table`, `entries` a
    /// block over the blocks then the segment: the padding block's are the sums over the blocks it stands for. Each
    /// thread has a `scratch()` of its own.
    fn sum_blocks<S: Send>(
        &self,
        table: &[F192],
        entries: usize,
        n: usize,
        scratch: impl Fn() -> S + Sync,
        f: impl Fn(&mut S, &mut [F192Unreduced], &[u64], &[F192]) + Sync,
    ) -> Vec<F192> {
        let (n_blocks, written) = (self.witness.shape.n_blocks(), self.witness.written());
        let runs = written + usize::from(written < n_blocks);
        let (totals, _) = parallel::fold(
            0..self.rounds.len() * runs,
            || (vec![F192Unreduced::ZERO; n], scratch()),
            |(totals, scratch), i| {
                let (segment, g) = (i / runs, i % runs);
                let block = self.witness.layer(self.rounds[segment], g);
                let eq = &table[segment * n_blocks * entries..][..n_blocks * entries][g * entries..];
                if g < written {
                    f(scratch, totals, block, &eq[..entries]);
                } else {
                    let mut sums = vec![F192::ZERO; entries];
                    for eq in eq.chunks_exact(entries) {
                        sums.iter_mut().zip(eq).for_each(|(sum, &eq)| *sum += eq);
                    }
                    f(scratch, totals, block, &sums);
                }
            },
            |(mut a, scratch), (b, _)| {
                a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
                (a, scratch)
            },
        );
        totals.into_iter().map(F192Unreduced::reduce).collect()
    }

    /// Per pack `q` of a block, the coefficients of
    /// `sum over blocks and positions of eq(point[5..], block) * weights[j] * product(q, j)`,
    /// where the product is `ones * u[j] + (ones + u[j + 1]) * u[j + 2]` on embeddings, the
    /// unprojected `chi`.
    ///
    /// Nothing here knows where the polynomials will be evaluated, so each product meets its
    /// weight by its digits ([`WeightedBits`]). The position weights are the same in every block, so only a block's sum
    /// over positions meets the block's weight.
    fn pack_products(&self, claim: &Claim) -> Vec<[F192; PRODUCT_BITS]> {
        let table = eq_table(&claim.point[SKIP + 1..]);
        let scratch = || (Rows::new(PACKS), WeightedBits::new());
        let totals = self.sum_blocks(
            &table,
            1,
            PACKS * PRODUCT_BITS,
            scratch,
            |(rows, sums), totals, block, eq| {
                for j in 0..BITS {
                    rows.set(j, &embed(words(block, j)));
                }
                for (q, totals) in totals.as_chunks_mut::<PRODUCT_BITS>().0.iter_mut().enumerate() {
                    sums.clear();
                    rows.for_each_row_position(q, |a, b, c, j| sums.add(chi_product(a, b, c), claim.weights[j]));
                    for (total, sum) in totals.iter_mut().zip(sums.bits()) {
                        *total ^= eq[0].mul_unreduced(sum);
                    }
                }
            },
        );
        totals.as_chunks().0.to_vec()
    }

    /// The layer's summand at `s`, extended over the packs of a group and summed over the groups:
    /// for every point `p` of `{0, 1, infinity}^SKIP`,
    /// `sum over groups of eq(point[SKIP..], group) * Q(p, group)`.
    ///
    /// A point at infinity in some variable keeps only the product `u[j + 1] * u[j + 2]`, summed
    /// here. A binary one is a pack, whose sum `binary` already holds. The packs of the padding
    /// block are all equal, so their extension vanishes there.
    fn skip_sums(&self, claim: &Claim, s: F192, binary: &[F192; GROUP]) -> Vec<F192> {
        // Each sum is a polynomial at `s`, by Horner: `s` is one factor of all its products.
        let s = Factor::new(s, usize::MAX);
        let at_s = |bits: &[F192]| bits.iter().rev().fold(F192::ZERO, |acc, &bit| s.mul(acc) + bit);
        let table = eq_table(&claim.point[SKIP..]);
        let scratch = || (Rows::new(2 * MIXED), WeightedBits::new());
        let totals = self.sum_blocks(&table, 2, MIXED, scratch, |(rows, sums), totals, block, eq| {
            for j in 0..BITS {
                let packs = embed(words(block, j));
                rows.set(j, &extend_group(&packs[..GROUP]));
                rows.set_from(MIXED, j, &extend_group(&packs[GROUP..]));
            }
            for (half, &eq) in eq.iter().enumerate() {
                for (p, total) in totals.iter_mut().enumerate() {
                    sums.clear();
                    rows.for_each_row_position(half * MIXED + p, |_, b, c, j| {
                        sums.add(product(b, c), claim.weights[j]);
                    });
                    *total ^= eq.mul_unreduced(at_s(&sums.bits()));
                }
            }
        });
        let mut out = vec![F192::ZERO; TERNARY];
        for (&p, &total) in MIXED_POINTS.iter().zip(&totals) {
            out[p] = total;
        }
        for (q, &value) in binary.iter().enumerate() {
            out[ternary(q)] = value;
        }
        out
    }

    /// The table the remaining rounds fold, a row per group: `T[j]`, the value at `s` of position
    /// `j`'s embeddings, folded over the group's packs at `challenges`. `mu` is each instance's embedding at `s`.
    fn table(&self, mu: &[F192; PACK], challenges: &[F192]) -> Table {
        let weights: Vec<F192> = eq_table(challenges)
            .iter()
            .flat_map(|&pack| mu.map(|mu| pack * mu))
            .collect();
        let fold = BitFold::new(&weights);
        let (written, n_blocks) = (self.witness.written(), self.witness.shape.n_blocks());
        let segments = self.rounds.iter().map(|&round| {
            let mut padding = Vec::new();
            if written < n_blocks {
                padding = vec![F192::ZERO; BITS];
                fill_row(&fold, self.witness.layer(round, written), 0, &mut padding);
            }
            Segment {
                live: vec![F192::ZERO; 2 * written * BITS],
                padding,
            }
        });
        let mut segments: Vec<Segment> = segments.collect();
        let rows = self.rounds.iter().zip(&mut segments).flat_map(|(&round, segment)| {
            let rows = segment.live.chunks_exact_mut(BITS).enumerate();
            rows.map(move |(row, out)| (round, row, out))
        });
        parallel::for_each(rows.collect::<Vec<_>>().into_iter(), |(round, row, out)| {
            fill_row(&fold, self.witness.layer(round, row / 2), row % 2, out);
        });
        // The rows of segments that do not exist are zero.
        segments.resize_with(1 << self.witness.shape.seg_log(), || Segment {
            live: Vec::new(),
            padding: vec![F192::ZERO; BITS],
        });
        Table {
            rows: 2 * n_blocks,
            segments,
        }
    }
}

/// A block's values by kind and then position, so that a pass over one kind reads its positions in order: a row for
/// each kind, such as a pack or a point of a group's extension.
struct Rows {
    values: Vec<u32>,
}

impl Rows {
    /// The words from one row to the next. A row is 100 cache lines, and one more keeps the rows, which a position's
    /// values are written across, from all landing in the same few sets of the cache.
    const STRIDE: usize = BITS + 16;

    fn new(rows: usize) -> Self {
        Self {
            values: vec![0; rows * Self::STRIDE],
        }
    }

    /// Position `j` of the first rows.
    fn set(&mut self, j: usize, values: &[u32]) {
        self.set_from(0, j, values);
    }

    /// Position `j` of the rows from `first` on.
    fn set_from(&mut self, first: usize, j: usize, values: &[u32]) {
        let rows = self.values[first * Self::STRIDE..].chunks_mut(Self::STRIDE);
        for (row, &value) in rows.zip(values) {
            row[j] = value;
        }
    }

    /// `f(a, b, c, j)` at every position `j` of one row: its own value and those of the next two lanes of its plane,
    /// at the same place in the lane, which `chi` mixes it with.
    fn for_each_row_position(&self, row: usize, mut f: impl FnMut(u32, u32, u32, usize)) {
        let lanes = self.values[row * Self::STRIDE..][..BITS].as_chunks::<64>().0;
        for (lane, a) in lanes.iter().enumerate() {
            let (x, plane) = (lane % 5, lane - lane % 5);
            let (b, c) = (&lanes[plane + (x + 1) % 5], &lanes[plane + (x + 2) % 5]);
            for z in 0..64 {
                f(a[z], b[z], c[z], 64 * lane + z);
            }
        }
    }
}

/// Writes the row of group `half` of a block: each position's 256 bits there, folded.
fn fill_row(fold: &BitFold, block: &[u64], half: usize, out: &mut [F192]) {
    let (mut cols, mut folded) = ([[0u8; ROWS]; 32], [F192::ZERO; ROWS]);
    for (lane, out) in out.chunks_exact_mut(ROWS).enumerate() {
        for z in 0..ROWS {
            for (w, word) in words(block, 64 * lane + z)[4 * half..][..4].iter().enumerate() {
                for (b, byte) in word.to_le_bytes().into_iter().enumerate() {
                    cols[8 * w + b][z] = byte;
                }
            }
        }
        fold.fold_columns(&cols, &mut folded);
        out.copy_from_slice(&folded);
    }
}

/// A segment's rows, [`BITS`] entries each: the `live` ones, then, if there are fewer than its table has, the padding
/// row that every later one equals.
struct Segment {
    live: Vec<F192>,
    padding: Vec<F192>,
}

impl Segment {
    fn row(&self, r: usize) -> &[F192] {
        self.live.get(r * BITS..(r + 1) * BITS).unwrap_or(&self.padding)
    }

    /// The pairs of rows that aren't both padding.
    fn live_pairs(&self) -> usize {
        (self.live.len() / BITS).div_ceil(2)
    }
}

/// The table the rounds after the bit-level ones fold, `rows` rows a segment.
struct Table {
    rows: usize,
    segments: Vec<Segment>,
}

impl Table {
    /// The sum of `eq * f(low, high)` over the pairs of rows that the next variable folds, `eq` being the table of the
    /// variables after it. A segment's pairs of padding rows are one, at the sum of their weights.
    fn sum_pairs<const N: usize>(&self, eq: &[F192], f: impl Fn(&[F192], &[F192]) -> [F192; N] + Sync) -> [F192; N] {
        let pairs = self.rows / 2;
        let mut tasks = Vec::new();
        for (segment, eq) in self.segments.iter().zip(eq.chunks_exact(pairs)) {
            let live = segment.live_pairs();
            tasks.extend((0..live).map(|k| (segment.row(2 * k), segment.row(2 * k + 1), eq[k])));
            if live < pairs {
                tasks.push((&segment.padding, &segment.padding, eq[live..].iter().sum()));
            }
        }
        parallel::fold(
            tasks.into_iter(),
            || [F192::ZERO; N],
            |sums, (low, high, eq)| {
                sums.iter_mut()
                    .zip(f(low, high))
                    .for_each(|(sum, value)| *sum += eq * value);
            },
            |a, b| std::array::from_fn(|k| a[k] + b[k]),
        )
    }

    /// Bind the next variable at `r`: the group, the block's, then, once a segment is down to one row, the segment's.
    fn fold(&mut self, r: F192) {
        let folded = |segment: &Segment| vec![F192::ZERO; segment.live_pairs() * BITS];
        let mut next: Vec<Vec<F192>> = self.segments.iter().map(folded).collect();
        let rows = self.segments.iter().zip(&mut next).flat_map(|(segment, next)| {
            let rows = next.chunks_exact_mut(BITS).enumerate();
            rows.map(move |(k, out)| (segment.row(2 * k), segment.row(2 * k + 1), out))
        });
        let r = Factor::new(r, usize::MAX);
        parallel::for_each(rows.collect::<Vec<_>>().into_iter(), |(low, high, out)| {
            for ((out, &low), &high) in out.iter_mut().zip(low).zip(high) {
                *out = r.interp(low, high);
            }
        });
        for (segment, next) in self.segments.iter_mut().zip(next) {
            segment.live = next;
        }
        self.rows /= 2;
        if self.rows == 1 {
            self.join();
        }
    }

    /// The segments' single rows as the rows of one segment.
    fn join(&mut self) {
        self.rows = self.segments.len();
        let live = self
            .segments
            .iter()
            .flat_map(|segment| segment.row(0))
            .copied()
            .collect();
        self.segments = vec![Segment {
            live,
            padding: Vec::new(),
        }];
    }
}

/// `F(t) = sum over positions of weights[j] * (kappa * t[j] + (kappa + t[j + 1]) * t[j + 2])`, a row's value.
fn row_value(weights: &[F192], kappa: F192, t: &[F192]) -> F192 {
    let mut sum = F192Unreduced::ZERO;
    for j in 0..BITS {
        let (t1, t2) = (t[along(j, 1)], t[along(j, 2)]);
        sum ^= weights[j].mul_unreduced(kappa * t[j] + (kappa + t1) * t2);
    }
    sum.reduce()
}

/// The quadratic part of [`row_value`] at `low + high`: the value at infinity of the pair.
fn row_infinity(weights: &[F192], low: &[F192], high: &[F192]) -> F192 {
    let mut sum = F192Unreduced::ZERO;
    for j in 0..BITS {
        let (j1, j2) = (along(j, 1), along(j, 2));
        sum ^= weights[j].mul_unreduced((low[j1] + high[j1]) * (low[j2] + high[j2]));
    }
    sum.reduce()
}

/// A round of the sumcheck over bit positions, on small tables, entry `j`
/// holding `w, t0, t1, t2` there: the coefficients of `sum_j w (kappa t0 + (kappa + t1) t2)` in
/// the variable being bound.
fn local_round(tables: &[[F192; 4]], kappa: F192) -> [F192; 4] {
    let mut h = [F192::ZERO; 4];
    for pair in tables.chunks_exact(2) {
        let [w, t0, t1, t2] = std::array::from_fn(|k| (pair[0][k], pair[0][k] + pair[1][k]));
        let u = (kappa + t1.0, t1.1);
        let a = [
            kappa * t0.0 + u.0 * t2.0,
            kappa * t0.1 + u.0 * t2.1 + u.1 * t2.0,
            u.1 * t2.1,
        ];
        h[0] += w.0 * a[0];
        h[1] += w.0 * a[1] + w.1 * a[0];
        h[2] += w.0 * a[2] + w.1 * a[1];
        h[3] += w.1 * a[2];
    }
    h
}

/// Prove one layer, as `crates/verifier`'s `keccak.rs` checks it: a claim on the states `step`
/// layers below the outputs becomes one on the states a layer further down.
pub fn prove_layer(ps: &mut ProverState, witness: &Witness, step: usize, claim: &Claim) -> Claim {
    let shape = witness.shape;
    let layer = Layer {
        witness,
        rounds: (0..shape.segments())
            .map(|segment| shape.round(segment, step))
            .collect(),
    };

    let per_pack = layer.pack_products(claim);
    let pack_weights = eq_table(&claim.point[..SKIP + 1]);
    let product: [F192; PRODUCT_BITS] =
        std::array::from_fn(|c| (0..PACKS).map(|q| pack_weights[q] * per_pack[q][c]).sum());
    ps.add_scalars(&product);
    // `s`, which generates `E`.
    let t = ps.sample();
    let s = F192::from(layer_point(verifier::E::new(t.c0, t.c1, t.c2)));
    let mu = mu_at(s);
    let kappa = mu.iter().sum();
    let mut value = poly_eval(&product, s);

    // The packs of a group, from sums of bit-level products. A pack's own sum is its product
    // polynomial at `s`, over both groups of the block.
    let half = claim.point[SKIP];
    let binary: [F192; GROUP] =
        std::array::from_fn(|q| interp(poly_eval(&per_pack[q], s), poly_eval(&per_pack[GROUP + q], s), half));
    let mut sums = layer.skip_sums(claim, s, &binary);
    let mut point = Vec::with_capacity(claim.point.len());
    for i in 0..SKIP {
        let later = eq_table(&claim.point[i + 1..SKIP]);
        let mut h = [F192::ZERO; 3];
        for (b, &eq) in later.iter().enumerate() {
            for (d, h) in h.iter_mut().enumerate() {
                *h += eq * sums[d + 3 * ternary(b)];
            }
        }
        let coeffs = [h[0], h[0] + h[1] + h[2], h[2]];
        let challenge = bind(ps, &coeffs, &mut value, &mut point);
        sums = sums
            .chunks_exact(3)
            .map(|v| v[0] + challenge * (v[0] + v[1]) + (challenge.square() + challenge) * v[2])
            .collect();
    }

    // The groups, blocks and segments, on a table of field elements.
    let mut table = layer.table(&mu, &point);
    for i in SKIP..claim.point.len() {
        let later = eq_table(&claim.point[i + 1..]);
        let [zero, infinity] = table.sum_pairs(&later, |low, high| {
            [
                row_value(&claim.weights, kappa, low),
                row_infinity(&claim.weights, low, high),
            ]
        });
        let coeffs = if claim.point[i].is_zero() {
            // The claim is `h(0)` alone, so `h(1)` is summed over the table.
            let [one] = table.sum_pairs(&later, |_, high| [row_value(&claim.weights, kappa, high)]);
            [zero, zero + infinity + one, infinity]
        } else {
            round_coefficients(zero, infinity, value, claim.point[i])
        };
        let challenge = bind(ps, &coeffs, &mut value, &mut point);
        table.fold(challenge);
    }
    // The one row left.
    let t0 = table.segments[0].row(0);
    if cfg!(test) {
        assert_eq!(value, row_value(&claim.weights, kappa, t0), "the rounds keep the claim");
    }

    // The bit positions. The cube's entries past the positions are zero,
    // so the tables hold only the positions, and a zero where a round's last pair needs one.
    let mut tables: Vec<[F192; 4]> = (0..BITS)
        .map(|j| [claim.weights[j], t0[j], t0[along(j, 1)], t0[along(j, 2)]])
        .collect();
    let mut local = Vec::with_capacity(LOCAL_BITS);
    for _ in 0..LOCAL_BITS {
        if tables.len() % 2 == 1 {
            tables.push([F192::ZERO; 4]);
        }
        let coeffs = local_round(&tables, kappa);
        ps.add_round_poly(&coeffs, false);
        let challenge = ps.sample();
        local.push(challenge);
        tables = tables
            .chunks_exact(2)
            .map(|pair| std::array::from_fn(|k| interp(pair[0][k], pair[1][k], challenge)))
            .collect();
    }
    let t = [1, 2, 3].map(|k| tables[0][k]);
    ps.add_scalars(&t);
    let beta = ps.sample();
    Claim {
        value: t[0] + beta * (t[1] + beta * t[2]),
        mu,
        point,
        weights: linear_transpose(&chi_weights(&eq_table(&local), beta)),
    }
}

/// Send a normalized round of the sumcheck over the packs and segments and bind its variable.
fn bind(ps: &mut ProverState, coeffs: &[F192; 3], value: &mut F192, point: &mut Vec<F192>) -> F192 {
    ps.add_round_poly(coeffs, true);
    let challenge = ps.sample();
    *value = poly_eval(coeffs, challenge);
    point.push(challenge);
    challenge
}

/// The coefficients of a round polynomial `h` from its values at `0` and infinity:
/// `(1 + r) h(0) + r h(1) = value` gives the value at one.
fn round_coefficients(zero: F192, infinity: F192, value: F192, r: F192) -> [F192; 3] {
    let (c0, c2) = (zero, infinity);
    // value = c0 + r (c1 + c2).
    let c1 = (value + c0) * r.inv() + c2;
    [c0, c1, c2]
}
