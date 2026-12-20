//! The grand product via GKR (§sec:gkr): given leaves `v_0…v_{2^μ-1}`, prove the
//! root `P = ∏ v_k` of the product tree, reducing the root to one leaf evaluation
//! `Ṽ_0(ζ)`. Two binary levels are contracted at a time: a radix-four layer has
//! relation `V_i(x)=∏_{a,b∈{0,1}}V_{i-2}(a,b,x)`. Its normalized eq-trick
//! sumcheck has degree four. An odd-depth tree starts with one binary layer.
//! Leaves and every layer are `E`-valued (the bus fingerprints mix `K`-columns
//! into `E` upstream, [`crate::leaf`]).
//!
//! A level stores a prefix of its values: every value past it is the identity.

use fiat_shamir_prover::ProverState;
use primitives::field::{F192, F192Unreduced, Factor};
use primitives::multilinear::{eq_table, interp};
use verifier::N_BUS_TREES;

/// The four-tuples of values, or the pairs of them, that one task takes.
const GRAIN: usize = 1 << 9;

/// The level two above `current`: the product of each four-tuple, an incomplete last one
/// padded with the identity.
fn next_level(current: &[F192]) -> Vec<F192> {
    parallel::map_collect(current.len().div_ceil(4), GRAIN, |i| {
        current[4 * i..].iter().take(4).product()
    })
}

/// The levels consumed by radix four: `0,2,4,…`, plus a final
/// binary root when the logical depth is odd.
fn build_levels(leaves: Vec<F192>, mu: usize) -> Vec<Vec<F192>> {
    let mut levels: Vec<Vec<F192>> = (0..=mu).map(|_| Vec::new()).collect();
    levels[0] = leaves;
    let mut level = 0;
    while level + 2 <= mu {
        levels[level + 2] = next_level(&levels[level]);
        level += 2;
    }
    if level < mu {
        levels[mu] = vec![levels[level].iter().product()];
    }
    levels
}

/// The message terms of one pair, from each child's line `[value at 0, slope]`.
fn quartic_summand([[g0, s0], [g1, s1], [g2, s2], [g3, s3]]: [[F192; 2]; 4]) -> [F192; 4] {
    // Each half's product, a quadratic, by Karatsuba.
    let quadratic = |a: F192, da: F192, b: F192, db: F192| {
        let (zero, two) = (a * b, da * db);
        [zero, (a + da) * (b + db) + zero + two, two]
    };
    let [l0, l1, l2] = quadratic(g0, s0, g1, s1);
    let [r0, r1, r2] = quadratic(g2, s2, g3, s3);
    let (c0, c2, c4) = (l0 * r0, l1 * r1, l2 * r2);
    let at_one = (l0 + l1 + l2) * (r0 + r1 + r2);
    [
        c0 + at_one,
        (l0 + l2) * (r0 + r2) + c0 + c4 + c2,
        (l1 + l2) * (r1 + r2) + c2 + c4,
        c4,
    ]
}

/// The identity four-tuple.
const ONES: [F192; 4] = [F192::ONE; 4];

/// Two binary product levels contracted into one degree-four layer.
struct Layer {
    /// Each row's four children. `rows` stores a prefix; every omitted row is the identity four-tuple.
    rows: Vec<[F192; 4]>,
}

impl Layer {
    fn new(values: &[F192]) -> Self {
        let value = |i: usize| values.get(i).copied().unwrap_or(F192::ONE);
        let row = |i: usize| std::array::from_fn(|child| value(4 * i + child));
        Self {
            rows: parallel::map_collect(values.len().div_ceil(4), 8 * GRAIN, row),
        }
    }

    /// Pair `i` of the rows the next variable folds, a missing last row the identity.
    fn pair(&self, i: usize) -> ([F192; 4], [F192; 4]) {
        (self.rows[2 * i], self.rows.get(2 * i + 1).copied().unwrap_or(ONES))
    }

    /// `(q(0)+q(1), [X²]q, [X³]q, [X⁴]q)`, each pair weighted by its entry of `eq`. A pair of identity rows adds
    /// nothing.
    fn round_message(&self, eq: &[F192]) -> [F192; 4] {
        let eq = &eq[..self.rows.len().div_ceil(2)];
        let message = parallel::fold(
            eq.chunks(GRAIN).enumerate(),
            || [F192Unreduced::ZERO; 4],
            |message, (task, eq)| {
                for (i, weight) in (task * GRAIN..).zip(eq) {
                    let (low, high) = self.pair(i);
                    if low == ONES && high == ONES {
                        continue;
                    }
                    let terms = quartic_summand(std::array::from_fn(|child| [low[child], low[child] + high[child]]));
                    for (sum, term) in message.iter_mut().zip(terms) {
                        *sum ^= weight.mul_unreduced(term);
                    }
                }
            },
            |a, b| std::array::from_fn(|k| a[k] ^ b[k]),
        );
        message.map(F192Unreduced::reduce)
    }

    fn fold(&mut self, challenge: F192) {
        let challenge = Factor::new(challenge, 2 * self.rows.len());
        self.rows = parallel::map_collect(self.rows.len().div_ceil(2), GRAIN, |i| {
            let (low, high) = self.pair(i);
            std::array::from_fn(|child| challenge.interp(low[child], high[child]))
        });
    }

    /// The one row left.
    fn children(&self) -> [F192; 4] {
        assert_eq!(self.rows.len(), 1);
        self.rows[0]
    }
}

/// The result of a batched grand-product proof: the leaf evaluations, all reduced to one shared point.
pub struct Products {
    pub point: Vec<F192>,
    pub values: [F192; N_BUS_TREES],
}

/// `Σ_t λ^t message_t`, by Horner.
fn batch(messages: [[F192; 4]; N_BUS_TREES], lambda: F192) -> [F192; 4] {
    std::array::from_fn(|k| {
        messages
            .iter()
            .rev()
            .fold(F192::ZERO, |acc, message| message[k] + lambda * acc)
    })
}

/// Prove the bus's identity-padded grand products as one RLC-batched radix-four GKR: push, pull, then count. Push
/// and pull have one product by construction, so one root is sent for both, then the count's.
///
/// Per layer: the combiner `λ`, the sumcheck rounds (each its coefficients `c1..c4`, then its challenge), the trees'
/// children, then `y`.
pub(crate) fn prove_products(leaves: [Vec<F192>; N_BUS_TREES], ps: &mut ProverState) -> Products {
    let mu = crate::log2_ceil_usize(leaves[0].len());
    assert!(
        leaves.iter().all(|tree| !tree.is_empty() && tree.len() <= 1 << mu),
        "batched trees must be nonempty prefixes of the first tree's logical tree"
    );
    let mut levels = leaves.map(|tree| build_levels(tree, mu));
    let roots: [F192; N_BUS_TREES] = std::array::from_fn(|tree| levels[tree][mu][0]);
    assert_eq!(roots[0], roots[1], "push and pull products must agree");
    ps.add_scalar(roots[0]);
    ps.add_scalar(roots[2]);
    let mut point = Vec::new();
    let mut values = roots;

    let mut level = mu;
    while level > 0 {
        let lambda = ps.sample();
        if level % 2 == 1 {
            // Only the root-most layer may be binary.
            assert_eq!(level, mu);
            let tails: [[F192; 2]; N_BUS_TREES] = std::array::from_fn(|tree| {
                let below = &levels[tree][level - 1];
                [below[0], below.get(1).copied().unwrap_or(F192::ONE)]
            });
            for tail in &tails {
                ps.add_scalars(tail);
            }
            let challenge = ps.sample();
            for (value, [left, right]) in values.iter_mut().zip(tails) {
                *value = interp(left, right, challenge);
            }
            point = vec![challenge];
            level -= 1;
            continue;
        }

        let mut trees: [Layer; N_BUS_TREES] =
            std::array::from_fn(|tree| Layer::new(&std::mem::take(&mut levels[tree][level - 2])));
        let round_count = mu - level;
        let mut round_point = Vec::with_capacity(round_count);
        // Round `j` weights its pairs by `eq(point[1 + j..], ·)`.
        let mut eq = eq_table(point.get(1..).unwrap_or_default());
        for _ in 0..round_count {
            let mut coeffs = batch(std::array::from_fn(|tree| trees[tree].round_message(&eq)), lambda);
            // The message holds `q(0) + q(1)`, the wire carries `c1`. This is
            // `ProverState::add_round_poly(_, true)` bar its dropped `c0`, which the
            // claim fixes and the prover therefore never forms.
            coeffs[0] = coeffs[0] + coeffs[1] + coeffs[2] + coeffs[3];
            ps.add_scalars(&coeffs);
            let challenge = ps.sample();
            round_point.push(challenge);
            for tree in &mut trees {
                tree.fold(challenge);
            }
            // `eq(r, 0) + eq(r, 1) = 1`, so summing each pair drops the low variable.
            eq = parallel::map_collect(eq.len().div_ceil(2), 8 * GRAIN, |i| eq[2 * i..].iter().take(2).sum());
        }

        for tree in &trees {
            ps.add_scalars(&tree.children());
        }
        let low_challenge = ps.sample();
        let high_challenge = ps.sample();
        for (value, tree) in values.iter_mut().zip(&trees) {
            let tail = tree.children();
            *value = interp(
                interp(tail[0], tail[1], low_challenge),
                interp(tail[2], tail[3], low_challenge),
                high_challenge,
            );
        }
        point = vec![low_challenge, high_challenge];
        point.extend_from_slice(&round_point);
        level -= 2;
    }

    Products { point, values }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::to_scalar;

    fn mle_eval_e(table: &[F192], point: &[F192]) -> F192 {
        assert_eq!(table.len(), 1 << point.len());
        let mut folded = table.to_vec();
        for &challenge in point {
            let half = folded.len() / 2;
            for row in 0..half {
                folded[row] = interp(folded[2 * row], folded[2 * row + 1], challenge);
            }
            folded.truncate(half);
        }
        folded[0]
    }

    fn element(i: usize, salt: usize) -> F192 {
        F192::new((17 * i + salt + 1) as u64, (i * i + 3) as u64, (i ^ salt) as u64)
    }

    #[test]
    fn quartic_round_message_matches_direct_evaluation() {
        for width in [2, 4, 8, 16, 1 << 9] {
            let below: Vec<F192> = (0..4 * width).map(|i| element(i, width)).collect();
            let layer = Layer::new(&below);
            let point: Vec<F192> = (0..width.ilog2() - 1).map(|i| element(31 * i as usize, 5)).collect();
            let equality = eq_table(&point);
            let [difference, c2, c3, c4] = layer.round_message(&equality);
            let direct = |point: F192| {
                (0..width / 2)
                    .map(|row| {
                        let values: [F192; 4] = std::array::from_fn(|child| {
                            interp(layer.rows[2 * row][child], layer.rows[2 * row + 1][child], point)
                        });
                        equality[row] * values.iter().product::<F192>()
                    })
                    .sum::<F192>()
            };
            let c0 = direct(F192::ZERO);
            let c1 = difference + c2 + c3 + c4;
            for point in [F192::ZERO, F192::ONE, F192::Y, F192::Y.square()] {
                assert_eq!(
                    c0 + point * (c1 + point * (c2 + point * (c3 + point * c4))),
                    direct(point)
                );
            }
        }
    }

    fn product(lane: &[F192]) -> F192 {
        lane.iter().copied().product()
    }

    /// Rescale lane 1's last leaf so its product matches lane 0's, as the bus's two sides do.
    fn balance(leaves: &mut [Vec<F192>; 3]) {
        let last = leaves[1].len() - 1;
        leaves[1][last] = F192::ONE;
        leaves[1][last] = product(&leaves[0]) * product(&leaves[1]).inv();
    }

    #[test]
    fn radix_four_claims_are_true_at_even_and_odd_depths() {
        for mu in 0..=10 {
            let mut leaves: [Vec<F192>; 3] = [0, 1, 2].map(|lane| {
                (0..1usize << mu)
                    .map(|row| {
                        F192::new(
                            (1 + row + lane * 100_003) as u64,
                            (row + lane) as u64,
                            (row * lane) as u64,
                        )
                    })
                    .collect()
            });
            balance(&mut leaves);
            let mut ps = ProverState::from_label(b"radix-four-gkr-test");
            let proved = prove_products(leaves.each_ref().map(|l| l.to_vec()), &mut ps);
            let proof = ps.into_proof();
            assert_eq!(
                proof[..48],
                [product(&leaves[0]), product(&leaves[2])]
                    .map(|x| to_scalar(&x).to_bytes())
                    .concat()
            );
            for lane in 0..3 {
                assert_eq!(proved.values[lane], mle_eval_e(&leaves[lane], &proved.point));
            }
        }
    }

    #[test]
    fn implicit_identity_suffix_matches_dense_padding() {
        for mu in 3..=10 {
            let lengths = [(1usize << mu) - 3, (1usize << (mu - 1)) + 1, (1usize << (mu - 2)) + 3];
            let mut leaves: [Vec<F192>; 3] = std::array::from_fn(|lane| {
                (0..lengths[lane])
                    .map(|row| {
                        F192::new(
                            (3 + row + lane * 10_007) as u64,
                            (row + lane) as u64,
                            (row ^ lane) as u64,
                        )
                    })
                    .collect()
            });
            balance(&mut leaves);
            let dense = leaves.each_ref().map(|lane| {
                let mut padded = lane.clone();
                padded.resize(1 << mu, F192::ONE);
                padded
            });
            let mut sparse_ps = ProverState::from_label(b"sparse-radix-four-gkr-test");
            let proved = prove_products(leaves.each_ref().map(|l| l.to_vec()), &mut sparse_ps);
            for lane in 0..3 {
                assert_eq!(proved.values[lane], mle_eval_e(&dense[lane], &proved.point));
            }
            let proof = sparse_ps.into_proof();
            assert_eq!(
                proof[..48],
                [product(&dense[0]), product(&dense[2])]
                    .map(|x| to_scalar(&x).to_bytes())
                    .concat()
            );
            let mut dense_ps = ProverState::from_label(b"sparse-radix-four-gkr-test");
            let dense_proved = prove_products(dense.each_ref().map(|l| l.to_vec()), &mut dense_ps);
            assert_eq!(dense_proved.point, proved.point);
            assert_eq!(dense_proved.values, proved.values);
            assert_eq!(dense_ps.into_proof(), proof);
        }
    }
}
