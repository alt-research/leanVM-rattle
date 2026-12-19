//! Weighted sums over rows of `K` words, as `aggregation`'s deferred claims take them.

use primitives::field::{F64, F192, F192Unreduced};

/// `Σ_r weights[r] · rows[r]`, over the `weights.len()` rows of `K` words that `rows` holds end to end.
pub fn combine_rows(rows: &[u64], weights: &[F192]) -> Vec<F192> {
    let width = rows.len() / weights.len();
    assert_eq!(rows.len(), width * weights.len(), "whole rows");
    let mut sums = vec![F192Unreduced::ZERO; width];
    if width > 0 {
        for (row, weight) in rows.chunks_exact(width).zip(weights) {
            for (sum, &word) in sums.iter_mut().zip(row) {
                *sum ^= weight.mul_base_unreduced(F64(word));
            }
        }
    }
    sums.into_iter().map(F192Unreduced::reduce).collect()
}

/// Each row's dot product with `weights`, over the rows of `weights.len()` `K` words that `rows` holds end to end.
pub fn dot_rows(rows: &[u64], weights: &[F192]) -> Vec<F192> {
    assert!(rows.len().is_multiple_of(weights.len()), "whole rows");
    rows.chunks_exact(weights.len())
        .map(|row| {
            let mut sum = F192Unreduced::ZERO;
            for (&word, weight) in row.iter().zip(weights) {
                sum ^= weight.mul_base_unreduced(F64(word));
            }
            sum.reduce()
        })
        .collect()
}
