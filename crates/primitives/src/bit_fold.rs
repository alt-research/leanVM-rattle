//! Weighted sums of packed bit rows, the fold that turns witness bits into F192 values.
//!
//! A row is `8 * CHUNKS` bits and every bit carries a fixed F192 weight:
//!
//! ```text
//!     fold(row) = sum_{s : bit s of row is set} w_s
//! ```
//!
//! The map is GF(2)-linear in the row's bits, so it splits into one 8-bit piece per byte: a 256-entry subset-sum table
//! per byte of a row, and one lookup per byte.

use crate::field::F192;

/// Rows folded per call.
pub const BLOCK: usize = 64;

/// A byte's subset-sum table.
type Table = [F192; 256];

/// The weights of every bit of a row, prepared for folding.
#[derive(Clone, Debug)]
pub struct BitFold {
    /// One subset-sum table per byte of a row.
    tables: Vec<Table>,
}

impl BitFold {
    /// Prepare `weights`, one per bit of a row.
    ///
    /// # Panics
    ///
    /// Panics unless a row is 8, 16, 32, 64 or 128 bytes.
    pub fn new(weights: &[F192]) -> Self {
        let n_chunks = weights.len() / 8;
        assert!(
            weights.len() == 8 * n_chunks && n_chunks.is_power_of_two() && (8..=128).contains(&n_chunks),
            "a row is 8 to 128 bytes, a power of two"
        );
        Self {
            tables: lookup_tables(weights),
        }
    }

    /// Fold up to 64 rows split in two runs of bytes: `self` weighs the `A` bytes of `head_rows`, `tail` the `B` of `tail_rows`.
    /// Rows past the input fold to zero.
    #[inline]
    pub fn fold_block_pair<const A: usize, const B: usize>(
        &self,
        tail: &Self,
        head_rows: &[[u8; A]],
        tail_rows: &[[u8; B]],
        out: &mut [F192; BLOCK],
    ) {
        debug_assert!(A == self.tables.len() && B == tail.tables.len());
        assert!(head_rows.len() <= BLOCK && head_rows.len() == tail_rows.len());
        for ((o, head), tail_row) in out.iter_mut().zip(head_rows).zip(tail_rows) {
            *o = fold_row_lookup(&self.tables, head) + fold_row_lookup(&tail.tables, tail_row);
        }
        out[head_rows.len()..].fill(F192::ZERO);
    }

    /// Fold 64 rows given as byte columns: `cols[j][p]` is byte `j` of row `p`.
    ///
    /// This is the form [`crate::bits::bit_transpose_64bytes`] leaves a block of words in.
    #[inline]
    pub fn fold_columns<const CHUNKS: usize>(&self, cols: &[[u8; BLOCK]; CHUNKS], out: &mut [F192; BLOCK]) {
        assert_eq!(CHUNKS, self.tables.len());
        for (p, o) in out.iter_mut().enumerate() {
            *o = cols
                .iter()
                .zip(&self.tables)
                .map(|(col, sums)| sums[usize::from(col[p])])
                .sum();
        }
    }
}

/// One 256-entry subset-sum table per byte of a row: entry `[j][v]` sums the weights of the set bits of `v` at byte `j`.
fn lookup_tables(weights: &[F192]) -> Vec<Table> {
    weights
        .as_chunks::<8>()
        .0
        .iter()
        .map(|w| {
            let mut sums: Table = [F192::ZERO; 256];
            // Each entry adds its lowest set bit's weight to an entry already built.
            for v in 1..256usize {
                let low = v.isolate_lowest_one();
                sums[v] = sums[v ^ low] + w[low.trailing_zeros() as usize];
            }
            sums
        })
        .collect()
}

/// The fold of one row through the byte tables: one lookup and one XOR per byte.
#[inline(always)]
fn fold_row_lookup<const CHUNKS: usize>(tables: &[Table], row: &[u8; CHUNKS]) -> F192 {
    let tables: &[Table; CHUNKS] = tables.try_into().expect("one table per byte");
    row.iter().zip(tables).map(|(&v, sums)| sums[usize::from(v)]).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::StdRng;

    /// Every row width against the byte-table fold, the rows given as byte columns.
    #[test]
    fn fold_columns_matches_lookup() {
        fn check<const CHUNKS: usize>(rng: &mut StdRng) {
            let weights: Vec<F192> = (0..8 * CHUNKS).map(|_| rng.random()).collect();
            let (fold, tables) = (BitFold::new(&weights), lookup_tables(&weights));
            let rows: Vec<[u8; CHUNKS]> = (0..BLOCK).map(|_| rng.random()).collect();
            let cols: [[u8; BLOCK]; CHUNKS] = std::array::from_fn(|j| std::array::from_fn(|p| rows[p][j]));
            let mut out = [F192::ZERO; BLOCK];
            fold.fold_columns(&cols, &mut out);
            for (p, row) in rows.iter().enumerate() {
                assert_eq!(out[p], fold_row_lookup(&tables, row), "CHUNKS={CHUNKS}, row {p}");
            }
        }
        let mut rng = StdRng::seed_from_u64(0xB17_F01D);
        check::<8>(&mut rng);
        check::<16>(&mut rng);
        check::<32>(&mut rng);
        check::<64>(&mut rng);
        check::<128>(&mut rng);
    }

    /// Two runs of bytes against the byte-table folds of each, full and short blocks.
    #[test]
    fn fold_block_pair_matches_lookup() {
        let mut rng = StdRng::seed_from_u64(0x0009_A12B);
        let weights: Vec<F192> = (0..192).map(|_| rng.random()).collect();
        let (head, tail) = (BitFold::new(&weights[..128]), BitFold::new(&weights[128..]));
        let (head_tables, tail_tables) = (lookup_tables(&weights[..128]), lookup_tables(&weights[128..]));
        for len in [BLOCK, 5] {
            let head_rows: Vec<[u8; 16]> = (0..len).map(|_| rng.random()).collect();
            let tail_rows: Vec<[u8; 8]> = (0..len).map(|_| rng.random()).collect();
            let mut out = [F192::ZERO; BLOCK];
            head.fold_block_pair(&tail, &head_rows, &tail_rows, &mut out);
            for p in 0..len {
                let want = fold_row_lookup(&head_tables, &head_rows[p]) + fold_row_lookup(&tail_tables, &tail_rows[p]);
                assert_eq!(out[p], want, "len={len}, row {p}");
            }
        }
    }

    /// The byte tables against the definition: the sum of the weights of the set bits.
    #[test]
    fn lookup_matches_definition() {
        let mut rng = StdRng::seed_from_u64(0x5E7_B175);
        let weights: Vec<F192> = (0..64).map(|_| rng.random()).collect();
        let tables = lookup_tables(&weights);
        for _ in 0..64 {
            let row: [u8; 8] = rng.random();
            // Bit s of the row is bit s % 8 of byte s / 8.
            let direct = (0..64)
                .filter(|s| (row[s / 8] >> (s % 8)) & 1 == 1)
                .map(|s| weights[s])
                .sum();
            assert_eq!(fold_row_lookup(&tables, &row), direct, "row={row:02x?}");
        }
    }
}
