//! The Merkle tree over a codeword's rows.
//!
//! A leaf is the hash of a fixed number of words: zeros, then one row. The zeros stand for interleaving lanes that
//! carry no data, and their whole blocks are one sponge state that every leaf starts from.

use fiat_shamir_prover::merkle::{Hash, hash_pair};
use primitives::field::F64;
use primitives::hash::{RATE, hash_many_from_state, zero_prefix_state};

/// Words of a hash block.
const RATE_WORDS: usize = RATE / 8;

/// A full tree: every level's digests, the leaves first and the root last.
pub struct MerkleTree {
    num_leaves: usize,
    nodes: Vec<Hash>,
}

impl MerkleTree {
    /// The tree over the rows of `rows`, `row_words` each: leaf `i` hashes `zeros(leaf_words - row_words) ‖ row_i`.
    pub fn new(rows: &[F64], row_words: usize, leaf_words: usize) -> Self {
        assert!(0 < row_words && row_words <= leaf_words);
        let num_leaves = rows.len() / row_words;
        assert!(num_leaves.is_power_of_two() && rows.len() == num_leaves * row_words);

        let zeros = leaf_words - row_words;
        let state = zero_prefix_state(zeros / RATE_WORDS);
        // What is left of a leaf's image: the zeros of the block that the row starts in, then the row.
        let head = 8 * (zeros % RATE_WORDS);
        let mut image = vec![0u8; head + 8 * row_words];

        let mut nodes = Vec::with_capacity(2 * num_leaves - 1);
        for row in rows.chunks_exact(row_words) {
            for (bytes, word) in image[head..].chunks_exact_mut(8).zip(row) {
                bytes.copy_from_slice(&word.0.to_le_bytes());
            }
            let mut digest = [0; 32];
            hash_many_from_state(&image, image.len(), &state, &mut digest);
            nodes.push(digest);
        }
        let (mut start, mut len) = (0, num_leaves);
        while len > 1 {
            for i in 0..len / 2 {
                nodes.push(hash_pair(&nodes[start + 2 * i], &nodes[start + 2 * i + 1]));
            }
            start += len;
            len /= 2;
        }
        Self { num_leaves, nodes }
    }

    pub fn root(&self) -> Hash {
        self.nodes[self.nodes.len() - 1]
    }

    /// Node `i` of `level`, the leaves at level 0.
    fn node(&self, level: usize, i: usize) -> Hash {
        self.nodes[2 * self.num_leaves - ((2 * self.num_leaves) >> level) + i]
    }

    /// The opening of `positions`, whose rows travel as the words that `row` gives.
    pub fn open<'a>(&self, positions: &[usize], row: impl Fn(usize) -> &'a [F64]) -> Vec<u8> {
        fiat_shamir_prover::merkle::open(
            self.num_leaves,
            positions,
            |level, i| self.node(level, i),
            |q| row(q).iter().map(|word| word.0),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::hash::hash;

    /// Every leaf hashes as its zero-extended row, however the zeros fall into blocks, and every node as its children.
    #[test]
    fn tree_matches_its_definition() {
        for (num_leaves, row_words, leaf_words) in [
            (1usize, 4usize, 4usize),
            (2, 6, 6),
            (8, 64, 64),
            (64, 37, 64),
            (64, 1, 64),
            // Zeros of exactly one, two and three blocks.
            (16, 47, 64),
            (16, 30, 64),
            (16, 13, 64),
            (32, 5, 8),
            (256, 61, 64),
            (64, 7, 40),
        ] {
            let data: Vec<F64> = (0..row_words * num_leaves)
                .map(|i| F64((i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
                .collect();
            let tree = MerkleTree::new(&data, row_words, leaf_words);
            let mut level: Vec<Hash> = data
                .chunks(row_words)
                .map(|row| {
                    let mut image = vec![0u8; 8 * (leaf_words - row_words)];
                    image.extend(row.iter().flat_map(|word| word.0.to_le_bytes()));
                    hash(&image)
                })
                .collect();
            let mut height = 0;
            loop {
                for (i, want) in level.iter().enumerate() {
                    assert_eq!(
                        tree.node(height, i),
                        *want,
                        "{num_leaves} leaves, level {height}, node {i}"
                    );
                }
                if level.len() == 1 {
                    break;
                }
                level = level.chunks(2).map(|pair| hash_pair(&pair[0], &pair[1])).collect();
                height += 1;
            }
            assert_eq!(tree.root(), level[0]);
        }
    }
}
