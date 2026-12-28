//! The Merkle tree over a codeword's rows, over a [`TreeHash`].
//!
//! A leaf is the hash of a fixed number of words: zeros, then one row. The zeros stand for interleaving lanes that
//! carry no data, and their whole blocks are one sponge state that every leaf starts from.

use fiat_shamir_prover::ProverState;
use primitives::field::{F64, F192};
use primitives::hash::{
    OUT_LEN, RATE, STATE_LANES, hash_many, hash_many_words_from_state, shake256_320_hash_many_from_state,
    shake256_320_hash_many_words_from_state, zero_prefix_state,
};

/// The leaves, and the pairs of nodes, that one task hashes.
const LEAVES: usize = 64;
const PAIRS: usize = 256;

/// Words of a hash block.
const RATE_WORDS: usize = RATE / 8;

/// The hash of a tree of `N`-byte digests, of Keccak-f\[1600\] sponges with the rate of Keccak-256, and how a root is
/// sent.
pub trait TreeHash<const N: usize>: 'static {
    /// The digest of each `len`-word input of `data`, `N` bytes each into `out`, the sponge starting from `state`,
    /// which has absorbed whole blocks ([`zero_prefix_state`]).
    fn hash_leaves(data: &[u64], len: usize, state: &[u64; STATE_LANES], out: &mut [u8]);

    /// The digest of each pair of `N`-byte digests in `children`, into `out`.
    fn hash_pairs(children: &[u8], out: &mut [u8]);

    /// Sends a root, which binds it.
    fn add_root(ps: &mut ProverState, root: &[u8; N]);
}

/// leanVM's trees, of Keccak-256.
pub struct Keccak256;

impl TreeHash<OUT_LEN> for Keccak256 {
    fn hash_leaves(data: &[u64], len: usize, state: &[u64; STATE_LANES], out: &mut [u8]) {
        hash_many_words_from_state(data, len, state, out);
    }

    fn hash_pairs(children: &[u8], out: &mut [u8]) {
        hash_many(children, 2 * OUT_LEN, out);
    }

    fn add_root(ps: &mut ProverState, root: &[u8; OUT_LEN]) {
        ps.add_root(root);
    }
}

/// The bytes of a digest of SHAKE256-320.
pub const SHAKE_320_LEN: usize = 40;

/// Trees of SHAKE256-320, of 40-byte digests.
pub struct Shake256_320;

impl TreeHash<SHAKE_320_LEN> for Shake256_320 {
    fn hash_leaves(data: &[u64], len: usize, state: &[u64; STATE_LANES], out: &mut [u8]) {
        shake256_320_hash_many_words_from_state(data, len, state, out);
    }

    fn hash_pairs(children: &[u8], out: &mut [u8]) {
        shake256_320_hash_many_from_state(children, 2 * SHAKE_320_LEN, &[0; STATE_LANES], out);
    }

    /// A root travels as two scalars: its first three words, then its last two and a zero word.
    fn add_root(ps: &mut ProverState, root: &[u8; SHAKE_320_LEN]) {
        let words = root.as_chunks::<8>().0;
        let word = |i: usize| u64::from_le_bytes(words[i]);
        ps.add_scalars(&[F192::new(word(0), word(1), word(2)), F192::new(word(3), word(4), 0)]);
    }
}

/// A full tree of `N`-byte digests: every level's, the leaves first and the root last.
pub struct MerkleTree<const N: usize> {
    num_leaves: usize,
    nodes: Vec<[u8; N]>,
}

impl<const N: usize> MerkleTree<N> {
    /// The tree of the hash `H` over the rows of `rows`, `row_words` each: leaf `i` hashes
    /// `zeros(leaf_words - row_words) ‖ row_i`.
    pub fn new<H: TreeHash<N>>(rows: &[F64], row_words: usize, leaf_words: usize) -> Self {
        assert!(0 < row_words && row_words <= leaf_words);
        let num_leaves = rows.len() / row_words;
        assert!(num_leaves.is_power_of_two() && rows.len() == num_leaves * row_words);

        let zeros = leaf_words - row_words;
        let state = zero_prefix_state(zeros / RATE_WORDS);
        // What is left of a leaf's image: the zero words of the block that the row starts in, then the row.
        let head = zeros % RATE_WORDS;

        let mut nodes = vec![[0; N]; 2 * num_leaves - 1];
        let (mut level, mut above) = nodes.split_at_mut(num_leaves);
        let leaves = level.chunks_mut(LEAVES).zip(rows.chunks(LEAVES * row_words));
        let image_words = head + row_words;
        parallel::for_each(leaves, |(digests, rows)| {
            // The task's images side by side, which the hash takes several of at once.
            let mut images = vec![0u64; digests.len() * image_words];
            for (image, row) in images.chunks_exact_mut(image_words).zip(rows.chunks_exact(row_words)) {
                for (to, word) in image[head..].iter_mut().zip(row) {
                    *to = word.0;
                }
            }
            H::hash_leaves(&images, image_words, &state, digests.as_flattened_mut());
        });
        while level.len() > 1 {
            let (parents, rest) = above.split_at_mut(level.len() / 2);
            let pairs = parents.chunks_mut(PAIRS).zip(level.chunks(2 * PAIRS));
            parallel::for_each(pairs, |(parents, children)| {
                // A parent is the hash of its two children's digests, left then right.
                H::hash_pairs(children.as_flattened(), parents.as_flattened_mut());
            });
            (level, above) = (parents, rest);
        }
        Self { num_leaves, nodes }
    }

    pub fn root(&self) -> [u8; N] {
        self.nodes[self.nodes.len() - 1]
    }

    /// Node `i` of `level`, the leaves at level 0.
    fn node(&self, level: usize, i: usize) -> [u8; N] {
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
    use primitives::hash::{hash, shake256};

    /// Every leaf hashes as its zero-extended row, however the zeros fall into blocks, and every node as its children.
    #[test]
    fn tree_matches_its_definition() {
        check::<OUT_LEN, Keccak256>(hash);
        check::<SHAKE_320_LEN, Shake256_320>(|image| {
            let mut digest = [0; SHAKE_320_LEN];
            shake256(&[image], &mut digest);
            digest
        });
    }

    fn check<const N: usize, H: TreeHash<N>>(hash: impl Fn(&[u8]) -> [u8; N]) {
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
            let tree = MerkleTree::<N>::new::<H>(&data, row_words, leaf_words);
            let mut level: Vec<[u8; N]> = data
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
                level = level.chunks(2).map(|pair| hash(pair.as_flattened())).collect();
                height += 1;
            }
            assert_eq!(tree.root(), level[0]);
        }
    }
}
