//! The batched entry points, over many states or inputs of one length. With the `simd` feature they permute four
//! states at once in vector registers (see `wide`), and whatever is left over one at a time. Without it they work
//! through them all one at a time. The results are the same: the original leanVM permutes two to eight at once.

#[cfg(feature = "simd")]
use crate::wide as groups;
use crate::{OUT_LEN, STATE_LANES, hash_from_state, hash_words_from_state, keccak_f};
use core::ops::Range;

/// What a build with no vector type does for the groups of states: nothing, which leaves every state to the loops
/// that take one at a time.
#[cfg(not(feature = "simd"))]
mod groups {
    use crate::STATE_LANES;
    use core::ops::Range;

    pub(crate) const WIDTH: usize = 1;

    pub(crate) fn permute_groups(states: &mut [[u64; STATE_LANES]]) -> &mut [[u64; STATE_LANES]] {
        states
    }

    pub(crate) fn first_nonce(
        _: &[u64; STATE_LANES],
        _: usize,
        nonces: Range<u64>,
        _: usize,
        _: u64,
    ) -> Result<u64, u64> {
        Err(nonces.start)
    }

    pub(crate) fn hash_groups(_: &[u8], _: usize, _: &[u64; STATE_LANES], _: &mut [u8]) -> usize {
        0
    }

    pub(crate) fn hash_word_groups(_: &[u64], _: usize, _: &[u64; STATE_LANES], _: &mut [u8]) -> usize {
        0
    }
}

/// How many states the batched entry points permute at once. They take any count.
pub const fn lanes() -> usize {
    groups::WIDTH
}

/// Keccak-f\[1600\] of every state in place.
pub fn keccak_f_many(states: &mut [[u64; STATE_LANES]]) {
    for state in groups::permute_groups(states) {
        keccak_f(state);
    }
}

/// The first of `nonces` that, XORed into lane `at` of `template`, leaves lane `out` of the permuted state zero under
/// `mask`.
pub fn first_nonce(template: &[u64; STATE_LANES], at: usize, nonces: Range<u64>, out: usize, mask: u64) -> Option<u64> {
    let mut nonce = match groups::first_nonce(template, at, nonces.clone(), out, mask) {
        Ok(found) => return Some(found),
        Err(next) => next,
    };
    while nonce < nonces.end {
        let mut state = *template;
        state[at] ^= nonce;
        keccak_f(&mut state);
        if state[out] & mask == 0 {
            return Some(nonce);
        }
        nonce += 1;
    }
    None
}

/// Batched Keccak-256 of `data` split into `len`-byte inputs, writing one 32-byte digest per input to `out`.
pub fn hash_many(data: &[u8], len: usize, out: &mut [u8]) {
    hash_many_from_state(data, len, &[0; STATE_LANES], out);
}

/// [`hash_many`] continued from one sponge state shared by every input, which has absorbed whole blocks (see
/// [`zero_prefix_state`](crate::zero_prefix_state)). Byte-identical to hashing each full image.
pub fn hash_many_from_state(data: &[u8], len: usize, state: &[u64; STATE_LANES], out: &mut [u8]) {
    let n = out.len() / OUT_LEN;
    assert_eq!((data.len(), out.len()), (n * len, n * OUT_LEN));
    for i in groups::hash_groups(data, len, state, out)..n {
        let digest = hash_from_state(&data[i * len..][..len], state);
        out[i * OUT_LEN..][..OUT_LEN].copy_from_slice(&digest);
    }
}

/// [`hash_many_from_state`] of inputs that are whole words: `data` is `len` words for each input, and an input's
/// bytes are its words' in little-endian order. It reads the words as the sponge's lanes, with no bytes in between.
pub fn hash_many_words_from_state(data: &[u64], len: usize, state: &[u64; STATE_LANES], out: &mut [u8]) {
    let n = out.len() / OUT_LEN;
    assert_eq!((data.len(), out.len()), (n * len, n * OUT_LEN));
    for i in groups::hash_word_groups(data, len, state, out)..n {
        let digest = hash_words_from_state(&data[i * len..][..len], state);
        out[i * OUT_LEN..][..OUT_LEN].copy_from_slice(&digest);
    }
}
