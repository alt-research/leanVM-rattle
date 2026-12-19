//! The batched entry points, over many states or inputs of one length. Here they work through them one at a time: the
//! original leanVM permutes two to eight at once in vector registers, with the same results.

use crate::{OUT_LEN, STATE_LANES, hash_from_state, keccak_f};
use core::ops::Range;

/// How many states the batched entry points permute at once. They take any count.
pub const fn lanes() -> usize {
    1
}

/// Keccak-f\[1600\] of every state in place.
pub fn keccak_f_many(states: &mut [[u64; STATE_LANES]]) {
    for state in states {
        keccak_f(state);
    }
}

/// The first of `nonces` that, XORed into lane `at` of `template`, leaves lane `out` of the permuted state zero under
/// `mask`.
pub fn first_nonce(template: &[u64; STATE_LANES], at: usize, nonces: Range<u64>, out: usize, mask: u64) -> Option<u64> {
    let mut nonce = nonces.start;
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
    for i in 0..n {
        let digest = hash_from_state(&data[i * len..][..len], state);
        out[i * OUT_LEN..][..OUT_LEN].copy_from_slice(&digest);
    }
}
