//! Keccak-f\[1600\] of four states at once. Lane `i` of the four states is one vector of four words, and a round is
//! the round of [`permute`](crate::permute) on vectors, so each state comes out as it does there.
//!
//! Only builds with the `simd` feature have this module: Rattle's, whose library has the vector type, and a nightly
//! rustc's. The other builds permute one state at a time.

use crate::{END_BIT, RATE_LANES, RC, STATE_LANES};
use core::ops::Range;
use std::simd::prelude::*;

/// States that one permutation takes.
pub(crate) const WIDTH: usize = 4;

/// Lane `i` of each of the states.
type Lanes = u64x4;

/// The states, by lane.
type States = [Lanes; STATE_LANES];

#[inline(always)]
fn rol(x: Lanes, by: u64) -> Lanes {
    (x << by) | (x >> (64 - by))
}

/// The 24 rounds, in place: [`permute`](crate::permute::permute) on vectors.
fn permute(a: &mut States) {
    let mut c = [
        a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20],
        a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21],
        a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22],
        a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23],
        a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24],
    ];
    for rc in RC {
        let d = [
            c[4] ^ rol(c[1], 1),
            c[0] ^ rol(c[2], 1),
            c[1] ^ rol(c[3], 1),
            c[2] ^ rol(c[4], 1),
            c[3] ^ rol(c[0], 1),
        ];
        let rows = [
            [
                a[0] ^ d[0],
                rol(a[6] ^ d[1], 44),
                rol(a[12] ^ d[2], 43),
                rol(a[18] ^ d[3], 21),
                rol(a[24] ^ d[4], 14),
            ],
            [
                rol(a[3] ^ d[3], 28),
                rol(a[9] ^ d[4], 20),
                rol(a[10] ^ d[0], 3),
                rol(a[16] ^ d[1], 45),
                rol(a[22] ^ d[2], 61),
            ],
            [
                rol(a[1] ^ d[1], 1),
                rol(a[7] ^ d[2], 6),
                rol(a[13] ^ d[3], 25),
                rol(a[19] ^ d[4], 8),
                rol(a[20] ^ d[0], 18),
            ],
            [
                rol(a[4] ^ d[4], 27),
                rol(a[5] ^ d[0], 36),
                rol(a[11] ^ d[1], 10),
                rol(a[17] ^ d[2], 15),
                rol(a[23] ^ d[3], 56),
            ],
            [
                rol(a[2] ^ d[2], 62),
                rol(a[8] ^ d[3], 55),
                rol(a[14] ^ d[4], 39),
                rol(a[15] ^ d[0], 41),
                rol(a[21] ^ d[1], 2),
            ],
        ];
        c = [Lanes::splat(0); 5];
        for y in 0..5 {
            let [b0, b1, b2, b3, b4] = rows[y];
            let iota = Lanes::splat(if y == 0 { rc } else { 0 });
            let row = [
                b0 ^ (!b1 & b2) ^ iota,
                b1 ^ (!b2 & b3),
                b2 ^ (!b3 & b4),
                b3 ^ (!b4 & b0),
                b4 ^ (!b0 & b1),
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x];
                c[x] ^= row[x];
            }
        }
    }
}

/// The word that the first eight of `bytes` hold.
#[inline(always)]
fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Keccak-f\[1600\] of the states of each whole group of [`WIDTH`], in place. Gives the states that are left over.
pub(crate) fn permute_groups(states: &mut [[u64; STATE_LANES]]) -> &mut [[u64; STATE_LANES]] {
    let mut groups = states.chunks_exact_mut(WIDTH);
    for group in &mut groups {
        let mut a = [Lanes::splat(0); STATE_LANES];
        for i in 0..STATE_LANES {
            a[i] = Lanes::from_array([group[0][i], group[1][i], group[2][i], group[3][i]]);
        }
        permute(&mut a);
        for i in 0..STATE_LANES {
            let lane = a[i].to_array();
            for s in 0..WIDTH {
                group[s][i] = lane[s];
            }
        }
    }
    groups.into_remainder()
}

/// [`first_nonce`](crate::first_nonce) over the whole groups of [`WIDTH`] that `nonces` starts with: the first nonce
/// that passes, or else the nonce after the groups, where the search goes on.
pub(crate) fn first_nonce(
    template: &[u64; STATE_LANES],
    at: usize,
    nonces: Range<u64>,
    out: usize,
    mask: u64,
) -> Result<u64, u64> {
    let mut start = [Lanes::splat(0); STATE_LANES];
    for i in 0..STATE_LANES {
        start[i] = Lanes::splat(template[i]);
    }
    let mut nonce = nonces.start;
    while nonces.end.saturating_sub(nonce) >= WIDTH as u64 {
        let mut a = start;
        a[at] ^= Lanes::from_array([nonce, nonce + 1, nonce + 2, nonce + 3]);
        permute(&mut a);
        let lane = a[out].to_array();
        for s in 0..WIDTH {
            if lane[s] & mask == 0 {
                return Ok(nonce + s as u64);
            }
        }
        nonce += WIDTH as u64;
    }
    Err(nonce)
}

/// The first `N` bytes of each state, into `digests`.
fn digests_of<const N: usize>(a: &States, digests: &mut [u8]) {
    for l in 0..N / 8 {
        let lane = a[l].to_array();
        for s in 0..WIDTH {
            digests[s * N + 8 * l..][..8].copy_from_slice(&lane[s].to_le_bytes());
        }
    }
}

/// XORs the padding that starts with `first` into the final block, whose message ends with `words` whole words, and
/// permutes.
fn finish(a: &mut States, words: usize, partial: Lanes, partial_bytes: usize, first: u8) {
    a[words] ^= partial ^ Lanes::splat(u64::from(first) << (8 * partial_bytes));
    a[RATE_LANES - 1] ^= Lanes::splat(END_BIT);
    permute(a);
}

/// The bytes of `tail`, fewer than eight, as the low bytes of a word.
fn partial_word(tail: &[u8]) -> u64 {
    let mut word = 0;
    for (k, &byte) in tail.iter().enumerate() {
        word |= u64::from(byte) << (8 * k);
    }
    word
}

/// The batched hash of the whole groups of [`WIDTH`] inputs, with the padding that starts with `first` and digests of
/// `N` bytes ([`hash_many_from_state`](crate::hash_many_from_state)). Gives how many inputs that is: the first ones of
/// `data`, whose digests are then the first ones of `out`.
pub(crate) fn hash_groups<const N: usize>(
    data: &[u8],
    len: usize,
    state: &[u64; STATE_LANES],
    first: u8,
    out: &mut [u8],
) -> usize {
    let groups = out.len() / N / WIDTH;
    let mut start = [Lanes::splat(0); STATE_LANES];
    for i in 0..STATE_LANES {
        start[i] = Lanes::splat(state[i]);
    }
    for g in 0..groups {
        let inputs = &data[g * WIDTH * len..][..WIDTH * len];
        let (i0, rest) = inputs.split_at(len);
        let (i1, rest) = rest.split_at(len);
        let (i2, i3) = rest.split_at(len);
        let mut a = start;
        let mut at = 0;
        loop {
            // The whole words of the message that this block holds.
            let words = ((len - at) / 8).min(RATE_LANES);
            for l in 0..words {
                let from = at + 8 * l;
                a[l] ^= Lanes::from_array([
                    word(&i0[from..]),
                    word(&i1[from..]),
                    word(&i2[from..]),
                    word(&i3[from..]),
                ]);
            }
            at += 8 * words;
            if words < RATE_LANES {
                let partial = [
                    partial_word(&i0[at..]),
                    partial_word(&i1[at..]),
                    partial_word(&i2[at..]),
                    partial_word(&i3[at..]),
                ];
                finish(&mut a, words, Lanes::from_array(partial), len - at, first);
                break;
            }
            permute(&mut a);
        }
        digests_of::<N>(&a, &mut out[g * WIDTH * N..][..WIDTH * N]);
    }
    groups * WIDTH
}

/// [`hash_groups`] of inputs that are whole words ([`hash_many_words_from_state`](crate::hash_many_words_from_state)).
pub(crate) fn hash_word_groups<const N: usize>(
    data: &[u64],
    len: usize,
    state: &[u64; STATE_LANES],
    first: u8,
    out: &mut [u8],
) -> usize {
    let groups = out.len() / N / WIDTH;
    let mut start = [Lanes::splat(0); STATE_LANES];
    for i in 0..STATE_LANES {
        start[i] = Lanes::splat(state[i]);
    }
    for g in 0..groups {
        let inputs = &data[g * WIDTH * len..][..WIDTH * len];
        let (i0, rest) = inputs.split_at(len);
        let (i1, rest) = rest.split_at(len);
        let (i2, i3) = rest.split_at(len);
        let mut a = start;
        let mut at = 0;
        loop {
            let words = (len - at).min(RATE_LANES);
            for l in 0..words {
                a[l] ^= Lanes::from_array([i0[at + l], i1[at + l], i2[at + l], i3[at + l]]);
            }
            at += words;
            if words < RATE_LANES {
                finish(&mut a, words, Lanes::splat(0), 0, first);
                break;
            }
            permute(&mut a);
        }
        digests_of::<N>(&a, &mut out[g * WIDTH * N..][..WIDTH * N]);
    }
    groups * WIDTH
}
