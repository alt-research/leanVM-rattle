//! The Keccak-f\[1600\] permutation on 64-bit words, straight-line but for the rounds.

use crate::{RC, STATE_LANES};

/// The column parities of `a`.
#[inline(always)]
fn parities(a: &[u64; STATE_LANES]) -> [u64; 5] {
    [
        a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20],
        a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21],
        a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22],
        a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23],
        a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24],
    ]
}

/// θ's effect on each column, from the column parities `c`.
#[inline(always)]
fn theta(c: &[u64; 5]) -> [u64; 5] {
    [
        c[4] ^ c[1].rotate_left(1),
        c[0] ^ c[2].rotate_left(1),
        c[1] ^ c[3].rotate_left(1),
        c[2] ^ c[4].rotate_left(1),
        c[3] ^ c[0].rotate_left(1),
    ]
}

/// The lanes before χ, by output row: the lanes π sends there, after θ, each rotated by its ρ.
#[inline(always)]
fn rho_pi(a: &[u64; STATE_LANES], d: &[u64; 5]) -> [[u64; 5]; 5] {
    [
        [
            a[0] ^ d[0],
            (a[6] ^ d[1]).rotate_left(44),
            (a[12] ^ d[2]).rotate_left(43),
            (a[18] ^ d[3]).rotate_left(21),
            (a[24] ^ d[4]).rotate_left(14),
        ],
        [
            (a[3] ^ d[3]).rotate_left(28),
            (a[9] ^ d[4]).rotate_left(20),
            (a[10] ^ d[0]).rotate_left(3),
            (a[16] ^ d[1]).rotate_left(45),
            (a[22] ^ d[2]).rotate_left(61),
        ],
        [
            (a[1] ^ d[1]).rotate_left(1),
            (a[7] ^ d[2]).rotate_left(6),
            (a[13] ^ d[3]).rotate_left(25),
            (a[19] ^ d[4]).rotate_left(8),
            (a[20] ^ d[0]).rotate_left(18),
        ],
        [
            (a[4] ^ d[4]).rotate_left(27),
            (a[5] ^ d[0]).rotate_left(36),
            (a[11] ^ d[1]).rotate_left(10),
            (a[17] ^ d[2]).rotate_left(15),
            (a[23] ^ d[3]).rotate_left(56),
        ],
        [
            (a[2] ^ d[2]).rotate_left(62),
            (a[8] ^ d[3]).rotate_left(55),
            (a[14] ^ d[4]).rotate_left(39),
            (a[15] ^ d[0]).rotate_left(41),
            (a[21] ^ d[1]).rotate_left(2),
        ],
    ]
}

/// The 24 rounds of θ, ρ, π, χ and ι, in place. The next round's column parities accumulate from the lanes χ writes.
pub(crate) fn permute(a: &mut [u64; STATE_LANES]) {
    let mut c = parities(a);
    for rc in RC {
        let rows = rho_pi(a, &theta(&c));
        c = [0; 5];
        for y in 0..5 {
            let [b0, b1, b2, b3, b4] = rows[y];
            let iota = if y == 0 { rc } else { 0 };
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
