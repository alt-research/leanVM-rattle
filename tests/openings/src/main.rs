//! leanPCS commitments, claims, opening proofs and statements, which must be the original leanVM's, byte for byte.

#![forbid(unsafe_code)]

use katfile::{Record, Tally};
use lean_pcs::{LeanPcsClaim, commit, open, statement, verify};
use verifier::E;

/// Word `i` of the generated polynomial of `seed`.
fn word(seed: u64, i: u64) -> u64 {
    let mixed = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed.wrapping_mul(0xD1B5_4A32_D192_ED03);
    (mixed ^ mixed >> 29).wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

/// The point of `n` coordinates at which it is opened.
fn point(seed: u64, n: u64) -> Vec<E> {
    let limb = |i: u64| word(seed + 1000, i);
    (0..n)
        .map(|i| E::new(limb(3 * i), limb(3 * i + 1), limb(3 * i + 2)))
        .collect()
}

fn check(record: &Record, i: usize, tally: &mut Tally) -> LeanPcsClaim {
    let (n, seed) = (record.num("n"), record.num("seed") as u64);
    let committed = commit((0..1u64 << n).map(|i| word(seed, i)).collect());
    let commitment = committed.commitment();
    tally.check("root", i, commitment.root.0[..] == record.hex("root")[..]);
    let (claim, proof) = open(committed, &point(seed, n as u64));
    let encoded = claim.encode();
    tally.check("claim", i, encoded == record.hex("claim"));
    tally.check("decode", i, LeanPcsClaim::decode(&encoded).as_ref() == Some(&claim));
    tally.check("proof length", i, proof.len() == record.num("proof_len"));
    tally.check(
        "proof",
        i,
        keccak256::hash(&proof)[..] == record.hex("proof_digest")[..],
    );
    tally.check("verify", i, verify(&claim, &proof));
    // Damaged proofs and another claim are refused.
    for k in 0..32 {
        let mut damaged = proof.clone();
        damaged[k * (proof.len() - 1) / 31] ^= 1 << (k % 8);
        tally.check("damaged proof", i, !verify(&claim, &damaged));
    }
    tally.check("shorter proof", i, !verify(&claim, &proof[..proof.len() - 1]));
    let mut other = claim.clone();
    other.value += E::ONE;
    tally.check("another value", i, !verify(&other, &proof));
    claim
}

fn main() {
    let records = katfile::load_from_args();
    let mut tally = Tally::new();
    let mut claims = Vec::new();
    for (i, record) in records.iter().enumerate() {
        if record.has("statement") {
            let first = record.num("first");
            let of = statement(&claims[first..first + record.num("claims")]);
            tally.check(
                "statement",
                i,
                of.is_some_and(|of| of[..] == record.hex("statement")[..]),
            );
        } else {
            claims.push(check(record, i, &mut tally));
        }
    }
    tally.finish("openings");
}
