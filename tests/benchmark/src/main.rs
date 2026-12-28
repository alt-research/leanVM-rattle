//! `aggregate_benchmark SIGNATURES LOG_INV_RATE [THREADS]`: the time to make one proof over that many leanXMSS
//! signatures, on that many threads or else one per processor, and to verify it.
//!
//! It is the work of `cargo leanvm-bench aggregate --xmss SIGNATURES --log-inv-rate LOG_INV_RATE` in the original: one
//! leaf, whose signers sign the same message. Signing and reading the guest are not in the times.

#![forbid(unsafe_code)]

use std::time::Instant;

use lean_vm::lean_xmss::{LeanXmssExpandedSecretKey, MESSAGE_LEN, SECRET_KEY_LEN, sign};
use lean_vm::{OutputClaims, aggregate};

/// A number on the command line, if it is there.
fn argument(i: usize) -> Option<usize> {
    Some(std::env::args().nth(i)?.parse().expect(USAGE))
}

const USAGE: &str = "usage: aggregate_benchmark SIGNATURES LOG_INV_RATE [THREADS]";

fn main() {
    let (signatures, log_inv_rate) = (argument(1).expect(USAGE), argument(2).expect(USAGE));
    let message = [7; MESSAGE_LEN];
    let mut signed = Vec::new();
    for signer in 0..signatures {
        let mut seed = [0; SECRET_KEY_LEN];
        seed[0] = (signer % 256) as u8;
        seed[1] = (signer / 256 % 256) as u8;
        seed[2] = (signer / 65536) as u8;
        let key = LeanXmssExpandedSecretKey::pruned(&seed, 3).expect("eight leaf indices");
        signed.push((key.public_key(), message, sign(&key, &message, 7)));
    }
    lean_vm::setup(argument(3).unwrap_or(0));

    let start = Instant::now();
    let (claims, proof) = aggregate(
        &[],
        signed,
        Vec::new(),
        Vec::new(),
        None,
        OutputClaims::All,
        log_inv_rate,
    )
    .expect("an aggregate");
    let proving = start.elapsed().as_millis();
    let start = Instant::now();
    assert!(proof.verify(&claims), "the aggregate verifies");
    let verifying = start.elapsed().as_millis();
    println!(
        "{signatures} signatures, rate 1/{}: proved in {proving} ms, verified in {verifying} ms, {} bytes",
        1usize << log_inv_rate,
        proof.to_bytes().len()
    );
}
