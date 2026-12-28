//! The README's example: four signatures in one proof. Run it with `cargo run --release --example aggregate`.

use lean_vm::{MAX_LOG_INV_RATE, OutputClaims, aggregate, lean_xmss};

fn main() {
    // Four signers sign the same message at leaf index 7, each with a key that has the leaf indices 0 to 7.
    let message = [42; lean_xmss::MESSAGE_LEN];
    let signed = (0..4)
        .map(|seed| {
            let key = lean_xmss::LeanXmssExpandedSecretKey::pruned(&[seed; lean_xmss::SECRET_KEY_LEN], 3).unwrap();
            (key.public_key(), message, lean_xmss::sign(&key, &message, 7))
        })
        .collect();

    // One proof for all of them. Anyone can check it against the public keys and messages in `claims`.
    let (claims, proof) = aggregate(&[], signed, vec![], vec![], None, OutputClaims::All, MAX_LOG_INV_RATE).unwrap();
    assert!(proof.verify(&claims));
    println!(
        "{} signatures, {} bytes",
        claims.lean_xmss.len(),
        proof.to_bytes().len()
    );
}
