//! `secret_timing OPERATION OUTPUT`: one operation with the secret key that standard input holds, 32 bytes.
//!
//! `tools/timing/check.sh` runs it under Valgrind, with those bytes marked, to find what depends on them. `OUTPUT` is
//! the file for the public key, or for the signature or the proof. Everything else is fixed and public.

#![forbid(unsafe_code)]

use std::io::Read;

use lean_sphincs::LeanSphincsExpandedSecretKey;
use lean_vrf::VrfKey;
use lean_xmss::LeanXmssExpandedSecretKey;

/// What is signed.
const MESSAGE: [u8; 40] = [7; 40];

fn main() {
    let usage = "usage: secret_timing OPERATION OUTPUT";
    let operation = std::env::args().nth(1).expect(usage);
    let output = std::env::args().nth(2).expect(usage);
    let mut seed = [0; 32];
    std::io::stdin()
        .read_exact(&mut seed)
        .expect("a secret key of 32 bytes");

    let xmss = |b| LeanXmssExpandedSecretKey::pruned(&seed, b).expect("b is at most 32");
    let vrf = || VrfKey::pruned(seed, 100..=1123).expect("a range of slots");
    let out = match operation.as_str() {
        "xmss-key" => xmss(4).public_key().to_bytes().to_vec(),
        // The signer keeps the nodes over each 2^10 leaves of such a key.
        "xmss-large-key" => xmss(11).public_key().to_bytes().to_vec(),
        "xmss-cache" => {
            let key = xmss(4);
            let (public_key, cache) = (key.public_key(), key.cache_to_bytes());
            let loaded = LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &public_key, &cache);
            loaded.expect("the key's own cache").public_key().to_bytes().to_vec()
        }
        "xmss-sign" => lean_xmss::sign(&xmss(4), &MESSAGE, 11).to_bytes().to_vec(),
        "sphincs-key" => lean_sphincs::key_gen(&seed).to_bytes().to_vec(),
        "sphincs-sign" => LeanSphincsExpandedSecretKey::new(&seed)
            .sign(&MESSAGE)
            .to_bytes()
            .to_vec(),
        "vrf-key" => vrf().root().to_vec(),
        "vrf-cache" => {
            let key = vrf();
            let loaded = VrfKey::from_cache_bytes(seed, &key.root(), &key.cache_to_bytes());
            loaded.expect("the key's own cache").root().to_vec()
        }
        "vrf-prove" => vrf().proof(150).expect("a slot in the range").as_flattened().to_vec(),
        // What the program holds without any operation, for tools/memory.
        "none" => vec![0],
        other => panic!("no operation `{other}`"),
    };
    std::fs::write(output, out).expect("a file to write to");
}
