//! Answers one command with this port, for `tools/interop/compare.py`. Bytes are in hex.
//!
//! - `xmss-sign SEED B LEAF MESSAGE`, `vrf-prove SEED FIRST LAST SLOT` and `sphincs-sign SEED MESSAGE` print a public
//!   key, or the root of a VRF tree, and then a signature or a proof.
//! - `xmss-verify PUBLIC_KEY MESSAGE SIGNATURE`, `vrf-verify ROOT SLOT PROOF` and `sphincs-verify PUBLIC_KEY MESSAGE
//!   SIGNATURE` print `true` or `false`.

use std::fmt::Write;

use lean_vm::{lean_sphincs, lean_vrf, lean_xmss};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N, "{N} bytes in hex");
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn number(digits: &str) -> u32 {
    digits.parse().unwrap()
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["xmss-sign", seed, b, leaf, message] => {
            let key = lean_xmss::LeanXmssExpandedSecretKey::pruned(&array(seed), number(b)).unwrap();
            let signature = lean_xmss::sign(&key, &array(message), number(leaf));
            println!("{} {}", hex(&key.public_key().to_bytes()), hex(&signature.to_bytes()));
        }
        ["xmss-verify", public_key, message, signature] => {
            let public_key = lean_xmss::LeanXmssPublicKey::from_bytes(&array(public_key));
            let signature = lean_xmss::LeanXmssSignature::from_bytes(&array(signature));
            println!("{}", lean_xmss::verify(&public_key, &array(message), &signature));
        }
        ["vrf-prove", seed, first, last, slot] => {
            let key = lean_vrf::VrfKey::pruned(array(seed), number(first)..=number(last)).unwrap();
            let proof = key.proof(number(slot)).unwrap();
            println!("{} {}", hex(&key.root()), hex(proof.as_flattened()));
        }
        ["vrf-verify", root, slot, proof] => {
            let bytes: [u8; lean_vrf::VRF_VALUE_LEN * (lean_vrf::VRF_TREE_DEPTH + 1)] = array(proof);
            let mut proof: lean_vrf::VrfProof = [[0; lean_vrf::VRF_VALUE_LEN]; _];
            proof.as_flattened_mut().copy_from_slice(&bytes);
            println!(
                "{}",
                lean_vrf::verify_vrf_proof(&array(root), u64::from(number(slot)), &proof)
            );
        }
        ["sphincs-sign", seed, message] => {
            let seed = array(seed);
            let signature = lean_sphincs::sign(&seed, &array(message));
            println!(
                "{} {}",
                hex(&lean_sphincs::key_gen(&seed).to_bytes()),
                hex(&signature.to_bytes())
            );
        }
        ["sphincs-verify", public_key, message, signature] => {
            let public_key = lean_sphincs::LeanSphincsPublicKey::from_bytes(&array(public_key));
            let signature = lean_sphincs::LeanSphincsSignature::from_bytes(&array(signature));
            println!("{}", lean_sphincs::verify(&public_key, &array(message), &signature));
        }
        _ => panic!("no such command: {arguments:?}"),
    }
}
