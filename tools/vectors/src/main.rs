//! Writes the known-answer files in `vectors/` from the original leanVM.
//!
//! Run from the repository's root: `cargo run --release --manifest-path tools/vectors/Cargo.toml`. The original is read
//! from `../leanVM` and never written to.

use std::fmt::Write;
use std::fs;

use dispatch::TieredProver;
use isa::Program;
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims, aggregate};
use verifier::E;

/// What each case of `vectors/execution.txt` runs, as leanVM's back end in Lean compiled it, and with which inputs.
const PROGRAMS: &str = "crates/lean_vm_core/tests/suite/compiled";

/// Where the original has them.
const ORIGINAL_PROGRAMS: &str = "../leanVM/crates/prover/lean_vm_core/tests/compiled";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

/// Byte `i` of every generated message.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

const HEADER: &str = "# Written by tools/vectors from leanVM (https://github.com/leanEthereum/leanVM).\n";

fn hashes() -> String {
    let mut out = String::from(HEADER);
    // Every length up to five blocks, and one past them.
    for len in 0..=5 * 136 + 1 {
        let digest = keccak256::hash(&pattern(len, 7));
        writeln!(out, "\nkind = keccak256\nlen = {len}\ndigest = {}", hex(&digest)).unwrap();
    }
    for len in [0, 1, 31, 32, 33, 135, 136, 137, 271, 272, 273, 1000] {
        let mut digest = [0; 200];
        keccak256::shake256(&[&pattern(len, 9)], &mut digest);
        writeln!(out, "\nkind = shake256\nlen = {len}\ndigest = {}", hex(&digest)).unwrap();
    }
    for (len, count) in [(32, 17), (64, 9), (136, 8), (200, 13), (2048, 5)] {
        let mut digests = vec![0; 32 * count];
        keccak256::hash_many(&pattern(len * count, 3), len, &mut digests);
        writeln!(
            out,
            "\nkind = many\nlen = {len}\ncount = {count}\ndigest = {}",
            hex(&keccak256::hash(&digests))
        )
        .unwrap();
    }
    out
}

fn signatures() -> String {
    let mut out = String::from(HEADER);
    // One leaf, then `2^b` leaves below, at and above the 2^10 that the tree keeps together, at both ends and between.
    for (k, b, leaf) in [(0u8, 3u32, 7u32), (1, 4, 8), (2, 11, 1500), (3, 0, 0), (4, 10, 1023)] {
        use lean_vm::lean_xmss::*;
        let key = LeanXmssExpandedSecretKey::pruned(&[k; SECRET_KEY_LEN], b).unwrap();
        let message: Message = pattern(MESSAGE_LEN, k).try_into().unwrap();
        let signature = sign(&key, &message, leaf);
        assert!(verify(&key.public_key(), &message, &signature));
        writeln!(
            out,
            "\nkind = lean_xmss\nseed = {k}\nb = {b}\nleaf = {leaf}\nmessage = {}\npublic_key = {}\nsignature = {}",
            hex(&message),
            hex(&key.public_key().to_bytes()),
            hex(&signature.to_bytes())
        )
        .unwrap();
    }
    for k in 0..4u8 {
        use lean_vm::lean_sphincs::*;
        let secret_key = [k; SECRET_KEY_LEN];
        let message: Message = pattern(MESSAGE_LEN, 100 + k).try_into().unwrap();
        let (public_key, signature) = (key_gen(&secret_key), sign(&secret_key, &message));
        assert!(verify(&public_key, &message, &signature));
        writeln!(
            out,
            "\nkind = lean_sphincs\nseed = {k}\nmessage = {}\npublic_key = {}\nsignature = {}",
            hex(&message),
            hex(&public_key.to_bytes()),
            hex(&signature.to_bytes())
        )
        .unwrap();
    }
    for (k, first, last, slot) in [(7u8, 100, 199, 150), (8, 0, 0, 0), (9, 65_000, 70_000, 65_536)] {
        use lean_vm::lean_vrf::*;
        let key = VrfKey::pruned([k; 32], first..=last).unwrap();
        let proof = key.proof(slot).unwrap();
        assert!(verify_vrf_proof(&key.root(), u64::from(slot), &proof));
        writeln!(
            out,
            "\nkind = lean_vrf\nseed = {k}\nfirst = {first}\nlast = {last}\nslot = {slot}\nroot = {}\nproof = {}",
            hex(&key.root()),
            hex(proof.as_flattened())
        )
        .unwrap();
    }
    for n_blobs in [1usize, 2, 5, 32] {
        let matrix = lean_vm::lean_da::BlobMatrix::build(&blobs(n_blobs, 0)).unwrap();
        let (row, column) = (n_blobs - 1, 77);
        let codeword: Vec<u8> = matrix.row(row).unwrap().iter().flat_map(|s| s.to_le_bytes()).collect();
        writeln!(
            out,
            "\nkind = lean_da\nblobs = {n_blobs}\ncommitment = {}\nrow = {row}\ncodeword = {}\ncolumn = {column}\npath = {}",
            hex(&matrix.commitment()),
            hex(&keccak256::hash(&codeword)),
            hex(matrix.merkle_path_for_cell(row, column).unwrap().as_flattened())
        )
        .unwrap();
    }
    out
}

fn blobs(n: usize, tweak: u128) -> Vec<lean_vm::lean_da::Blob> {
    (0..n as u128)
        .map(|b| {
            std::array::from_fn(|i| {
                0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835u128.wrapping_mul(i as u128 + 1) ^ (b << 77) ^ tweak
            })
        })
        .collect()
}

/// A word from the decimal integer that its three limbs spell, the low one first.
fn word(digits: &str) -> E {
    let mut limbs = [0u64; 3];
    for digit in digits.bytes() {
        let mut carry = u128::from(digit - b'0');
        for limb in &mut limbs {
            let value = u128::from(*limb) * 10 + carry;
            *limb = value as u64;
            carry = value >> 64;
        }
        assert_eq!(carry, 0, "{digits}");
    }
    E::new(limbs[0], limbs[1], limbs[2])
}

/// The public input and the witness streams of a program's `.inputs` file.
fn inputs(text: &str) -> ([E; 2], Vec<(String, Vec<Vec<E>>)>) {
    let mut public_input = [E::default(); 2];
    let mut streams: Vec<(String, Vec<Vec<E>>)> = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("public") => public_input = parts.map(word).collect::<Vec<E>>().try_into().unwrap(),
            Some("witness") => {
                let name = parts.next().unwrap();
                let entry = parts.map(word).collect();
                match streams.iter_mut().find(|(known, _)| known == name) {
                    Some((_, entries)) => entries.push(entry),
                    None => streams.push((name.to_string(), vec![entry])),
                }
            }
            other => assert!(other.is_none(), "{line}"),
        }
    }
    (public_input, streams)
}

fn execution() -> String {
    let mut out = String::from(HEADER);
    let mut names: Vec<String> = fs::read_dir(PROGRAMS)
        .unwrap()
        .filter_map(|entry| Some(entry.unwrap().file_name().to_str()?.strip_suffix(".inputs")?.to_string()))
        .collect();
    names.sort();
    for name in names {
        let read = |extension: &str| {
            let file = format!("{name}.{extension}");
            let text = fs::read_to_string(format!("{PROGRAMS}/{file}")).unwrap();
            let original = fs::read_to_string(format!("{ORIGINAL_PROGRAMS}/{file}")).unwrap();
            assert_eq!(text, original, "{file} is the original's");
            text
        };
        let program = Program::__from_text(&read("txt")).unwrap();
        let (public_input, witness) = inputs(&read("inputs"));
        let rates = if name == "fibonacci" || name == "hash_slices" { 1..=4 } else { 1..=1 };
        for rate in rates {
            let (proof, stats) = TieredProver::prove(&program, &witness, public_input, rate).unwrap();
            let words = public_input.map(|x| lean_vm_core::cpu::from_scalar(x));
            lean_vm_core::cpu::verify(&program, &words, &proof).unwrap();
            writeln!(
                out,
                "\nprogram = {name}\nrate = {rate}\niv = {}\ncycles = {}\nproof_len = {}\nproof_digest = {}",
                hex(&program.bytecode().fiat_shamir_iv()),
                stats.cycles,
                proof.len(),
                hex(&keccak256::hash(&proof))
            )
            .unwrap();
            // One proof in full, for the verifier alone.
            if name == "hash_slices" && rate == 4 {
                writeln!(out, "proof = {}", hex(&proof)).unwrap();
            }
        }
    }
    out
}

/// The claims as `aggregate` publishes them, flattened.
fn claims_bytes(claims: &AggregateClaims) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (key, message) in &claims.lean_xmss {
        bytes.extend(key.to_bytes());
        bytes.extend(message);
    }
    for (key, message) in &claims.lean_sphincs {
        bytes.extend(key.to_bytes());
        bytes.extend(message);
    }
    for statement in &claims.lean_pcs {
        bytes.extend(statement);
    }
    bytes.extend(claims.da_commitment.unwrap_or_default());
    bytes
}

/// The polynomials and points of `tests/openings`, and the statements of some of the claims.
fn openings() -> String {
    let mut out = String::from(HEADER);
    let word = |seed: u64, i: u64| {
        let mixed = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed.wrapping_mul(0xD1B5_4A32_D192_ED03);
        (mixed ^ mixed >> 29).wrapping_mul(0xBF58_476D_1CE4_E5B9)
    };
    let mut claims = Vec::new();
    for (n, seed) in [(16, 1), (16, 2), (17, 3), (18, 4), (19, 5), (20, 6), (21, 7), (22, 8), (23, 9)] {
        let limb = |i: u64| word(seed + 1000, i);
        let point: Vec<E> = (0..n).map(|i| E::new(limb(3 * i), limb(3 * i + 1), limb(3 * i + 2))).collect();
        let committed = lean_pcs::commit((0..1u64 << n).map(|i| word(seed, i)).collect());
        let (claim, proof) = lean_pcs::open(committed, &point);
        assert!(lean_pcs::verify(&claim, &proof));
        writeln!(
            out,
            "\nn = {n}\nseed = {seed}\nroot = {}\nclaim = {}\nproof_len = {}\nproof_digest = {}",
            hex(&claim.commitment.root.0),
            hex(&claim.encode()),
            proof.len(),
            hex(&keccak256::hash(&proof))
        )
        .unwrap();
        claims.push(claim);
    }
    for (first, count) in [(0, 1), (0, 2), (2, 6), (0, 9)] {
        let statement = lean_pcs::statement(&claims[first..first + count]).unwrap();
        writeln!(out, "\nfirst = {first}\nclaims = {count}\nstatement = {}", hex(&statement)).unwrap();
    }
    out
}

fn aggregation() -> String {
    let mut out = String::from(HEADER);
    let opening_proof = |seed: u64| {
        let word = |i: u64| (i + seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let point: Vec<E> = (0..16).map(|i| E::new(word(i), i, seed)).collect();
        lean_pcs::open(lean_pcs::commit((0..1 << 16).map(word).collect()), &point)
    };
    let xmss = |keys: std::ops::Range<u8>, leaf: u32| -> Vec<_> {
        use lean_vm::lean_xmss::*;
        keys.map(|k| {
            let key = LeanXmssExpandedSecretKey::pruned(&[k; SECRET_KEY_LEN], 4).unwrap();
            let message: Message = [leaf as u8; MESSAGE_LEN];
            (key.public_key(), message, sign(&key, &message, leaf))
        })
        .collect()
    };
    let sphincs = |keys: std::ops::Range<u8>| -> Vec<_> {
        use lean_vm::lean_sphincs::*;
        keys.map(|k| {
            let message: Message = [k; MESSAGE_LEN];
            (key_gen(&[k; SECRET_KEY_LEN]), message, sign(&[k; SECRET_KEY_LEN], &message))
        })
        .collect()
    };
    let matrix = lean_vm::lean_da::BlobMatrix::build(&blobs(1, 0)).unwrap();
    let mut record = |name: &str, rate: usize, (claims, proof): &(AggregateClaims, AggregateProof), full: bool| {
        assert!(proof.verify(claims));
        let bytes = proof.to_bytes();
        writeln!(
            out,
            "\nnode = {name}\nrate = {rate}\nclaims = {}\nproof_len = {}\nproof_digest = {}",
            hex(&keccak256::hash(&claims_bytes(claims))),
            bytes.len(),
            hex(&keccak256::hash(&bytes))
        )
        .unwrap();
        if full {
            writeln!(out, "proof = {}", hex(&bytes)).unwrap();
        }
    };
    let left = {
        let openings = vec![opening_proof(1), opening_proof(2)];
        aggregate(&[], xmss(0..3, 7), sphincs(0..1), openings, Some(&matrix), OutputClaims::All, 1).unwrap()
    };
    record("left", 1, &left, false);
    let right = {
        let openings = vec![opening_proof(3)];
        aggregate(&[], xmss(0..4, 8), sphincs(1..3), openings, None, OutputClaims::All, 2).unwrap()
    };
    record("right", 2, &right, false);
    let root = aggregate(&[left, right], xmss(3..4, 9), vec![], vec![], None, OutputClaims::All, 4).unwrap();
    record("root", 4, &root, true);
    out
}

fn main() {
    lean_vm::setup(0);
    for (name, text) in [
        ("hashes", hashes()),
        ("signatures", signatures()),
        ("execution", execution()),
        ("openings", openings()),
        ("aggregation", aggregation()),
    ] {
        fs::write(format!("vectors/{name}.txt"), &text).unwrap();
        println!("vectors/{name}.txt: {} records", text.matches("\n\n").count());
    }
}
