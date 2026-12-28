//! Two leaves, over signatures, a blob and leanPCS opening proofs, and a recursive node over them, whose claims and proofs must be the original leanVM's, byte for byte.

#![forbid(unsafe_code)]

use katfile::{Record, Tally};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims, aggregate};

type Node = (AggregateClaims, AggregateProof);
type XmssInput = (
    lean_vm::lean_xmss::LeanXmssPublicKey,
    lean_vm::lean_xmss::Message,
    lean_vm::lean_xmss::LeanXmssSignature,
);
type SphincsInput = (
    lean_vm::lean_sphincs::LeanSphincsPublicKey,
    lean_vm::lean_sphincs::Message,
    lean_vm::lean_sphincs::LeanSphincsSignature,
);

fn lean_xmss_inputs(first: u8, end: u8, leaf: u8) -> Vec<XmssInput> {
    use lean_vm::lean_xmss::{LeanXmssExpandedSecretKey, MESSAGE_LEN, SECRET_KEY_LEN, sign};
    let mut inputs = Vec::new();
    for k in first..end {
        let key = LeanXmssExpandedSecretKey::pruned(&[k; SECRET_KEY_LEN], 4).expect("sixteen leaf indices");
        let message = [leaf; MESSAGE_LEN];
        inputs.push((key.public_key(), message, sign(&key, &message, u32::from(leaf))));
    }
    inputs
}

fn lean_sphincs_inputs(first: u8, end: u8) -> Vec<SphincsInput> {
    use lean_vm::lean_sphincs::{MESSAGE_LEN, SECRET_KEY_LEN, key_gen, sign};
    let mut inputs = Vec::new();
    for k in first..end {
        let (secret_key, message) = ([k; SECRET_KEY_LEN], [k; MESSAGE_LEN]);
        inputs.push((key_gen(&secret_key), message, sign(&secret_key, &message)));
    }
    inputs
}

/// The claim on `2^16` words that `seed` fixes, and its opening proof.
fn opening_proof(seed: u64) -> (lean_vm::lean_pcs::LeanPcsClaim, Vec<u8>) {
    use lean_vm::lean_pcs::{E, commit, open};
    let word = |i: u64| (i + seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let point: Vec<E> = (0..16).map(|i| E::new(word(i), i, seed)).collect();
    open(commit((0..1 << 16).map(word).collect()), &point)
}

/// One blob's matrix.
fn blob() -> lean_vm::lean_da::BlobMatrix {
    let mut blob = [0u128; lean_vm::lean_da::BLOB_SYMBOLS];
    for (i, symbol) in blob.iter_mut().enumerate() {
        *symbol = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835u128.wrapping_mul(i as u128 + 1);
    }
    lean_vm::lean_da::BlobMatrix::build(&[blob]).expect("one blob")
}

/// The published claims, flattened.
fn claims_bytes(claims: &AggregateClaims) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (key, message) in &claims.lean_xmss {
        bytes.extend_from_slice(&key.to_bytes());
        bytes.extend_from_slice(message);
    }
    for (key, message) in &claims.lean_sphincs {
        bytes.extend_from_slice(&key.to_bytes());
        bytes.extend_from_slice(message);
    }
    for statement in &claims.lean_pcs {
        bytes.extend_from_slice(statement);
    }
    bytes.extend_from_slice(&claims.da_commitment.unwrap_or_default());
    bytes
}

fn check(record: &Record, i: usize, (claims, proof): &Node, tally: &mut Tally) {
    let bytes = proof.to_bytes();
    tally.check(
        "claims",
        i,
        keccak256::hash(&claims_bytes(claims))[..] == record.hex("claims")[..],
    );
    tally.check("proof length", i, bytes.len() == record.num("proof_len"));
    tally.check(
        "proof",
        i,
        keccak256::hash(&bytes)[..] == record.hex("proof_digest")[..],
    );
    tally.check("verify", i, proof.verify(claims));
    if record.has("proof") {
        // The original's own proof, and damaged copies, which either do not parse or do not verify.
        let bytes = record.hex("proof");
        let accepted = |bytes: &[u8], claims: &AggregateClaims| match AggregateProof::from_bytes(bytes) {
            Some(proof) => proof.verify(claims),
            None => false,
        };
        tally.check("original's proof", i, accepted(&bytes, claims));
        let mut fewer = claims.clone();
        fewer.lean_xmss.pop();
        tally.check("fewer claims", i, !accepted(&bytes, &fewer));
        for k in 0..32 {
            let mut damaged = bytes.clone();
            damaged[k * (bytes.len() - 1) / 31] ^= 1 << (k % 8);
            tally.check("damaged proof", i, !accepted(&damaged, claims));
        }
    }
}

fn main() {
    let records = katfile::load_from_args();
    let mut tally = Tally::new();
    let left = aggregate(
        &[],
        lean_xmss_inputs(0, 3, 7),
        lean_sphincs_inputs(0, 1),
        vec![opening_proof(1), opening_proof(2)],
        Some(&blob()),
        OutputClaims::All,
        records[0].num("rate"),
    )
    .expect("the left leaf");
    check(&records[0], 0, &left, &mut tally);
    let rate = records[1].num("rate");
    let (signatures, others) = (lean_xmss_inputs(0, 4, 8), lean_sphincs_inputs(1, 3));
    let right = aggregate(
        &[],
        signatures,
        others,
        vec![opening_proof(3)],
        None,
        OutputClaims::All,
        rate,
    )
    .expect("the right leaf");
    check(&records[1], 1, &right, &mut tally);
    let rate = records[2].num("rate");
    let signatures = lean_xmss_inputs(3, 4, 9);
    let root = aggregate(
        &[left, right],
        signatures,
        Vec::new(),
        Vec::new(),
        None,
        OutputClaims::All,
        rate,
    )
    .expect("the root");
    check(&records[2], 2, &root, &mut tally);
    tally.finish("aggregation");
}
