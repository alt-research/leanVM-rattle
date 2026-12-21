//! leanXMSS, leanSPHINCS, leanVRF and LeanDA against the original leanVM's keys, signatures and commitments.

#![forbid(unsafe_code)]

use katfile::{Record, Tally};

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}

/// Positions of `len` bytes to damage: both ends and a few between.
fn damaged(len: usize) -> [usize; 5] {
    [0, len / 5, len / 2, len - 33, len - 1]
}

fn lean_xmss(record: &Record, i: usize, tally: &mut Tally) {
    use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, SECRET_KEY_LEN, sign, verify};
    let leaf = record.num("leaf") as u32;
    let seed = [record.num("seed") as u8; SECRET_KEY_LEN];
    let Some(key) = LeanXmssExpandedSecretKey::pruned(&seed, record.num("b") as u32) else {
        tally.check("lean_xmss key", i, false);
        return;
    };
    let message = array(&record.hex("message"));
    let (public_key, signature) = (record.hex("public_key"), record.hex("signature"));
    tally.check(
        "lean_xmss public key",
        i,
        key.public_key().to_bytes()[..] == public_key[..],
    );
    tally.check(
        "lean_xmss signature",
        i,
        sign(&key, &message, leaf).to_bytes()[..] == signature[..],
    );

    let public_key = LeanXmssPublicKey::from_bytes(&array(&public_key));
    let parse = |bytes: &[u8]| LeanXmssSignature::from_bytes(&array(bytes));
    tally.check("lean_xmss verify", i, verify(&public_key, &message, &parse(&signature)));
    let mut other = message;
    other[0] ^= 1;
    tally.check(
        "lean_xmss other message",
        i,
        !verify(&public_key, &other, &parse(&signature)),
    );
    for at in damaged(signature.len()) {
        let mut bytes = signature.clone();
        bytes[at] ^= 1;
        tally.check("lean_xmss damaged", i, !verify(&public_key, &message, &parse(&bytes)));
    }
}

fn lean_sphincs(record: &Record, i: usize, tally: &mut Tally) {
    use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature, SECRET_KEY_LEN, key_gen, sign, verify};
    let secret_key = [record.num("seed") as u8; SECRET_KEY_LEN];
    let message = array(&record.hex("message"));
    let (public_key, signature) = (record.hex("public_key"), record.hex("signature"));
    tally.check(
        "lean_sphincs public key",
        i,
        key_gen(&secret_key).to_bytes()[..] == public_key[..],
    );
    tally.check(
        "lean_sphincs signature",
        i,
        sign(&secret_key, &message).to_bytes()[..] == signature[..],
    );

    let public_key = LeanSphincsPublicKey::from_bytes(&array(&public_key));
    let parse = |bytes: &[u8]| LeanSphincsSignature::from_bytes(&array(bytes));
    tally.check(
        "lean_sphincs verify",
        i,
        verify(&public_key, &message, &parse(&signature)),
    );
    for at in damaged(signature.len()) {
        let mut bytes = signature.clone();
        bytes[at] ^= 1;
        tally.check(
            "lean_sphincs damaged",
            i,
            !verify(&public_key, &message, &parse(&bytes)),
        );
    }
}

fn lean_vrf(record: &Record, i: usize, tally: &mut Tally) {
    use lean_vrf::{VRF_VALUE_LEN, VrfKey, VrfProof, verify_vrf_proof};
    let slot = record.num("slot") as u32;
    let slots = record.num("first") as u32..=record.num("last") as u32;
    let Some(key) = VrfKey::pruned([record.num("seed") as u8; 32], slots) else {
        tally.check("lean_vrf key", i, false);
        return;
    };
    let (root, want) = (array(&record.hex("root")), record.hex("proof"));
    tally.check("lean_vrf root", i, key.root() == root);
    let made = key.proof(slot);
    tally.check(
        "lean_vrf proof",
        i,
        made.is_some_and(|proof| proof.as_flattened() == &want[..]),
    );
    let mut proof: VrfProof = [[0; VRF_VALUE_LEN]; _];
    proof.as_flattened_mut().copy_from_slice(&want);
    tally.check("lean_vrf verify", i, verify_vrf_proof(&root, u64::from(slot), &proof));
    tally.check(
        "lean_vrf other slot",
        i,
        !verify_vrf_proof(&root, u64::from(slot) + 1, &proof),
    );
    proof[1][0] ^= 1;
    tally.check("lean_vrf damaged", i, !verify_vrf_proof(&root, u64::from(slot), &proof));
}

/// Its crate needs the prover's, so the build of leanVM's own source leaves it out.
#[cfg(not(feature = "leanvm"))]
fn lean_da(record: &Record, i: usize, tally: &mut Tally) {
    use lean_da::{BLOB_SYMBOLS, BlobMatrix, MERKLE_PATH_LEN, verify_cell};
    let n_blobs = record.num("blobs");
    let mut blobs = Vec::with_capacity(n_blobs);
    for b in 0..n_blobs {
        let mut blob = [0u128; BLOB_SYMBOLS];
        for (s, symbol) in blob.iter_mut().enumerate() {
            *symbol = 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835u128.wrapping_mul(s as u128 + 1) ^ ((b as u128) << 77);
        }
        blobs.push(blob);
    }
    let Ok(matrix) = BlobMatrix::build(&blobs) else {
        tally.check("lean_da matrix", i, false);
        return;
    };
    let (row, column) = (record.num("row"), record.num("column"));
    let commitment = array(&record.hex("commitment"));
    tally.check("lean_da commitment", i, matrix.commitment() == commitment);
    let mut codeword = Vec::new();
    for symbol in matrix.row(row).into_iter().flatten() {
        codeword.extend(symbol.to_le_bytes());
    }
    tally.check(
        "lean_da codeword",
        i,
        keccak256::hash(&codeword)[..] == record.hex("codeword")[..],
    );
    let want = record.hex("path");
    let made = matrix.merkle_path_for_cell(row, column);
    tally.check(
        "lean_da path",
        i,
        made.is_some_and(|path| path.as_flattened() == &want[..]),
    );
    let mut path = [[0; 32]; MERKLE_PATH_LEN];
    path.as_flattened_mut().copy_from_slice(&want);
    let Some(cell) = matrix.cell(row, column) else {
        tally.check("lean_da cell", i, false);
        return;
    };
    tally.check(
        "lean_da verify",
        i,
        verify_cell(&commitment, n_blobs, row, column, cell, &path),
    );
    tally.check(
        "lean_da other cell",
        i,
        !verify_cell(&commitment, n_blobs, row, column + 1, cell, &path),
    );
}

fn main() {
    let mut tally = Tally::new();
    for (i, record) in katfile::load_from_args().iter().enumerate() {
        if record.is("kind", "lean_xmss") {
            lean_xmss(record, i, &mut tally);
        } else if record.is("kind", "lean_sphincs") {
            lean_sphincs(record, i, &mut tally);
        } else if record.is("kind", "lean_vrf") {
            lean_vrf(record, i, &mut tally);
        } else {
            #[cfg(not(feature = "leanvm"))]
            lean_da(record, i, &mut tally);
        }
    }
    tally.finish("signatures");
}
