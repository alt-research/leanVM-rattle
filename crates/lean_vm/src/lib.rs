//! leanVM aggregates:
//! - leanXMSS signature (stateful, for the consensus layer)
//! - leanSPHINCS (stateless, for the execution layer)
//! - LeanDA (PQ blobs)
//! - leanPCS statements, each the hash of a list of claims whose opening proofs it verifies
//!
//! Example: `crates/lean_vm/tests/api.rs`.

#![forbid(unsafe_code)]

use ::lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use ::lean_xmss::{LeanXmssPublicKey, LeanXmssSignature};
pub use aggregation::{AggregateError, AggregateProof, MAX_RECURSIONS, PROTOCOL_VERSION, load_guest};
pub use claims::{AggregateClaims, LeanPcsStatement, LeanSphincsClaim, LeanXmssClaim, OutputClaims};
pub use verifier::{MAX_LOG_INV_RATE, MIN_LOG_INV_RATE};

/// Set the number of threads that proving uses, 0 being one per processor, and read the aggregation program. Without
/// this call, proving uses one thread per processor, and the first proof or verification reads the program.
///
/// # Panics
///
/// If the program's file is missing, or isn't the one of this [`PROTOCOL_VERSION`]. [`load_guest`] says where it is.
pub fn setup(threads: usize) {
    parallel::set_num_threads(threads);
    aggregation::unified_guest();
}

/// Aggregate leanXMSS and leanSPHINCS signatures, leanPCS opening proofs, blobs and the claims of child proofs.
///
/// - `children`: at most [`MAX_RECURSIONS`], each with its claims.
/// - `raw_lean_xmss`, `raw_lean_sphincs`: `(public_key, message, signature)`, in any order.
/// - `raw_lean_pcs`: the `(claim, opening_proof)` pairs of the node's one raw leanPCS statement, in order, at most
///   [`lean_pcs::MAX_CLAIMS_PER_STATEMENT`]. If there are any, the node covers [`lean_pcs::statement`] of the
///   claims. An opening proof that [`lean_pcs::verify`] refuses gives [`AggregateError::InvalidOpeningProof`].
/// - `blobs`: the encoded blobs, if any ([`lean_da::BlobMatrix::build`]).
/// - `output`: which covered claims the proof attests.
/// - `log_inv_rate`: the code rate's log, in [`MIN_LOG_INV_RATE`]..=[`MAX_LOG_INV_RATE`]; higher gives a smaller proof
///   but slower proving.
/// - The node weighs at most `200000`: `8200` a child, `800` a blob, `16` a raw leanXMSS claim, `100` a raw
///   leanSPHINCS claim, `12500` a raw leanPCS opening proof, `1` a child's claim of any list.
///
/// # Errors
///
/// [`AggregateError`] says why there is no proof.
///
/// # WARNING
/// - Children must be valid, checked with [`AggregateProof::verify`]: an invalid one can make proving fail.
pub fn aggregate(
    children: &[(AggregateClaims, AggregateProof)],
    raw_lean_xmss: Vec<(LeanXmssPublicKey, ::lean_xmss::Message, LeanXmssSignature)>,
    raw_lean_sphincs: Vec<(LeanSphincsPublicKey, ::lean_sphincs::Message, LeanSphincsSignature)>,
    raw_lean_pcs: Vec<(lean_pcs::LeanPcsClaim, Vec<u8>)>,
    blobs: Option<&lean_da::BlobMatrix>,
    output: OutputClaims,
    log_inv_rate: usize,
) -> Result<(AggregateClaims, AggregateProof), AggregateError> {
    aggregation::aggregate(
        children,
        raw_lean_xmss,
        raw_lean_sphincs,
        raw_lean_pcs,
        blobs,
        output,
        log_inv_rate,
    )
    .map(|(claims, proof, _)| (claims, proof))
}

/// The leanXMSS signature scheme.
pub mod lean_xmss {
    pub use lean_xmss::{
        LOG_LIFETIME, LeafIndex, LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, MESSAGE_LEN, Message,
        PUB_KEY_SIZE, SECRET_KEY_LEN, SIG_SIZE, SecretKey, key_gen, sign, verify,
    };
}

/// The leanSPHINCS signature scheme.
pub mod lean_sphincs {
    pub use lean_sphincs::{
        LeanSphincsExpandedSecretKey, LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, Message, PUB_KEY_SIZE,
        SECRET_KEY_LEN, SIG_SIZE, SIGNATURE_LIMIT, SecretKey, key_gen, sign, verify,
    };
}

/// leanPCS, a polynomial commitment on leanVM's WHIR: the prover and the verifier of an opening proof, and the
/// statement of a list of claims, which an aggregate proof carries.
pub mod lean_pcs {
    pub use lean_pcs::{
        Commitment, Committed, DIGEST_BYTES, Digest, LeanPcsClaim, MAX_CLAIMS_PER_STATEMENT, MAX_VARIABLES,
        MIN_VARIABLES, STATEMENT_BYTES, VERSION, commit, open, statement, verify,
    };
    /// The field of a claim's out-of-domain value, point and value.
    pub use verifier::E;
}

/// leanVRF, a Merkle tree over SHAKE256 with one leaf per slot.
pub mod lean_vrf {
    pub use lean_vrf::{VRF_TREE_DEPTH, VRF_VALUE_LEN, VrfKey, VrfProof, VrfValue, verify_vrf_proof};
}

/// LeanDA blobs: their encoding, their commitment, and the check of one cell against it.
pub mod lean_da {
    pub use lean_da::{
        BLOB_SYMBOLS, Blob, BlobCountError, BlobMatrix, CELL_SYMBOLS, CELLS_PER_ROW, Codeword, DA_MAX_ROWS,
        MERKLE_PATH_LEN, Symbol, verify_cell,
    };
}
