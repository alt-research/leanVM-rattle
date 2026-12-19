//! The verifier on the prover's proofs: an honest proof, tampered ones, and hand-assembled rows.

#![forbid(unsafe_code)]

mod fixture;
// The verifier's layout tests read the flags that these do not.
#[allow(dead_code)]
mod keccak_model;
mod portable_verifier;
mod rows;
