//! The prover on the test programs that leanVM's back end in Lean compiled (`compiled/`), and the verifier on its
//! proofs: an honest one, tampered ones, and hand-assembled rows.

#![forbid(unsafe_code)]

mod common;

mod fixes;
mod fixture;
mod inputs;
// The verifier's layout tests read the flags that these do not.
#[allow(dead_code)]
mod keccak_model;
mod portable_verifier;
mod rows;
mod vm;
mod vm_proofs;
