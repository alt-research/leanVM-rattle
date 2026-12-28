//! leanVM: arithmetization of a minimal zkVM (see `doc/leanvm/main.tex`).
//!
//! Machine words are `c0 + c1*y + c2*y² ∈ E = K[y]/(y³ + y + 1)`.
//! Addresses, pc/fp, read counters, and logical indices live in
//! `K = GF(2^64)`; indices are powers of a fixed generator `g`, so incrementing
//! one is a multiplication by `g`, a free virtual operation. Every physical
//! witness column is K-valued (an E-valued word is three K-lane columns) and is
//! committed directly by a dense multilinear PCS. Challenges and transcript
//! scalars live in `E = GF(2^192)`.
//!
//! - [`pcs`]: `K`-committed witness, `E`-opened, via the stacked WHIR (§sec:stacking, §annex:pcs).
//! - [`gkr`]: the grand product via GKR (§sec:gkr), balancing the bus.
//! - [`leaf`]: the shared bus: grand-product balance, decomposed to per-column claims (§sec:gp through §sec:leafstack, §sec:omc).
//! - [`table_sumcheck`]: one table sumcheck over every table's bus forms, one per bus tree (§sec:air).
//! - [`tables`]: the instruction tables (columns, flushes).
//! - [`cpu`]: whole-program assembly, control flow, and the prove/verify entry points.
//! - [`keccak`]: the `KECCAK` glue: the Keccak GKR reduction over the same commitment.

#![forbid(unsafe_code)]

pub mod cpu;
pub mod gkr;
pub mod keccak;
pub mod leaf;
pub mod pcs;
mod rows;
mod shake;
pub mod table_sumcheck;
pub mod tables;
mod witness;

pub use rows::{combine_rows, dot_rows};
pub use shake::{ShakeOracle, commit_shake, mle_eval};

pub(crate) use primitives::{log2_ceil_usize, log2_strict_usize};
