//! leanPCS's half of the prover: words committed in a Merkle tree of SHAKE256-320, and their opening at two points.

use crate::cpu::{from_scalar, to_scalar};
use ::pcs::stack_open::{StackClaim, open_points};
use ::pcs::whir::{ProverData, SHAKE_320_LEN, Shake256_320, commit_oracle};
use fiat_shamir_prover::ProverState;
use primitives::field::{F64, F192};
use verifier::{E, WhirConfig};

/// Words committed in a Merkle tree of SHAKE256-320 ([`commit_shake`]).
pub struct ShakeOracle(ProverData<SHAKE_320_LEN, Shake256_320>);

/// Commits to `words`, `2^n` words of `K`, at the code rate `2^-log_inv_rate`, in a Merkle tree of SHAKE256-320.
///
/// # Panics
///
/// If the number of words is not a power of two, or is too small for the first fold.
pub fn commit_shake(words: &[F64], log_inv_rate: usize) -> (ShakeOracle, [u8; SHAKE_320_LEN]) {
    assert!(words.len().is_power_of_two(), "2^n words");
    let oracle = commit_oracle(words, words.len().ilog2() as usize, log_inv_rate);
    let root = oracle.root();
    (ShakeOracle(oracle), root)
}

/// The value at `point` of the multilinear extension of `words`, `2^point.len()` words of `K`.
///
/// # Panics
///
/// If there are more or fewer words.
pub fn mle_eval(words: &[F64], point: &[E]) -> E {
    let point: Vec<F192> = point.iter().copied().map(from_scalar).collect();
    to_scalar(&primitives::multilinear::mle_eval(words, &point))
}

impl ShakeOracle {
    /// Opens `words`, committed in this oracle, at both `claims`, each a point and the value there, in one WHIR
    /// opening on `config`. The transcript starts from `seed`, its IV then its public input, and its first challenge
    /// batches the second claim.
    ///
    /// # Panics
    ///
    /// If a grind finds no nonce below [`fiat_shamir_prover::GRIND_TRIES`].
    pub fn open(self, words: Vec<F64>, config: &WhirConfig, seed: [[u64; 4]; 2], claims: [(&[E], E); 2]) -> Vec<u8> {
        let mut ps = ProverState::new(seed[0], seed[1]);
        let epsilon = ps.sample();
        let claims = claims.map(|(point, value)| StackClaim::Point {
            offset: 0,
            low_point: point.iter().copied().map(from_scalar).collect(),
            value: from_scalar(value),
        });
        let scalars = [F192::ONE, epsilon];
        open_points(&mut ps, config, self.0, words, &claims, &scalars).expect("a grind finds a nonce");
        ps.into_proof()
    }
}
