//! Compiling the guest to a fixed point on its own size, and what every prover and verifier derives from it once.

use super::placeholders::placeholder_map;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{CompiledProgram, Program};
use primitives::field::F192;
use std::sync::OnceLock;
use zkdsl_compiler::{compile, parse_with_replacements};

/// The aggregation guest's zkDSL source, the original's `lean_ethereum.py`. It is in parts, as Rattle proves nothing about
/// a string of over 65,536 bytes.
pub(super) fn guest_source() -> &'static str {
    static SOURCE: OnceLock<String> = OnceLock::new();
    SOURCE.get_or_init(|| {
        let parts = [
            include_str!("guest/1_primitives.py"),
            include_str!("guest/2_whir.py"),
            include_str!("guest/3_inner_proof.py"),
            include_str!("guest/4_inner_proof_checks.py"),
            include_str!("guest/5_signatures.py"),
            include_str!("guest/6_node.py"),
        ];
        parts.concat()
    })
}

static GUEST: OnceLock<Program> = OnceLock::new();

/// The aggregation bytecode, compiled to a fixed point on its own size: the one fixed program every node proves, and
/// whose stacked bytecode every node's bytecode claims are about.
///
/// The recursion placeholders are a function of the inner bytecode's log size,
/// and here the inner bytecode is this one, so the size has to agree with
/// itself. The guess converges in one or two rounds because the map's only
/// size-dependent part is a handful of unrolled sumcheck rounds.
pub fn unified_guest() -> &'static Program {
    GUEST.get_or_init(|| {
        // A guess at the guest's own size: right, it compiles once; wrong, one more round.
        let mut guess = 19;
        for _ in 0..8 {
            let guest = compile_guest(guess);
            let actual = guest.prog.len().trailing_zeros() as usize;
            if actual == guess {
                return Program::from(guest);
            }
            guess = actual;
        }
        panic!("the aggregation bytecode's self-referential compile did not converge");
    })
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fiat_shamir_iv_scalars() -> [F192; 2] {
    hash_to_scalars(&unified_guest().bytecode().fiat_shamir_iv())
}

pub(super) fn compile_guest(kbc: usize) -> CompiledProgram {
    let replacements = placeholder_map(kbc);
    compile(
        &parse_with_replacements(guest_source(), &replacements).expect("the repository aggregation guest must parse"),
    )
}
