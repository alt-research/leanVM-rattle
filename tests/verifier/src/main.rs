//! Reads sample programs that the original leanVM's back end in Lean compiled, whose bytecode must be the original's, and
//! verifies a proof that it made of one, also damaged. Nothing here makes a proof, so it needs only the verifier. Run
//! from the repository's root, which holds the programs.

#![forbid(unsafe_code)]

use isa::Program;
use katfile::{Record, Tally};
use verifier::verify_execution;

/// The bytes of a program's `public A B` line: the two low limbs of each value, which fit a `u128`.
fn public_input(text: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    let line = text.lines().find_map(|line| line.strip_prefix("public "));
    let words = line.expect("the public input").split(' ');
    for (word, bytes) in words.zip(bytes.chunks_exact_mut(16)) {
        let word: u128 = word.parse().expect("a public input has two limbs");
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

fn check(record: &Record, i: usize, tally: &mut Tally) {
    let path = format!("crates/lean_vm_core/tests/suite/compiled/{}", record.text("program"));
    let read = |extension: &str| {
        std::fs::read_to_string(format!("{path}.{extension}")).expect("run from the repository's root")
    };
    let program = Program::__from_text(&read("txt")).expect("a program");
    let bytecode = program.bytecode();
    tally.check("bytecode", i, bytecode.fiat_shamir_iv()[..] == record.hex("iv")[..]);
    if !record.has("proof") {
        return;
    }

    let (input, proof) = (public_input(&read("inputs")), record.hex("proof"));
    tally.check("proof", i, verify_execution(bytecode, &input, &proof).is_ok());
    let mut other = input;
    other[0] ^= 1;
    tally.check("other input", i, verify_execution(bytecode, &other, &proof).is_err());
    tally.check(
        "cut short",
        i,
        verify_execution(bytecode, &input, &proof[..proof.len() - 1]).is_err(),
    );
    for k in 0..256 {
        let mut bytes = proof.clone();
        bytes[k * (proof.len() - 1) / 255] ^= 1 << (k % 8);
        tally.check("damaged proof", i, verify_execution(bytecode, &input, &bytes).is_err());
    }
}

fn main() {
    let mut tally = Tally::new();
    for (i, record) in katfile::load_from_args().iter().enumerate() {
        check(record, i, &mut tally);
    }
    tally.finish("verifier");
}
