//! Compiles the compiler's sample programs, whose bytecode must be the original leanVM's, and verifies a proof that it
//! made of one, also damaged. Nothing here makes a proof, so it needs only the compiler and the verifier. Run from the
//! repository's root, which holds the programs.

#![forbid(unsafe_code)]

use isa::Program;
use katfile::{Record, Tally};
use verifier::{E, verify_execution};

/// The bytes of a program's `# public_input: a, b` line, or zeros without one: the two low limbs of each value.
fn public_input(src: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    for line in src.lines() {
        if let Some(list) = line.trim().strip_prefix("# public_input:") {
            for (value, bytes) in list.split(',').zip(bytes.chunks_exact_mut(16)) {
                let value: E = zkdsl_compiler::parse_const(value).expect("a constant");
                assert_eq!(value.c2, 0, "a public input has two limbs");
                bytes[..8].copy_from_slice(&value.c0.to_le_bytes());
                bytes[8..].copy_from_slice(&value.c1.to_le_bytes());
            }
        }
    }
    bytes
}

fn check(record: &Record, i: usize, tally: &mut Tally) {
    let path = format!("crates/zkdsl_compiler/tests/programs/{}", record.text("program"));
    let src = std::fs::read_to_string(path).expect("run from the repository's root");
    let program = Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse(&src).expect("a program"),
    ));
    let bytecode = program.bytecode();
    tally.check("bytecode", i, bytecode.fiat_shamir_iv()[..] == record.hex("iv")[..]);
    if !record.has("proof") {
        return;
    }

    let (input, proof) = (public_input(&src), record.hex("proof"));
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
