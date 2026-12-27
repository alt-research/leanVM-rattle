//! Compiles, proves and verifies the zkDSL compiler's sample programs, whose bytecode and proofs must be the original
//! leanVM's from when it had this compiler, byte for byte. Run from the repository's root, which holds the programs.

#![forbid(unsafe_code)]

use isa::Program;
use katfile::{Record, Tally};
use lean_vm_core::cpu::{from_scalar, prove, verify};
use primitives::field::F192;

type Streams = Vec<(String, Vec<Vec<F192>>)>;

fn values(list: &str) -> Vec<F192> {
    list.split(',')
        .map(|value| from_scalar(zkdsl_compiler::parse_const(value).expect("a constant")))
        .collect()
}

/// A program's `# public_input: a, b` line, zeros without one, and its `# witness name: a, …` lines, each the next
/// entry of that stream.
fn annotations(src: &str) -> ([F192; 2], Streams) {
    let mut public_input = [F192::ZERO; 2];
    let mut streams: Streams = Vec::new();
    for line in src.lines() {
        let line = line.trim();
        if let Some(list) = line.strip_prefix("# public_input:") {
            public_input.copy_from_slice(&values(list));
        } else if let Some(stream) = line.strip_prefix("# witness ") {
            let (name, list) = stream.split_once(':').expect("a name and its values");
            let name = name.trim();
            match streams.iter_mut().find(|(known, _)| known == name) {
                Some((_, entries)) => entries.push(values(list)),
                None => streams.push((name.to_string(), vec![values(list)])),
            }
        }
    }
    (public_input, streams)
}

fn check(record: &Record, i: usize, tally: &mut Tally) {
    let name = record.text("program");
    let path = format!("crates/zkdsl_compiler/tests/programs/{name}");
    let src = std::fs::read_to_string(path).expect("run from the repository's root");
    let program = Program::from(zkdsl_compiler::compile(
        &zkdsl_compiler::parse(&src).expect("a program"),
    ));
    tally.check(
        "bytecode",
        i,
        program.bytecode().fiat_shamir_iv()[..] == record.hex("iv")[..],
    );

    let (public_input, witness) = annotations(&src);
    match prove(&program, &witness, public_input, record.num("rate")) {
        Ok((proof, stats)) => {
            tally.check("cycles", i, stats.cycles == record.num("cycles"));
            tally.check("proof length", i, proof.len() == record.num("proof_len"));
            tally.check(
                "proof",
                i,
                keccak256::hash(&proof)[..] == record.hex("proof_digest")[..],
            );
            tally.check("verify", i, verify(&program, &public_input, &proof).is_ok());
        }
        Err(_) => tally.check("prove", i, false),
    }

    if record.has("proof") {
        // The original's own proof, and damaged copies.
        let proof = record.hex("proof");
        tally.check("original's proof", i, verify(&program, &public_input, &proof).is_ok());
        let mut other = public_input;
        other[0] += F192::ONE;
        tally.check("other input", i, verify(&program, &other, &proof).is_err());
        tally.check(
            "cut short",
            i,
            verify(&program, &public_input, &proof[..proof.len() - 1]).is_err(),
        );
        for k in 0..64 {
            let mut bytes = proof.clone();
            bytes[k * (proof.len() - 1) / 63] ^= 1 << (k % 8);
            tally.check("damaged proof", i, verify(&program, &public_input, &bytes).is_err());
        }
    }
}

fn main() {
    let mut tally = Tally::new();
    for (i, record) in katfile::load_from_args().iter().enumerate() {
        check(record, i, &mut tally);
    }
    tally.finish("zkdsl");
}
