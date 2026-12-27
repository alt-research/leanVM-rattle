//! Proves and verifies sample programs, whose bytecode and proofs must be the original leanVM's, byte for byte. Its back
//! end in Lean compiled them. Run from the repository's root, which holds them.

#![forbid(unsafe_code)]

use isa::Program;
use katfile::{Record, Tally};
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F192;

type Streams = Vec<(String, Vec<Vec<F192>>)>;

/// A word from the decimal integer that its three limbs spell, the low one first.
fn word(digits: &str) -> F192 {
    let mut limbs = [0u64; 3];
    for digit in digits.bytes() {
        assert!(digit.is_ascii_digit(), "{digits}");
        let mut carry = u128::from(digit - b'0');
        for limb in &mut limbs {
            let value = u128::from(*limb) * 10 + carry;
            *limb = value as u64;
            carry = value >> 64;
        }
        assert_eq!(carry, 0, "{digits}");
    }
    F192::new(limbs[0], limbs[1], limbs[2])
}

/// A program's `public A B` line, and its `witness NAME W…` lines, each the next entry of that stream.
fn inputs(text: &str) -> ([F192; 2], Streams) {
    let mut public_input = [F192::ZERO; 2];
    let mut streams: Streams = Vec::new();
    for line in text.lines() {
        if let Some(words) = line.strip_prefix("public ") {
            let words: Vec<F192> = words.split(' ').map(word).collect();
            public_input.copy_from_slice(&words);
        } else if let Some(stream) = line.strip_prefix("witness ") {
            let mut parts = stream.split(' ');
            let name = parts.next().expect("a stream's name");
            let entry: Vec<F192> = parts.map(word).collect();
            match streams.iter_mut().find(|(known, _)| known == name) {
                Some((_, entries)) => entries.push(entry),
                None => streams.push((name.to_string(), vec![entry])),
            }
        }
    }
    (public_input, streams)
}

fn check(record: &Record, i: usize, tally: &mut Tally) {
    let path = format!("crates/lean_vm_core/tests/suite/compiled/{}", record.text("program"));
    let read = |extension: &str| {
        std::fs::read_to_string(format!("{path}.{extension}")).expect("run from the repository's root")
    };
    let program = Program::__from_text(&read("txt")).expect("a program");
    tally.check(
        "bytecode",
        i,
        program.bytecode().fiat_shamir_iv()[..] == record.hex("iv")[..],
    );

    let (public_input, witness) = inputs(&read("inputs"));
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
    tally.finish("execution");
}
