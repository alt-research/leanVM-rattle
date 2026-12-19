//! Compile, run, prove and verify one zkDSL program:
//! `cargo run --release -p zkdsl_compiler --example prove -- PROGRAM.py [LOG_INV_RATE]`.
//!
//! The program's comments give its inputs, as in the programs of `tests/programs`: `# public_input: A, B` the two words
//! of its public input, zeros by default, and each `# witness NAME: A, ..` one entry of the stream `NAME`.

#![forbid(unsafe_code)]

use isa::{Program, Stats};
use lean_vm_core::cpu::{from_scalar, prove, verify};
use primitives::field::F192;
use std::process::ExitCode;
use zkdsl_compiler::{compile, parse, parse_const};

type Streams = Vec<(String, Vec<Vec<F192>>)>;

fn words(list: &str) -> Result<Vec<F192>, String> {
    list.split(',')
        .map(|word| parse_const(word).map(from_scalar).map_err(|e| format!("`{word}`: {e}")))
        .collect()
}

fn inputs(source: &str) -> Result<([F192; 2], Streams), String> {
    let mut public_input = [F192::ZERO; 2];
    let mut streams: Streams = Vec::new();
    for line in source.lines().map(str::trim) {
        if let Some(list) = line.strip_prefix("# public_input:") {
            public_input = words(list)?
                .try_into()
                .map_err(|_| format!("`{line}` needs two words"))?;
        } else if let Some(rest) = line.strip_prefix("# witness ") {
            let (name, list) = rest.split_once(':').ok_or(format!("`{line}` needs `NAME: A, ..`"))?;
            let entry = words(list)?;
            match streams.iter_mut().find(|(stream, _)| stream == name.trim()) {
                Some((_, entries)) => entries.push(entry),
                None => streams.push((name.trim().to_string(), vec![entry])),
            }
        }
    }
    Ok((public_input, streams))
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let path = args.next().ok_or("usage: prove PROGRAM.py [LOG_INV_RATE]")?;
    let rate = args.next().map_or(Ok(1), |rate| rate.parse());
    let rate = rate.map_err(|_| "LOG_INV_RATE is 1, 2, 3 or 4")?;
    let source = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;

    let (public_input, streams) = inputs(&source)?;
    let program = Program::from(compile(&parse(&source).map_err(|e| format!("{path}: {e}"))?));
    let (proof, stats) = prove(&program, &streams, public_input, rate).map_err(|e| format!("no proof: {e}"))?;
    verify(&program, &public_input, &proof).map_err(|e| format!("the proof is refused: {e:?}"))?;

    println!("verified: {} cycles, a proof of {} bytes", stats.cycles, proof.len());
    for (table, rows) in Stats::TABLES.iter().zip(stats.table_heights) {
        println!("  {table:<7}{rows}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
