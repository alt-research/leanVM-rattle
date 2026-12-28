//! The guest's compiled bytecode, checked against the hash that leanVM pins, and what every prover and verifier
//! derives from it once.

use super::placeholders::placeholder_map;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::Program;
use keccak256::hash;
use primitives::field::F192;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::OnceLock;

/// The Keccak-256 of the compiled guest: `compiled` in `guest/digests.txt` of leanVM's commit `d3cf25b5b`.
const COMPILED_GUEST_DIGEST: &str = "aa90571b261847e4faa83713b726e00f86c0a0d4e8ed03407259971146f3750f";

/// The environment variable that names the file of the compiled guest.
const GUEST_VARIABLE: &str = "LEANVM_COMPILED_GUEST";

/// Where that file is without the variable, from the working directory. `tools/guest.sh` puts it there.
const GUEST_PATH: &str = "guest/compiled.txt";

static GUEST: OnceLock<Program> = OnceLock::new();

/// The aggregation bytecode: the one fixed program every node proves, and whose stacked bytecode every node's
/// bytecode claims are about.
///
/// leanVM compiles it from its guest in Lean, at the fixed point on its own size, to a text of 12 MB: a `placeholders`
/// line (the digest of the [`placeholder_lines`] it was compiled at), then the program in `isa`'s line format. The
/// first call reads it, from [`load_guest`]'s text if that ran, else from the file.
///
/// # Panics
///
/// If the file is missing, or isn't the one that this version of the protocol fixes.
pub fn unified_guest() -> &'static Program {
    GUEST.get_or_init(|| {
        compiled_guest()
            .and_then(|text| parse(&text))
            .unwrap_or_else(|e| panic!("the compiled guest: {e}"))
    })
}

/// The text of the compiled guest's file.
pub(super) fn compiled_guest() -> Result<String, String> {
    let path = std::env::var(GUEST_VARIABLE).unwrap_or_else(|_| GUEST_PATH.to_string());
    std::fs::read_to_string(&path)
        .map_err(|e| format!("{path}: {e}. `tools/guest.sh` downloads it, and {GUEST_VARIABLE} can name another file"))
}

/// Takes the text of the compiled guest from the caller, who can have it in the executable or anywhere else. Without
/// this, the first use reads it from the file that `LEANVM_COMPILED_GUEST` names, or else `guest/compiled.txt`.
///
/// # Errors
///
/// If the text isn't the one that this version of the protocol fixes.
pub fn load_guest(text: &str) -> Result<(), String> {
    let program = parse(text)?;
    GUEST.get_or_init(|| program);
    Ok(())
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fiat_shamir_iv_scalars() -> [F192; 2] {
    hash_to_scalars(&unified_guest().bytecode().fiat_shamir_iv())
}

/// The placeholders, a line `NAME = value` each.
fn placeholder_lines(replacements: &BTreeMap<String, String>) -> String {
    replacements.iter().map(|(k, v)| format!("{k} = {v}\n")).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

/// The program of the compiled guest, once its hash is the pinned one.
fn parse(text: &str) -> Result<Program, String> {
    let digest = hex(&hash(text.as_bytes()));
    if digest != COMPILED_GUEST_DIGEST {
        return Err(format!("its hash is {digest}, not {COMPILED_GUEST_DIGEST}"));
    }
    parse_any(text)
}

/// The program a compiled guest describes, once its `placeholders` line is this crate's at the program's size.
pub(super) fn parse_any(text: &str) -> Result<Program, String> {
    let (header, program) = text.split_once('\n').unwrap_or((text, ""));
    let program = Program::__from_text(program)?;
    let kbc = program.prog.len().trailing_zeros() as usize;
    let placeholders = hex(&hash(placeholder_lines(&placeholder_map(kbc)).as_bytes()));
    if header != format!("placeholders {placeholders}") {
        return Err(format!("stale: not compiled at this crate's placeholders at 2^{kbc}"));
    }
    Ok(program)
}
