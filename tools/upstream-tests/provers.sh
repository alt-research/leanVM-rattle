#!/bin/bash
# tools/upstream-tests/provers.sh: runs leanVM's comparison of its provers on leanVM and on this port, and compares what
# they give.
#
# leanVM has the prover once for each kind of processor, and `bench/tests/identical_proofs.rs` checks that all of them
# make the same proofs and refuse the same inputs. This runs that file, unchanged, twice: over leanVM's crates, and over
# the port's. An adapter in the place of its crate `dispatch` writes down each result, and both lists have to be equal.
# So the port is held to leanVM's proofs on its aggregates with children, on its test programs at each rate and with a
# wrong public input, on Keccak instructions with each valid combination of flags, on leanPCS openings, and on inputs that
# it refuses, where the error's text counts too.
#
# LEANVM=../leanVM  the checkout, at commit 10faa2fca. It is read, and not changed.
# WORK              the folder to build in, by default one in /tmp. It can't be in this repository.
#
# It downloads the few crates that leanVM uses.
set -euo pipefail
cd "$(dirname "$0")/../.."
port=$PWD
leanvm=$(cd "${LEANVM:-../leanVM}" && pwd)
commit=10faa2fcad8ff4b03b049d722e8d1549497084e7
work=${WORK:-${TMPDIR:-/tmp}/leanvm-rattle-provers}
export LEANVM_COMPILED_GUEST=$port/guest/compiled.txt CARGO_TARGET_DIR=$work/target
[ -f "$LEANVM_COMPILED_GUEST" ] || tools/guest.sh

rm -rf "$work/leanVM" "$work/results"
mkdir -p "$work/leanVM" "$work/results"
git -C "$leanvm" archive $commit | tar -x -C "$work/leanVM"
new=$work/leanVM

# crate NAME DEPENDENCIES: a crate outside every workspace.
crate() {
  mkdir -p "$new/$1/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0-adapter"\nedition = "2024"\npublish = false\n[workspace]\n%s\n' \
    "$2" "$3" > "$new/$1/Cargo.toml"
}

# What both adapters have in common: one tier, whose results are written to a file named after the test.
cat > "$work/record.rs" <<'RUST'
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(non_camel_case_types)]
pub enum Tier {
    base,
}

pub fn __tiers_here() -> Vec<Tier> {
    vec![Tier::base]
}

pub fn __with_tier<R: std::fmt::Debug>(_: Tier, f: impl FnOnce() -> R) -> R {
    use std::io::Write;
    let result = f();
    let text = format!("{result:?}");
    let test = std::thread::current().name().expect("a test's thread").replace("::", "-");
    let path = std::path::Path::new(&std::env::var("RESULTS").expect("RESULTS")).join(test);
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    let digest: String = keccak256::hash(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    // An error in full, and a proof by its hash and its first bytes.
    let shown = if text.starts_with("Err") { &text[..] } else { &text[..text.len().min(40)] };
    writeln!(file, "{digest} {} {shown}", text.len()).unwrap();
    result
}

pub struct TieredProver;

impl TieredProver {
    pub fn init() {}
}
RUST

# leanVM's side: its own `dispatch`, with one tier.
crate a-dispatch dispatch "[dependencies]
real = { package = \"dispatch\", path = \"$new/crates/dispatch\" }
isa = { path = \"$new/crates/isa\" }
keccak256 = { path = \"$new/crates/keccak256\" }
verifier = { path = \"$new/crates/verifier\" }"
cat "$work/record.rs" - > "$new/a-dispatch/src/lib.rs" <<'RUST'

impl TieredProver {
    pub fn prove(
        program: &isa::Program,
        witness: &[(String, Vec<Vec<verifier::E>>)],
        public_input: [verifier::E; 2],
        log_inv_rate: usize,
    ) -> Result<(Vec<u8>, isa::Stats), String> {
        real::TieredProver::prove(program, witness, public_input, log_inv_rate)
    }
}
RUST
crate a leanvm-provers "[dependencies]
aggregation = { path = \"$new/crates/aggregation\", features = [\"signers-cache\"] }
dispatch = { path = \"$new/a-dispatch\" }
isa = { path = \"$new/crates/isa\" }
keccak256 = { path = \"$new/crates/keccak256\" }
lean_da = { path = \"$new/crates/lean_da\" }
lean_pcs = { path = \"$new/crates/lean_pcs\" }
lean_vm_core = { path = \"$new/crates/prover/lean_vm_core\" }
verifier = { path = \"$new/crates/verifier\" }"

# The port's side: its prover, and its aggregation with leanVM's generator of test signatures.
crate b-dispatch dispatch "[dependencies]
isa = { path = \"$port/crates/isa\" }
keccak256 = { path = \"$port/crates/keccak256\" }
lean_vm_core = { path = \"$port/crates/lean_vm_core\" }
verifier = { path = \"$port/crates/verifier\" }"
cat "$work/record.rs" - > "$new/b-dispatch/src/lib.rs" <<'RUST'

impl TieredProver {
    pub fn prove(
        program: &isa::Program,
        witness: &[(String, Vec<Vec<verifier::E>>)],
        public_input: [verifier::E; 2],
        log_inv_rate: usize,
    ) -> Result<(Vec<u8>, isa::Stats), String> {
        use lean_vm_core::cpu::{from_scalar, prove};
        let entry = |words: &Vec<verifier::E>| words.iter().map(|&x| from_scalar(x)).collect();
        let witness: Vec<_> =
            witness.iter().map(|(name, entries)| (name.clone(), entries.iter().map(entry).collect())).collect();
        prove(program, &witness, public_input.map(from_scalar), log_inv_rate).map_err(|e| e.to_string())
    }

    pub fn map_collect<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
        (0..n).map(f).collect()
    }
}
RUST
crate b-aggregation aggregation "[dependencies]
port = { package = \"aggregation\", path = \"$port/crates/aggregation\" }
dispatch = { path = \"$new/b-dispatch\" }
isa = { path = \"$port/crates/isa\" }
lean_sphincs = { path = \"$port/crates/lean_sphincs\" }
lean_xmss = { path = \"$port/crates/lean_xmss\" }
rand = \"0.9\""
printf 'pub use port::*;\n#[path = "%s"]\npub mod signers_cache;\n' "$new/crates/aggregation/src/signers_cache.rs" \
  > "$new/b-aggregation/src/lib.rs"
crate b port-provers "[dependencies]
aggregation = { path = \"$new/b-aggregation\" }
dispatch = { path = \"$new/b-dispatch\" }
isa = { path = \"$port/crates/isa\" }
keccak256 = { path = \"$port/crates/keccak256\" }
lean_da = { path = \"$port/crates/lean_da\" }
lean_pcs = { path = \"$port/crates/lean_pcs\" }
lean_vm_core = { path = \"$port/crates/lean_vm_core\" }
verifier = { path = \"$port/crates/verifier\" }"

for side in a b; do
  mkdir -p "$new/$side/tests" "$work/results/$side"
  touch "$new/$side/src/lib.rs"
  cp "$new/bench/tests/identical_proofs.rs" "$new/$side/tests/"
  echo "== $([ $side = a ] && echo leanVM || echo the port)"
  (cd "$new/$side" && RESULTS=$work/results/$side cargo test --release --test identical_proofs)
done

echo "== the results"
diff -r "$work/results/a" "$work/results/b"
count=$(cat "$work"/results/a/* | wc -l)
[ "$count" = 90 ] || { echo "$count results, and not the 90 of this commit" >&2; exit 1; }
echo "the same: $count results, $(cat "$work"/results/a/* | grep -c ' Err(') of them refusals, in $(ls "$work/results/a" | wc -l) tests"
