#!/bin/bash
# tools/spec/compare.sh [STEP...]: compares this port, as rustc builds it, with leanVM's Lean specification.
#
# The specification and the tools that compare it are leanVM's own, from its `formal/`. This builds them from a checkout
# of leanVM beside this one, with the port in the place of leanVM's Rust code. The steps, all of them by default:
#
#   signatures   the test vectors of both signature schemes are leanVM's, and its Lean verifiers agree on them
#   parameters   the verifier's constants and query tables are the specification's
#   programs     interpreter, prover and verifier, on sample programs, and the verifier on damaged proofs
#   openings     the verifier of leanPCS, on the port's opening proofs and on damaged ones
#   aggregation  recursive aggregation, on the calls that leanVM's exporter makes
#
# LEANVM=../leanVM  the checkout, at commit d3cf25b5b. Lake builds inside its `formal/`.
# MUTATIONS=200     cases per proof, the undamaged one included.
# SEED=2            picks the random damage.
# JOBS              Lean verifiers at once. By default, one less than there are processors.
#
# It needs elan, rustup with a toolchain, Python 3 and 15 GB of disk, and has run with 32 GB of memory. What it writes
# itself goes to `target/spec`. It exits with 1 at the first difference, and with 2 if the checkout is at another
# commit.
set -euo pipefail
cd "$(dirname "$0")/../.."
port=$PWD
leanvm=$(cd "${LEANVM:-../leanVM}" && pwd)
commit=d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5
at=$(git -C "$leanvm" rev-parse HEAD 2> /dev/null || echo "no commit")
[ "$at" = $commit ] || { echo "$leanvm is at $at, and not at leanVM's $commit" >&2; exit 2; }
jobs=${JOBS:-$(($(getconf _NPROCESSORS_ONLN) - 1))}
work=$port/target/spec
lean=$leanvm/formal/Proofs/lean_vm
bin=$lean/.lake/build/bin
mkdir -p "$work"
export CARGO_TARGET_DIR=$work/cargo

step() { printf '\n== %s\n' "$*"; }
lean_build() { (cd "$lean" && { [ -d .lake/packages ] || lake exe cache get; } && lake build "$@"); }

signatures() {
  step "signatures: the port's vectors are leanVM's"
  local scheme ours theirs name
  for scheme in lean_xmss lean_sphincs; do
    ours=crates/$scheme/src/vectors theirs=$leanvm/crates/$scheme/tests/$scheme
    for name in known_answer known_answer_rejects reference spec; do
      # leanSPHINCS has no vectors of its specification.
      [ -e "$theirs/$name.hex" ] || [ $scheme/$name != lean_sphincs/spec ] || continue
      # The long ones are in numbered parts.
      if [ -d "$ours/$name" ]; then
        (cd "$ours/$name" && cat $(ls | sort -n)) | cmp - "$theirs/$name.hex"
      else
        cmp "$ours/$name.hex" "$theirs/$name.hex"
      fi
      echo "same: $scheme/$name"
    done
  done
  step "signatures: the Lean verifiers on them"
  lean_build scheme-vectors
  (cd "$lean" && "$bin/scheme-vectors")
}

parameters() {
  step "parameters: the prover's bound on its proof-of-work nonces is the specification's"
  local tries
  tries=$(sed -nE 's/^pub const GRIND_TRIES: u64 = 1 << ([0-9]+);$/\1/p' crates/fiat_shamir_prover/src/lib.rs)
  grep -qx "def grindTries : Nat := 2 ^ ${tries:?}" "$leanvm/formal/Spec/Prover/Run.lean"
  echo "same: 2^$tries"
  step "parameters: leanVM's own tests, on the port's verifier and leanPCS"
  local name crate
  ln -sfn "$leanvm/formal" "$work/formal"
  for name in verifier lean_pcs; do
    crate=$work/crates/$name
    mkdir -p "$crate/src" "$crate/tests"
    cp -r "$leanvm/crates/$name/tests/whir_table" "$crate/tests/"
    : > "$crate/src/lib.rs"
    cat > "$crate/Cargo.toml" <<TOML
[package]
name = "${name}_whir_table_check"
version = "0.0.0"
edition = "2024"
[workspace]
[dependencies]
lean_pcs = { path = "$port/crates/lean_pcs" }
verifier = { path = "$port/crates/verifier" }
TOML
    cargo test --release --manifest-path "$crate/Cargo.toml" --test whir_table
  done
}

programs() {
  lean_build leanvm-execute leanvm-prove leanvm-verify
  step "programs: the port runs and proves them"
  # leanVM's exporter and its command around the verifier, over the port's crates.
  local tools=$work/tools manifest
  mkdir -p "$tools"
  cp -r "$lean/scripts/export-rust" "$lean/scripts/rust-verifier-cli" "$tools/"
  printf '[workspace]\nresolver = "3"\nmembers = ["export-rust", "rust-verifier-cli"]\n' > "$tools/Cargo.toml"
  for manifest in "$tools"/*/Cargo.toml; do
    sed -E "s#(\.\./){5}crates/(prover/)?#$port/crates/#; s#, features = \[\"std\"\]##" "$manifest" > "$manifest.new"
    mv "$manifest.new" "$manifest"
  done
  sed -E "s#(\.\./){6}crates/prover/lean_vm_core/(tests/suite/fixture.rs)#$port/crates/lean_vm_core/\2#; s#(\.\./){6}#$leanvm/#" \
    "$lean/scripts/export-rust/src/main.rs" > "$tools/export-rust/src/main.rs"
  cargo build --release --manifest-path "$tools/Cargo.toml"
  local cases
  cases=$(mktemp -d "$work/cases.XXXXXX")
  "$CARGO_TARGET_DIR/release/leanvm-export-rust" "$leanvm" traces "$cases" --corpus

  step "programs: the specification's interpreter"
  ulimit -s unlimited || ulimit -s hard || true
  "$bin/leanvm-execute" "$cases"/*/

  step "programs: the specification's prover makes the same proofs"
  # The scripts look for both verifiers beside themselves.
  local here=$work/lean_vm
  mkdir -p "$here/scripts/target/release"
  cp "$lean"/scripts/*.py "$here/scripts/"
  ln -sfn "$lean/.lake" "$here/.lake"
  cp "$CARGO_TARGET_DIR/release/leanvm-rust-verify" "$here/scripts/target/release/"
  python3 -I "$here/scripts/prover-diff.py" "$cases" --mutations 1 --jobs "$jobs" --identical

  step "programs: both verifiers on the proofs and on damaged ones"
  python3 -I "$here/scripts/fuzz-verifier.py" "$cases" --mutations "${MUTATIONS:-200}" --seed "${SEED:-2}" \
    --jobs "$jobs" --log "$work/verdicts.txt" | grep -vE '^\[[0-9]+/[0-9]+\].*\[ok\]$'
  no_panic "$work/verdicts.txt"
}

# no_panic LOG: leanVM's fuzz-verifier.py counts a panic of the Rust verifier as a rejection. The port's verifier has to
# refuse bad bytes with an error, so here a panic, the seventh field of a line of the log, is a failure.
no_panic() {
  if awk -F '\t' '$7 == "panic"' "$1" | grep .; then
    echo "the port's verifier panicked on the cases above" >&2
    exit 1
  fi
}

openings() {
  step "openings: the port makes opening proofs, and judges them and damaged ones"
  # leanVM's exporter, over the port's crates.
  local exporter=$work/openings
  mkdir -p "$exporter"
  cp -r "$lean/scripts/lean-pcs-export/." "$exporter/"
  { sed -E "s#(\.\./){5}crates/#$port/crates/#" "$lean/scripts/lean-pcs-export/Cargo.toml"; echo "[workspace]"; } \
    > "$exporter/Cargo.toml"
  cargo build --release --manifest-path "$exporter/Cargo.toml"
  local proofs
  proofs=$(mktemp -d "$work/openings.XXXXXX")
  "$CARGO_TARGET_DIR/release/leanvm-export-lean-pcs" "$proofs"

  step "openings: the specification's verifier judges them alike"
  lean_build lean-pcs-diff
  "$bin/lean-pcs-diff" "$proofs"
}

aggregation() {
  step "aggregation: leanVM makes the calls"
  # Both sides read the compiled guest: leanVM's exporter from its own checkout.
  export LEANVM_COMPILED_GUEST=$port/guest/compiled.txt
  [ -f "$LEANVM_COMPILED_GUEST" ] || tools/guest.sh
  mkdir -p "$leanvm/guest" && cp "$LEANVM_COMPILED_GUEST" "$leanvm/guest/"
  local exporter=$lean/scripts/guest-export
  CARGO_TARGET_DIR=$work/leanvm cargo build --release --manifest-path "$exporter/Cargo.toml"
  (cd "$lean" && "$work/leanvm/release/guest-export" .)
  local cases
  cases=$(mktemp -d "$work/calls.XXXXXX")
  (cd "$lean" && LEANVM_GUEST_DIFF=$cases "$work/leanvm/release/guest-export" --guest-diff)

  step "aggregation: the port makes the same calls"
  cargo build --release --manifest-path tools/spec/aggregate-replay/Cargo.toml
  "$CARGO_TARGET_DIR/release/aggregate-replay" "$cases"/api/*.txt

  step "aggregation: the specification on them, which makes the proof of the first leaf itself"
  lean_build aggregate-diff
  "$bin/aggregate-diff" --prove-case leaf "$cases"/api/*.txt
}

[ $# -gt 0 ] || set -- signatures parameters programs openings aggregation
for name; do
  case $name in
    signatures | parameters | programs | openings | aggregation) ;;
    *) echo "no step $name" >&2; exit 2 ;;
  esac
done
for name; do "$name"; done
step "no difference: $*"
