#!/bin/bash
# tools/upstream-tests/verifier.sh: runs leanVM's tests of its verifier for machine code, with this port as the reference.
#
# leanVM proves in Lean what the machine code of a second verifier does (`formal/Bridge/rustc_vm`), and tests that
# verifier's source against its usual one on honest proofs and on altered copies. Here, the port makes the proofs, and the
# port's verifier is the usual one, so the two have to give the same verdict each time.
#
# LEANVM=../leanVM  the checkout, at commit 10faa2fca. It is read, and not changed.
# WORK              the folder to build in, by default one in /tmp. It can't be in this repository.
set -euo pipefail
cd "$(dirname "$0")/../.."
port=$PWD
leanvm=$(cd "${LEANVM:-../leanVM}" && pwd)
commit=10faa2fcad8ff4b03b049d722e8d1549497084e7
work=${WORK:-${TMPDIR:-/tmp}/leanvm-rattle-verifier}
export CARGO_TARGET_DIR=$work/target

rm -rf "$work/leanVM" "$work/fixtures"
mkdir -p "$work/leanVM" "$work/fixtures"
git -C "$leanvm" archive $commit | tar -x -C "$work/leanVM"

# leanVM's exporter over the port's crates, as in tools/spec/compare.sh.
export_rust=$work/leanVM/formal/Proofs/lean_vm/scripts/export-rust
printf '[workspace]\nresolver = "3"\nmembers = ["export-rust"]\n' > "$export_rust/../Cargo.toml"
sed -E -i.old "s#(\.\./){5}crates/(prover/)?#$port/crates/#; s#, features = \[\"std\"\]##" "$export_rust/Cargo.toml"
sed -E -i.old "s#(\.\./){6}crates/prover/lean_vm_core/(tests/suite/fixture.rs)#$port/crates/lean_vm_core/\2#" \
  "$export_rust/src/main.rs"
rm "$export_rust/../Cargo.lock"
cargo run --release --manifest-path "$export_rust/Cargo.toml" -- "$work/leanVM" fixtures "$work/fixtures"

vm=$work/leanVM/formal/Bridge/rustc_vm/vm
grep -q '^verifier = { path = "../../../../crates/verifier" }$' "$vm/Cargo.toml"
sed -i.old "s#^verifier = { path = .*#verifier = { path = \"$port/crates/verifier\" }#" "$vm/Cargo.toml"
(cd "$vm" && VM_FIXTURES=$work/fixtures cargo test --release)
