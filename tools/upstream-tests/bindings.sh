#!/bin/bash
# tools/upstream-tests/bindings.sh: runs the tests of leanVM's Rust, C and Python bindings on this port.
#
# leanVM's bindings are a layer over its crates. This takes them from a checkout of leanVM, puts the port's crates in the
# place of leanVM's, and runs the bindings' own tests, unchanged. What stays leanVM's is the bindings, its allocator, and
# the machine code that it proved in Lean for the verifiers, which these tests also run on the port's signatures and
# aggregates.
#
# LEANVM=../leanVM  the checkout, at commit 10faa2fca. It is read, and not changed.
# WORK              the folder to build in, by default one in /tmp. It can't be in this repository, since Cargo then takes
#                   leanVM's crates for this workspace's.
#
# It needs a C compiler, and LLVM's tools of version 19 or later: `rustup component add llvm-tools`, or name them in
# LLVM_OBJCOPY and LLVM_AR. For Python, it needs version 3.11 or later with `venv`. It downloads the crates and the
# Python packages that the bindings use.
set -euo pipefail
cd "$(dirname "$0")/../.."
port=$PWD
leanvm=$(cd "${LEANVM:-../leanVM}" && pwd)
commit=10faa2fcad8ff4b03b049d722e8d1549497084e7
work=${WORK:-${TMPDIR:-/tmp}/leanvm-rattle-bindings}
export LEANVM_COMPILED_GUEST=$port/guest/compiled.txt CARGO_TARGET_DIR=$work/target
[ -f "$LEANVM_COMPILED_GUEST" ] || tools/guest.sh

rm -rf "$work/leanVM" "$work/lean_vm"
mkdir -p "$work/leanVM" "$work/lean_vm/src"
git -C "$leanvm" archive $commit | tar -x -C "$work/leanVM"

# leanVM's public crate has a feature and two functions that the port doesn't: the CPU tiers, a switch that saves memory,
# and the parallel map that the bindings warm memory with. None of them changes a result.
cat > "$work/lean_vm/Cargo.toml" <<TOML
[package]
name = "lean_vm"
version = "0.0.0-adapter"
edition = "2024"
publish = false
[workspace]
[features]
cpu_tiers = []
[dependencies]
port = { package = "lean_vm", path = "$port/crates/lean_vm" }
TOML
cat > "$work/lean_vm/src/lib.rs" <<'RUST'
pub use port::*;
pub fn set_low_memory(_on: bool) {}
pub fn __map_collect<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    (0..n).map(f).collect()
}
RUST

manifest=$work/leanVM/bindings/Cargo.toml
for crate in aggregation lean_xmss lean_sphincs lean_vrf; do
  grep -q "^$crate = { path = \"../crates/$crate\" }$" "$manifest"
  sed -i.old "s#^$crate = { path = \"../crates/$crate\" }#$crate = { path = \"$port/crates/$crate\" }#" "$manifest"
done
grep -q '^lean_vm = { path = "../crates/lean_vm" }$' "$manifest"
sed -i.old "s#^lean_vm = { path = \"../crates/lean_vm\" }#lean_vm = { path = \"$work/lean_vm\" }#" "$manifest"
rm "$manifest.old"

cd "$work/leanVM/bindings"
# The lock file names leanVM's crates.
rm Cargo.lock
cargo test --release -p lean-pq -p lean-pq-native

cd python
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q "maturin>=1.7,<2.0" "pytest>=8"
# leanVM pins its toolchain here. The port is built with the one that runs this script.
rm -f rust-toolchain.toml
VIRTUAL_ENV=$work/venv "$work/venv/bin/maturin" develop --release
"$work/venv/bin/python" -m pytest -q tests
