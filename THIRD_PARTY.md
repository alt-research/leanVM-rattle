# Third-party sources

This port is under the GNU General Public License, version 3 (see [LICENSE](LICENSE)). This page lists what it derives
from, and whose terms still hold for those parts. The test vectors are not under it, but under the terms of their
sources.

## Code

| Files | Derive from | Licence |
|---|---|---|
| All of `crates/`, with the guest's source in Lean and the zkDSL's manual, except `crates/katfile` | [leanVM](https://github.com/leanEthereum/leanVM) at commit `10faa2fca`, and `crates/zkdsl_compiler` at `9c35d8392`, copyright (c) 2026 leanEthereum | [MIT](licenses/leanVM/LICENSE-MIT) or [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| `Mem::link` in `antt/linked/src/lib.rt` | [leanVM's serial executor](https://github.com/leanEthereum/leanVM/blob/10faa2fcad8ff4b03b049d722e8d1549497084e7/crates/prover/lean_vm_core/src/cpu/execute.rs#L633-L641) at commit `10faa2fca` | MIT or Apache-2.0, as above |
| The lines of leanVM in `antt/safe-mode.patch` | leanVM, at commit `10faa2fca` | MIT or Apache-2.0, as above |
| The lines of Rattle in `antt/chunks/rattle.patch` | [Rattle](https://github.com/anthropics/rattle) at commit `3237c1496`, copyright 2026 Anthropic PBC, and in `nested.rt` Rust's standard library | [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| The memory methods in `antt/paged/src/lib.rt` | [leanVM's serial executor](https://github.com/leanEthereum/leanVM/blob/10faa2fcad8ff4b03b049d722e8d1549497084e7/crates/prover/lean_vm_core/src/cpu/execute.rs) | MIT or Apache-2.0, as above |
| `bits.rs`, `multilinear.rs` and `field/mod.rs` in `crates/primitives/src`, most of `crates/pcs/src`, `crates/fiat_shamir_prover/src/merkle.rs`, `tests/whir_table/search.rs` in `crates/verifier` and `crates/lean_pcs` | [flock](https://github.com/succinctlabs/flock), through leanVM | MIT or [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| `crates/primitives/src/field/gf2_64.rs`, and `ring_switch.rs` and `tensor_algebra.rs` in `crates/pcs/src` | [binius64](https://github.com/binius-zk/binius64), through leanVM | [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| `crates/fiat_shamir_prover/src/lib.rs` | [Plonky3](https://github.com/Plonky3/Plonky3), through leanVM | MIT or [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| `tests/whir_table/search.rs` in `crates/verifier` and `crates/lean_pcs`, and `whir.rs`, `whir_induce.rs` and `ntt.rs` in `crates/pcs/src` | [bolt-rs](https://github.com/bcc-research/bolt-rs), through leanVM, and for the last three through flock too | [MIT](licenses/bolt-rs/LICENSE-MIT) |

The files of the last four rows name their source in a `CREDIT` line, and keep the copyright lines that leanVM's copies
have. They were all changed here: SIMD and `unsafe` code became plain loops, thread pools became scoped threads, and
some files were split. Where there is a choice, this repository uses the code under Apache-2.0, which can be combined
with GPL-3.0.

leanVM bases the design of its Keccak argument on [Hashcaster 2](https://github.com/levs57/hashcaster2), which is under
GPL-3.0. `crates/verifier/src/transcript.rs` uses an idea of [scaraven](https://github.com/scaraven) for pruning Merkle
paths, as leanVM does.

## Test vectors

| Files | Source | Licence |
|---|---|---|
| `vectors/` | Output of leanVM, written by `tools/vectors` | none needed |
| `reference/` in `crates/lean_sphincs/src/vectors` | [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs), through leanVM | MIT or [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| `reference.hex` and `spec.hex` in `crates/lean_xmss/src/vectors` | [ethereum/lean-xmss](https://github.com/ethereum/lean-xmss), through leanVM | MIT or [Apache-2.0](licenses/leanVM/LICENSE-APACHE) |
| The other files in `crates/*/src/vectors` | leanVM | MIT or Apache-2.0, as above |
| `vrf_definition` in `tools/interop/compare.py` | [ethereum/consensus-specs](https://github.com/ethereum/consensus-specs) | CC0-1.0 |

## Not included

[Rattle](https://github.com/anthropics/rattle), under Apache-2.0, is a separate download. Its standard library is part
of each program that it builds. `tools/guest.sh` downloads the guest that leanVM compiled, from its release. leanVM
itself is only needed to write `vectors/` again, for the comparison with its Lean specification, and for the proofs of
its own source, for which `MODULE.bazel` has Bazel download it.
`tools/interop/compare.sh` downloads the Python signers of lean-xmss and lean-sphincs, and py-lean-pq, each under MIT or
Apache-2.0. The layout of the README owes much to [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
