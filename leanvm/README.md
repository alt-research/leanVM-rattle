# Proofs of leanVM's own source

The rest of this repository is a port. This folder isn't: apart from the few lines that its patches change, it has none
of leanVM's code. It downloads [leanVM](https://github.com/leanEthereum/leanVM) at commit
[`ce9d18fe2`](https://github.com/leanEthereum/leanVM/commit/ce9d18fe2679781bd3e575182234dc4372b176ea), by checksum, and
[Rattle](https://github.com/anthropics/rattle) proves programs that are built from it memory safe. So leanVM can stay
the one implementation, with one more kind of formal verification beside its proofs in Lean.

| leanVM's crate | Lines, with tests | Changed here |
|---|---|---|
| `verifier` | 4,498 | None |
| `zkdsl_compiler` | 8,051 | None |
| `lean_xmss` | 1,313 | None |
| `lean_sphincs` | 1,343 | None |
| `lean_vrf` | 316 | None |
| `isa` | 811 | [One expression](patches/isa.patch), since Rattle has no `const` block that uses a generic parameter |
| `keccak256` | 1,832 | [Its choice of vector code, and uninitialized output](patches/keccak256.patch) |

`keccak256`'s patch leaves only its portable code, one state at a time. Its vector code isn't proved.

## Checking it

With Rattle beside this repository, as [the main README](../README.md#checking-the-proofs) says, run this at the root:

```sh
bazel build //leanvm:programs
bazel-bin/leanvm/hashes_kat.verdict vectors/hashes.txt
bazel-bin/leanvm/signatures_kat.verdict vectors/signatures.txt
bazel-bin/leanvm/verifier_kat.verdict vectors/execution.txt
```

From an empty cache, that took 5 minutes on 32 virtual cores. The programs are the port's tests, linked to leanVM's
crates in place of the port's. They pass 1,381, 92 and 285 checks against answers that leanVM recorded. The last one
compiles leanVM's 20 sample programs, and verifies a proof that leanVM made, along with 258 that are damaged or for
another statement.

## What it means

- **Proved**: no run of these three executables has undefined behavior, whatever its input. That covers every line of
  these crates that they are built from, and what [SOUNDNESS.md](../docs/SOUNDNESS.md) says of the port's proofs holds
  for these.
- **Tested**: that they compute the right thing. Memory safety doesn't say that the verifier refuses a false proof.
- **Not covered**: what `cargo build` makes of the same source. The proof is about the executable that Rattle builds.

The only proof text is [`proofs.antt`](proofs.antt), which has one tactic of Rattle's library close every goal. Without
that line, the build refuses the verifier: Rattle allows for a `usize` of 32 bits, so a table of constants has
overflows to rule out.

## What isn't here

| leanVM's code | What stops it |
|---|---|
| The prover: `parallel`, `primitives`, `pcs`, `keccak_gkr`, `lean_vm_core` | Rattle refuses `parallel`, which the others all use, for its raw pointer to a `dyn` closure. We haven't looked for what comes after that. The other four also have `unsafe` code of their own, on about 500 lines, which would need proofs by hand. |
| `aggregation`, `lean_da`, `lean_vm` | They use the prover's crates |
| `claims` | No program here uses it |
| leanVM's unit tests | Some read files outside their crate's `src/`, which Rattle doesn't let a crate do |
| Contracts, for more than memory safety | Rattle has them only in `.rt` files, not in Rust's |

## Moving to another commit of leanVM

Change `commit` and `sha256` in [`MODULE.bazel`](../MODULE.bazel), and the commit and the line counts above. The build
stops if a patch no longer applies, or if Rattle can't prove the new code. The recorded answers have to come from the
same commit.
