# Proofs of leanVM's own source

The rest of this repository is a port. This folder isn't: it has none of leanVM's code but
the lines that its patches change. It downloads [leanVM](https://github.com/leanEthereum/leanVM) at commit
[`ce9d18fe2`](https://github.com/leanEthereum/leanVM/commit/ce9d18fe2679781bd3e575182234dc4372b176ea), by checksum, and
[Rattle](https://github.com/anthropics/rattle) proves programs that are built from it memory safe. The aim is
for leanVM to stay the one implementation, with one more kind of formal verification beside its proofs in Lean.

That now goes for all of leanVM that its public crate, `lean_vm`, is made of: the prover, the verifier, the compiler, the
aggregation and the signatures. It doesn't go for leanVM exactly as it is, since the prover takes patches:

| leanVM's crate | Lines, with tests | Lines added | Lines removed | What the patch does |
|---|---|---|---|---|
| `verifier` | 4,498 | 0 | 0 | |
| `zkdsl_compiler` | 8,051 | 0 | 0 | |
| `lean_xmss` | 1,313 | 0 | 0 | |
| `lean_sphincs` | 1,343 | 0 | 0 | |
| `lean_vrf` | 316 | 0 | 0 | |
| `claims` | 140 | 0 | 0 | |
| `lean_vm` | 102 | 0 | 0 | |
| `fiat_shamir_prover` | 475 | 0 | 0 | |
| [`isa`](patches/isa.patch) | 811 | 6 | 1 | One expression: Rattle has no `const` block that uses a generic parameter |
| [`keccak256`](patches/keccak256.patch) | 1,832 | 9 | 22 | Leaves out vector code and uninitialized output |
| [`lean_da`](patches/lean_da.patch) | 392 | 4 | 5 | Copies where leanVM casts a slice, and has no `#[instrument]` |
| [`dispatch`](patches/dispatch.patch) | 328 | 9 | 1 | Writes out the one line that includes a file |
| [`aggregation`](patches/aggregation.patch) | 6,386 | 18 | 5 | Has the guest program in five parts, for Rattle's limit on constants |
| [`primitives`](patches/primitives.patch) | 5,960 | 186 | 227 | Default values for uninitialized memory, copies for casts, ordinary stores for streaming ones |
| [`parallel`](patches/parallel.patch) | 628 | 103 | 381 | Scoped threads for the thread pool, and locks for the raw pointers that tasks share |
| [`pcs`](patches/pcs.patch) | 7,200 | 171 | 187 | Uses those in place of raw pointers |
| [`keccak_gkr`](patches/keccak_gkr.patch) | 6,284 | 51 | 49 | The same |
| [`lean_vm_core`](patches/lean_vm_core.patch) | 9,005 | 181 | 111 | The same, and cuts the memory into a slice for each parallel segment |

**The patches replace what is hardest to get right.** Rattle can prove raw pointers and unsafe code, but only with
proofs by hand. So the patches write those parts of the prover in safe Rust, and Rattle then needs no such proof. What
is proved is the patched prover. Nothing here says that leanVM's own thread pool, raw pointers and vector code are safe.
The algorithms around them are leanVM's lines.

leanVM's vector code isn't built either. Rattle has no `core::arch`, so each crate falls back to leanVM's portable code.
`tracing` is [a stand-in](tracing.rs) that records nothing. The patches are for Rattle's build only, not for rustc's.

## Checking it

With Rattle beside this repository, as [the main README](../README.md#checking-the-proofs) says, run this at the root:

```sh
bazel build //antt:programs
bazel-bin/antt/hashes_kat.verdict vectors/hashes.txt
bazel-bin/antt/signatures_kat.verdict vectors/signatures.txt
bazel-bin/antt/verifier_kat.verdict vectors/execution.txt
bazel-bin/antt/execution_kat.verdict vectors/execution.txt
bazel-bin/antt/aggregation_kat.verdict vectors/aggregation.txt
```

The programs are the port's tests, linked to leanVM's crates in place of the port's. They compare with answers that
unpatched leanVM recorded:

| Program | What it does | Checks |
|---|---|---|
| `hashes_kat` | Hashes | 1,381 |
| `signatures_kat` | Makes and verifies signatures, VRF proofs and LeanDA commitments | 112 |
| `verifier_kat` | Compiles leanVM's 20 sample programs, and verifies a proof that leanVM made, along with 258 that are damaged or for another statement | 285 |
| `execution_kat` | Compiles, runs and proves the sample programs. Each proof has to have the same hash as leanVM's. | 197 |
| `aggregation_kat` | Aggregates signatures and a blob, and then the aggregates. The proofs have to be the same here too. | 46 |

## What it means

- **Proved**: no run of these five executables has undefined behavior, whatever its input. That covers every line of
  these crates that they are built from, and what [SOUNDNESS.md](../docs/SOUNDNESS.md) says of the port's proofs holds
  for these.
- **Tested**: that they compute the right thing. Memory safety doesn't say that the verifier refuses a false proof.
  That the patches change no result is tested too, by the proofs' hashes, and not proved.
- **Not covered**: leanVM as `cargo build` makes it, with its vector code, its thread pool and its raw pointers. The
  proof is about the executables that Rattle builds from the patched source.

The only proof text is [`proofs.antt`](proofs.antt), which has one tactic of Rattle's library close every goal. Without
that line, the build refuses the verifier: Rattle allows for a `usize` of 32 bits, so a table of constants has
overflows to rule out. It also refuses `parallel` once a checked index of the patch becomes a
`get_unchecked`.

## What isn't here

| What | Why |
|---|---|
| leanVM's prover without patches | Its raw pointers and unsafe code need proofs by hand, and its vector code needs `core::arch`, which Rattle doesn't have |
| leanVM's C bindings, benchmarks and memory allocator | None of the programs here use them |
| leanVM's unit tests | Some read files outside their crate's `src/`, which Rattle doesn't let a crate do |
| Contracts, for more than memory safety | Rattle has them only in `.rt` files, not in Rust's |

## Moving to another commit of leanVM

Change `commit` and `sha256` in [`MODULE.bazel`](../MODULE.bazel), and the commit and the line counts above. The build
stops if a patch no longer applies, or if Rattle can't prove the new code. The recorded answers have to come from the
same commit.
