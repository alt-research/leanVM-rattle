# Proofs of leanVM's own source

The rest of this repository is a port. This folder isn't: it has none of leanVM's code but what its one patch changes.
It downloads leanVM at commit [`e3869eba4`][base], by checksum. The patch adds a build mode to it, and
[Rattle](https://github.com/anthropics/rattle) proves programs that are built in that mode memory safe. The aim is for
leanVM to stay the one implementation, with one more kind of formal verification beside its proofs in Lean.

**The build mode isn't part of leanVM.** We have
[asked leanVM's authors](https://github.com/leanEthereum/leanVM/issues/1236) whether they want it. Until they
take it, nothing here is a claim about a release of leanVM. The port follows the same commit.

To look at the change as a commit, or to build it with `cargo`, apply it to a checkout of leanVM:

```sh
git clone https://github.com/leanEthereum/leanVM && cd leanVM
git checkout e3869eba4a948d1f9156583ae060de658f0733a7
git apply --index ../leanVM-rattle/antt/safe-mode.patch
```

## Two builds of one source

[`safe-mode.patch`](safe-mode.patch) adds a Cargo feature, `safe`:

| | The default build | With `safe` |
|---|---|---|
| For | Running | Proving |
| Threads | leanVM's thread pool | Threads that end with each parallel loop |
| Memory that tasks share | Raw pointers | Locks, or a slice for each task |
| Memory not yet written | Uninitialized | Holds default values |
| Casts between slices | Without copying | Copies |
| Vector code | Yes | No, leanVM's portable code instead |
| Proved memory safe | **No** | **Yes**, in the programs below |

These parts are behind small interfaces with a version for each build, and everything else is shared. leanVM's own code
stays in the default build, some of it moved to a file of its own. The safe build is much slower. It still has the word
`unsafe`, on functions whose other version needs a promise from the caller, but none of its operations is unsafe.

| leanVM's crate | Lines now, with tests | Lines added | Lines removed |
|---|---|---|---|
| `verifier`, `zkdsl_compiler`, `lean_xmss`, `lean_sphincs`, `lean_vrf`, `claims` | 15,653 | 0 | 0 |
| `lean_vm`, `fiat_shamir_prover` | 577 | 0, but the feature in `Cargo.toml` | 0 |
| `isa` | 816 | 6 | 1 |
| `dispatch` | 341 | 21 | 0 |
| `lean_da` | 395 | 11 | 9 |
| `keccak256` | 1,847 | 26 | 11 |
| `aggregation` | 6,399 | 40, and the guest program again in five parts | 9 |
| `primitives` | 6,114 | 264 | 150 |
| `pcs` | 7,275 | 247 | 189 |
| `keccak_gkr` | 6,320 | 80 | 48 |
| `lean_vm_core` | 9,043 | 338 | 108 |
| `parallel` | 1,312 | 813 | 409 |
| `uninit`, a new crate | 287 | 287 | |

The counts are of Rust code in `src/`. The patch also has manifests, lock files, generated copies of
manifests in `crates/tiers/`, and the guest program's parts. The counts of `parallel` include about 360 lines that only
moved to another file.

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
leanVM itself recorded:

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
  That both builds make the same proofs as leanVM is tested too, and not proved.
- **Not covered**: leanVM as `cargo build` makes it, with its vector code, its thread pool and its raw pointers. The
  proof is about the executables that Rattle builds with the feature `safe`. The crate `tracing`, which only logs, is
  [a stand-in](tracing.rs) there that records nothing.

The only proof text is [`proofs.antt`](proofs.antt), which has one tactic of Rattle's library close every goal. Without
that line, the build refuses the verifier: Rattle allows for a `usize` of 32 bits, so a table of constants has
overflows to rule out. It also refuses `keccak_gkr` once a checked index in it becomes a `get_unchecked`.

A panic ends a program that Rattle builds, and is memory safe. So the proof says nothing of how panics are handled,
where the first version of the safe build had a bug that leanVM's own tests found: two tasks that panicked at once could
abort the program.

## Tests of the patched source

These ran on x86-64 Linux with 32 virtual cores, by `cargo` and not by Rattle:

| What | Default build | With `safe` |
|---|---|---|
| leanVM's test suite | 452 passed, 0 failed, 6 ignored | 451 passed, 0 failed, 6 ignored. The one that is missing tests vector code. |
| 94 proofs and 28 refusals: the same as leanVM's, byte for byte | Yes | Yes |
| Proving 1,300 leanXMSS signatures, two sets of 3 runs | 1.444 s and 1.445 s on average, versus 1.447 s and 1.454 s without the patch | Not measured |

The benchmark ran on an otherwise idle machine. We ran `leanvm-bench aggregate --xmss 1300 --repeat 3` first
without the patch, then twice with it, then once more without it. Each set excludes a warmup.

The patch adds the command for the safe build's tests to leanVM's `AGENTS.md`.

## What isn't here

| What | Why |
|---|---|
| The default build's thread pool, raw pointers and vector code | Rattle refuses how the pool shares a closure, its raw pointers need proofs by hand, and it has no `core::arch` for the vector code |
| leanVM's C bindings, benchmarks and memory allocator | None of the programs here use them |
| leanVM's unit tests | Some read files outside their crate's `src/`, which Rattle doesn't let a crate do |
| Contracts, for more than memory safety | Rattle has them only in `.rt` files, not in Rust's |

## Moving to another commit of leanVM

Apply the patch to it, run `crates/tiers/generate.sh` and leanVM's tests in both builds, and write the patch again with
`git diff --no-renames --full-index`. Then change `commit` and `sha256` in [`MODULE.bazel`](../MODULE.bazel), and the
commit and the counts above. The build stops if the patch no longer applies, or if Rattle can't prove the new code.
The recorded answers have to come from the same commit of leanVM.

[base]: https://github.com/leanEthereum/leanVM/commit/e3869eba4a948d1f9156583ae060de658f0733a7
