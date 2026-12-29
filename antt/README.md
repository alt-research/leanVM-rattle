# Proofs of leanVM's own source

The proofs of the [blob encoder](encoder/README.md), the [verifier](verifier/README.md)'s field arithmetic, multilinear
extensions, ring switching, opening's levels, weights of its claims about Keccak, check of a program's encoding and
Keccak-256, how the verifier [reads a proof, draws its challenges and checks Merkle openings](transcript/README.md), the field arithmetic of the [prover](encoder/primitives/README.md), and the executor's [paged memory](paged/README.md) and
[linked cells](linked/README.md) check what selected functions of leanVM compute.
Each lists the code it shares with leanVM and the parts it changes. In all of them an integer overflow counts as a panic,
and nothing is claimed of a run that panics. leanVM's release build doesn't check for overflow, so there they say nothing
of a run in which a number overflows.

For the six programs below, Bazel downloads leanVM at commit [`10faa2fca`][base] and checks its checksum.
The patch adds a build mode to it, and
[Rattle](https://github.com/anthropics/rattle) proves programs that are built in that mode memory safe. The aim is for
leanVM to stay the one implementation, with one more kind of formal verification beside its proofs in Lean.

**The build mode isn't part of leanVM.** We have
[asked leanVM's authors](https://github.com/leanEthereum/leanVM/issues/1236) whether they want it. Until they
take it, nothing here is a claim about a release of leanVM. The port follows the same commit.

To look at the change as a commit, or to build it with `cargo`, apply it to a checkout of leanVM:

```sh
git clone https://github.com/leanEthereum/leanVM && cd leanVM
git checkout 10faa2fcad8ff4b03b049d722e8d1549497084e7
git apply --index ../leanVM-rattle/antt/safe-mode.patch
```

## Two builds of one source

[`safe-mode.patch`](safe-mode.patch) adds a Cargo feature, `safe`:

| | The default build | With `safe` |
|---|---|---|
| For | Running | Proving |
| Threads | leanVM's thread pool | Threads that end with each parallel loop |
| Chunks of a buffer for tasks, the state of each worker, a program's memory while segments of a loop run in parallel | A slice for each task | The same code |
| Words as bytes or as field elements | Converted a few cache lines at a time, or while they are copied anyway | The same code |
| Other memory that tasks share | Raw pointers | Locks |
| Memory not yet written | Uninitialized | Holds default values |
| Vector code | Yes | No, leanVM's portable code instead |
| Proved memory safe | **No** | **Yes**, in the programs below |

The parts that differ are behind small interfaces with a version for each build, and everything else is shared. leanVM's
own code stays in the default build, some of it moved to a file of its own. The safe build is much slower. It still has
the word `unsafe`, on functions whose other version needs a promise from the caller, but none of its operations is
unsafe.

The safe build also reads the compiled guest from a file when it runs, and checks its hash. The default one has it in the
executable, but Rattle takes no string of over 65,536 bytes.

In the second and third row, both builds use one safe version, in place of leanVM's raw pointers and of its casts between
slices of different types. Those parts have no `unsafe` code of their own any more. Collecting results from tasks stays
in two versions: the safe one made proving 1,300 signatures 24% slower. Most of leanVM's `unsafe` code is vector code,
which this doesn't change.

| leanVM's crate | Lines now, with tests | Lines added | Lines removed |
|---|---|---|---|
| `lean_xmss`, `lean_sphincs`, `lean_vrf`, `claims`, `lean_pcs` | 4,145 | 0 | 0 |
| `verifier` | 4,657 | 1 | 1 |
| `lean_vm`, `fiat_shamir_prover` | 602 | 0, but the feature in `Cargo.toml` | 0 |
| `isa` | 1,399 | 6 | 1 |
| `dispatch` | 393 | 21 | 0 |
| `lean_da` | 411 | 25 | 7 |
| `keccak256` | 1,939 | 31 | 15 |
| `aggregation` | 6,743 | 28 | 7 |
| `primitives` | 5,965 | 89 | 142 |
| `pcs` | 7,473 | 355 | 230 |
| `keccak_gkr` | 6,324 | 84 | 48 |
| `lean_vm_core` | 8,982 | 244 | 113 |
| `parallel` | 1,239 | 747 | 416 |
| `uninit`, a new crate | 300 | 300 | |

The line in `verifier` is an assertion about the length of a digest, which leanVM has at compile time. Rattle takes no
constant that depends on a generic length, so both builds have it as an ordinary one.

The counts are of Rust code in `src/`. The patch also has manifests, lock files, a line in a build script, and generated
copies of manifests in `crates/tiers/`. The counts of `parallel` include about 300 lines that only
moved to another file.

## Checking it

With Rattle beside this repository, as [the main README](../README.md#checking-the-proofs) says, run this at the root:

```sh
tools/guest.sh   # the compiled guest, which the last program reads
bazel build //antt:programs
bazel-bin/antt/hashes_kat.verdict vectors/hashes.txt
bazel-bin/antt/signatures_kat.verdict vectors/signatures.txt
bazel-bin/antt/verifier_kat.verdict vectors/execution.txt
bazel-bin/antt/execution_kat.verdict vectors/execution.txt
bazel-bin/antt/openings_kat.verdict vectors/openings.txt
bazel-bin/antt/aggregation_kat.verdict vectors/aggregation.txt
```

The programs are the port's tests, linked to leanVM's crates in place of the port's. They compare with answers that
leanVM itself recorded:

| Program | What it does | Checks |
|---|---|---|
| `hashes_kat` | Hashes | 1,381 |
| `signatures_kat` | Makes and verifies signatures, VRF proofs and LeanDA commitments | 112 |
| `verifier_kat` | Reads 14 sample programs that leanVM compiled, and verifies a proof that leanVM made, along with 258 that are damaged or for another statement | 279 |
| `execution_kat` | Runs and proves the sample programs. Each proof has to have the same hash as leanVM's. | 167 |
| `openings_kat` | Commits to polynomials with leanPCS and opens them. The proofs have to be the same as leanVM's. | 364 |
| `aggregation_kat` | Aggregates signatures, a blob and leanPCS openings, and then the aggregates. The proofs have to be the same here too. | 46 |

## What it means

- **Proved**: no run of these six executables has undefined behavior, whatever its input. That covers every line of
  these crates that they are built from, and what [SOUNDNESS.md](../docs/SOUNDNESS.md) says of the port's proofs holds
  for these.
- **Tested**: that they compute the right thing. Memory safety doesn't say that the verifier refuses a false proof.
  That both builds make the same proofs as leanVM is tested too, and not proved.
- **Not covered**: leanVM as `cargo build` makes it, with its vector code, its thread pool and its raw pointers. The
  proof is about the executables that Rattle builds with the feature `safe`. The crate `tracing`, which only logs, is
  [a stand-in](tracing.rs) there that records nothing.

For these six programs, [`proofs.antt`](proofs.antt) uses one tactic of Rattle's library to close every goal. Without
that line, the build refuses the verifier: Rattle allows for a `usize` of 32 bits, so a table of constants has
overflows to rule out. It also refuses `keccak_gkr` or `lean_vm_core` once a checked index in it becomes an unchecked
one.

A panic ends a program that Rattle builds, and is memory safe. So the proof says nothing of how panics are handled,
where the first version of the safe build had a bug that leanVM's own tests found: two tasks that panicked at once could
abort the program.

## Tests of the patched source

These ran on x86-64 Linux with 32 virtual cores, by `cargo` and not by Rattle:

| What | Default build | With `safe` |
|---|---|---|
| leanVM's test suite | 338 passed, 0 failed, 12 ignored | The same 338 passed, 0 failed, 12 ignored |
| 94 proofs and 28 refusals: the same as leanVM's, byte for byte | Yes | Yes |
| Proving 1,300 leanXMSS signatures | 1.751 s, versus 1.730 s without the patch | Not measured |
| Proving a recursion over two proofs | 0.470 s, versus 0.468 s | Not measured |
| Proving 2,000,000 Fibonacci steps | 0.734 s, versus 0.721 s | Not measured |
| Proving four blobs | 0.335 s, versus 0.332 s | Not measured |

The test suites ran at `10faa2fca`, both built for the x86-64 baseline. The default build went through leanVM's
`scripts/tier-rustc`, as in leanVM's CI, so the test that compares the prover's CPU tiers compared the baseline with each tier
above it that this processor runs. It has AVX2, but not AVX-512 or GFNI. leanVM's CI builds for `haswell` instead, and on a processor with no tier above
that, such as this one, the test refuses to run. The comparison of proofs and the times are from an earlier version of the patch, for
leanVM `345fad619`, before leanVM changed the guest and how it loads it, and before leanPCS. The patch's `encode_rows` also changed, to the text that
[`encoder/`](encoder/README.md) proves: proving four blobs then took 0.270 s, versus 0.274 s with the text before.

Each time is the mean of nine runs of `leanvm-bench`, in three sets that took turns with those without the patch, on an
otherwise idle machine. The patched build was 0.4% to 1.9% slower.

The patch adds the command for the safe build's tests to leanVM's `AGENTS.md`.

## What isn't here

| What | Why |
|---|---|
| The default build's thread pool, its other raw pointers, its uninitialized memory and its vector code | Rattle refuses how the pool shares a closure, its raw pointers need proofs by hand, and it has no `core::arch` for the vector code |
| leanVM's C bindings, benchmarks and memory allocator | None of the programs here use them |
| leanVM's unit tests | Some read files outside their crate's `src/`, which Rattle doesn't let a crate do |
| Contracts for the programs above, for more than memory safety | Rattle has them only in `.rt` files, not in Rust's. [`encoder/`](encoder/README.md) has copies of the blob encoder's functions with contracts, which show what it returns. |

## Moving to another commit of leanVM

Apply the patch to it, run `crates/tiers/generate.sh` and leanVM's tests in both builds, and write the patch again with
`git diff --no-renames --full-index`. Then change `commit` and `sha256` in [`MODULE.bazel`](../MODULE.bazel), and the
commit and the counts above. The build stops if the patch no longer applies, or if Rattle can't prove the new code.
The recorded answers have to come from the same commit of leanVM.

[base]: https://github.com/leanEthereum/leanVM/commit/10faa2fcad8ff4b03b049d722e8d1549497084e7
