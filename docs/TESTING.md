# Testing

The proofs say that the port is memory safe. Everything that says it computes the right thing is on this page, and all
of it is tests. "The original" is [leanVM](https://github.com/leanEthereum/leanVM) at commit
[`d3cf25b5b`](https://github.com/leanEthereum/leanVM/commit/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5), with protocol
version 18. Only the compiler of the zkDSL is compared with an earlier one, at
[`9c35d8392`](https://github.com/leanEthereum/leanVM/commit/9c35d8392099d4938c52b251a8bbc575d64e11db), since the
original has none in Rust any more.

| | What is compared | With what | Result |
|---|---|---|---|
| [Known answers](#known-answers) | 2,267 checks of hashes, signatures, proofs, openings and bytecode | The original's answers | All pass, in the proved programs too |
| [Unit tests](#unit-tests) | 395 tests, and 62 of the aggregation guest | Definitions, reference vectors and the original's own tests | All pass under rustc. Rattle runs 375 and the 62. |
| [leanVM's other tests](#leanvms-other-tests) | Its bindings for Rust, C and Python, its comparison of provers, and its verifier for machine code | The original's own tests, unchanged, on the port | 119 and 4 tests pass, and 90 results are the same |
| [Specification](#the-lean-specification) | Interpreter, prover, verifier, aggregation, and the verifiers of signatures and of leanPCS | leanVM's executable specification in Lean | No difference |
| [Other implementations](#other-implementations) | Signatures and VRF proofs, on 600 random keys | Python signers, the consensus specs, and leanVM's released package | 5,832 checks, no difference |
| [Timing](#timing) | Branches and addresses that depend on a secret key | What the schemes call for and a signature shows | None besides those |
| [Secrets in memory](#secrets-in-memory) | Copies of secrets that the signatures and the VRF leave | No copy in freed memory, nor on the stack | None |

## Known answers

These are the six programs in `tests/` that Rattle also proves memory safe. Each prints `<name>: N passed, 0 failed`,
and exits with 1 on a failure.

| Program | Compares | Checks |
|---|---|---|
| `hashes` | Keccak-256 of every length up to five blocks, SHAKE256, and batches | 1,381 |
| `signatures` | leanXMSS and leanSPHINCS keys and signatures, leanVRF proofs, and LeanDA commitments | 112 |
| `execution` | 14 sample programs that the original's back end in Lean compiled: their bytecode's hash, and the length and hash of their proofs, at all four code rates for two of them | 167 |
| `zkdsl` | The same for the 20 sample programs of the compiler that the port has, with the answers of `9c35d8392` | 197 |
| `openings` | leanPCS commitments to 2^16 to 2^23 words, claims, opening proofs, also damaged ones, and statements | 364 |
| `aggregation` | Two aggregates, with signatures, a blob and leanPCS openings, and a recursive one over both, at three rates | 46 |

`signatures` makes each key and signature again from its seed, verifies it, and checks that damaged copies are refused.
`execution`, `zkdsl` and `aggregation` each have one of the original's proofs in full, so the verifier is also checked on proofs
that the port didn't make.

```sh
cargo run --release -p hashes_kat -- vectors/hashes.txt
cargo run --release -p signatures_kat -- vectors/signatures.txt
cargo run --release -p execution_kat -- vectors/execution.txt
cargo run --release -p zkdsl_kat -- vectors/zkdsl.txt
cargo run --release -p openings_kat -- vectors/openings.txt
tools/guest.sh
cargo run --release -p aggregation_kat -- vectors/aggregation.txt
```

`tools/guest.sh` downloads the compiled guest, which the last program needs. `crates/aggregation/src/guest.rs` has the
hash that the original pins for it, and refuses any other file.

`tests/verifier` is a seventh program, with only the verifier. It reads the 14 sample programs and verifies the original's
proof, also damaged in 256 places. [`antt/`](../antt/README.md) builds it and the others, but for `zkdsl`, from
leanVM's own source. With the port's crates, under rustc, it passes 279 checks:

```sh
cargo run --release -p verifier_kat -- vectors/execution.txt
```

`tools/vectors` wrote the files in `vectors/`. It links the original, checked out beside this repository as
`../leanVM`, and writes the same files again:

```sh
git clone https://github.com/leanEthereum/leanVM ../leanVM
git -C ../leanVM checkout d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5
cargo run --release --manifest-path tools/vectors/Cargo.toml
git diff --exit-code vectors
```

It leaves `vectors/zkdsl.txt` alone, which it wrote when the port was at `9c35d8392`. The hashes and signatures didn't
change from there to `d3cf25b5b`.

## Unit tests

```sh
tools/guest.sh
cargo test --release --workspace
cargo test --release -p aggregation --features guest-tests
```

The second line runs 395 tests: the crates' own, the original's of its prover on programs that its back end in Lean
compiled, those that it had for its compiler in Rust, and the public API from end to end. The
third runs the original's 62 tests of the aggregation guest, which forge its hints and damage its openings. They pass
with stable rustc 1.100 on x86-64 Linux, in release mode with overflow checks on. The six known-answer programs
pass on the same platform. The [interop](#other-implementations), [timing](#timing) and [memory](#secrets-in-memory)
results below are from earlier runs. This revision was tested on x86-64 only.

Four more tests are ignored by default. One hashes a full leanVRF tree of 2^32 slots, twice: it took 3 hours and 36
minutes on an AMD EPYC 7B12, and passes. One measures the leanXMSS signer's search and passes too, and the last two print
parameters to read by eye. Three of the guest's tests are ignored as well, since they aggregate leanPCS openings of up to
2^32 words, which takes much memory and time. They weren't run.

Rattle runs 375 of the 395, and the 62. Most are `bazel test` targets. Those that need the compiled guest are
run by `tools/test-in-parallel.sh`, for `//crates/aggregation:aggregation_guest_test` and
`//crates/lean_vm:lean_vm_api_test`. All are built without proofs, so they say
nothing about memory safety. It leaves out 18 compiler tests that catch a panic, which nothing can do in Rattle, and two
that check the parameters of WHIR and of leanPCS against the floating-point search that they come from.

The signature schemes also pass the reference vectors of their own specifications,
[lean-xmss](https://github.com/ethereum/lean-xmss) and [lean-sphincs](https://github.com/ethereum/lean-sphincs).

### What has no tests here

The hash crate permutes four states at once where it has a vector type: in Rattle's builds, so `bazel test` runs that
code, and with cargo only on a nightly rustc. Its tests compare each batched entry point with the one-state code, and
they passed with rustc `nightly-2026-08-15` as well:

```sh
cargo +nightly test --release -p keccak256 --features nightly
```

No test makes a full leanXMSS key, as `lean_xmss::key_gen` does, since that hashes 2^32 one-time keys. The tests and
known answers use keys that cover a few leaf indices.

The original's tests of SIMD, its thread pool, its language bindings and its benchmarks have nothing to test here.
Where the port replaced a kernel, such as the NTT, the Merkle tree or the field's products, tests of the new one against
its definition take the place of the original's.

## leanVM's other tests

The unit tests above are the original's that fit the port's crates. Three scripts run others, unchanged, from a checkout
of the original with the port's crates in the place of its own:

```sh
tools/upstream-tests/bindings.sh
tools/upstream-tests/provers.sh
tools/upstream-tests/verifier.sh
```

| Script | What runs | Result |
|---|---|---|
| `bindings.sh` | The 88 tests of the original's Rust and C bindings and the 31 of its Python ones: signing, verifying, opening with leanPCS and aggregating through each interface, damaged and misaligned input, 32 threads at once. On x86-64 Linux, the bindings verify with machine code that the original proved in Lean, so that code also accepts the port's signatures and aggregates. | All pass |
| `provers.sh` | The 9 tests with which the original compares its provers for different processors, once on the original and once on the port: aggregates with children up to two levels, 14 programs at each rate and with a wrong public input, Keccak instructions with each of the 33 valid combinations of flags, and leanPCS openings of 2^16 and 2^20 words | The same 90 results: the proofs byte for byte, and the refusals word for word |
| `verifier.sh` | The original's tests of the verifier whose machine code it proves. The port makes 12 proofs, and its verifier is the reference on them and on 480 altered copies. | The same verdicts |

Of the original's 447 test functions in Rust, 356 run on the port in one of these ways, or in `tools/spec/compare.sh`.
Of the other 91, 74 are about parts that the port replaced: vector code, the thread pool, loops that run in segments,
and trees and transforms that are built in pieces. Five are about its benchmarks, and ten are ignored there since they
print or time something, or need much time or memory. One compares SHAKE256 with another crate. The last has the hashes of
leanPCS proofs for words from a random generator that the port doesn't have, and `openings` above has others.

Changes on purpose were each noticed: another wording of a refusal and a later nonce, which is just as valid, by
`provers.sh`, a verifier that takes any Merkle root by `verifier.sh`, and a signature with the next leaf index by
`bindings.sh`.

They need the checkout of leanVM above. `bindings.sh` also needs a C compiler, LLVM's tools and Python 3.11 or newer. On
32 virtual cores of a 2.2 GHz Intel Xeon, they take about five minutes together.

## The Lean specification

The original has an executable specification in Lean, `formal/Spec`, with tools that compare it with its Rust code.
[`tools/spec/compare.sh`](../tools/spec/compare.sh) runs those tools with this port, as rustc builds it, in the place of
that code.

| The specification's | On | Result |
|---|---|---|
| Interpreter | 14 sample programs and three chains of hashes, at all four rates: 68 runs | The same steps and memory |
| Prover | The same 68 | The same proofs, byte for byte |
| Verifier | Those proofs, and 13,532 damaged copies | The same 68 accepted and 13,532 rejected |
| leanPCS's verifier | Openings of 2^16, 2^17 and 2^22 words that the port makes, and 172 changed claims and proofs | The same 3 accepted and 172 rejected |
| Aggregation | 33 calls: 10 make a proof and 23 are refused, and 2 more proofs are forged | The same claims, proof bytes and errors. Both forgeries are rejected. |
| leanXMSS and leanSPHINCS verifiers | The known answers and 32 rejected signatures that the port's tests use | The same verdicts |
| Constants and WHIR query tables | The port's verifier and its leanPCS | Equal |

- In the aggregation, the specification and this port are each compared with the original's answers. The specification
  makes one of the ten proofs itself, a leaf's, and checks the other nine, since proving them in Lean would take far
  longer.
- The specification has nothing on signing, key generation or LeanDA's encoding. The known answers cover those, and the
  next section the first two.

```sh
tools/spec/compare.sh
```

It needs the checkout of leanVM above, [elan](https://github.com/leanprover/elan), Python 3 and 15 GB of disk. It took
84 minutes on 8 virtual cores of an AMD EPYC 7B12, on a machine with 32 GB of memory.

## Other implementations

[`tools/interop/compare.sh`](../tools/interop/compare.sh) compares the port, as rustc builds it, with code outside this
repository on random keys and messages:

| Scheme | Cases | Compared with |
|---|---|---|
| leanXMSS | 100 keys of up to 2^11 leaves | The Python signer of [lean-xmss](https://github.com/ethereum/lean-xmss), and the package |
| leanSPHINCS | 100 keys | The package, and the Python code of [lean-sphincs](https://github.com/ethereum/lean-sphincs), which signs for 16 of the keys and verifies all 100 signatures |
| leanVRF | 400 keys of up to 4,999 slots | The package, and the check that Ethereum's [consensus specs](https://github.com/ethereum/consensus-specs) define on their `pq` branch |

The package is [py-lean-pq](https://pypi.org/project/py-lean-pq/) 0.25.0, which leanVM releases. Keys, signatures and
proofs have to be the same, byte for byte. Each side also has to accept them, and to refuse a copy with one bit flipped.

- The Python signers share no code with leanVM. The package is leanVM's own code, so it only shows that the port works
  with the release.
- Aggregates aren't compared. The package's have protocol version 12, and the port has 18.
- The leanXMSS and leanVRF keys are pruned ones. A full key has 2^32 leaves, far too many for the Python signer.

```sh
tools/interop/compare.sh
```

It needs a network connection, Python 3.11 or newer, and an x86-64 or arm64 processor. It took 13 minutes on 32 virtual
cores of a 2.2 GHz Intel Xeon, nearly all of it in the Python signers. `--seed` draws other cases, and `--cases` sets
how many.

## Timing

The time that an operation takes must not tell anything about the secret key. Nothing proves that here, and a compiler
can add a branch that the source doesn't have. So [`tools/timing/check.sh`](../tools/timing/check.sh) looks at the
executable. It runs [`secret_timing`](../tests/timing/src/main.rs) in Valgrind with the 32 bytes of the secret key
marked as undefined. Valgrind follows the mark through all that is computed from them, and reports each branch and each
address that depends on it.

It ran on the executable that Rattle proved and on cargo's, with 10 random keys each. Both gave the same result:

| Operation | What depends on the key |
|---|---|
| leanXMSS, leanSPHINCS and leanVRF: making a key | Nothing |
| leanVRF: a proof | Nothing |
| leanXMSS and leanSPHINCS: signing | The search for a randomizer or a counter that fits. What each try hashes is public once the signature is, but the number of tries isn't: it tells where the search began, which is a hash of a secret. |
| | Positions: how far along its chain each value is, and which leaves are opened. A verifier computes them from the signature. |
| leanXMSS and leanVRF: loading a cached key | The comparison with the public key or the root that is given |

[`check.py`](../tools/timing/check.py) lists those places one by one, with the reason for each. Any other makes it fail.
On a copy with a branch on a bit of a secret and a table read at a secret position, built with cargo, it did fail.

What this doesn't show:

- It isn't a proof. It covers the code that ran, with a few keys, one message and small key ranges, on one version of
  each compiler.
- It finds branches and addresses, and not instructions that take longer for some values. Of those, the code has
  divisions. They were looked at once, by hand, in both builds: each operation's divisions, in the port, the hash and
  the allocator, had the same operands for two random keys.
- Rattle's executables have no line numbers. There, a place is only the name of a function, so a second branch in a
  function that the list already has would go unseen.
- Verifying, and making aggregate proofs, use no secret key. leanVM's proofs aren't zero knowledge.

```sh
tools/timing/check.sh --keys 10
bazel build //tests/timing:secret_timing
tools/timing/check.sh bazel-bin/tests/timing/secret_timing.verdict --keys 10
```

It needs x86-64 Linux with Valgrind, gdb and Python 3.11 or newer. It ran with Valgrind 3.22 and gdb 15.1, and took one
minute for cargo's build and two for Rattle's, on 32 virtual cores of a 2.2 GHz Intel Xeon.

## Secrets in memory

The signatures and the VRF overwrite their secrets after use. Their keys hold the secrets on the heap, so that moving
a key copies only a pointer to them. After each operation they also overwrite the 64 KiB of the stack below them, more
than any of them uses. [`tools/memory/look.sh`](../tools/memory/look.sh) counts what is left. It runs each operation of
[`secret_timing`](../tests/timing/src/main.rs) in gdb until its key is dropped, and then searches all memory for secrets
that it computes itself from the secret key. What the program holds by itself, such as its own copy of the key, isn't
counted. The numbers were the same for three random keys:

| Operation | Copies of the secret key on the stack | cargo, before the heap | Rattle, before the heap |
|---|---|---|---|
| leanXMSS: making a key | 0 | 2 | 1 |
| leanXMSS: loading a cached key | 0 | 3 | 3 |
| leanXMSS: making a key and signing | 0 | 1 | 0 |
| leanSPHINCS: making a key | 0 | 1 | 2 |
| leanSPHINCS: making a key and signing | 0 | 0 | 0 |
| leanVRF: making a key | 0 | 2 | 1 |
| leanVRF: loading a cached key | 0 | 2 | 2 |
| leanVRF: making a key and a proof | 0 | 0 | 0 |

Each copy before was left by a move of a key, or by a proof that leanVRF returned by value when it loaded a key.
`SK.prf`, which both signatures derive from the key, was left about as often. Of the leanVRF secrets of single slots,
loading a cached key left 1 on the stack with cargo and 3 with Rattle. Now neither build leaves any of them, nor a
start of leanXMSS's chains. No secret is left in memory that was freed, and
the script fails if one is, or with `--stack` if one is on the stack. It failed before leanVRF wiped anything: a key of
1,024 slots then left up to 1,934 copies of slots' secrets in freed memory with cargo.

It also looks for the states of the hashes of the secret key, since Keccak's permutation is public and can be inverted:
one whole state gives back the key. It finds no 8-byte lane of one, in either build. Before the stack was overwritten,
it found 99 with cargo. In the version before, whole states were left after loading a leanVRF key and after a leanVRF
proof, and the key was read back from them.

What this doesn't show:

- A compiler copies a value onto the stack when it moves it. Another compiler, or another version, can do so where this
  one didn't: `--stack` tells.
- It looks for the secret key, `SK.prf`, the starts of leanXMSS's chains and leanVRF's secrets, whole and in one piece,
  and for the hashes of the secret key. It doesn't look for parts of secrets, for the states of other hashes, for
  leanSPHINCS's one-time secrets, or in registers.
- It looks once, when the operation is over, and not at what a crash or a swap file could catch before.

```sh
tools/memory/look.sh --stack
bazel build //tests/timing:secret_timing
tools/memory/look.sh --stack bazel-bin/tests/timing/secret_timing.verdict
```

It needs x86-64 Linux with gdb and its Python. It ran with gdb 15.1.
