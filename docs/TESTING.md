# Testing

The proofs say that the port is memory safe. Everything that says it computes the right thing is on this page, and all
of it is tests. "The original" is [leanVM](https://github.com/leanEthereum/leanVM) at commit
[`ce9d18fe2`](https://github.com/leanEthereum/leanVM/commit/ce9d18fe2679781bd3e575182234dc4372b176ea).

| | What is compared | With what | Result |
|---|---|---|---|
| [Known answers](#known-answers) | 1,736 checks of hashes, signatures, proofs and bytecode | The original's answers | All pass, in the proved programs too |
| [Unit tests](#unit-tests) | 337 tests, and 59 of the aggregation guest | Definitions, reference vectors and the original's own tests | All pass under rustc. Rattle runs 318 and the 59. |
| [Specification](#the-lean-specification) | Interpreter, prover, verifier, aggregation and signature verifiers | leanVM's executable specification in Lean | No difference |
| [Other implementations](#other-implementations) | Signatures and VRF proofs, on 600 random keys | Python signers, the consensus specs, and leanVM's released package | 5,832 checks, no difference |

## Known answers

These are the four programs in `tests/` that Rattle also proves memory safe. Each prints `<name>: N passed, 0 failed`,
and exits with 1 on a failure.

| Program | Compares | Checks |
|---|---|---|
| `hashes` | Keccak-256 of every length up to five blocks, SHAKE256, and batches | 1,381 |
| `signatures` | leanXMSS and leanSPHINCS keys and signatures, leanVRF proofs, and LeanDA commitments | 112 |
| `execution` | The compiler's 20 sample programs: their bytecode's hash, and the length and hash of their proofs, at all four code rates for two of them | 197 |
| `aggregation` | Two aggregates, with signatures and a blob, and a recursive one over both, at three rates | 46 |

`signatures` makes each key and signature again from its seed, verifies it, and checks that damaged copies are refused.
`execution` and `aggregation` each have one of the original's proofs in full, so the verifier is also checked on proofs
that the port didn't make.

```sh
cargo run --release -p hashes_kat -- vectors/hashes.txt
cargo run --release -p signatures_kat -- vectors/signatures.txt
cargo run --release -p execution_kat -- vectors/execution.txt
cargo run --release -p aggregation_kat -- vectors/aggregation.txt
```

`tools/vectors` wrote the files in `vectors/`. It links the original, checked out beside this repository as
`../leanVM`, and writes the same files again:

```sh
git clone https://github.com/leanEthereum/leanVM ../leanVM
git -C ../leanVM checkout ce9d18fe2679781bd3e575182234dc4372b176ea
cargo run --release --manifest-path tools/vectors/Cargo.toml
git diff --exit-code vectors
```

## Unit tests

```sh
cargo test --release --workspace
cargo test --release -p aggregation --features guest-tests
```

The first line runs 337 tests: the crates' own, the original's compiler tests, and the public API from end to end. The
second runs the original's 59 tests of the aggregation guest, which forge its hints and damage its openings. They pass
with stable rustc 1.100 on x86-64 Linux, in release mode with overflow checks on. The port of leanVM's commit
`029b584a0` also passed on macOS arm64. This one hasn't been run there.

Three more tests are ignored by default. One hashes a full leanVRF tree of 2^32 slots, twice: it took 3 hours and 36
minutes on an AMD EPYC 7B12, and passes. One measures the leanXMSS signer's search and passes too, and the last prints
parameters to read by eye.

Rattle runs 318 of the 337, and the 59, as `bazel test` targets. They are built without proofs, so they say
nothing about memory safety. It leaves out 18 compiler tests that catch a panic, which nothing can do in Rattle, and one
that checks WHIR's parameters against the floating-point search that they come from.

The signature schemes also pass the reference vectors of their own specifications,
[lean-xmss](https://github.com/ethereum/lean-xmss) and [lean-sphincs](https://github.com/ethereum/lean-sphincs).

### What has no tests here

No test makes a full leanXMSS key, as `lean_xmss::key_gen` does, since that hashes 2^32 one-time keys. The tests and
known answers use keys that cover a few leaf indices.

Nothing tests timing. One test checks that `wipe` writes zeros, but none looks for secrets that stay in memory.

The original's tests of SIMD, threads, its language bindings and its benchmarks have nothing to test here.
Where the port replaced a kernel, such as the NTT, the Merkle tree or the field's products, tests of the new one against
its definition take the place of the original's.

## The Lean specification

The original has an executable specification in Lean, `formal/Spec`, with tools that compare it with its Rust code.
[`tools/spec/compare.sh`](../tools/spec/compare.sh) runs those tools with this port, as rustc builds it, in the place of
that code.

| The specification's | On | Result |
|---|---|---|
| Interpreter | 19 of the 20 sample programs and three chains of hashes, at all four rates: 88 runs | The same steps and memory |
| Prover | The same 88 | The same proofs, byte for byte |
| Verifier | Those proofs, and 17,512 damaged copies | The same 88 accepted and 17,512 rejected |
| Aggregation | 22 calls: 7 make a proof and 15 are refused, and 2 more proofs are forged | The same claims, proof bytes and errors. Both forgeries are rejected. |
| leanXMSS and leanSPHINCS verifiers | The known answers and 32 rejected signatures that the port's tests use | The same verdicts |
| Constants and WHIR query tables | The port's verifier | Equal |

- The sample program left out is `identities.py`, which declares no public input, so the original's tool skips it.
- In the aggregation, the specification and this port are each compared with the original's answers. The specification
  makes one of the seven proofs itself, a leaf's, and checks the other six, since proving them in Lean would take far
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
- Aggregates aren't compared. The package's have protocol version 12, and the port, like leanVM's `main`, has 13.
- The leanXMSS and leanVRF keys are pruned ones. A full key has 2^32 leaves, far too many for the Python signer.

```sh
tools/interop/compare.sh
```

It needs a network connection, Python 3.11 or newer, and an x86-64 or arm64 processor. It took 13 minutes on 32 virtual
cores of a 2.2 GHz Intel Xeon, nearly all of it in the Python signers. `--seed` draws other cases, and `--cases` sets
how many.
