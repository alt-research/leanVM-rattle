<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">leanVM-rattle</h1>

<p align="center">
  <strong>leanVM, Ethereum's post-quantum zkVM, in Rattle: proved memory safe down to the executable</strong>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/memory_safety-proved-brightgreen.svg" alt="Memory safety: proved"></a>
  <a href="#tests"><img src="https://img.shields.io/badge/same_bytes_as_leanVM_v18-2%2C267_checks_passed-brightgreen.svg" alt="Same bytes as leanVM version 18: 2,267 checks passed"></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C_unaudited-orange.svg" alt="Status: research, unaudited"></a>
  <a href="#licence-and-credits"><img src="https://img.shields.io/badge/license-GPL--3.0-blue.svg" alt="License: GPL-3.0"></a>
</p>

<p align="center">
  <a href="#quickstart"><img src="https://img.shields.io/badge/also_builds_with-stable_Rust-555.svg?logo=rust" alt="Also builds with stable Rust"></a>
  <a href="#checking-the-proofs"><img src="https://img.shields.io/badge/proofs_on-x86--64_Linux-555.svg?logo=linux&logoColor=white" alt="Proofs on x86-64 Linux"></a>
  <img src="https://img.shields.io/badge/dependencies-none-555.svg" alt="Dependencies: none">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#formal-verification">Verification</a> &middot;
  <a href="#security">Security</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#questions">Questions</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

[leanVM][leanVM] is the zkVM that Ethereum researchers are building to put many post-quantum signatures into one
small proof. [Rattle][Rattle] is a language close to Rust, whose compiler can prove that the programs it builds are
memory safe. This repository brings them together in two ways:

- **[Proofs of leanVM's own source](#leanvms-own-source)**, in `antt/`. leanVM stays the one implementation, and Rattle
  proves programs that are built from it, in a build mode that we propose to leanVM and that isn't part of it yet.
- **A port of leanVM**, in `crates/`. It is all safe code, it has a proof as it stands, and it also builds with stable
  Rust.

For the same inputs, both make the same proofs as leanVM, byte for byte, in every recorded case. This is independent
work, not a project of leanEthereum or Anthropic.

> [!WARNING]
> **This is an experiment. Do not use it to protect anything.** Nobody has audited it. leanVM is not yet production ready
> by its own account, and Rattle is a research preview with known holes.

> [!NOTE]
> **The port is at leanVM's protocol version 18**, as of leanVM's commit [`d3cf25b5b`][commit], of 28 December 2026.
> [Does it work with leanVM's proofs?](#does-it-work-with-leanvms-proofs) says what that means for other versions.

| Claim | Basis |
|---|---|
| No run of the port has undefined behavior, whatever its input | **Proved** by Rattle, for every crate and for whole programs |
| The same for leanVM's own source | **Proved** for six whole programs, in a [build mode](#leanvms-own-source) that our patch adds. The default build has raw pointers, a thread pool and vector code in its place, and isn't proved. |
| Both compute what leanVM computes, down to the bytes of its proofs | **Tested** against leanVM and its Lean specification |
| A proof that verifies means that the statement is true | **Inherited** from leanVM's design. Nothing here adds to the evidence for it. |

## Features

- **The whole zkVM**: a compiler from a Python-like language, the virtual machine, the prover and the verifier.
- **Signature aggregation**: many leanXMSS and leanSPHINCS signatures in one proof, and proofs about proofs.
- **leanPCS**: commitments to polynomials, proofs of their values, and those proofs inside an aggregate.
- **LeanDA blobs**: their encoding, their commitment, and checks of single cells.
- **Post-quantum by design**: hash-based signatures and a hash-based proof system, with nothing on elliptic curves.
- **No `unsafe`, axioms or foreign code** in the port: the proofs rest on Rattle alone.
- **Checked against leanVM**: its recorded answers, its own tests, and its executable specification in Lean.

What it does with signatures:

```mermaid
flowchart LR
  a["leanXMSS<br/>signatures"] --> p1["proof"]
  b["leanSPHINCS<br/>signatures"] --> p1
  c["more signatures,<br/>LeanDA blobs,<br/>leanPCS openings"] --> p2["proof"]
  p1 --> root["<b>one proof</b><br/>that the rest<br/>were all valid"]
  p2 --> root
  root --> check{"verifier"}
  classDef last stroke:#16a34a,stroke-width:3px
  class root last
```

## Quickstart

With [stable Rust](https://rustup.rs), tested on x86-64 Linux:

```sh
git clone https://github.com/alt-research/leanVM-rattle.git
cd leanVM-rattle

# Download the program that aggregation proves, 12 MB, as leanVM compiled it. The code has its hash.
tools/guest.sh

# Put four signatures in one proof, and verify it
cargo run --release --example aggregate

# Compare hashes, signatures and proofs with leanVM's
cargo run --release -p hashes_kat -- vectors/hashes.txt
cargo run --release -p signatures_kat -- vectors/signatures.txt
cargo run --release -p execution_kat -- vectors/execution.txt
```

This prints `4 signatures, 149288 bytes`, and then that 1,381, 112 and 167 checks passed. What rustc builds has no
proof. For that, see [Checking the proofs](#checking-the-proofs).

## Usage

The `lean_vm` crate is the public API. This is the example from above,
[`aggregate.rs`](crates/lean_vm/examples/aggregate.rs):

```rust
// Four signers sign the same message at leaf index 7, each with a key that has the leaf indices 0 to 7.
let message = [42; lean_xmss::MESSAGE_LEN];
let signed = (0..4)
    .map(|seed| {
        let key = lean_xmss::LeanXmssExpandedSecretKey::pruned(&[seed; lean_xmss::SECRET_KEY_LEN], 3).unwrap();
        (key.public_key(), message, lean_xmss::sign(&key, &message, 7))
    })
    .collect();

// One proof for all of them. Anyone can check it against the public keys and messages in `claims`.
let (claims, proof) = aggregate(&[], signed, vec![], vec![], None, OutputClaims::All, MAX_LOG_INV_RATE).unwrap();
assert!(proof.verify(&claims));
```

[`api.rs`](crates/lean_vm/tests/api.rs) goes through the rest: leanSPHINCS signatures, blobs, leanPCS openings, and proofs about proofs.

Making and checking aggregates needs the compiled guest that `tools/guest.sh` downloads. In this repository, cargo finds
it. In your own project, name the file in the variable `LEANVM_COMPILED_GUEST`, or give its text to `load_guest`, for
example with `include_str!`. Either way, a file with another hash is refused.

To prove a program of your own, write it in the [zkDSL](crates/zkdsl_compiler/zkDSL.md), a language that looks like
Python. leanVM has since replaced this language with one in Lean, and the port keeps it. This compiles a program, runs
it, proves it, and verifies the proof:

```sh
cargo run --release -p zkdsl_compiler --example prove -- crates/zkdsl_compiler/tests/programs/fibonacci.py
```

### With an AI agent

Four [skills](skills) teach an agent such as Claude Code what it can't know from its training:

| Skill | Teaches |
|---|---|
| [`leanvm`](skills/leanvm/SKILL.md) | Aggregating signatures from Rust, and verifying the proofs |
| [`leanvm-zkdsl`](skills/leanvm-zkdsl/SKILL.md) | Writing, proving and debugging zkDSL programs |
| [`leanvm-check`](skills/leanvm-check/SKILL.md) | Checking this port's claims, and what not to claim |
| [`rust-to-rattle`](skills/rust-to-rattle/SKILL.md) | Porting a Rust crate to Rattle, for a proof that it is memory safe |

A clone of this repository that is open in Claude Code has them already. To have them everywhere, run this in Claude
Code:

```text
/plugin install leanvm-rattle --marketplace alt-research/leanVM-rattle
```

They follow the [Agent Skills](https://agentskills.io) format, so for another agent, copy the folders in `skills/` to
where it keeps its own.

## Formal verification

Every crate of the port has `#![forbid(unsafe_code)]`, and [Rattle][Rattle] proves the memory safety of each one, and of eight whole
programs with everything that they use. No proof was written by hand, there are no axioms, and there is no foreign code.
[An option](#with-the-processors-carry-less-product) that is off by default adds machine code, with proofs by hand.

```mermaid
flowchart LR
  src["Source<br/>crates/ and tests/"] --> front["Rattle's front end"]
  front --> backend["Verified backend"]
  front --> gen["Proof generator"]
  backend --> exe["x86-64 executable"]
  exe --> antt{"AnTT checks<br/>the proof"}
  gen --> antt
  antt -- accepted --> verdict["NAME.verdict<br/>no undefined behavior"]
  antt -- refused --> fail["The build fails"]
  classDef trusted stroke:#d97706,stroke-width:3px
  class front,antt trusted
```

You have to trust the parts with an orange border, and the model of the machine that the proof is about. A mistake in
the proof generator can't lead to a false verdict, since AnTT would refuse the proof.

**Memory safety says nothing about whether the port computes the right thing.** See [SOUNDNESS.md](docs/SOUNDNESS.md)
for what is claimed, what is assumed and what could be wrong.

### Who proves what

A zkVM can fail in its mathematics, or in the code that runs it. leanVM's authors work on the first in Lean, and this
port is about the second:

| Question | leanVM | This port |
|---|---|---|
| Is the protocol sound? | Theorems in Lean about its specification, with some assumptions and still under review | Inherited, not proved |
| Does the code follow the specification? | Tests, and Lean proofs about the compiled signature verifiers | Tests |
| Can the code corrupt memory? | Not proved as it is. Over 550 lines of `crates/` use `unsafe`. With [a build mode that replaces them](#leanvms-own-source), it is proved here. | **Proved**, for whole executables |

[leanvm-verifier-verus](https://github.com/CruzMolina/leanvm-verifier-verus) goes further on one part: it is a rewrite
of the verifier whose source is proved in Verus to be safe, to end, and to accept exactly what its specification says.
The port here covers the whole zkVM, and its machine code, but only memory safety. We know of no other zkVM whose
compiler, prover and verifier are all proved memory safe.

### leanVM's own source

leanVM can also be proved without a port. Bazel downloads leanVM, [one patch](antt/safe-mode.patch) adds a build mode to
it, and Rattle proves six programs that are built in that mode. The mode isn't part of leanVM. We have
[asked leanVM's authors](https://github.com/leanEthereum/leanVM/issues/1236) whether they want it.

It gives leanVM two builds of the same source:

| Part of leanVM | Crates | Default build, for running | Safe build, for proving |
|---|---|---|---|
| Verifier, signatures, VRF, claims, leanPCS | `verifier`, `lean_xmss`, `lean_sphincs`, `lean_vrf`, `claims`, `lean_pcs` | leanVM's code, with one assertion written another way | The same code, **proved** |
| Public API, aggregation, LeanDA, hashes, instruction set, the prover's algorithms | the rest | leanVM's code, with small changes | The same code but for vector code, **proved** |
| Memory that is cut into a slice for each task: chunks, workers' state, segments of a loop | in `parallel` and `lean_vm_core` | Our safe code, in place of raw pointers | The same code, **proved** |
| Words as bytes or as field elements | in `pcs`, `lean_vm_core`, `keccak_gkr` and `lean_da` | Our safe code, in place of casts | The same code, **proved** |
| Thread pool, other shared memory, uninitialized memory | in `parallel`, `primitives` and the new `uninit` | leanVM's `unsafe` code, not proved | Safe versions, **proved** |
| Vector code | in several crates | leanVM's, not proved | Left out |

So the fast build stays unproved. Tests connect the two: both make the same proofs as leanVM, byte for byte, in every
recorded case. In nine runs of four benchmarks, the default build was 0.4% to 1.9% slower than leanVM.
[antt/](antt/README.md) has the numbers, how to check all of that, and what it means.
[antt/encoder/](antt/encoder/README.md) goes further for the blob encoder: it proves which values it returns.
[antt/verifier/](antt/verifier/README.md) proves the verifier's field arithmetic for every input, down to `a * a.inv() = 1`,
along with its short formulas for large polynomials, the weights in its claims about Keccak, the levels of its opening, its
check that a bytecode is a program, and that its hash is Keccak-256.
[antt/transcript/](antt/transcript/README.md) proves how the verifier reads a proof, draws its challenges and checks Merkle openings,
and [antt/encoder/primitives/](antt/encoder/primitives/README.md) that the prover's portable code computes in the same field.
[antt/paged/](antt/paged/README.md) checks how the serial executor grows its memory and reads and writes a cell.

### Crate by crate

| Crate | Contents | Memory safety | Same results as leanVM | Caveats |
|---|---|---|---|---|
| `verifier` | Fields, transcript, WHIR, buses, instruction tables, Keccak argument | Proved | Answers, Lean | |
| `keccak256` | Keccak-256, SHAKE256, the signatures' hash addressing | Proved | Answers, Lean | Rewritten, Secrets |
| `lean_xmss` | leanXMSS signatures | Proved | Answers, Lean (verifier) | Secrets |
| `lean_sphincs` | leanSPHINCS signatures | Proved | Answers, Lean (verifier) | Secrets |
| `lean_vrf` | leanVRF | Proved | Answers | Secrets |
| `lean_da` | LeanDA blobs: encoding, commitment, cell checks | Proved | Answers | |
| `lean_pcs` | leanPCS: commitments to polynomials, openings, and the statements about them | Proved | Answers, Lean (verifier), leanVM's tests | |
| `isa` | The instruction set | Proved | Answers, Lean | |
| `zkdsl_compiler` | The compiler from zkDSL | Proved | Answers, leanVM's tests, both of version 15 | Panics, Extra |
| `primitives` | The prover's fields and multilinear helpers | Proved | Answers, Lean | Rewritten |
| `parallel` | The prover's loops, on scoped threads | Proved, for any thread schedule | Answers, Lean | Rewritten |
| `fiat_shamir_prover` | The prover's transcript | Proved | Answers, Lean | |
| `pcs` | The WHIR commitment: NTT, Merkle trees, ring switching, openings | Proved | Answers, Lean | Rewritten |
| `keccak_gkr` | The batched Keccak-f argument | Proved | Answers, Lean | Rewritten |
| `lean_vm_core` | The interpreter, and the prover that joins the arguments | Proved | Answers, Lean | Rewritten |
| `aggregation` | Recursive aggregation | Proved | Answers, Lean, leanVM's tests | Guest |
| `claims` | What an aggregate attests | Proved | Answers, Lean | |
| `lean_vm` | The public API | Proved | Answers | |

How the results are compared, which [TESTING.md](docs/TESTING.md) describes:

- **Answers**: programs compare them with ones that leanVM wrote.
- **Lean**: leanVM's executable specification gives the same ones.
- **leanVM's tests**: they run on this port.

Caveats:

- **Rewritten**: leanVM uses SIMD and `unsafe` code here, with `unsafe` on over 550 lines. This port has plain loops in
  their place, and safe vector code for Keccak, on threads that share nothing mutable without a lock. They are new
  code, so leanVM's own testing of those parts doesn't carry over.
- **Secrets**: it handles secret keys. Its timing, and what stays of the keys in memory, was measured and isn't proved,
  as [Security](#security) says.
- **Panics**: 18 of leanVM's tests need to catch a panic, which Rattle can't do, so they run only under rustc.
- **Extra**: leanVM had this compiler until version 15. Its later one is written in Lean, and compiles another language.
- **Guest**: aggregation proves runs of one fixed program, the guest. leanVM compiles it, in Lean, and puts the text in
  its executable. Rattle proves nothing about a constant of over 65,536 bytes, and this one has 12 MB, so here the
  program reads it from a file when it runs, and stops if its hash isn't the one in the code.

### Checking the proofs

You need x86-64 Linux with AVX2, 32 GB of memory, 12 GB of disk, [Bazelisk](https://github.com/bazelbuild/bazelisk), and
Rattle beside this repository, at commit
[`3237c1496`](https://github.com/anthropics/rattle/commit/3237c1496bb7566637d2bacf51c67d8c984d4e56):

```sh
git clone https://github.com/anthropics/rattle.git ../rattle
git -C ../rattle checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
```

Build its compiler as [its README][building] says. By its own account, that takes four to six hours on 12 cores. Then
this proves every crate and program, along with Rattle's standard library:

```sh
bazel build //crates/... //tests/...
```

From an empty cache, that took 18 minutes on 8 virtual cores of a 2.2 GHz Intel Xeon, with 14 GB of memory in use at its
peak, and 6 minutes on 32. It ends with:

```text
INFO: Build completed successfully
```

The build writes a program's `.verdict` file, which is the executable itself, only once its proof has been checked. A
build that fails can leave an earlier one's `.verdict` in place, so a verdict counts only after a build that succeeded.
Nothing checks that `../rattle` is at the commit above, so check that yourself. Run the proved programs with:

```sh
bazel-bin/tests/hashes/hashes_kat.verdict vectors/hashes.txt
bazel-bin/tests/signatures/signatures_kat.verdict vectors/signatures.txt
bazel-bin/tests/execution/execution_kat.verdict vectors/execution.txt
bazel-bin/tests/zkdsl/zkdsl_kat.verdict vectors/zkdsl.txt
bazel-bin/tests/openings/openings_kat.verdict vectors/openings.txt
bazel-bin/tests/aggregation/aggregation_kat.verdict vectors/aggregation.txt   # after tools/guest.sh
```

These are the port's. To prove the same programs from [leanVM's own source](#leanvms-own-source), and run one of them:

```sh
bazel build //antt:programs
bazel-bin/antt/execution_kat.verdict vectors/execution.txt
```

### With the processor's carry-less product

`--config=clmul` makes field products with the instruction PCLMULQDQ, which makes proving about 1.4 times faster. It is
off by default, since it needs [a fork of Rattle][fork] that adds the instruction to what an `asm fn` may use. Put the
fork beside this repository, and build its compiler from the one above, which took 70 minutes on 32 virtual cores:

```sh
git clone --branch vpclmulqdq https://github.com/jiayaoqijia/rattle.git ../rattle-clmul
git -C ../rattle-clmul checkout 858d14ed9d2a70ce5a6176ff1c4e4d16a98ec23f
(cd ../rattle-clmul/antt && rustup target add x86_64-unknown-linux-musl)
../rattle-clmul/rattle/bootstrap.sh ../rattle/rattle/build/rattle
bazel build --config=clmul //crates/... //tests/...
```

These programs give the same proofs, and have a verdict too, which differs in two ways. You also trust the fork, which
Rattle's authors haven't reviewed. And the verdict holds only on a processor with PCLMULQDQ: nothing checks for it, and
without it the programs die by `SIGILL`. [SOUNDNESS.md](docs/SOUNDNESS.md#with---configclmul) has the details.

## Security

**Soundness.** leanVM claims 128-bit security in the random oracle model, with a traditional hash function and no
conjecture about proximity gaps. This port inherits the claim and its assumptions, and proves none of it.

**Bugs that remain possible.** A run can stop with a panic, or by running out of stack or memory. A mistake in the port
could make the verifier accept a false proof. Memory safety rules out neither. [The tests](docs/TESTING.md) look for
both.

**Privacy.** leanVM's proofs are not zero knowledge. A proof can reveal what went into it.

**Side channels.** Nothing about timing is proved. It was measured: [`tools/timing/check.sh`](tools/timing/check.sh)
marks the secret key in [Valgrind](https://valgrind.org/docs/manual/mc-manual.html) and lists each branch and each
address that depends on it, in what Rattle builds and in what cargo builds. The result is the same for both:

| Operation | Depends on the secret key |
|---|---|
| Making a leanXMSS, leanSPHINCS or leanVRF key, and proving with leanVRF | Nothing |
| Signing with leanXMSS or leanSPHINCS | How many tries it takes to find a signature that fits, as the schemes have it. The rest are positions that the signature shows anyway. |
| Loading a cached leanXMSS or leanVRF key | Only whether it belongs to the public key or root that is given |

That is a look at the compiled code with a few keys on x86-64, not a proof. [TESTING.md](docs/TESTING.md#timing) says
what it leaves out.

**Secrets in memory.** The signatures and the VRF wipe their secrets and the stack that they used, and keep the secrets
on the heap, so that moving a key doesn't copy them. [`tools/memory/look.sh`](tools/memory/look.sh) counts what stays
behind: after an operation, it finds no copy of a secret and no state of a hash of the key, on the stack or in freed
memory, in what Rattle builds and in what cargo builds. [TESTING.md](docs/TESTING.md#secrets-in-memory) has the numbers,
and what they leave out.

The code has had no independent audit. Do not sign with keys that you care about.

**Reporting.** Please report vulnerabilities in private, as [SECURITY.md](SECURITY.md) says.

## Design

```mermaid
flowchart LR
    source["zkDSL program"] --> compiler["zkdsl_compiler"]
    guest["the guest,<br/>compiled by leanVM"] --> aggregation
    compiler -- "bytecode" --> core
    signatures["lean_xmss, lean_sphincs<br/>signatures"] --> aggregation["aggregation"]
    blobs["lean_da<br/>blobs"] --> aggregation
    openings["lean_pcs<br/>openings"] --> aggregation
    earlier["earlier proofs"] --> aggregation
    aggregation --> core["lean_vm_core<br/>interpreter and prover"]
    core --- gkr["keccak_gkr<br/>Keccak-f argument"]
    core --- pcs["pcs<br/>WHIR commitment"]
    core -- "proof" --> verifier["verifier"]
```

The virtual machine works on the binary field GF(2^64) and its cubic extension, with Keccak-256[^FIPS202] as the hash
function of its proofs. GKR[^GKR] arguments balance its memory and tables, and its Keccak argument follows Hashcaster
2[^HC2]. WHIR[^WHIR] with ring switching[^DP24] opens the commitments. The aggregation's guest program verifies
signatures and other proofs, so proofs can be about proofs.

The port keeps leanVM's crates and protocol. It differs in these ways:

- **It is scalar, but for Keccak.** leanVM's AVX and NEON code, its CPU tiers and its uninitialized buffers are gone,
  and so is the processor's carry-less product, unless [`--config=clmul`](#with-the-processors-carry-less-product) asks
  for it: a field product is integer products, or lookups in a table of one factor's products. Built by Rattle, the hash permutes four states at once with the vector type of Rattle's library,
  in safe code that Rattle proves with the rest. A stable rustc has no such type, so there it permutes one state at a
  time. The bytes are the same.
- **Its threads are scoped.** leanVM hands raw pointers to a pool of threads. Here, each large loop of the prover starts
  its own threads, and safe Rust splits the buffers between them. A proof has the same bytes on any number of threads.
- **`lean_vm::setup(0)` uses one thread per processor,** where leanVM uses one per core. `set_low_memory` is gone.
- **leanVRF wipes its secrets** after use. leanVM's leaves them in freed memory.
- **Left out:** the language bindings, the benchmark suite, and the Lean formalization in `formal/`. Comments
  that name `formal/` mean leanVM's.
- **It reads the compiled guest from a file,** where leanVM has it in the executable.
- **It still has the compiler of the zkDSL,** which leanVM removed.
- **Some files have another layout,** because `include_str!` in Rattle reads only from the folder of the crate's root.

| Folder | Contents |
|---|---|
| [`crates/`](crates) | The port, crate by crate as above, and `katfile`, a reader for the test files |
| [`tests/`](tests) | The six known-answer programs, the benchmark, and a program for the looks at timing and at memory |
| [`vectors/`](vectors) | leanVM's answers |
| [`tools/`](tools) | The program that writes `vectors/`, leanVM's other tests on the port, the comparisons with the Lean specification and with other implementations, the looks at timing and at memory, and a parallel test runner |
| [`skills/`](skills) | Skills for AI agents |
| [`docs/`](docs) | [What the proofs mean](docs/SOUNDNESS.md), and [what the tests compare](docs/TESTING.md) |

## Tests

| Command | Runs | Time |
|---|---|---|
| `cargo test --release --workspace` | 395 unit tests, with stable rustc | 14 min |
| The six known-answer programs, proved or with rustc | 2,267 comparisons with leanVM's answers | 6 min |
| `bazel test //crates/... //tests/...` | 371 of them, built by Rattle | 9 min |
| `tools/test-in-parallel.sh //crates/aggregation:aggregation_guest_test` | leanVM's 62 tests of the aggregation guest, built by Rattle | 13 min |
| `tools/upstream-tests/*.sh` | leanVM's tests of its bindings, its provers and its verifier for machine code, on the port | 5 min |
| `tools/spec/compare.sh` | The comparison with leanVM's Lean specification, with 13,600 cases for the verifier | 84 min |
| `tools/interop/compare.sh` | 5,832 comparisons of signatures and VRF proofs with other implementations | 13 min |
| `tools/timing/check.sh` | A search for branches and addresses that depend on a secret key | 2 min |
| `tools/memory/look.sh` | A count of the copies of secrets that stay in memory | 1 min |

These times are from earlier runs on a cloud machine with 8 virtual cores of a 2.2 GHz Intel Xeon, with
`bazel test` after the build above. The comparison with Lean ran on 8 virtual cores of an AMD EPYC 7B12, and the last three on 32 of
the Xeon's. [TESTING.md](docs/TESTING.md) says what each compares, how to make the known answers again, and what has no
test.

One set of source files goes through two compilers, and both results have to give leanVM's answers:

```mermaid
flowchart LR
  src["crates/<br/>one source"] --> rattle["Rattle<br/>x86-64 Linux"]
  src --> rustc["stable rustc<br/>any system"]
  rattle --> proved["proved programs"]
  rustc --> plain["ordinary programs"]
  leanvm["leanVM"] --> vectors["vectors/<br/>its answers"]
  vectors --> proved
  vectors --> plain
  spec["leanVM's specification<br/>in Lean"] <-- "13,600 cases,<br/>no difference" --> plain
```

## Benchmarks

One proof over 100 leanXMSS signatures, and one over 1,300, at rate 1/4, on 4 cores of a 2.2 GHz Intel Xeon, which are
8 virtual ones. Each number is the median of three runs, and those for verifying and memory are for 100 and for 1,300.
leanVM is at the commit that the port follows. The port's row with one thread is from version 17.

| | Proving 100 | Proving 1,300 | Verifying | Peak memory |
|---|---|---|---|---|
| leanVM, 8 threads | 0.66 s | 5.9 s | 29 and 30 ms | 0.69 and 4.3 GiB |
| leanVM, 1 thread | 2.5 s | 26 s | 28 and 30 ms | 0.60 and 4.1 GiB |
| This port, built by rustc, 8 threads | 6.6 s | 66 s | 34 and 35 ms | 0.52 and 4.3 GiB |
| This port, built by Rattle with no proof, 8 threads | 5.5 s | 54 s | 28 and 29 ms | 0.62 and 4.4 GiB |
| This port, built by Rattle with its proof, 8 threads | 5.5 s | 53 s | 28 and 30 ms | 0.62 and 4.4 GiB |
| This port, built by Rattle with its proof, 1 thread | 18 s | 197 s | 26 and 29 ms | 0.62 and 4.4 GiB |

So on eight threads the proved program is 8.3 times slower than leanVM for 100 signatures, and 8.9 times for 1,300. On
one thread it is 7 to 8 times slower. Eight threads on four cores make it over 3 times faster. The port's row with one
thread was measured once.

Rattle's builds are faster than rustc's because they hash four Keccak states at once, with the vector type of Rattle's
library. A stable rustc has no such type, so its build hashes one at a time.

Nearly all of the gap to leanVM is two things that the port doesn't have. leanVM multiplies in its field with the
processor's carry-less product. The builds above take 20 integer products for one, and look up the products of a factor
that many share. And leanVM's bit-level passes are in SIMD. Built for a processor without either, leanVM itself took
9.3 s for 100 signatures on the same eight threads, at protocol version 15.

With [`--config=clmul`](#with-the-processors-carry-less-product), the port has the first of the two. In turns with the
default build, both proved and on eight threads, it took 3.7 s against 5.2 s for 100 signatures, and 41 s against 56 s
for 1,300. It verified in 17 and 20 ms, against 28 and 31, with the same memory. These are also medians of three, from
version 15.

Both of Rattle's builds are at O3 with all the crates as one program, which leaves the proved one's theorem as it is.

```sh
# The last number is the threads: none for one per processor. taskset -c 0-3,16-19 kept each run on four cores.
cargo run --release -p aggregate_benchmark -- 100 2 8
bazel build //tests/benchmark/...
bazel-bin/tests/benchmark/aggregate_benchmark_unproved 100 2 8
bazel-bin/tests/benchmark/aggregate_benchmark.verdict 100 2 8

# In a checkout of leanVM, for the CPU that it is on
cargo leanvm-bench --threads 8 aggregate --xmss 100 --log-inv-rate 2
cargo leanvm-bench --threads 1 aggregate --xmss 100 --log-inv-rate 2
# And for one with neither the carry-less product nor AVX
RUSTFLAGS="-C target-cpu=x86-64" cargo build --release -p leanvm-bench --target-dir target/base
target/base/release/leanvm-bench --threads 8 aggregate --xmss 100 --log-inv-rate 2
```

For 1,300 signatures, write 1300 in the place of 100.

## Questions

### Should I use this?

Not to protect anything, and not for speed: [leanVM][leanVM] itself is far faster, and is where the protocol is
developed. This port is for trying out verified software on a real proof system, and for a second opinion on
what leanVM computes.

### Why a port, if leanVM itself can be proved?

The port came first, and it needs no patches: what is proved is what is in this repository, and `cargo` builds the same
source. The proofs of leanVM's own source are the better fit for a project that wants one implementation and many
kinds of verification. For now they need a patch that leanVM's authors haven't taken, and they cover the safe build
that it adds, not the fast one.

### What do I get from a memory-safety proof that safe Rust doesn't give me?

Safe Rust rests on rustc, LLVM and the `unsafe` code in its standard library. Here, the standard library and the
compiler's backend are proved too, so the claim is about the executable. In return, you trust Rattle's front end, its
proof checker and its models, which are much younger. [SOUNDNESS.md](docs/SOUNDNESS.md) has the list.

### Do I need Rattle?

No. The port builds with stable rustc, and its tests pass on x86-64 Linux. Only the executables that Rattle builds on
x86-64 Linux have memory-safety proofs.

### Does it work with leanVM's proofs?

With those of the same protocol version, which is 18 at leanVM's commit [`d3cf25b5b`][commit]. The proofs are the same
bytes, so each verifies the other's.

- **Aggregate proofs of other versions don't verify,** as leanVM's own don't across versions. The version goes up when
  the guest or the protocol changes, and the port then has to follow. Until it does, it stays at the older one.
- **Hashes, keys, signatures, VRF proofs and blob commitments** gave the same answers at versions 15, 17 and 18.
- **The port's compiler is from version 15.** Since then, leanVM has written the guest and its compiler in Lean
  ([#756][pr756]). The port's compiler and the [`leanvm-zkdsl`](skills/leanvm-zkdsl/SKILL.md) skill follow the Rust one
  that leanVM had at [`9c35d8392`][old]. Its programs still run, prove and verify here.

### Can it prove that the port is correct?

Not as it is. Rattle can prove that, but its Rust dialect has no contracts. The crates would have to move to Rattle's
own syntax, with a specification and proofs.

## Contributing

Pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules, which keep the claims above true: the same
bytes as leanVM, no `unsafe`, and no way around the proofs. There is no CI, to save its cost, so each pull request says
what was run.

## Documentation

- [SOUNDNESS.md](docs/SOUNDNESS.md): what the proofs claim, what they assume, and what could be wrong with them
- [antt/](antt/README.md): proofs of leanVM's own source, and the build mode that they are about
- [Cell linking](antt/linked/README.md) covers the serial executor's link operation and its effect on a memory witness.
- [lean/](lean/README.md): three theorems in Lean about leanVM's aggregation, for leanVM's own Lean project
- [TESTING.md](docs/TESTING.md): what each test compares, how to run it, and what has no test
- [zkDSL.md](crates/zkdsl_compiler/zkDSL.md): the language of the virtual machine's programs
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [THIRD_PARTY.md](THIRD_PARTY.md): the rules for
  pull requests, how to report a vulnerability, and where the code comes from
- [leanVM's PDF](https://github.com/leanEthereum/leanVM/releases/download/doc-latest/leanVM.pdf): the protocol

## Licence and credits

This port is licensed under the [GNU General Public License, version 3](LICENSE).

It derives from leanVM, copyright (c) 2026 leanEthereum, which is available under [MIT](licenses/leanVM/LICENSE-MIT) or
[Apache-2.0](licenses/leanVM/LICENSE-APACHE). Those terms still hold for leanVM's own code, and
[its repository][leanVM] is the place to get it under them. leanVM's authors designed the protocol, and wrote the guest
program and the code that this is a port of.

Some files also derive from flock, binius64, Plonky3 or bolt-rs. [THIRD_PARTY.md](THIRD_PARTY.md) lists them all, with
their licences.

[leanVM]: https://github.com/leanEthereum/leanVM
[Rattle]: https://github.com/anthropics/rattle
[fork]: https://github.com/jiayaoqijia/rattle/tree/858d14ed9d2a70ce5a6176ff1c4e4d16a98ec23f
[commit]: https://github.com/leanEthereum/leanVM/commit/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5
[old]: https://github.com/leanEthereum/leanVM/commit/9c35d8392099d4938c52b251a8bbc575d64e11db
[pr756]: https://github.com/leanEthereum/leanVM/pull/756
[building]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source

[^DP24]: Benjamin E. Diamond, Jim Posen: Polylogarithmic Proofs for Multilinears over Binary Towers, <https://eprint.iacr.org/2024/504>
[^FIPS202]: National Institute of Standards and Technology: FIPS 202, SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions, <https://csrc.nist.gov/pubs/fips/202/final>. Keccak-256 is the same permutation with the padding from before the standard.
[^GKR]: Shafi Goldwasser, Yael Tauman Kalai, Guy N. Rothblum: Delegating Computation: Interactive Proofs for Muggles, <https://doi.org/10.1145/2699436>
[^HC2]: Lev Soukhanov: Hashcaster 2, <https://github.com/levs57/hashcaster2>
[^WHIR]: Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, Eylon Yogev: WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification, <https://eprint.iacr.org/2024/1586>
