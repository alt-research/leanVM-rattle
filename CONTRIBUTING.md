# Contributing

Bug reports, fixes, tests and faster code are welcome. For a security problem, see [SECURITY.md](SECURITY.md) instead of
opening an issue. Changes to the protocol or the zkDSL belong in [leanVM](https://github.com/leanEthereum/leanVM), since
this port only follows it.

## Setting up

Stable Rust is enough for most work:

```sh
git clone https://github.com/alt-research/leanVM-rattle.git
cd leanVM-rattle
cargo test --release --workspace
```

Checking the proofs needs x86-64 Linux and a built Rattle. The [README](README.md#checking-the-proofs) says how.

## Rules for the code

- **The same bytes as leanVM.** For the same input, every proof, signature and bytecode stays identical. A change that
  needs new files in `vectors/` is a change of protocol. It comes with the leanVM commit that it follows.
- **No `unsafe`.** Every crate keeps `#![forbid(unsafe_code)]`.
- **No way around the proofs.** No `axioms`, `cc_deps` or `rust_deps` in a `BUILD.bazel`, and no target without proofs,
  except for tests and the programs that end in `_unproved`.
- **No panic on bytes from outside.** What reads a proof, a key, a signature or a blob returns an error.
- **No dependencies** outside this repository, in tests too.
- **Both compilers.** The code has to build with stable rustc and with Rattle, which lacks some of Rust. The
  [`rust-to-rattle`](skills/rust-to-rattle/SKILL.md) skill lists what it lacks, for people as much as for agents.

## Before a pull request

There is no CI, to save its cost. So run these, and say in the pull request what they printed:

```sh
cargo fmt --check
cargo clippy --release --workspace --all-targets
cargo test --release --workspace
cargo run --release -p hashes_kat -- vectors/hashes.txt
cargo run --release -p signatures_kat -- vectors/signatures.txt
cargo run --release -p execution_kat -- vectors/execution.txt
cargo run --release -p zkdsl_kat -- vectors/zkdsl.txt
tools/guest.sh   # once: the compiled guest that aggregation needs
cargo run --release -p aggregation_kat -- vectors/aggregation.txt
```

A change can break a proof without breaking a test, so `bazel build //crates/... //tests/...` has to pass as well. If
you have no machine for it, say so, and a maintainer will run it before the merge. For changes to `antt/`, or to
leanVM's commit, `bazel build //antt:programs` has to pass too.

[TESTING.md](docs/TESTING.md) has the slower checks: leanVM's tests of the aggregation guest, for changes to
`crates/aggregation`, the comparison with its Lean specification, for changes to the interpreter, the prover or the
verifier, and the comparison with other implementations and the looks at timing and at memory, for changes to the
signatures, the VRF or the hash.

## Commits and pull requests

- `main` only changes through pull requests.
- Start a commit's subject with the part that it changes, such as `verifier: refuse an empty proof`.
- One change per pull request. A bug fix comes with a test that fails without it.
- If a change makes a number or a claim in the documentation wrong, correct it in the same pull request. Say "proved"
  only of what Rattle has proved.
- Name the source and the licence of code or data from elsewhere in [THIRD_PARTY.md](THIRD_PARTY.md). Its licence has to
  allow use under GPL-3.0, as MIT, BSD, ISC, CC0 and Apache-2.0 do.

By contributing, you agree that your work is under the [GNU General Public License, version 3](LICENSE), like the rest.
