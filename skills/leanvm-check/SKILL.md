---
name: leanvm-check
description: Check leanVM-rattle's claims yourself. Run its tests, compare it with leanVM and with leanVM's Lean specification, and check its memory-safety proofs with Rattle. Use before relying on the port, after changing it, or to judge what "proved" means here.
license: GPL-3.0-only
---

# Checking leanVM in Rattle

Three claims, each with its own evidence. Never report one as another:

| Claim | Evidence | Check it with |
|---|---|---|
| No run of the port has undefined behavior | **Proved** by Rattle, for seven whole programs | Step 3 |
| The same for leanVM's own source, in a safe build mode that a patch adds | **Proved**, for five more programs | Step 3 |
| It computes what leanVM computes | **Tested** | Steps 1, 2 and 4 |
| A proof that verifies means a true statement | **Inherited** from leanVM's design | Nothing here |

Work in a clone of [leanVM-rattle](https://github.com/alt-research/leanVM-rattle). Start with step 1, and go on only as
far as the question needs, since the later steps take hours and a large machine. Run those in the background, with their
output in a file.

## 1. Compare with leanVM's answers

Any machine with stable Rust, in minutes. The first line downloads the program that aggregation proves:

```sh
tools/guest.sh
for name in hashes signatures execution zkdsl aggregation; do
    cargo run --release -p ${name}_kat -- vectors/$name.txt
done
```

It has to print 1,381, 112, 167, 197 and 46 passed, with 0 failed.

## 2. Run the unit tests

```sh
cargo test --release --workspace
cargo test --release -p aggregation --features guest-tests # leanVM's own 49 tests of the aggregation guest
```

## 3. Check the proofs

Only on x86-64 Linux with AVX2. Look for an existing checkout of Rattle first, since building its compiler takes hours.
It belongs beside this repository, at the commit that the README's "Checking the proofs" names, with its compiler at
`../rattle/rattle/build/rattle`. Then:

```sh
bazel build //crates/... //tests/...
bazel-bin/tests/execution/execution_kat.verdict vectors/execution.txt
```

- **A `.verdict` file is the executable itself,** which the build writes only once its proof has been checked. If it
  exists after a build that succeeded, its memory safety is proved.
- **What cargo builds has no verdict,** nor does any target that says `proved = False`.
- **Bazel trusts its cache.** For evidence of your own, use an empty one: `bazel --output_base=/some/empty/folder build
  ..`. Don't pass `--define checked=take`, and look in `user.bazelrc` for it: Rattle then takes its standard
  library's proofs from a release instead of checking them.
- **Nothing checks the Rattle checkout.** Report the commit that `git -C ../rattle rev-parse HEAD` prints, and whether
  `git -C ../rattle status --short` shows changes.
- **See that nothing is assumed:** `grep -rnE 'axioms|cc_deps|rust_deps' --include=BUILD.bazel .` and
  `grep -rn unsafe --include='*.rs' crates tests | grep -v forbid` should find no assumption and no `unsafe` code, only
  a comment that uses the word.

The programs above are the port's. These are the same tests, built from leanVM's own source, which Bazel downloads:

```sh
bazel build //antt:programs
for name in hashes signatures execution aggregation; do
    bazel-bin/antt/${name}_kat.verdict vectors/$name.txt
done
bazel-bin/antt/verifier_kat.verdict vectors/execution.txt
```

The last one has to print 279 passed, and the others what they print in step 1. Before you report on these, read
`antt/README.md`: what is proved is the safe build that `antt/safe-mode.patch` adds, which isn't part of leanVM.
Its default build has raw pointers, a thread pool and vector code that nothing proves. Never say that leanVM itself is proved.

## 4. Compare with the Lean specification

`docs/TESTING.md` has what `tools/spec/compare.sh` needs and checks. It took 84 minutes on 8 virtual cores. Every
section has to end with no difference.

## 5. Compare with other implementations

`tools/interop/compare.sh` compares signatures and VRF proofs with Python signers, the consensus specs and leanVM's
released package. It downloads them, and took 13 minutes on 32 virtual cores. It has to end with `0 failed`.

## 6. Look at timing

`tools/timing/check.sh` runs what handles secret keys under Valgrind, and has to end with `0 new places`. It also takes
Rattle's executable, `bazel-bin/tests/timing/secret_timing.verdict`. The result is a measurement and not a proof.
`tools/memory/look.sh` takes the same arguments, and has to end with `0 copies on the heap`.

## After a change

Run steps 1 and 2, then build as in step 3 again: a change can break a proof without breaking a test. Keep two rules: no
`unsafe` code, and no `proved = False` except for tests and `_unproved` programs.

## What to report

Say which steps you ran, on which commit and machine, and which you didn't. Don't write "verified" or "secure" without
saying of what: a verifier that accepts everything would get the same verdict. `docs/SOUNDNESS.md` lists what is
assumed.
