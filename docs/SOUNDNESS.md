# What the proofs mean, and what could be wrong with them

Formal verification is never absolute. This page says what Rattle's verdict on this port claims, what it leaves out, and
what it assumes. It follows the three gaps of
[mlkem-native's analysis](https://github.com/pq-code-package/mlkem-native/blob/main/SOUNDNESS.md): between the claim and
what you want, between the model and the real system, and between the proof and the truth.

Most of the second and third are Rattle's own, and this page only summarizes them. The full lists, with the known holes,
are in Rattle's [threat model][tm] and its [details][tmd].

## The claim

For each program with a `.verdict`:

> Every run of this executable, on an x86-64-v3 processor and Linux 6.18 that act as Rattle's models say, has no
> undefined behavior, whatever its input.

- It covers the whole executable: the program, every crate that it uses, and the standard library.
- It is about the bytes of the executable, since Rattle's proof of its backend covers the step from MIR to x86-64.
- The seven programs are the five known-answer tests, the benchmark, and `secret_timing`, for the looks at timing and at
  memory. Between them they use every crate in `crates/`.
- The port has no `unsafe` code, no foreign code, no axioms and no handwritten proofs. Every crate has
  `#![forbid(unsafe_code)]`, and no `BUILD.bazel` file uses `axioms`, `cc_deps` or `rust_deps`.

The five programs in [`antt/`](../antt/README.md) have verdicts too. They are built from leanVM's own source, in a
build mode that a patch adds, and aren't part of the port. So where this page speaks of the port's code, that
folder's README says what holds for them.

## With `--config=clmul`

This option is off by default, and what this page says elsewhere is about builds without it. With it, field products use
the processor's carry-less product, by the `asm fn` in `asm/clmul`, which adds to what you trust:

- **The processor has PCLMULQDQ.** The verdict of every program that is built this way assumes it, and nothing checks
  for it at run time.
- **A fork of Rattle.** It adds the instruction `vpclmulqdq` to Rattle's machine for `asm fn`, and proves that Rattle's
  model of x86 follows it. It also changes a statement that Rattle trusts, the list of features that the processor has.
  Rattle's authors haven't reviewed it. Of Rattle's own proofs, those of the parts that it changes were checked again,
  and not those of the whole compiler.

`asm/clmul` has a contract and handwritten proofs, the only ones here. They show that the machine code gives the two
halves of the carry-less product. That the callers use them rightly is tested, like the rest: the known answers pass in
the proved programs that are built this way.

## Gap A: is the claim what you want?

Only in part. It is a claim about memory safety, and a zkVM needs much more than that.

| What you may want | Is it proved? | What there is instead |
|---|---|---|
| The port computes what leanVM computes | No. The Rust dialect has no contracts, so a verifier that accepts everything would get the same verdict. | [Tests](TESTING.md) against leanVM and its Lean specification |
| A proof that verifies means a true statement | No | leanVM's design, its 128-bit claim in the random oracle model, and its Lean theorems. Those are about its specification and are still under review. |
| The port meets leanVM's specification | No | The same tests. They are many, but they are finite. |
| It doesn't panic | No | leanVM's verifier is meant to reject bad proofs without one, and the tests with damaged proofs had none. |
| It ends, and has enough stack, memory and threads | No | Every test ends. The prover holds its one lock only to take the next task, and waits for nothing else but its threads' end. |
| Its time doesn't depend on secrets | No | [A look at the compiled code](TESTING.md#timing) with Valgrind. Signing searches for as long as its scheme says, and nothing else was found. |
| It leaves no secrets in memory | No | The signatures and the VRF overwrite their secrets and the stack that they used. It is best effort. [A count](TESTING.md#secrets-in-memory) finds no copy of the secret key and no state of a hash of it, on the stack or in freed memory. It says what it leaves out. |

**What has no verdict.** Rattle makes no promise about a program that it built without proofs. That goes for each target
that ends in `_unproved`, and for the unit tests. What rustc builds is a different executable, which no verdict covers.

## Gap B: do the models match the real system?

- **The front end is trusted.** Proofs start at MIR, the compiler's intermediate form. Rattle's authors call its
  translation from source to MIR best effort, and say that it silently miscompiles some programs. The verdict would then
  be true of the wrong program. The tests also run on the proved executables, which is some evidence against that here.
- **Constants are run, not proved.** What the compiler computes, such as a table, it computes with an interpreter.
  Proofs see only the result.
- **The models of x86-64 and Linux are tested, not proved,** and are known to miss some rare executions.
- **The surroundings are assumed.** For example, no debugger is attached, no other process writes to the program's
  memory, and the program opens no special file such as its own memory in `/proc`. The programs here open the one file
  that you name, and some also open sample programs of this repository or the compiled guest.

## Gap C: is the proof itself sound?

- **AnTT, the proof checker, is new.** Its authors say that no person has read its kernel line by line, and it has known
  holes.
- **The `rattle` executable isn't verified,** although the source of its backend is. You also trust its bootstrap, and
  the AnTT and musl libraries that it links.
- **Bazel and its caches are trusted.** A stale or forged cache can lead to a false verdict. So the result in the
  [README](../README.md#checking-the-proofs) is from an empty cache, with the standard library's own proofs included.
- **Nothing checks which Rattle builds the proofs.** `MODULE.bazel` takes whatever is in `../rattle/rattle`, and
  `--config=clmul` whatever is in `../rattle-clmul/rattle`, with no commit or checksum. The verdicts that this
  repository reports are from Rattle at commit `3237c1496`. One from another commit, or from a checkout with local
  changes, rests on that code instead. `git -C ../rattle rev-parse HEAD` and `git -C ../rattle status --short` show
  which it is.
- **Rattle can take proof results in place of checking them.** With `--define checked=take`, the steps of its logic and
  of its standard library copy their results from a release, which you then trust, as [its rules][checked] say. No file
  here sets it, but `.bazelrc` reads `user.bazelrc`, which could, and so could a command line.
- **Rattle doesn't defend against hostile source or build files,** as its [threat model][tm] says. The proofs of
  leanVM's own source download leanVM at one commit and check the SHA-256 of the archive. The patch and the build rules
  are in this repository.
- **A failed build can leave an old verdict behind.** Bazel deletes an action's outputs only when it runs the action
  again, and `.bazelrc` has `--keep_going`. So after a build that fails, `bazel-bin` can still hold the `.verdict` of an
  earlier build that passed. A verdict counts only after a build that ends with success.

## Inherited from leanVM

The port repeats leanVM's protocol exactly, so it shares whatever is wrong with it. That includes its assumptions, such
as the heuristics for Fiat-Shamir and for recursion, and its choice of parameters.

[tm]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md
[tmd]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL_DETAILS.md
[checked]: https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/checked.bzl
