---
name: rust-to-rattle
description: Port an existing Rust crate to Rattle's Rust dialect and get a machine-checked proof that its executable is memory safe, without writing proofs. Use when asked to verify, prove or port Rust code with Rattle, or for errors such as "no proof can be generated yet" in .rs files.
license: GPL-3.0-only
---

# Porting a Rust crate to Rattle

[Rattle](https://github.com/anthropics/rattle) reads `.rs` files as they are, in a dialect of Rust, and can prove the
whole executable memory safe, from the source to the x86-64 bytes. For safe code, it needs no contracts and no
handwritten proofs. These are the steps that worked for [leanVM-rattle](https://github.com/alt-research/leanVM-rattle), a
zkVM of 18 crates.

**What you get:** no run of the program has undefined behavior. **What you don't get:** that it computes the right
thing, never panics, or ends. Tell the user this first. If they need those, the crate has to move to Rattle's own `.rt`
files with contracts, which is far more work.

## 1. See whether it fits

```sh
grep -rnE 'unsafe|asm!|core::arch|std::arch|std::simd|static mut|union |repr\((packed|C)|include_bytes!|extern "|catch_unwind|should_panic|thread_local!|dyn ' --include='*.rs' .
cargo tree # every dependency has to be ported too
```

| Found | What to do |
|---|---|
| A dependency on crates.io | Port it, or write the part that you need. Rattle has no package manager. |
| A procedural macro or a build script | Write out the code that it makes. The usual derives are built in, and serde's aren't. |
| SIMD, `asm!`, intrinsics | Plain loops. Where speed needs vectors, `std::simd` of Rattle's library behind a feature that only Rattle's build sets, as in leanVM-rattle's `crates/keccak256` |
| Threads that write one buffer through raw pointers | `chunks_mut` and scoped threads, as in leanVM-rattle's `crates/parallel`, or one thread |
| `unsafe` for speed, as `get_unchecked` or `MaybeUninit` | Indexing and initialized buffers |
| `unsafe` that has to stay | It needs a proof by hand. Use the `rattle` skill, in Rattle's repository. |
| `include_bytes!` | `include_str!` of hexadecimal text |
| Foreign functions | Stop, and tell the user: a verdict would have to assume that they are safe |

Rewrites make it slower, often by a lot. Say so before you start.

## 2. Set up

Rattle needs x86-64 Linux with AVX2, and building its compiler takes four to six hours, so look for an existing checkout
first. Its `rattle/README.md` has the steps, and the compiler ends up in `rattle/build/rattle`. Develop with cargo on
any machine, and keep `Cargo.toml` working: it is the fast check.

Beside `Cargo.toml`, with the path from this folder to the checkout's inner `rattle/` folder:

```python
# MODULE.bazel
module(name = "my_port")
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")
```

```
# .bazelrc: the lines of Rattle's own that matter outside its folder
build --incompatible_strict_action_env
build --sandbox_default_allow_network=false
build --keep_going
```

Copy `.bazelversion` from Rattle's `rattle/` folder. Then each crate gets a `BUILD.bazel`, and its root stays
`src/lib.rs` or `src/main.rs`:

```python
load("@rattle//bazel:rules.bzl", "rattle_binary", "rattle_library", "rattle_test")

package(default_visibility = ["//visibility:public"])

rattle_library(
    name = "my_crate",
    const_eval = True,  # if a constant or a static calls a const fn of std or another crate, as OnceLock::new() does
    deps = ["@rattle//library/std", "//crates/another"],
)

# Its #[test] functions, built without proofs, which is faster.
rattle_test(
    name = "my_crate_test",
    args = ["600"],  # the seconds that each test may take
    crate = ":my_crate",
    o3 = True,
    proved = False,
)
```

`rattle_binary` takes the same attributes. `crate_features` sets features, and `crate_edition` names an edition before
2024, which changes when some temporaries are dropped.

## 3. Record the original's answers

Do this before you change any code. Write a program that links the **original** and prints inputs and outputs to a text
file: edge cases, sizes around each block or chunk, and rejected inputs. Write a second one that reads the file and
checks the port. It is the only evidence that the port computes the same thing, and the proofs won't notice if it
doesn't.

Make it a binary crate of its own, so that it gets a verdict too, which then covers every crate that it uses:

```rust
#![forbid(unsafe_code)]

fn main() {
    let path = std::env::args().nth(1).expect("the file of answers");
    let answers = std::fs::read_to_string(path).expect("a readable file");
    let (mut passed, mut failed) = (0, 0);
    for line in answers.lines() {
        let (input, output) = line.split_once(' ').expect("an input and an output");
        if my_crate::run(input) == output {
            passed += 1;
        } else {
            failed += 1;
            println!("differs: {line}");
        }
    }
    println!("{passed} passed, {failed} failed");
    std::process::exit(if failed == 0 && passed > 0 { 0 } else { 1 });
}
```

## 4. Port from the leaves up

For each crate, in the order of its dependencies:

1. Make the rewrites, with `#![forbid(unsafe_code)]` in the root.
2. `cargo test --release`, with `overflow-checks = true` in the release profile, since in Rattle an overflow always
   panics.
3. `bazel build //crates/my_crate`, which proves it. This also shows what the dialect refuses, and what it can't prove
   yet.
4. `bazel test //crates/my_crate:my_crate_test`, which runs its unit tests as Rattle builds them. It skips the proofs,
   so a pass here says nothing about them.

**The first build proves Rattle's standard library too,** which takes 10 to 20 minutes on 8 cores before you see an
error of your own. Build a small crate first, in the background, with the output in a file. Later builds prove only the
crates that changed: a small one takes seconds.

At the end, `bazel build //...` has to succeed. For each program, it leaves `bazel-bin/PACKAGE/NAME.verdict`, which is
the executable itself, written only once its proof has been checked. Run the known answers with that file.

## Errors that you are likely to meet

| Error | Fix |
|---|---|
| `no proof can be generated yet for so long a string, constant or static` | The limit is 65,536 bytes or numbers, or 10,000 other elements. Read it from a file when the program runs. Or split it into smaller files, each with an `include_str!` of its own, and join them at run time: `static ALL: OnceLock<String>`, with `ALL.get_or_init(\|\| [A, B].concat())` and `const_eval = True`. |
| `` `include_str!` needs a UTF-8 file inside the folder of the crate's root `` | Move the file under `src/`, or link to it from there, and have `srcs` include it. The path can't come from `concat!` or `env!`. |
| `the codegen interfaces don't describe ..` | Add `const_eval = True` to the crate's rule |
| `cannot find function` or a missing method | Rattle's library lacks it. Look in `rattle/library` for another, or write it. |
| A test that needs a panic fails | A panic always aborts. Put tests with `should_panic` or `catch_unwind` behind a `cfg`, run them only with cargo, and count them in what you report. |
| `the proof generated .. doesn't check` | A limit of Rattle, not a bug of yours. Split the function, or write the statement more plainly. |
| Another `no proof can be generated yet` | `rattle/compiler/proving/proof-terms/README.md`, "What is unsupported", often says what to write instead |

Never get past an error with `proved = False`, `axioms` or `unproved` in what you ship. If a part can't be proved, say
so.

**A call can run another method than in Rust,** with no warning, if Rattle's library has a method of that name or lacks
an impl. Read "Gotchas in lookup" in `rattle/tests/dialect/README.md` once, and run the known answers on what Rattle
built, not only on what cargo built.

## 5. Report

- **Proved:** which programs have a `.verdict`, from which commits of Rattle and of the port
- **Tested:** how many answers of the original it was compared with, and which parts have none
- **Left out or changed:** SIMD, threads, features, tests that run only with cargo, and the loss of speed
- **Not claimed:** correctness, absence of panics, constant time. Never shorten it to "formally verified".

leanVM-rattle's `docs/SOUNDNESS.md` and `docs/TESTING.md` are examples of such a report.
