## What and why



## What was run

There is no CI, so please say what you ran and what it printed.

- [ ] `cargo fmt --check`, and `cargo clippy --release --workspace --all-targets`
- [ ] `cargo test --release --workspace`
- [ ] The four known-answer programs, with `vectors/` unchanged
- [ ] `bazel build //crates/... //tests/...` (x86-64 Linux), or: not run
- [ ] A test covers the change, and fails without it

## Claims

- [ ] No `unsafe`, `axioms`, `cc_deps` or `rust_deps`, and no new target without proofs
- [ ] The documentation is still true
- [ ] `THIRD_PARTY.md` names any code or data from elsewhere, with its licence
