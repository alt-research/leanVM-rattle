# Paged memory in leanVM's serial executor

In [leanVM at `9c35d8392`](https://github.com/leanEthereum/leanVM/blob/9c35d8392099d4938c52b251a8bbc575d64e11db/crates/prover/lean_vm_core/src/cpu/execute.rs),
address 65,535 names the last cell of the first page. Address 65,536 names the first cell of the next page.
Reserving that second page leaves the used prefix alone. A later write can expose cells between the old end and
the target. What guarantees that those cells are blank?

## The invariant

[`Valid`](specs/Lib.antt) requires every allocated page to have 65,536 cells, enough pages to cover `used`,
and a blank suffix from `used` onwards. A blank cell is unwritten, with word zero and count zero. The logical
image reads a blank cell past the used prefix. A written zero and an unwritten zero have different states.
Within the used prefix the invariant does not constrain the contents of unwritten or linked cells.

An empty page table with `used = 0` satisfies the invariant. [The proofs](proofs/Lib.antt) show that reservation
appends only blank pages and that growth preserves every logical cell. The suffix premise matters even when
no allocation takes place. A [native test](official.rs) puts a marker in the reserved suffix to show how
advancing `used` would expose it if the premise were missing.

## What Rattle checks

The [checked methods](src/lib.rt) have these contracts on normal return. The caller supplies the invariant
for accesses. The address is a `u32`, and the caller must leave room in the target's `u32` count for each
increment. The executor checks the ISA address limit separately.

| Methods | Contract |
| --- | --- |
| `reserve`, `grow`, `ensure` | Reserve through the requested page. Only growth changes `used`. For index `i` below 2^32, `ensure` sets it to `max(used, i + 1)`. The caller of `grow` supplies `used ≤ i`. |
| `at` | Read the logical cell and write the final borrowed value to the same page and slot. Equal page numbers and equal slots imply equal addresses. |
| `store` | Accept fresh, linked and equal writes, return the previous linked flag, and preserve every count and every other cell. A different word in a written cell returns a conflict and leaves memory unchanged. Repeating a successful write returns false. |
| `bump`, `read` | Return the old count, advance it and update the maximum. A read also returns the old word, marks the cell written and records its address if it was unwritten or linked. |

The `total_if` clauses also establish termination when the requested page already exists for `reserve` and
`grow`, or when the address is in the used prefix for `ensure`, `at`, `store` and `bump`. For `read` the
cell must also be written, so there is no diagnostic to append. For calls that allocate, the result is conditional
on normal return.

## Source correspondence

[`verbatim.py`](verbatim.py) checks the executor and field source hashes and compares six method bodies and signatures
after removing contracts and ignoring whitespace and visibility. For the seventh, `reserve`, it also replaces
the zeroed allocation with `blank_page()`. The default Rattle dialect gives the derived equality comparisons
contracts and checks the index bounds. The source comparison covers the method text, not the surrounding types.

- Each page is a vector in the proof. [The loop invariant](proofs/Invariants.antt) relates each append to the
  final page table. Rattle checks the safe blank-page constructor. The native `Box` allocation, the validity of
  the all-zero representation and the compiler's layout remain assumptions.
- The error helper keeps the address, old and new limbs, PC and a numeric hint identifier. The native tests
  check the real hint and source site. The correspondence of these types and the helper needs manual review.
- The proof concerns serial operations on the stated domain. It does not verify the whole executor, propagation
  through linked cells, concurrent access by segments, the compiled binary or the separate port.

## Reproduce

Follow the [Rattle setup](../../README.md#checking-the-proofs) on x86-64 Linux. Set `LEANVM` to a clean checkout
of upstream leanVM at `9c35d8392099d4938c52b251a8bbc575d64e11db`, before applying any patch. Run from this
repository's root.

```sh
python3 -I antt/paged/verbatim.py "$LEANVM"
bazel build //antt/paged
cargo fetch --locked --manifest-path "$LEANVM/Cargo.toml"
RUSTUP_TOOLCHAIN=nightly-2026-08-15 python3 -I antt/paged/check_rust.py "$LEANVM"
```

The last command appends seven tests to a temporary copy of the original executor and runs them offline.
They include a serial SET program across a page boundary and a check of all 131,073 addresses from 0 through
131,072. These examples complement the universal contracts.

For a negative control, in a disposable copy change `Ok(s == State::Linked)` to `Ok(s != State::Linked)`
in `src/lib.rt`. Run the Bazel command again. The return proof of `store` must fail. Independently, changing
the mask in `at` to `PAGE - 2` must fail the read clause. The source comparison also rejects both changes.
