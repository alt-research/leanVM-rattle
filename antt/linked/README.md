# Linking cells in leanVM's serial executor

When neither side of a cell-mode dereference has a value yet, [`deref_cell`](https://github.com/leanEthereum/leanVM/blob/9c35d8392099d4938c52b251a8bbc575d64e11db/crates/prover/lean_vm_core/src/cpu/execute.rs#L698-L712)
links the two cells. A later write can then reach both of them. Suppose cell 7 already lists cell 2 as a
neighbor. Linking 7 to 9 twice changes its list to `[2, 9, 9]`. Linking 7 to itself next appends two copies
of 7. The order and multiplicity matter because later writes visit these lists.

## What the proof checks

Rattle checks the [loop](src/lib.rt) against [`LinkedStep`](specs/Lib.antt). Given two addresses within the
covered memory, on normal return the method has these effects.

- It appends the second address to the first address's list and then the first to the second's. It preserves
  earlier entries and all other lists. A missing entry represents an empty list.
- At each endpoint it changes `Unwritten` to `Linked`. It leaves `Written` and `Linked` alone. It preserves
  every word and access count and all cells outside the endpoints.

The [loop invariant](proofs/Invariants.antt) says that processing the remaining pairs from the current state
would give the same result as processing both from the initial state. The [proof of one append](proofs/Lib.antt)
uses the contracts of `HashMap::entry`, `or_default` and `Vec::push` for every lookup key.

A memory image assigns a word to every address. It agrees with a state if it gives each written cell its
stored word and gives both ends of every recorded edge the same word. For any given image `W`,
[`link-result`](proofs/Witness.antt) proves both directions from the checked postcondition.

```text
W agrees after link(a, b)  iff  W agreed before and W[a] = W[b].
```

This equivalence does not require a consistent image to exist. It includes aliases, duplicate links and
pre-existing cycles. It also describes a direct call with a written endpoint. In that case the caller
normally copies a written value or checks for a conflict instead.

The separate `link-symmetric` theorem has a stronger premise. Suppose each edge has a reverse edge and
every endpoint of an edge has state `Linked`. If neither new endpoint is written, the graph still has
both properties after the call. The theorem checks membership. The list equations above also preserve
the exact order and number of entries.

## Connection to the Rust source

[`check.py`](check.py) checks the SHA-256 of the unpatched executor at leanVM `9c35d8392`. It compares the
signature and body of [`Mem::link`](https://github.com/leanEthereum/leanVM/blob/9c35d8392099d4938c52b251a8bbc575d64e11db/crates/prover/lean_vm_core/src/cpu/execute.rs#L633-L641)
with the checked method, allowing the visibility and contract lines to differ.

The surrounding representations require manual correspondence. The proof uses a covered vector of cells
and Rattle's default hash builder. The original executor grows pages on demand and uses `FastMap` with
`BuildHasherDefault<Fold>`. The theorem observes adjacency lists by key, independently of bucket order.
The `extend` lemma shows that appending blank cells to the vector preserves its logical image. This leaves
the connection to native page allocation and hashing open.

The proof assumes normal return and does not establish allocation success. It stops after edge creation.
Dispatch selection, propagation through `put` and `spread`, and the state after a later conflict have
separate proof obligations. The [native tests](official.rs) exercise these callers on examples.

## Reproduce

Use the [Rattle setup](../../README.md#checking-the-proofs) on x86-64 Linux. Set `LEANVM` to a clean checkout
of leanVM at `9c35d8392099d4938c52b251a8bbc575d64e11db` before applying any patch. From this repository's
root run

```sh
python3 -I antt/linked/check.py "$LEANVM"
bazel build //antt/linked
cargo fetch --locked --manifest-path "$LEANVM/Cargo.toml"
RUSTUP_TOOLCHAIN=nightly-2026-08-15 python3 -I antt/linked/check.py "$LEANVM" --rust
```

The last command runs six focused tests offline on a temporary copy. They include a link across addresses
65,535 and 65,536, a repeated self-link, both directions of a value copy and a later write through a chain.

For a negative control, remove the second pair from the array in `src/lib.rt` in a disposable copy.
The initial loop invariant must fail. Independently, changing `.push(y)` to `.push(x)` must break the
append proof. Run the source comparison and the Bazel command separately to see each rejection. To test
the specification itself, remove the outer append from `Step` in `specs/Lib.antt` and run the Bazel
command. The two-direction witness proof must then fail.
