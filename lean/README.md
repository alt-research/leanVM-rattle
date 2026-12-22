# Two Lean theorems about leanVM's aggregation

leanVM has [its own proofs in Lean](https://github.com/leanEthereum/leanVM/tree/main/formal). Its
[LIMITATIONS.md](https://github.com/leanEthereum/leanVM/blob/main/formal/LIMITATIONS.md) says what they leave out, and
one item is that completeness assumes the node's witness: it isn't proved "that an honest prover can always build the
batching hints, nor that `AggregateProof::verify` accepts an honest root". The two files here are about that. They are
for leanVM at commit `345fad619`, use its definitions as they are, and aren't part of leanVM.

| Theorem | What it says |
|---|---|
| `batch_prove`, in [Prove.lean](LeanVM/Guest/Batch/Prove.lean) | For a bytecode of `2^n` words and at most 32 children whose claims on it hold, `batch` accepts the hints of leanVM's own prover, `Batch.prove`. The claim that it defers holds too. |
| `assemble_spec`, in [Aggregate.lean](LeanVM/Guest/Aggregate.lean) | Whatever `assemble` returns has strictly sorted claims, and a deferred claim that holds and that batches the children's. |
| `aggregate_verify`, in the same file | Whatever `aggregate` returns passes `AggregateProof.verify` exactly where its VM proof verifies. The verifier's other checks always hold. |

The last two assume that each child carries a claim at a point with the bytecode's number of coordinates. Every proof
that is decoded from bytes does (`length_point_ofBytes`).

## What they don't say

- **Not that the VM proof itself verifies.** That holds except with a small probability in leanVM's model, which its
  `GuestProverComplete` bounds for a node that meets `NodeRelation`. We haven't proved all of `NodeRelation` for what
  `assemble` builds: its parts on the signatures, on the DA digest and on the children's proofs are open.
- **Nothing about the Rust.** leanVM tests its Rust against these definitions.
- **Nothing about security.** These are about honest provers. leanVM's soundness doesn't rest on them.

## Related work

[leanVM's pull request 1020](https://github.com/leanEthereum/leanVM/pull/1020), by CruzMolina, came first with a proof
that honest batching hints exist. It is open, and for an earlier version of the protocol. It proves this of a prover
that it defines on the Boolean cube. `batch_prove` is about the prover that leanVM's specification runs.

## Checking them

leanVM pins its version of Lean, and `elan` gets it. The step with `cargo` writes the guest program's bytecode as Lean,
which leanVM doesn't keep in git. Building what these files import took about 7 minutes on 32 cores.

```sh
git clone https://github.com/leanEthereum/leanVM && cd leanVM
git checkout 345fad6194756e5e690261baa7dfc9cd1eb75e1a
cp -R ../leanVM-rattle/lean/LeanVM formal/Proofs/lean_vm/
cd formal/Proofs/lean_vm && lake exe cache get
cargo run --release --manifest-path scripts/guest-export/Cargo.toml -- .
lake build LeanVM.Guest.Aggregate
```

There is no `sorry` in them and no new axiom. `#print axioms` names Lean's three standard ones for each theorem:
`propext`, `Classical.choice` and `Quot.sound`.
