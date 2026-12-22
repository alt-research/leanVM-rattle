# Three Lean theorems about leanVM's aggregation

leanVM has [its own proofs in Lean](https://github.com/leanEthereum/leanVM/tree/main/formal). Its
[LIMITATIONS.md](https://github.com/leanEthereum/leanVM/blob/main/formal/LIMITATIONS.md) says what they leave out, and
one item is that completeness assumes the node's witness: it isn't proved "that an honest prover can always build the
batching hints, nor that `AggregateProof::verify` accepts an honest root". The three files here are about that. They are
for leanVM at commit `9c35d8392`, use its definitions as they are, and aren't part of leanVM.

| Theorem | What it says |
|---|---|
| `batch_prove`, in [Prove.lean](LeanVM/Guest/Batch/Prove.lean) | For a bytecode of `2^n` words and at most 32 children whose claims on it hold, `batch` accepts the hints of leanVM's own prover, `Batch.prove`. The claim that it defers holds too. |
| `verify_root`, in [Aggregate.lean](LeanVM/Guest/Aggregate.lean) | For a node that `assemble` builds, and any bytes as its VM proof, `AggregateProof.verify` gives the verdict of the VM verifier. Its other checks always hold. |
| `assemble_valid`, in [AggregateNode.lean](LeanVM/Guest/AggregateNode.lean) | What `assemble` builds from children that verify, and from blobs whose rows are codewords, is a node that leanVM's `GuestProverComplete` covers. It meets `NodeRelation`, on the signatures, the DA digest, the children's proofs and the deferred claim, and it is within the size budget. |

`verify_root` assumes that each child carries a claim at a point with the bytecode's number of coordinates. Every proof
that is decoded from bytes does (`length_point_ofBytes`), and so does every one that verifies
(`carriedShaped_of_verify`).

## What they don't say

- **Not that proving always succeeds.** leanVM's `GuestProverComplete` bounds the probability that it fails for such a
  node, in a model where the permutation is random.
- **Not that `assemble` accepts every honest request**, or that the blob encoder gives codewords. The last theorem takes
  both as given.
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
git checkout 9c35d8392099d4938c52b251a8bbc575d64e11db
cp -R ../leanVM-rattle/lean/LeanVM formal/Proofs/lean_vm/
cd formal/Proofs/lean_vm && lake exe cache get
cargo run --release --manifest-path scripts/guest-export/Cargo.toml -- .
lake build LeanVM.Guest.AggregateNode
```

There is no `sorry` in them and no new axiom. `#print axioms` names Lean's three standard ones for each theorem:
`propext`, `Classical.choice` and `Quot.sound`.
