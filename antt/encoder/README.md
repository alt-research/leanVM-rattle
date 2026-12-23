# leanVM's blob encoder computes the encoding

leanVM encodes a data blob with two transforms, the inverse and the forward additive NTT
(`crates/lean_da/src/encode.rs`). The other proofs of this folder show memory safety only. These show what the encoder
returns: for every list of blobs, the values of the formula that leanVM's Lean proofs use.

**A few lines of it aren't leanVM's own.** [What is left](#what-is-left) lists them.

## What is proved

Rattle checks these functions of leanVM `9c35d8392` against contracts in AnTT. The bodies of the first three rows are
leanVM's, word for word, which `verbatim.py` checks.

| Function | What its contract says of a run that returns |
|---|---|
| `AdditiveNttF64::standard` and `new`, `generate_evals_from_subspace` | The table holds the normalized subspace polynomials at the powers of `x`, and the byte tables hold the subset sums of its rows |
| `AdditiveNttF64::forward_transform`, `inverse_transform`, `twiddle` | The words are what the layers of the transform make of them, each block with its twiddle |
| `reduce`, `+`, `+=` and `*=` of `F64`, and four small helpers | What their names say, with the field's operations as in leanVM's `formal/Spec/Field.lean` |
| `encode_rows`, [changed in two places](lean_da/src/encode.rt) | Each blob's row is its values interpolated on 2^13 points and evaluated on 2^14, one lane for each limb |

The formulas are in the `specs` folders of [`primitives`](primitives/specs/Lib.antt), [`ntt`](ntt/specs/Lib.antt) and
[`lean_da`](lean_da/specs/Lib.antt). A block of a layer turns each pair `(u, v)` into `(u + t·v, u + t·v + v)`, and the
inverse turns it into `(u + t·(u + v), u + v)`, where `t` is the block's twiddle. leanVM's Lean has the same steps in
`nttStage` and in `novelInvStage`.

A contract says nothing of a run that panics. The transforms panic if the table is for another size.

## What is left

| Gap | Why |
|---|---|
| `encode_rows` splits the rows with `chunks_exact_mut`, where leanVM has `as_chunks_mut` | Rattle's library doesn't say what is written through the second |
| It copies the symbols' limbs to words and back, where leanVM uses the symbols' memory as words | That is an unsafe cast, which would need a proof by hand |
| The carry-less product is [a loop over the bits](primitives/src/field.rt) | leanVM uses the processor's instruction, or an integer multiplication |
| `inv` squares in a loop | leanVM looks up 6, 12 or 24 squarings at once. Only the table is made with `inv`. |
| The formulas in AnTT and in Lean are compared by reading, and [at numbers](lean_da/proofs/Vectors.antt) | They are in two provers. AnTT checks that its formulas give what Lean computes for the two tables that the encoder uses, whole, and for one small encoding. |

The whole encoders were also run against each other, the compiled Lean one and leanVM's own: they agreed on 64 full
blobs, and on all 16,384 blobs with one symbol that isn't zero.

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says:

```sh
bazel build //antt/encoder/primitives //antt/encoder/ntt //antt/encoder/lean_da
```

It succeeds only if AnTT's checker accepts the proofs. To compare the code with leanVM's, with a checkout of leanVM at
`9c35d8392` in `../leanVM`:

```sh
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
```

[`Vectors.lean`](Vectors.lean) prints Lean's numbers, in leanVM's built `formal/Proofs/lean_vm`:

```sh
lake env lean --run ../../../../leanVM-rattle/antt/encoder/Vectors.lean
```
