# The transforms of leanVM's blob encoder compute the right values

leanVM encodes a data blob with two transforms, the inverse and the forward additive NTT
(`crates/lean_da/src/encode.rs`). The other proofs of this folder show memory safety only. These show what the
transforms return: for every input, the values of the formula that leanVM's Lean proofs use.

**This isn't yet a proof that the Rust encoder is the Lean one.** [What is left](#what-is-left) lists the gaps.

## What is proved

Rattle checks these functions of leanVM `9c35d8392` against contracts in AnTT. Their bodies are leanVM's, word for word,
which `verbatim.py` checks.

| Function | What its contract says of a run that returns |
|---|---|
| `AdditiveNttF64::forward_transform` | The words are what the layers `0, 1, …` of the forward transform make of them |
| `AdditiveNttF64::inverse_transform` | The same for the inverse transform, whose layers run the other way |
| `AdditiveNttF64::twiddle` | The subset sum of a row of the table that the block's index selects, from three byte tables or from the row |
| `row`, `span_get`, `log_domain_size`, `log2_strict_usize` | What their names say |
| `reduce`, and `+`, `+=` and `*=` of `F64` | The field's operations, as in leanVM's `formal/Spec/Field.lean` |

The formulas are in [`ntt/specs`](ntt/specs/Lib.antt) and [`primitives/specs`](primitives/specs/Lib.antt). A block of a
layer turns each pair `(u, v)` into `(u + t·v, u + t·v + v)`, and the inverse turns it into `(u + t·(u + v), u + v)`,
where `t` is the block's twiddle. leanVM's Lean has the same steps in `nttStage` and in `novelInvStage`.

The contracts of the transforms have two conditions: the byte tables hold what they are for (`HasTables`), and the
number of words is a multiple of the number of lanes. The encoder meets the second, with two lanes.

A contract says nothing of a run that panics. These functions panic if the table is for another size.

## What is left

| Gap | Why it matters |
|---|---|
| `AdditiveNttF64::new`, which fills the tables, isn't proved | `HasTables` is assumed, and so is that the table's rows are the normalized subspace polynomials |
| `encode_rows` isn't proved | It calls the two transforms, on the blob with zeros after it, and reads symbols as words by an unsafe cast |
| The multiplication here isn't leanVM's | leanVM uses the processor's instruction for a carry-less product, or an integer multiplication. Here [a loop over the bits](primitives/src/field.rt) takes its place, and it is proved. |
| `inv` here squares in a loop, where leanVM looks up 6, 12 or 24 squarings at once | Only `new` uses it |
| The formulas in AnTT and in Lean were compared by reading them | Nothing checks that they are the same |

The whole encoders were also run against each other, the compiled Lean one and leanVM's own: they agreed on 64 full
blobs, and on all 16,384 blobs with one symbol that isn't zero.

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says:

```sh
bazel build //antt/encoder/primitives //antt/encoder/ntt
```

It succeeds only if AnTT's checker accepts the proofs. To compare the code with leanVM's, with a checkout of leanVM at
`9c35d8392` in `../leanVM`:

```sh
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
```
