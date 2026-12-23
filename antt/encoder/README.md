# leanVM's blob encoder computes the encoding

leanVM encodes a data blob with two transforms, the inverse and the forward additive NTT
(`crates/lean_da/src/encode.rs`). These proofs show that for every list of blobs, the encoder returns the values of
the formula that leanVM's Lean proofs use.

**One function of it, `encode_rows`, is proved in two versions.** On Rattle as published, it is the one of [our
patch](../README.md), whose safe build runs the text that is proved here, from `encode_rows` down to the field. leanVM's
own needs [a patch to Rattle](../chunks/README.md). leanVM's unsafe cast in it is proved on Rattle as published.

## What is proved

Rattle checks these functions of leanVM `9c35d8392` against contracts in AnTT. The bodies of the first four rows are
leanVM's, word for word, which `verbatim.py` checks. The fifth is leanVM's at two types, and the last is the patch's.
Where leanVM chooses code by processor, the proof is about its code for one without the special instructions.

| Function | What its contract says of a run that returns |
|---|---|
| `AdditiveNttF64::standard` and `new`, `generate_evals_from_subspace` | The table holds the normalized subspace polynomials at the powers of `x`, and the byte tables hold the subset sums of its rows |
| `AdditiveNttF64::forward_transform`, `inverse_transform`, `twiddle` | The words are what the layers of the transform make of them, each block with its twiddle |
| `clmul_low` and `clmul` of the crate [`verifier`](../verifier/README.md) | The carry-less product of two words, which leanVM finds by integer multiplications where a processor has no instruction for it |
| `+`, `*`, `square`, `inv` and the rest of `F64` that the encoder uses, and two small helpers | What their names say, with the field's operations as in leanVM's `formal/Spec/Field.lean`. For `inv`, the tables of 6, 12 and 24 squarings that the compiler works out are right in every entry. |
| `cast_slice_mut`, from `u128` to `F64` | On a machine that puts a number's low bytes first in memory, the words are the numbers' limbs, and the numbers become what is written to the words |
| `encode_rows`, as in `../safe-mode.patch` | Each blob's row is its values interpolated on 2^13 points and evaluated on 2^14, one lane for each limb |

The formulas are in the `specs` folders of [`verifier`](../verifier/specs/Lib.antt),
[`primitives`](primitives/specs/Lib.antt), [`ntt`](ntt/specs/Lib.antt) and [`lean_da`](lean_da/specs/Lib.antt).

Why `clmul_low` is right: it splits both words into the four classes of their bits by position mod 4. In a product
of two classes, only every fourth bit can be set before carries, and at most 15 ones meet at each of its places but the
last in the word, so no carry reaches the next place. Masked, the product has the parities, which are the bits of the
carry-less product.
[`Digits.antt`](../verifier/proofs/Digits.antt), [`Product.antt`](../verifier/proofs/Product.antt) and
[`Low.antt`](../verifier/proofs/Low.antt) prove this, and [`Reversed.antt`](../verifier/proofs/Reversed.antt) that the
product of reversed words is the reversed product.

Why the lookups of `inv` are right: squaring is linear over exclusive or, so 6, 12 or 24 squarings of a word are the sum
of those of its groups of four bits ([`Frobenius.antt`](primitives/proofs/Frobenius.antt)). AnTT computes all 768 of
these and compares them with the tables.

Why the cast is right: it takes the memory of a slice of 128-bit numbers for a slice of twice as many words. The proof
shows that its checks for size and alignment always pass, that the 16 bytes of a number are the bytes of two words, and
that the borrow of the numbers can be lent on as a borrow of the words. So nobody else has access while that lasts, and
whatever is written there is a number again. This is a proof by hand in Rattle's separation logic:
[`Casting.antt`](primitives/proofs/Casting.antt) and the six files beside it whose names begin with `Cast`.

Rattle doesn't tell a proof in which order a machine puts bytes, so the contract has that as a condition. x86-64 puts
the low bytes first. That the cast is memory safe is proved for either order.

A block of a layer turns each pair `(u, v)` into `(u + t·v, u + t·v + v)`, and the
inverse turns it into `(u + t·(u + v), u + v)`, where `t` is the block's twiddle. leanVM's Lean has the same steps in
`nttStage` and in `novelInvStage`.

A contract says nothing of a run that panics. The transforms panic if the table is for another size.

## What is left

| Gap | Why |
|---|---|
| The proof of leanVM's own `encode_rows` needs [a patch to Rattle](../chunks/README.md) | leanVM splits the rows with `as_chunks_mut`, and Rattle's library doesn't say what is written through it |
| leanVM's `cast_slice_mut` is generic, and is proved for the two types that the encoder has | Which types may be cast is what leanVM's unsafe trait `Plain` claims of each. The proved copy also has `a.len() * size_of::<u128>()` for `size_of_val(a)`, which Rattle lacks for slices. |
| On a processor with instructions for the product, the square or whole vectors of them, leanVM uses those | The proof is about leanVM's other version. Rattle has no `core::arch`. |
| The formulas in AnTT and in Lean are compared by reading, and [at numbers](lean_da/proofs/Vectors.antt) | They are in two provers. AnTT checks that its formulas give what Lean computes for the two tables that the encoder uses, whole, and for one small encoding. |

The whole encoders were also run against each other, the compiled Lean one and leanVM's own: they agreed on 64 full
blobs, and on all 16,384 blobs with one symbol that isn't zero.

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says:

```sh
bazel build //antt/verifier //antt/encoder/primitives //antt/encoder/ntt //antt/encoder/lean_da
```

It succeeds only if AnTT's checker accepts the proofs. To compare the code with leanVM's, with a checkout of leanVM at
`9c35d8392` in `../leanVM`:

```sh
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
```

This also compares two whole files, but for what the script lists as left out: the field of the crate `verifier`, and
[the prover's extension field](primitives/README.md). With
`safe-mode.patch` applied to the checkout, it compares the patch's `encode_rows` and its two helpers too.

[`Vectors.lean`](Vectors.lean) prints Lean's numbers, in leanVM's built `formal/Proofs/lean_vm`:

```sh
lake env lean --run ../../../../leanVM-rattle/antt/encoder/Vectors.lean
```
