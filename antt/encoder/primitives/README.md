# The prover's field arithmetic

leanVM's prover computes in the same two fields as its verifier, with its own code for them. These proofs show that the
extension field `F192` of that code is the verifier's `E`, for every input.

The code is [`crates/prover/primitives/src/field/gf2_64x3.rs`](https://github.com/leanEthereum/leanVM/blob/9c35d8392099d4938c52b251a8bbc575d64e11db/crates/prover/primitives/src/field/gf2_64x3.rs)
of leanVM `9c35d8392`, as a processor compiles it that has none of the special instructions that leanVM knows. The base
field `F64` beside it is on [the encoder's page](../README.md#what-is-proved).

## What is proved

| Function | What its contract says of a run that returns |
|---|---|
| `F192`: `+`, `+=`, `*`, `*=`, `square`, `mul_base`, `frobenius`, `from` | The verifier's operations, which are those of leanVM's `formal/Spec/Field.lean` |
| `F192::inv` | The verifier's formula, and **`a * a.inv() = 1`** unless `a` is zero |
| `mul_unreduced`, `mul_base_unreduced`, `F192Unreduced::reduce`, `^`, `^=` | The product before its reduction, which reduces to the product. Reducing a sum gives the sum of what its parts reduce to. |
| `mul2`, `mul4`, `mul_unreduced4` | Each result is the product of its pair |
| `Weights8::new`, `get` | The eight weights come back out in order |
| `dot_base` | The inner product of all weights with as many elements of `K` |
| `new`, `to_limbs`, `from_limbs`, `is_zero`, `as_base` | What their names say |

[`specs/Cubic.antt`](specs/Cubic.antt) states these. It takes the operations from
[the verifier's specification](../../verifier/specs/Lib.antt), so the laws proved there hold here too.

`F192Unreduced` is why the prover can add up many products and reduce once. That is right because the reduction is
linear over exclusive or ([`Sums.antt`](proofs/Sums.antt)).

## What isn't proved

- **The versions for special instructions.** Where a processor has carry-less multiplication, as most have, leanVM
  multiplies and reduces with that, and it has other ways to square. Rattle has no `core::arch`. leanVM's own tests compare those versions with the one
  proved here, on 10,025 pairs of elements. The addition, the Frobenius map and the text of `inv` are the same on every
  processor, but `inv` calls those products.
- The sums and products over iterators, since Rattle's traits for them promise nothing about the result.
- That `Weights8` has no padding, which an unsafe line of the file claims.

## Checking it

With Rattle beside this repository, as [the main README](../../../README.md#checking-the-proofs) says, and a checkout of
leanVM at `9c35d8392` in `../leanVM`:

```sh
bazel build //antt/encoder/primitives
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
```

The first succeeds only if AnTT's checker accepts the proofs. The second takes the special versions out of leanVM's file
by its `#[cfg]` lines, and compares what is left with the proved copy: the whole file, but for the contracts, the `use`
lines and the items that it lists as left out.
