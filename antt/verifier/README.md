# The field arithmetic of leanVM's verifier

leanVM's verifier computes in two fields, `K = GF(2^64)` and its cubic extension `E`. If a product were wrong for one
rare input, it could accept a proof that it should refuse. Tests can't rule that out. These proofs do, for the
functions below and for every input.

The code is [`crates/verifier/src/field.rs`](https://github.com/leanEthereum/leanVM/blob/9c35d8392099d4938c52b251a8bbc575d64e11db/crates/verifier/src/field.rs)
of leanVM `9c35d8392`. It has no unsafe code, and no variants for special processors. So what is proved here is the text
that leanVM compiles on every machine.

## What is proved

| Function | What its contract says of a run that returns |
|---|---|
| `clmul_low`, `clmul`, `spread` | The carry-less product of two words, and of a word with itself |
| `reduce`, `base_mul`, `times_x` | A product modulo `x^64 + x^4 + x^3 + x + 1`, the product in `K`, and the product with `x` |
| `K`: `+`, `*`, `square`, `inv`, `to_bytes` | `K.add`, `K.mul`, the square, the power `2^64 - 2` by the code's chain of products, and the word's bytes with the lowest first |
| `E`: `+`, `+=`, `*`, `*=`, `* K`, `square`, `new`, `from` | `E.add` and `E.mul`. A square is the product of an element with itself, and `* K` the product with an element of `K`. |
| `E`: `frobenius`, `pow`, `inv` | `E.frobenius`, `E.pow` and `E.inv`, but for the chain in `K` |

The names on the right are those of leanVM's Lean specification, `formal/Spec/Field.lean`.
[`specs/Lib.antt`](specs/Lib.antt) has its formulas in AnTT.

The code reaches these formulas by other ways than they are written:

- **`clmul`** uses integer multiplications of every fourth bit. [The encoder's page](../encoder/README.md#what-is-proved)
  says why their carries do no harm.
- **`spread`** moves bit `i` to bit `2i` in six steps, each of which halves the blocks that the bits stand in.
  [`Spread.antt`](proofs/Spread.antt) proves that one step does so for a block of any size, and that the result is the
  square, since the mixed products cancel.
- **The product in `E`** takes six products of sums (Karatsuba) for the nine of the definition.
  [`Fields.antt`](proofs/Fields.antt) proves the two equal.

## What isn't

- `E::to_bytes` and `Scaled::new`. Both write through `as_chunks_mut`, and Rattle's library doesn't say what is written
  back through it. `Scaled::mul` needs the tables that `Scaled::new` fills.
- The sums and products over iterators, since Rattle's traits for them promise nothing about the result, and `powers`.
- That the formulas here and leanVM's in Lean are the same. They are in two provers and were compared by reading. The
  chain of products in `K.inv` is another one than the code's.

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says, and a checkout of
leanVM at `9c35d8392` in `../leanVM`:

```sh
bazel build //antt/verifier
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
```

The first succeeds only if AnTT's checker accepts the proofs. The second compares the whole file with leanVM's, but
for the contracts and the items that it lists as left out.
