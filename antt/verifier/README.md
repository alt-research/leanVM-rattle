# The arithmetic of leanVM's verifier

leanVM's verifier computes in two fields, `K = GF(2^64)` and its cubic extension `E`. If a product were wrong for one
rare input, it could accept a proof that it should refuse. Tests can't rule that out. These proofs do, for the
functions below and for every input. The same goes for the [shortcuts](#multilinear-extensions) by which it evaluates
polynomials of a very large size without writing them out, and for the step that turns
[64 claims into one](#ring-switching), for [the levels](#the-openings-levels) and [the polynomials](#the-openings-polynomials) of the opening, for
[the weights in the claims about Keccak](#the-weights-of-the-keccak-argument), and for the check that
[a bytecode is a program](#which-bytecodes-are-programs). The verifier's hash is [Keccak-256](#keccak-256), too.

The code of the fields is [`crates/verifier/src/field.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/field.rs)
of leanVM `d3cf25b5b`. It has no unsafe code, and no variants for special processors. So what is proved here is the text
that leanVM compiles on every machine.

## The fields

| Function | What its contract says of a run that returns |
|---|---|
| `clmul_low`, `clmul`, `spread` | The carry-less product of two words, and of a word with itself |
| `reduce`, `base_mul`, `times_x` | A product modulo `x^64 + x^4 + x^3 + x + 1`, the product in `K`, and the product with `x` |
| `K`: `+`, `*`, `square`, `to_bytes` | `K.add`, `K.mul`, the square, and the word's bytes with the lowest first |
| `K::inv` | The code's chain of products, and **`a * a.inv() = 1`** unless `a` is zero |
| `E`: `+`, `+=`, `*`, `*=`, `* K`, `square`, `new`, `from` | `E.add` and `E.mul`. A square is the product of an element with itself, and `* K` the product with an element of `K`. |
| `E`: `frobenius`, `pow` | `E.frobenius`, and the element times itself as often as the exponent says |
| `E::inv` | The formula of `E.inv`, and **`a * a.inv() = 1`** unless `a` is zero |
| `Scaled::mul` | `E.mul` of `r` and the argument, if the table is one of `r` |
| `powers` | As many powers as asked for: `1`, `base`, `base^2` and so on |
| `sum`, `product` over elements of `E` | The fold of all items with `E.add` from 0, and with `E.mul` from 1 |

The names on the right are those of leanVM's Lean specification, `formal/Spec/Field.lean`.
[`specs/Lib.antt`](specs/Lib.antt) has its formulas in AnTT.

The code reaches these formulas by other ways than they are written:

- **`clmul`** uses integer multiplications of every fourth bit. [The encoder's page](../encoder/README.md#what-is-proved)
  says why their carries do no harm.
- **`spread`** moves bit `i` to bit `2i` in six steps, each of which halves the blocks that the bits stand in.
  [`Spread.antt`](proofs/Spread.antt) proves that one step does so for a block of any size, and that the result is the
  square, since the mixed products cancel.
- **The product in `E`** takes six products of sums (Karatsuba) for the nine of the definition.
  [`Fields.antt`](proofs/Fields.antt) proves the two equal, and that the squarings of `pow` give the power.
- **`Scaled::mul`** multiplies by a fixed `r` without a product: it cuts the other factor into 33 windows of 6 bits and
  adds one entry of a table of 2,112 for each. [`Tables.antt`](specs/Tables.antt) says what the table has to hold, and
  proves that the entries then add up to the product.
- **`iter.sum()`** calls leanVM's own `sum` when Rust's compiler builds it. That is a generic method of a trait, and Rattle
  allows such a method no contract about its iterator. So the proved copy gives these impls two more methods, by which
  Rattle's `iter.sum()` starts at 0 and adds one item after the other. [`sums.rt`](src/sums.rt) has the bodies of leanVM's
  own methods as plain functions, and proves that they give the same. That includes those over references.

## Why the inverse is one

`inv` computes a power of the element. That this is the inverse takes the laws of a field, which
[`Laws.antt`](specs/Laws.antt) proves for `K` and [`Extension.antt`](specs/Extension.antt) for `E`:

1. **Products associate and commute**, by induction on the bits of a factor.
2. **`a^(2^64) = a` in `K`.** Squaring is linear over exclusive or, so it is enough that 64 squarings return each of the
   64 words with a single bit. AnTT computes that.
3. **Only 0 and 1 are their own squares.** `a^2 + a` is linear too. The file has 64 words of a linear map that takes it
   back to `a`, less the lowest bit, and AnTT checks them. This stands in for a proof that the modulus is irreducible.
4. So `a^(2^64 - 1)`, which is its own square, is 1 unless `a` is zero.

For `E` the same steps give `a^(2^192 - 1) = 1`, and that the norm by which the code divides lies in `K` and isn't zero.

[`Laws.antt`](specs/Laws.antt) also proves that `K.inv` of leanVM's Lean, which takes another chain of products than the
Rust, gives the same words. Other crates can import these files, as they are among the specifications.

## Multilinear extensions

Some tables that the verifier's checks are about have up to 2^30 entries, such as the list of all addresses. It never writes
them out. It takes the value of the table's *multilinear extension* at one point, by a short formula. The extension is the
polynomial of degree at most one in each variable that gives entry `i` at the point whose coordinates are the bits of `i`.
If a formula were wrong, the verifier would check another statement than it should.

[`specs/Multilinear.antt`](specs/Multilinear.antt) defines the extension of any function of an index, and proves that it is
the sum of the entries, each times its weight `eq(i, point)`, and that at the point of an index it is the entry there. The
code is [`crates/verifier/src/multilinear.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/multilinear.rs).
Its contracts are for every point, of any length:

| Function | What its contract says of a run that returns |
|---|---|
| `index_mle(point)` | The extension of `1, g, g^2, …` at `point` |
| `padding_weight(point, n)` | The extension of the table that is 0 before place `n` and 1 from there on, if `n < 2^(len + 1)`. That includes every `n` up to the table's size. |
| `eq_eval(left, right)` | The product of all `1 + x + y`, and that this is the extension of the weights at `right`, taken at `left` |
| `Placement::eq_above(point)` | The weight of the block's number at the coordinates above the block |
| `selector_point(selector, length)` | The bits of `selector` as coordinates |
| `dot`, `poly_eval` | The inner product, and the polynomial by Horner's rule. The specification proves that rule equal to the sum of the coefficients times powers. |
| `log2_ceil(v)` | The least `k` with `v <= 2^k` |
| `log2_strict(v)` | `Ok(k)` only if `v = 2^k`, and an error only if there is no such `k` |

The specification also proves that a table's extension at a point with a block's number in the upper coordinates is the
extension of that block alone. The verifier relies on that when it opens many columns as one stack.

## Ring switching

The prover commits to a column of 64-bit words, while the reduction of Keccak leaves 64 claims about it, one for each bit
of its words: claim `s_i` says what the multilinear extension of bit `i` is at a point `r`. The verifier replaces them with
a single claim, that the sum of all words `q(u)`, each times a weight `W(u)`, is a target `T`:

```text
Phi(v) = sum_p f_p (sum_b g_b v^(2^b))^(2^(8p))     for 16 random challenges f and g
W(u)   = Phi(eq(r, u))
T      = sum_i x^i Phi(s_i)
```

The code is [`crates/verifier/src/ring_switch.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/ring_switch.rs),
all but the function that draws the challenges and calls the others:

| Function | What its contract says of a run that returns |
|---|---|
| `frobenius_8(v, p)` | `v^(2^(8p))`, as `8p` squarings |
| `ring_psi(v, g)` | The inner sum of `Phi` |
| `ring_target(s, f, g)` | `T` for any list of claims, if there are 8 challenges in `f`. The code never computes `Phi(s_i)`. It takes the inner sums alone, and evaluates them at eight points. |
| `ring_coefficients(f, g)` | A list `c` with `sum_k c_k v^(2^k) = Phi(v)` for every `v`, if there are 8 challenges in `g` |
| `ring_weight(r, r', c)` | The multilinear extension of `W` at `r'`. The code never computes `W`, which has as many entries as the column. |

[`specs/Switching.antt`](specs/Switching.antt) then proves why the step is right (`one_claim`): **if each `s_i` is the
extension of its bit, then the sum of `q(u) W(u)` is exactly `T`**, for every column, point and choice of challenges. So
an honest prover isn't refused at this step. That is one direction. The other, that false claims lead to a false claim but
for a few choices of challenges, isn't proved here.

## The opening's levels

At the end of a proof, WHIR opens a commitment to `2^log_n` words. It goes through a few levels. Each folds some of the
`log_n` variables, and asks for the committed values at a number of random places. The prover and the verifier each work
out these numbers. If the verifier's were wrong, it would refuse honest proofs, or ask for less than it should.

The code is in [`crates/verifier/src/whir.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/whir.rs):

| Function | What its contract says of a run that returns |
|---|---|
| `whir_queries(log_n, rate)` | A list for each `log_n` from 16 to 30 and each `rate` from 1 to 4, with as many entries as there are levels, and none for other sizes and rates |
| `WhirConfig::new(log_n, rate, shrinks, step, queries, bits)` | The first level folds 6 variables. As long as more than 5 are left, the next folds `step` of them, or all if there are fewer. The rate's exponent grows by each fold, less `shrinks` after the first level and 1 after the others. There is one number of queries and one of grinding bits for each level. It returns an error only if `log_n` is below 6 or a list has another length. |
| `derive_config(log_n, rate)` | **For the sizes and rates above, and only for them**: the first level folds 6 variables and the others 4 each, at most 5 are left, the rate's exponent at level `i` is `rate + 3 i`, and there are no grinding bits |

[`specs/Levels.antt`](specs/Levels.antt) says this in AnTT. The numbers of queries themselves are leanVM's. That they are
enough for the security that leanVM aims for isn't proved here.

## The opening's polynomials

The verifier evaluates the committed polynomial at points of a large domain. The code for that is in
[`crates/verifier/src/whir.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/whir.rs).
The functions below don't read the proof. They only evaluate polynomials. [`specs/Subspaces.antt`](specs/Subspaces.antt)
defines what they are about in the plainest way:

- `W_i(x)` is the product of all `x + u`, for the `2^i` words `u` below `2^i`.
- `What_i(x) = W_i(x) / W_i(2^i)`. This is proved to be 1 at `2^i` and 0 at each word below.
- `X_c(x)` is the product of `What_i(x)` over the bits `i` that `c` has.

| Function | What its contract says of a run that returns |
|---|---|
| `subspace_roots(log_n)` | `W_i(2^i)` for each `i <= log_n`, and that `log_n < 64` |
| `Subspace::new(mu)`, `Subspace::at(x)` | `What_i(x)` for each `i <= mu` |
| `novel_basis(what, count)` | For each `c < count`, the product of the elements of `what` at the bits of `c`. With those of `Subspace::at(x)`, that is `X_c(x)`. |
| `novel_eval(coefficients, what)` | The sum over `c` of coefficient `c` times what `novel_basis` gives for `c`. With the elements of `Subspace::at(x)`, that is the value at `x` of the polynomial with these coefficients in the basis of the `X_c`. |
| `fold_row(values, alphas)` | The extension of the row `values` at the point `alphas` |
| `induced_weight(mu, queries, weights, point)` | The extension at `point`, as a table over `c`, of the sum of `X_c(x)` over the queries `x`, each times its weight. The point has to have `mu` coordinates. |

The code never multiplies out the `2^i` factors. It goes from one polynomial to the next by
`W_(i+1)(x) = W_i(x)^2 + W_i(2^i) W_i(x)`, which `vanishing-next` proves.

## The weights of the Keccak argument

### Through the linear part of a round

To check a Keccak permutation, the verifier goes back through its rounds with a claim on a weighted sum of the state's 1,600
bits. Three of a round's five steps, theta, rho and pi, only add bits and move them. For these it needs no message from the
prover. It turns the weights on the bits after them into weights on the bits before them that give the same sum. If one
of the 1,600 weights were wrong, the verifier would check another function than Keccak.

The code is [`crates/verifier/src/keccak.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/keccak.rs):

| Function | What its contract says of a run that returns |
|---|---|
| `along(j, k)` | The position `k` columns along from `j`, in the same row and slice |
| `linear_transpose(w)` | **For every state `a`, the result weighs `a` as `w` weighs `L(a)`**, where `L` is theta, then rho, then pi |

`linear_transpose` is generic. The contract holds for any type whose `+` is associative and commutative, has the type's
default as its zero, and gives zero for `x + x`. `linear_transpose_in_e`, which isn't in leanVM, shows that `E` is one.

[`specs/Keccak.antt`](specs/Keccak.antt) defines the three steps by the coordinates of FIPS 202. It proves by computing that
the table of rotations is the one of the standard's rule. The proof of the transpose doesn't compute the 1,600 weights. It
renumbers one sum by where rho and pi put each bit, and changes the order of two others. As a check on the definitions,
AnTT also applies them to 25 random words, and gets what another program computes ([`Vectors.antt`](proofs/Vectors.antt)).

### From words to bits

The virtual machine's claims about a permutation weigh 64-bit words of its output and input. The argument works on single
bits. So the verifier first turns weights on words into weights on bits:

| Function | What its contract says of a run that returns |
|---|---|
| `weights_of(windows, words, len)` | If `windows` gives the windows of a table, all inside their slots and words, then **for all values of the slots, the result weighs their bits as `words` weighs the words that the windows show** |
| `output_word_windows(w)`, `input_word_windows(v)` | The windows of word `w` or `v`, if there is one |
| `output_weights(words)`, `input_weights(rho)` | The same for the 36 words of the output, and for the 27 of the input |
| `word_of(windows, slots)` | The word that the windows show, if each is inside its slot and the word |
| `output_words(output)`, `input_words(lanes, flags, part_b, part_a)` | **The 36 and 27 words themselves**, for every state and all flags and fills. The prover puts these in its tables, so they are the words that the weights above are about. |
| `layer_point(t)` | The `s` with `y s = t^2 + t + x^61` |
| `instance_weights(s)` | For each of the 16 steps in a pack, the value at `s` of the polynomial that it embeds as |

[`specs/Words.antt`](specs/Words.antt) says which words these are. A word is a number of bytes of the slots, such as "bytes 2 to 9
of the output", or one of the 13 flags. leanVM cuts such a run into windows where a slot ends, in tables that its compiler
computes. AnTT computes that they are the windows of the runs listed there.

`word_of` takes any iterator over windows in leanVM. The proved copy takes a slice, which is what leanVM's two calls give
it.

`weights_of` takes a function pointer in leanVM. In this dialect, Rattle promises nothing of a call through one, so the
proved copy takes any function instead. Its body is the same.

## Which bytecodes are programs

The verifier gets the program as a list of 64-bit words, 16 for each instruction. It has to refuse a list that is no
program's, such as one with a `KECCAK` that writes its result in two ways at once: the specification gives that no meaning.

The code is [`crates/verifier/src/bytecode.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/bytecode.rs):

| Function | What its contract says of a run that returns |
|---|---|
| `is_valid_encoding_of_a_leanisa_program(words)` | **`true` if the words are the encoding of a program, and only then** |
| `keccak_flags_are_valid(word)` | `true` if the word is that of a valid combination of flags, and only then |

[`specs/Programs.antt`](specs/Programs.antt) defines both, in the way of leanVM's Lean specification
([`formal/Spec/LeanIsa.lean`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/formal/Spec/LeanIsa.lean)):

- **An instruction** is one of the six kinds with its operands: `XOR`, `MUL`, `SET`, `DEREF` with one of three modes, `JUMP`,
  or `KECCAK` with valid flags. Its 16 slots are written out for each kind.
- **A program** is `2^k` instructions, with `k` up to 30. Word `s * 2^k + i` is slot `s` of instruction `i`.
- **Flags are valid** if exactly one of the three ways to write is chosen, the odd layout of the output only goes with the way
  that writes the whole state, and value slots aren't read from a message in the odd layout.

The code never builds an instruction. It looks for the opcode in slot 3 and checks which other slots are 0. So the proof
goes both ways: from the slots that pass to the instruction that has them, and from an instruction to each of the checks.
That a write's place is at most one bit is a claim on a count of ones. AnTT computes it for all 256 values.

One closure in the first function has a contract too, so that its proof stands by itself. Like all contracts, the comparison
with leanVM's text leaves it out.

## Keccak-256

The verifier hashes with Keccak-256, in the transcript, in the Merkle trees and for the program. The code is
[`crates/verifier/src/hash.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/hash.rs):

| Function | What its contract says of a run that returns |
|---|---|
| `keccak_f(a)` | The state after the 24 rounds of Keccak-f[1600] |
| `xor_block(state, block)` | The 136 bytes of the block added to the first 17 lanes, eight to a lane and the lowest first |
| `sponge::<N>(data, first)` | **For a message of any length, the first `N` bytes of the sponge** with 136 bytes to a block, whose padding is `first`, zeros and `0x80` |
| `keccak_hash(data)` | **The Keccak-256 of the message**: the sponge with `0x01`, read to 32 bytes |
| `Digest::words`, `Digest::halves` | The digest's four words, lowest byte first, and those two by two as elements of `E` |
| `hash_pair(left, right)` of `merkle.rs` | The Keccak-256 of the bytes of `left` and then those of `right`. leanVM's code panics unless each has 32. |
| `hash_leaf(image)` of `merkle.rs` | The Keccak-256 of the words' bytes, eight for each word and the lowest first |

`keccak_f` and `sponge` write through `as_chunks_mut`. So all of these but `xor_block`, `words` and `halves` are proved with
[our patch to Rattle](../chunks/README.md).

[`specs/Hashing.antt`](specs/Hashing.antt) has the definition. It gives theta, rho, pi, chi and iota as FIPS 202 does, by the
coordinates of a lane, and the sponge as the padded message, its blocks and what is read off. Two checks on it:

- AnTT computes that the 24 constants are those of the standard's shift register. For the table of rho,
  [`specs/Keccak.antt`](specs/Keccak.antt) does the same.
- AnTT computes four known digests from it ([`Digests.antt`](proofs/Digests.antt)): the Keccak-256 of 0, 135 and 136 bytes,
  as in leanVM's own tests, and the SHA3-256 of no bytes.

The code takes the steps in another way. It adds the same five words to each row, does rho and pi in one loop with a table,
and does chi row by row. The proof of a round writes out the 25 lanes and compares.

The proved copy differs from leanVM's text in two places, which `verbatim.py` names:

- **`xor_block` goes over `state[..RATE / 8]`** where leanVM has `state`. leanVM's loop pairs 25 lanes with the 17 words of a
  block and stops when the words run out. By then it has taken one more lane, and Rattle's library doesn't promise that a
  lane it takes and drops stays as it is. The loop writes to none of the lanes that the copy leaves out.
- **`sponge` checks when it runs** that `N` is a multiple of 8 and at most 136. leanVM checks that when it compiles, by a
  constant that depends on `N`, which Rattle doesn't take. Any `N` that leanVM compiles passes.

## What isn't proved

- `E::to_bytes`, and that `Scaled::new` fills the table that `Scaled::mul` needs. Both write through `as_chunks_mut`,
  and Rattle's library doesn't say what is written back through it. [A patch to Rattle](../chunks/README.md) adds that,
  and with it both are proved.
- That Rust's `iter.sum()` and `iter.product()` call the type's own `sum` and `product`. That is how Rust's library
  defines them.
- `eq_kernel` and `multilinear_eval`, which use `Scaled::new`. With the same patch to Rattle they are proved: the first
  gives the weights of all indices, and the second the extension of the table that it gets. That doubling a list gives
  all weights and halving a table keeps its extension is proved here, in [`specs/Kernels.antt`](specs/Kernels.antt).
- `stack_offsets` and `Placement::stack_point`, since Rattle's library promises nothing of `sort_by_key` and has no
  `concat` for slices.
- `ring_switch`, which draws the 16 challenges from the transcript and passes them to the functions above, and that a
  prover can't pass with false claims.
- The rest of `whir.rs`: the functions that read the proof, and that the parameters give the security that leanVM aims for.
- The rest of `keccak.rs`: the functions that read the proof, the step through chi, `slot_row` and `input_slice_weights`.
- That the 36 and 27 words are those that the machine's tables use.
- The rest of `bytecode.rs`: `Bytecode::new`, which refuses what isn't a program and prepares the rest, and `evaluate`.
- What the verifier hashes, and that Keccak-256 has no collisions.
- The rest of `merkle.rs`: the functions of `Opening`.
- `membership_challenge` and `digest` of `da.rs`, which get their value from the transcript's sponge.
- That the functions return at all. The contracts are about runs that return, so they would still hold if a function
  panicked where it shouldn't.
- What a function returns after an integer overflow. Here that counts as a panic, but leanVM's release build goes on with
  the wrong number. `subspace_roots(64)` is an example. leanVM allows no size above `2^30`, which is far from any such
  case, but that isn't part of these proofs.
- That the verifier calls these functions with the right arguments.
- That the formulas here and leanVM's in Lean are the same. They are in two provers and were compared by reading. AnTT
  also checks that those of the fields give the products and squares in leanVM's own tests ([`Vectors.antt`](proofs/Vectors.antt)).

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says, and a checkout of
leanVM at `d3cf25b5b` in `../leanVM`:

```sh
bazel build //antt/verifier
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
```

The first succeeds only if AnTT's checker accepts the proofs. The second compares the code with leanVM's, three
files as a whole, and `whir.rs`, `keccak.rs`, `bytecode.rs`, `hash.rs` and `merkle.rs` function by function, but for the contracts and the items
that it lists as left out.
