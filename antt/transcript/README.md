# How leanVM's verifier reads a proof

leanVM's verifier draws its challenges by hashing what it has read of the proof, so that a prover can't choose them. That
is the Fiat-Shamir transform. It is safe only if the verifier absorbs everything the challenges must depend on, in the
right order, and draws each at the right time.

These proofs say exactly what the verifier's code reads, absorbs and draws, for every proof that it may get. They are about
[`crates/verifier/src/transcript.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/transcript.rs) and
[`da.rs`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/crates/verifier/src/da.rs), at leanVM's commit `d3cf25b5b`.

## The sponge

[`specs/Sponge.antt`](specs/Sponge.antt) describes it as leanVM's
[`Transcript.lean`](https://github.com/leanEthereum/leanVM/blob/d3cf25b5b1ea920edbeb08ce4e4058d35e5f84b5/formal/Spec/Verifier/Transcript.lean) does: 25 lanes, up to four values that wait to be absorbed,
each with a tag, and a challenge that a proof of work may have drawn already.

| Function of `Sponge` | What its contract says of a run that returns |
|---|---|
| `new(iv, public_input)` | One Keccak permutation of the two digests' eight words and 17 zeros |
| `duplex()` | The waiting values fill the first 16 lanes, four lanes each: three words and the tag. Zeros fill what is left of the 16, the other nine lanes stay, and the permutation follows. Nothing waits any more. |
| `absorb(value, tag)` | The value waits with its tag. If four were waiting, they were permuted first. |
| `observe(value)` | The same with the tag 1 |
| `challenge()` | `(lane 0 ^ lane 3, lane 1 ^ lane 3, lane 2)` |
| `sample()` | **The challenge that is drawn already, or else that of a permutation of its own**, and the sponge after it |
| `absorb_nonce(nonce)` | The nonce is absorbed with the tag 4 and permuted at once. It returns lane 3, and keeps the next challenge. |

## The reader

[`specs/Reader.antt`](specs/Reader.antt) describes it. Each function that reads **refuses exactly if too few bytes are left**, with
`ProofExhausted`. Otherwise its contract gives the value, the bytes that are left, what was absorbed and what was noted:

| Function of `Transcript` | Bytes | Value and effect |
|---|---|---|
| `bytes::<N>()`, `word()` | `N`, 8 | The first bytes, or the number they make with the lowest byte first |
| `next()` | 24 | A scalar of three words, noted but not absorbed |
| `next_scalar()` | 24 | A scalar, noted and **absorbed** |
| `next_scalars(count)` | `24 * count` | So many in a row |
| `next_digest()` | 32 | The digest. Its two halves are noted and absorbed as two scalars. |
| `back(n)` | `n` | The last bytes. They are not absorbed. |
| `sample()`, `samples(count)` | None | The next challenges |
| `grind_check(bits)` | 24, or none for 0 bits | The nonce is noted and absorbed with its own tag. Unless the proof is only replayed, **it is refused exactly if the work's number doesn't end in `bits` zero bits**. From 64 bits on, the number has to be 0. |
| `finish()` | | What was read, or `ProofNotConsumed` **if a single byte is left** |

`new`, `checked` and `scalars_read` have contracts too.

## The sumcheck

In each round of a sumcheck, the prover sends a polynomial without the one coefficient that the claim determines.
[`specs/Rounds.antt`](specs/Rounds.antt) describes the rounds.

| Function | What its contract says, if a polynomial has two coefficients or more |
|---|---|
| `sumcheck_round_poly(count, claim, factor)` | It reads and absorbs `count - 1` scalars, and returns the polynomial with the missing coefficient filled in |
| `sumcheck(transcript, claim, count, factors)` | It plays a round for each factor. Each challenge is drawn **after** its polynomial was absorbed, and the next claim is the polynomial's value there. It returns the challenges and the last claim. |

Two theorems there say what filling in the coefficient is for. Whatever scalars the prover sends, the polynomial `q` of a
round meets the claim:

- `meets_claim`: `q(0) + q(1) = claim`.
- `meets_weighted_claim`: with a factor `r`, `(1 + r) q(0) + r q(1) = claim`.

## The challenge for a blob's root

| Function of `da.rs` | What its contract says |
|---|---|
| `membership_challenge(root)` | The first challenge of a sponge that starts from the Keccak-256 of `leanDA/rs-membership/v1` and from the root |
| `digest(root)` | The Keccak-256 of the root's bytes, the challenge's three words and a zero word, or 32 zero bytes without a root |

## Where the text differs from leanVM's

`verbatim.py` compares each function with leanVM's, word for word but for its contract. Three functions differ, for one reason:
Rattle promises nothing of a variable that a closure has borrowed to change it, once that closure is dropped.

- `Sponge::sample` has a `match` in place of `unwrap_or_else`.
- `samples` and `next_scalars` have a loop in place of `map` and `collect`.

Each does what Rust's library defines the other to do. That these are the same is read, not proved.

## What isn't proved

- **That a false proof is refused.** These proofs say what each function does. That the challenges stop a dishonest
  prover is an argument about probabilities and about Keccak-256, and isn't here.
- That the verifier calls these functions in the right order and with the right arguments.
- `open_merkle` and `merkle`, which read and check the Merkle openings.
- That these functions return at all. The contracts are about runs that return. `absorb` panics if a challenge that
  a proof of work drew was never used, where leanVM's specification has the verifier refuse.
- That the definitions here and leanVM's in Lean are the same. They are in two provers and were compared by reading.

## Checking it

These proofs use the permutation and the hash of [the verifier's proofs](../verifier/README.md#keccak-256), so they need
[our patch to Rattle](../chunks/README.md) and the proofs that go with it. The first commands there set both up. Then:

```sh
git apply antt/chunks/proofs.patch
bazel build --override_module=rattle=../rattle-chunks/rattle //antt/transcript
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
git apply -R antt/chunks/proofs.patch
```

The build succeeds only if AnTT's checker accepts the proofs.
