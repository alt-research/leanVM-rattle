# What `as_chunks_mut` writes back

Rust's `as_chunks_mut` lends a slice as arrays of `N` elements. Rattle's library says which arrays the caller gets, but
not that what the caller writes to them ends up in the slice. So nothing can be proved about code that fills a slice
that way. leanVM does so in `E::to_bytes` and `Scaled::new` of its verifier and in `encode_rows` of its blob encoder.

[`rattle.patch`](rattle.patch) proves the missing half in Rattle's library:

```text
if each array in chunks.new has N elements, then slice.new = chunks.new, laid flat, followed by remainder.new
```

It needs the condition, since Rattle lets a caller assume nothing of a borrowed array's last value until its loan is
over. `as_rchunks_mut` gets the same, with the remainder in front. The two rest on one unsafe function, `group_mut`,
whose proof by hand had already derived the link between the two borrows and then dropped it.

[`proofs.patch`](proofs.patch) then adds the proofs below to this repository, and changes that of `encode_rows`:

| Function | Without the patch | With it |
|---|---|---|
| `E::to_bytes` of [the verifier's fields](../verifier/README.md) | Left out | Proved: the bytes of the three words, lowest first |
| `Scaled::new` of the same | Left out. `Scaled::mul` is proved for a table that holds the right entries. | Proved: it fills that table, all 2,112 entries. So `Scaled::new(r).mul(a)` is `r * a`. |
| `eq_kernel` of [the verifier's multilinear extensions](../verifier/README.md#multilinear-extensions) | Left out, since it uses `Scaled::new` | Proved: entry `i` of its result is the weight of index `i` at the point, for all `2^n` indices |
| `multilinear_eval` of the same | Left out, for the same reason | Proved: the extension of the table at the point, for any type of entries that converts to `E`. It refuses a table only if its size isn't `2^n` or the point has 64 coordinates or more. |
| `keccak_f`, `sponge` and `keccak_hash` of [the verifier's hash](../verifier/README.md#keccak-256) | Left out | Proved: for a message of any length, `keccak_hash` gives its Keccak-256 |
| `hash_pair` and `hash_leaf` of the verifier's Merkle trees | Left out, since they use `keccak_hash` | Proved: the Keccak-256 of the two digests, and of the words of a leaf |
| All of [the verifier's transcript](../transcript/README.md) | Left out, since it uses `keccak_f` and `keccak_hash` | Proved: what the verifier reads of a proof, what it absorbs, which challenges it draws, and that the rows of a Merkle opening lead to the root. This is a package of its own, `//antt/transcript`. |
| `encode_rows` of [the encoder](../encoder/README.md) | Proved with another loop than leanVM's, and with a copy in place of an unsafe cast | **leanVM's own text is proved**, unsafe cast included, for a machine that puts low bytes first. Only the types that it names for the cast are left out, since the proved cast isn't generic. |

## Why this stands apart

All other proofs here run on Rattle as its authors published it. These need the patch, and Rattle's README says
that it takes no contributions. The patch adds no axiom, and Rattle's build checks its proof like the rest of the
library. But its authors haven't reviewed it.

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says, and a checkout of
leanVM at `10faa2fca` in `../leanVM`. From this repository's root:

```sh
cp -r ../rattle ../rattle-chunks
patch -p1 -d ../rattle-chunks < antt/chunks/rattle.patch
(cd ../rattle-chunks/rattle && bazel build //library/core)

git apply antt/chunks/proofs.patch
bazel build --override_module=rattle=../rattle-chunks/rattle //antt/verifier //antt/transcript //antt/encoder/lean_da
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
git apply -R antt/chunks/proofs.patch
```

The builds succeed only if AnTT's checker accepts the proofs. They take a few minutes. The script then also
compares these functions with leanVM's too.
