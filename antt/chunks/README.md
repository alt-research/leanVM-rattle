# What `as_chunks_mut` writes back

Rust's `as_chunks_mut` lends a slice as arrays of `N` elements. Rattle's library says which arrays the caller gets, but
not that what the caller writes to them ends up in the slice. So nothing can be proved about code that fills a slice
that way, and leanVM does so in `E::to_bytes` of its verifier and in `encode_rows` of its blob encoder.

[`rattle.patch`](rattle.patch) proves the missing half in Rattle's library:

```text
if each array in chunks.new has N elements, then slice.new = chunks.new, laid flat, followed by remainder.new
```

It needs the condition, since Rattle lets a caller assume nothing of a borrowed array's last value until its loan is
over. `as_rchunks_mut` gets the same, with the remainder in front. The two rest on one unsafe function, `group_mut`,
whose proof by hand had already derived the link between the two borrows and then dropped it.

[`proofs.patch`](proofs.patch) then changes two proofs of this repository:

| Function | Without the patch | With it |
|---|---|---|
| `E::to_bytes` of [the verifier's fields](../verifier/README.md) | Left out | Proved: the bytes of the three words, lowest first |
| `encode_rows` of [the encoder](../encoder/README.md) | Proved with another loop than leanVM's, and with a copy in place of an unsafe cast | Proved with leanVM's loop. Only the cast differs. |

## Why this stands apart

All other proofs here run on Rattle as its authors published it. These two need the patch, and Rattle's README says
that it takes no contributions. The patch adds no axiom, and Rattle's build checks its proof like the rest of the
library. But its authors haven't reviewed it.

## Checking it

With Rattle beside this repository, as [the main README](../../README.md#checking-the-proofs) says, and a checkout of
leanVM at `9c35d8392` in `../leanVM`. From this repository's root:

```sh
cp -r ../rattle ../rattle-chunks
patch -p1 -d ../rattle-chunks < antt/chunks/rattle.patch
(cd ../rattle-chunks/rattle && bazel build //library/core)

patch -p1 < antt/chunks/proofs.patch
bazel build --override_module=rattle=../rattle-chunks/rattle //antt/verifier //antt/encoder/lean_da
python3 -I antt/encoder/verbatim.py ../leanVM antt/encoder
patch -p1 -R < antt/chunks/proofs.patch
```

The two builds succeed only if AnTT's checker accepts the proofs. The first takes a few minutes. The script then also
compares `E::to_bytes` with leanVM's, and `encode_rows` but for the cast.
