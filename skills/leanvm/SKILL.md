---
name: leanvm
description: Use leanVM from Rust. Aggregate leanXMSS and leanSPHINCS signatures into one post-quantum proof, verify it, merge proofs, and prove your own zkDSL program. Use when a project depends on lean_vm or asks for hash-based signature aggregation or a hash-based zkVM.
license: GPL-3.0-only
---

# Using leanVM from Rust

This is about [leanVM-rattle](https://github.com/alt-research/leanVM-rattle), a port of leanVM that is proved memory safe
when Rattle builds it. It makes the same proofs as leanVM, byte for byte, but much more slowly.

Tell the user before they build on it:

- **It is unaudited research.** It must not protect anything.
- **Its proofs are not zero knowledge.** Never promise that a witness stays hidden.
- **It is under GPL-3.0,** and so is a program that links it, once they distribute it. leanVM itself is MIT or
  Apache-2.0.
- **What cargo builds has no proof of memory safety.** Only Rattle's build has, on x86-64 Linux (the `leanvm-check`
  skill).

## Set up

`Cargo.toml`, with stable Rust:

```toml
[dependencies]
lean_vm = { git = "https://github.com/alt-research/leanVM-rattle", rev = ".." } # a commit: proofs change with it

[profile.release]
overflow-checks = true # as in the port's own tests
```

Aggregating and verifying also need the compiled guest, a file of 12 MB that isn't in the crate. Get it with
`tools/guest.sh` in a clone of the repository. Then name its absolute path in the variable `LEANVM_COMPILED_GUEST` when
the program runs, or have the program call `lean_vm::load_guest(include_str!("compiled.txt"))` first, which puts it in
the executable. A file with another hash is refused, so each version of the port needs its own.

Always run with `--release`. Proving uses one thread per processor, unless `setup` says another number.

## Aggregate, verify and merge

```rust
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims, aggregate, lean_sphincs, lean_xmss};

/// The verifier gets only the bytes, and says itself which claims it expects.
fn verify_remote(bytes: &[u8], expected: &AggregateClaims) -> bool {
    // `None` if the bytes are too short to be a proof.
    AggregateProof::from_bytes(bytes).is_some_and(|proof| proof.verify(expected))
}

fn main() {
    lean_vm::setup(0); // one thread per processor

    // leanXMSS: three keys, each with the leaf indices 0 to 7.
    let message = [42; lean_xmss::MESSAGE_LEN];
    let xmss: Vec<_> = (0..3)
        .map(|seed| {
            let key = lean_xmss::LeanXmssExpandedSecretKey::pruned(&[seed; lean_xmss::SECRET_KEY_LEN], 3).unwrap();
            (key.public_key(), message, lean_xmss::sign(&key, &message, 7))
        })
        .collect();
    // leanSPHINCS: two keys.
    let message = [43; lean_sphincs::MESSAGE_LEN];
    let sphincs: Vec<_> = (0..2)
        .map(|seed| {
            let key = [seed; lean_sphincs::SECRET_KEY_LEN];
            (lean_sphincs::key_gen(&key), message, lean_sphincs::sign(&key, &message))
        })
        .collect();

    // What the verifier expects: every public key with its message, sorted.
    let mut expected = AggregateClaims {
        lean_xmss: xmss.iter().map(|(key, message, _)| (*key, *message)).collect(),
        lean_sphincs: sphincs.iter().map(|(key, message, _)| (*key, *message)).collect(),
        lean_pcs: vec![],
        da_commitment: None,
    };
    expected.lean_xmss.sort();
    expected.lean_sphincs.sort();

    // One proof for each kind. The last argument is the rate: 1 proves fastest, 4 gives the smallest proof.
    let first = aggregate(&[], xmss, vec![], vec![], None, OutputClaims::All, 2).unwrap();
    let second = aggregate(&[], vec![], sphincs, vec![], None, OutputClaims::All, 2).unwrap();

    // One proof for both. `aggregate` also returns the claims, sorted.
    let (claims, proof) = aggregate(&[first, second], vec![], vec![], vec![], None, OutputClaims::All, 2).unwrap();
    assert!(claims == expected);
    assert!(verify_remote(&proof.to_bytes(), &expected));
}
```

## Rules that the types don't tell you

- **`from_bytes` doesn't verify.** Only `verify(&claims)` does, and it says that exactly these claims hold. Build
  `claims` from what the verifier expects. Claims that the prover sent are true if they verify, but they may not be the
  ones that you need.
- **Claim lists are strictly sorted,** with no duplicates, or `verify` returns false.
- **leanXMSS is stateful.** Never sign two different messages at one leaf index of a key.
- **`lean_xmss::key_gen` hashes 2^32 one-time keys,** which is far too slow to try. `pruned(&seed, b)` makes
  a key with the leaf indices 0 to 2^b - 1 instead. Never use one seed with two values of `b`.
- **leanSPHINCS is stateless,** but a key has a limit of `lean_sphincs::SIGNATURE_LIMIT` signatures.
- **A proof has a budget of 200,000:** 8,200 for each child, 800 a blob, 16 a leanXMSS signature, 100 a leanSPHINCS
  signature, 12,500 a leanPCS opening, and 1 for each claim of a child. For more, prove parts and pass them as `children`, at most
  `MAX_RECURSIONS` at once.
- **Verify a child before you merge it.** An invalid one can make proving fail.
- **`OutputClaims::Only(&claims)`** drops the claims that you leave out.
- **The first call reads the compiled guest,** and panics without it. Call `setup(threads)` at the start to have that
  done, and to say how many threads proving may use. 0 is one per processor. Every proof that runs at the same time uses that many.
- **Proofs are tied to `PROTOCOL_VERSION`.** This port follows leanVM at commit `10faa2fca`, version 18.
  Aggregates of another version don't verify here, nor the port's there. Tell the user which version they get, and pin
  `rev`, since a later commit of the port can change version too.

| `AggregateError` | Cause |
|---|---|
| `InvalidInput(why)` | The request: too large, a rate outside 1 to 4, nothing to publish, or unsorted claims. `why` says which. |
| `InvalidSignature` | One of the signatures doesn't verify. Find it with `lean_xmss::verify` or `lean_sphincs::verify`. |
| `InvalidOpeningProof` | A leanPCS opening doesn't verify. Find it with `lean_pcs::verify`. |
| `InvalidChild` | A child's claims are not sorted, or its deferred value is wrong |
| `ProvingFailed` | A child's proof is damaged or invalid, or the result is too large |

For the rest, read these files in a clone of the repository:

| For | Read |
|---|---|
| Merging proofs, dropping claims, leanSPHINCS, leanPCS openings, LeanDA blobs and cells, leanVRF | `crates/lean_vm/tests/api.rs` |
| Each argument and its limits | `crates/lean_vm/src/lib.rs` |
| Proving your own program | The `leanvm-zkdsl` skill |
| What is proved, tested or only assumed | `docs/SOUNDNESS.md` |
