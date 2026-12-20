# Security

This is research, not a product. Nobody has audited it, and nothing should depend on it. The README's
[security section](README.md#security) lists the known weaknesses, and [SOUNDNESS.md](docs/SOUNDNESS.md) says what the
proofs leave out.

## Reporting a vulnerability

Please don't open a public issue. Use
[GitHub's private form](https://github.com/jiayaoqijia/leanVM-rattle/security/advisories/new), and say which commit you
looked at, how to reproduce the problem, and what an attacker could do with it.

**If leanVM has the same bug,** tell [its authors](https://github.com/leanEthereum/leanVM) too, in private and before
anyone else, since others may depend on their code. This port follows leanVM closely, so check that first.

Reports are handled as time allows. Fixes go to `main` only. We credit you in the advisory, unless you would rather not
be named.

## What counts

- A proof of a false statement that the verifier accepts
- A valid proof that it refuses, or a proof that differs from leanVM's for the same input
- Bytes from outside that make the verifier, or a function that reads keys, signatures or blobs, panic or never return
- A forged signature that verifies, or a valid one that doesn't
- Undefined behavior in a program that has a `.verdict`

## What doesn't

- Timing that depends on a secret key, and secrets left in memory. The first is measured and not proved, and wiping is
  best effort, as the README says.
- What a proof reveals about its input, since leanVM's proofs are not zero knowledge
- A prover that panics or runs out of memory on a program or children of its own choice
- Bugs in Rattle itself, which belong in [its repository](https://github.com/anthropics/rattle)
