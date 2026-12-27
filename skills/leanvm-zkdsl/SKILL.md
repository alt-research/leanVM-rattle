---
name: leanvm-zkdsl
description: Write, run, prove and debug programs in leanVM's zkDSL, the Python-like language of its zkVM. Use for .py files that import snark_lib, for HeapBuf, StackBuf, mul_range, hint_witness or keccak statements, and for errors such as "write-once conflict".
license: GPL-3.0-only
---

# Writing zkDSL programs

The zkDSL looks like Python, but it compiles to a proof system over the binary field GF(2^192). **Its `+` is XOR, its
memory can be written once, and loops count in powers of a generator.** Most mistakes come from reading it as Python.

This is the zkDSL that leanVM had until protocol version 15, with its compiler in Rust. Since then, leanVM compiles
another language, written in Lean. This repository keeps the old one, and its programs run on the virtual machine of
version 17. But what this skill says doesn't hold for leanVM itself any more.

## The loop

Work in a clone of [leanVM-rattle](https://github.com/alt-research/leanVM-rattle), with stable Rust. Nothing else is
needed:

```sh
git clone https://github.com/alt-research/leanVM-rattle.git && cd leanVM-rattle
cargo run --release -p zkdsl_compiler --example prove -- my_program.py
```

This compiles the program, runs it, proves it and verifies the proof. It prints the cycles, the proof's size and the
rows of each instruction, or an error with the line. A number from 1 to 4 after the file sets the rate, where 4 gives
the smallest proof.

1. Start from the program below, and change one thing at a time.
2. Leave the public input at `0, 0` at first, and `print` the values to publish. The run stops with a conflict, after it
   has printed them.
3. Put these values in the `# public_input:` line, as below, take the `print`s out, since each costs an instruction, and
   run again.
4. Change the public input or a witness to a wrong one, and check that there is no proof. **A program that forgets a
   check still proves,** so this step is the only one that finds a missing `assert`.

## A whole program

The prover shows two things: hashing some 64-byte start ten times with Keccak-256, each time the last state beside
itself, gives the public input, and `x` is one of sixteen values. It has a hint, a range check, a loop with state, a
hash and public outputs, so most programs can start from it.

```python
# public_input: 259955875315106798388224488027982889331, 18053819728093983102184320842597045149
# witness start: 11, 22
# witness x: GEN ** 5
from snark_lib import *


def main():
    x = hint_witness("x")
    assert log(x) < log(GEN ** 16)     # x is GEN ** 0, .., or GEN ** 15
    state = HeapBuf(22)                # two cells for each of 11 states
    hint_witness(state[0:2], "start")
    for i in mul_range(1, GEN ** 10):  # i is GEN ** k, for k from 0 to 9
        at = i * i                     # GEN ** (2 * k), where state k starts
        keccak(state[at:at + 2], state[at:at + 2], state[at * GEN ** 2:at * GEN ** 2 + 2])
    p = GEN ** 0
    p[1] = state[GEN ** 20]
    p[GEN] = state[GEN ** 21]
    return
```

- **The public input is memory cells 0 and 1.** `GEN ** 0` is a pointer to cell 0, so `p[1]` is cell 0 and `p[GEN]` cell
  1.
- **Each `hint_witness` takes the next `# witness` line of its name,** which must have as many words as it fills.
- **Hashing two pairs of cells** is `keccak(a, b, out)`. Each cell holds 16 bytes, in its two lower limbs.

`print` and the errors show a word as `c2:c1:c0`, three 64-bit limbs in hexadecimal. Literals are decimal only. To turn
`0:4ac033d40b685a69:65bf70071a8dacc` into one:

```sh
python3 -c 'c2, c1, c0 = (int(limb, 16) for limb in "0:4ac033d40b685a69:65bf70071a8dacc".split(":")); print((c2 << 128) + (c1 << 64) + c0)'
```

## What differs from Python

| You write | It means |
|---|---|
| `a + b` on values | XOR, so `x + x` is 0 and `1 + 1` is 0 |
| `a * b` on values | The field's product, so `3 * 3` is 5 |
| A literal as a value, such as `4096` | The word with these bits, which is also `GEN ** 12`, since `GEN` is 2. It is no integer. |
| `GEN ** i` | The number `i`, as an index, a counter or anything that you want to compare. Adding one is `* GEN`. |
| `for i in mul_range(1, GEN ** n)` | A loop at run time, where `i` goes through `GEN ** 0` to `GEN ** (n - 1)` |
| `for i in unroll(0, n)` | A loop that the compiler unrolls, where `i` is an integer |
| `hb = HeapBuf(n)`, `hb[GEN ** i]` | Cell `i`. `hb[1]` is the first cell, since `1` is `GEN ** 0`. |
| `sb = StackBuf(n)`, `sb[i]` | Cell `i`, with an integer that is known while compiling |
| `x = ..` a second time | A new `x`. That works in a function's body and in `unroll`. |
| `x = ..` in a `mul_range` body | It can't change the `x` outside, and nothing lasts to the next turn. Carry state through a `HeapBuf`, with a cell for each step. |
| `x = ..` in an `if` at run time | The new `x` ends with that arm, **and after the `if`, `x` is the old one**, with no warning |
| `buf[i] = v` on a written cell | An assertion that it holds `v` |
| `x < y` | Not possible on values. `assert log(x) < log(GEN ** n)` says that `x` is one of `GEN ** 0` to `GEN ** (n - 1)`, so the number to bound has to be in the exponent: 5 passes as `GEN ** 5`, not as `5`. |
| `const(a + b)` | Integer arithmetic in the place of a value |

- **A hint is unconstrained.** Whatever `hint_witness` and the other `hint_` functions give is the prover's free choice.
  Pin down each value by an `assert`, a range check or a hash, or the proof means nothing.
- **Never read a cell that nothing wrote.** It is also the prover's choice. The prover refuses most such programs.
- **Never divide where both operands can be 0.** `0 / 0` can be anything.
- **Proofs are not zero knowledge.** Don't call a witness secret.
- **The public input is two words.** Publish more by publishing its hash.

## Errors

| Message | Usual cause |
|---|---|
| `write-once conflict at cell N: had A, new B` | An `assert` that fails, or two writes that differ. On the lines that publish, one is the public input and the other is the program's value. |
| `no witness stream` | The `# witness NAME:` line is missing |
| `.. wild pointer, a failed range check ..` | `assert log(x) < ..` fails, or an index isn't a power of `GEN` |
| `read N cell(s) before anything wrote them` | A read of a cell that nothing wrote |
| `line N: ..`, as a panic | The compiler refuses the source, and says why |

A conflict names the line that wrote second. Put a `print("name", value)` before it to see what the program has.

## Where to read more

`crates/zkdsl_compiler/zkDSL.md` is the whole language. It is long, so search it by heading with `grep -n '^#'`.

| For | Read |
|---|---|
| A sample of each feature, all of which prove | `crates/zkdsl_compiler/tests/programs/`, as `hint.py` for hints and `hash_heap_chain.py` for a loop of hashes |
| Functions, `@inline` and `Const` parameters | `## Functions` |
| Hashes of other lengths, and states | `## KECCAK` |
| Branches and `match` | `## Control flow` |
| Bits, digits and limbs of a value | `### Computed-advice hints` |
| What each construct costs | `## Cost cheat sheet` |
| A large program | `crates/aggregation/src/guest/`, which verifies signatures and proofs |
| Proving from Rust | `crates/zkdsl_compiler/examples/prove.rs` |
