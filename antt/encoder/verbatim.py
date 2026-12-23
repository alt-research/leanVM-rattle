#!/usr/bin/env python3
"""Checks that the proved functions are leanVM's, word for word, but for their contracts.

  python3 -I verbatim.py LEANVM ENCODER

LEANVM is a checkout of leanVM at the commit that the README names, and ENCODER this folder.
"""
import re
import sys

FUNCTIONS = {
    ("crates/prover/pcs/src/ntt/twiddles.rs", "ntt/src/twiddles.rt"): [
        "generate_evals_from_subspace", "span_get", "row", "new", "standard", "log_domain_size", "twiddle",
        "forward_transform", "inverse_transform"],
    ("crates/prover/primitives/src/field/gf2_64.rs", "primitives/src/field.rt"): ["reduce", "add", "add_assign", "mul_assign"],
    ("crates/prover/primitives/src/lib.rs", "primitives/src/lib.rt"): ["log2_strict_usize"],
    ("crates/verifier/src/field.rs", "verifier/src/field.rt"): ["clmul_low", "clmul"],
}


def braces(text, start):
    """The end of the block that opens at or after `start`."""
    depth, at = 0, text.index("{", start)
    while True:
        depth += {"{": 1, "}": -1}.get(text[at], 0)
        at += 1
        if depth == 0:
            return at


def without_contracts(text):
    while clause := re.search(r"\n\s*(ensures|requires)\b[^{\n]*(?=\{)", text):
        rest = text[braces(text, clause.end()):]
        text = text[:clause.start()] + re.sub(r"^\s*\{", " {", rest)
    return text


def function(text, name):
    """`name` with its signature, its indentation taken off, and one blank before its body."""
    found = [m.start() for m in re.finditer(rf"^[ \t]*(pub(\([a-z]+\))? )?(const )?fn {name}\(", text, re.M)]
    if len(found) != 1:
        sys.exit(f"{name}: {len(found)} functions of that name")
    body = text[found[0]:braces(text, found[0])]
    indent = len(body) - len(body.lstrip())
    return re.sub(r"\s*\{", " {", "\n".join(line[indent:] for line in body.splitlines()), count=1)


def main(leanvm, encoder):
    failed = False
    for (theirs, ours), names in FUNCTIONS.items():
        with open(f"{leanvm}/{theirs}", encoding="utf-8") as f:
            source = f.read()
        with open(f"{encoder}/{ours}", encoding="utf-8") as f:
            proved = without_contracts(f.read())
        for name in names:
            same = function(source, name) == function(proved, name)
            failed |= not same
            print(f"{'same     ' if same else 'DIFFERENT'} {name} ({theirs})")
    sys.exit(failed)


main(*sys.argv[1:])
