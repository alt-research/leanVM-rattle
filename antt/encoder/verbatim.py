#!/usr/bin/env python3
"""Checks that the proved functions are leanVM's, word for word, but for their contracts.

  python3 -I verbatim.py LEANVM ENCODER

LEANVM is a checkout of leanVM at the commit that the README names, and ENCODER this folder. With
`../safe-mode.patch` applied to the checkout, this also checks the functions that the patch rewrites.
Of `../verifier`, it compares the whole file.
"""
import difflib
import os
import re
import sys

FUNCTIONS = {
    ("crates/prover/pcs/src/ntt/twiddles.rs", "ntt/src/twiddles.rt"): [
        "generate_evals_from_subspace", "span_get", "row", "new", "standard", "log_domain_size", "twiddle",
        "forward_transform", "inverse_transform"],
    ("crates/prover/primitives/src/field/gf2_64.rs", "primitives/src/field.rt"): [
        "reduce", "add", "add_assign", "mul_assign", "inv", "frobenius_table", "frobenius",
        "square", "mul", "mul_wide", "square_wide",
    ],
    ("crates/prover/primitives/src/lib.rs", "primitives/src/lib.rt"): ["log2_strict_usize"],
}
# What the proved copy of the verifier's field arithmetic leaves out: each item from its first line to its last brace.
VERIFIER = ("crates/verifier/src/field.rs", "../verifier/src/field.rt")
LEFT_OUT = ["    pub fn to_bytes(self) -> [u8; 24] {", "impl Sum for E {", "impl<'a> Sum<&'a E> for E {",
            "impl Product for E {", "impl<'a> Product<&'a E> for E {", "pub struct Scaled(", "impl Scaled {",
            "pub fn powers(", "pub(crate) fn xorshift(", "pub(crate) fn random_e(", "mod tests {"]
CONSTANTS = ["const WINDOW: usize = 6;\n", "const WINDOWS_PER_LIMB: usize = 64usize.div_ceil(WINDOW);\n"]
# These are the patch's, not leanVM's.
PATCHED = {("crates/lean_da/src/encode.rs", "lean_da/src/encode.rt"): ["encode_rows", "limbs_of", "store"]}


def braces(text, start):
    """The end of the block that opens at or after `start`."""
    depth, at = 0, text.index("{", start)
    while True:
        depth += {"{": 1, "}": -1}.get(text[at], 0)
        at += 1
        if depth == 0:
            return at


def portable(text):
    """The branches for a processor with none of the features that leanVM asks for by `#[cfg]`."""
    while choice := re.search(r"^( *)#\[cfg\((not\()?[^{]*?\)\]\n(?= *\{\n)", text, re.M):
        end = braces(text, choice.end())
        block = text[choice.end():end].splitlines()[1:-1] if choice[2] else []
        text = text[:choice.start()] + "".join(line[4:] + "\n" for line in block) + text[end + 1:]
    return text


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
    body = "\n".join(line[indent:] for line in body.splitlines()).replace("pub(crate) ", "pub ", 1)
    return re.sub(r"\s*\{", " {", body, count=1)


def without(text, item):
    """The text less `item`, with the comments and attributes above it."""
    at = text.index("\n" + item) + 1
    above = text[:at].splitlines(keepends=True)
    while above[-1].strip().startswith(("///", "#[")):
        above.pop()
    line = text[at:text.index("\n", at)]
    return "".join(above) + text[text.index("\n", at) if line.endswith(";") else braces(text, at):].lstrip("\n")


def verifier(leanvm, encoder):
    """Whether the two files of the verifier's field arithmetic are the same, and their difference if not."""
    with open(f"{leanvm}/{VERIFIER[0]}", encoding="utf-8") as f:
        source = f.read()
    with open(f"{encoder}/{VERIFIER[1]}", encoding="utf-8") as f:
        proved = without_contracts(f.read())
    for item in LEFT_OUT + CONSTANTS:
        source = without(source, item.rstrip())
    proved = re.sub(r"\n(    ghost \w+ =|ghost) \{.*\};(?=\n)", "", proved.replace("#![dialect(Rust)]\n\n", "", 1))
    return list(difflib.unified_diff(source.split(), proved.split(), "leanVM", "proved", lineterm="", n=3))


def main(leanvm, encoder):
    failed = False
    patched = os.path.isdir(f"{leanvm}/crates/uninit")
    for (theirs, ours), names in (FUNCTIONS | PATCHED if patched else FUNCTIONS).items():
        with open(f"{leanvm}/{theirs}", encoding="utf-8") as f:
            source = portable(f.read())
        with open(f"{encoder}/{ours}", encoding="utf-8") as f:
            proved = without_contracts(f.read())
        for name in names:
            same = function(source, name) == function(proved, name)
            failed |= not same
            print(f"{'same     ' if same else 'DIFFERENT'} {name} ({theirs})")
    difference = verifier(leanvm, encoder)
    print("\n".join(difference) or f"same      the whole file but for what LEFT_OUT lists ({VERIFIER[0]})")
    sys.exit(failed or bool(difference))


main(*sys.argv[1:])
