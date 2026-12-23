#!/usr/bin/env python3
"""Compare the seven checked methods with leanVM, allowing contracts and one allocation change."""

import argparse
import hashlib
from pathlib import Path
import re

EXECUTOR = "crates/prover/lean_vm_core/src/cpu/execute.rs"
SOURCE = "ae8fa272efcf138904941d84871a4fa4bbc2e5c3b998436fd423cc3a0e05eb5f"
FIELD = "crates/prover/primitives/src/field/gf2_64x3.rs"
FIELD_SOURCE = "68d5882850c0ddb3928c8b02e91592e281a2437fdd28df0b4354d743a6632575"
ALLOCATION = "unsafe { Box::<[Cell; PAGE]>::new_zeroed().assume_init() }"
CLAUSE = re.compile(r"\s*(?:requires|ensures|total_if)\b(?:\s+\w+)?\s*(?=\{)")
STATE = re.compile(
    r"enum\s+State\s*\{\s*Unwritten(?:\s*=\s*0)?\s*,\s*Linked\s*,\s*Written\s*,?\s*\}"
)


def start(text, item):
    pattern = r"\s+".join(item.split())
    matches = list(re.finditer(rf"\b{pattern}\b", text))
    if len(matches) != 1:
        raise SystemExit(f"Expected one {item}, found {len(matches)}")
    return matches[0].start()


def end(text, opening):
    """These methods and contracts contain nested braces but no string literals."""
    depth = 0
    for pos in range(opening, len(text)):
        depth += (text[pos] == "{") - (text[pos] == "}")
        if depth == 0:
            return pos + 1
    raise SystemExit("Unclosed block")


def method(text, name):
    # Ignore visibility. Only skip contracts between the signature and the body.
    first = start(text, f"fn {name}")
    signature = re.match(r"[^\n{;]+", text[first:]).group()
    pos = first + len(signature)
    while clause := CLAUSE.match(text, pos):
        pos = end(text, clause.end())
    while pos < len(text) and text[pos].isspace():
        pos += 1
    if not text.startswith("{", pos):
        raise SystemExit(f"Expected the body of {name}")
    return signature + " " + text[pos:end(text, pos)]


def constant(text, name):
    first = start(text, f"const {name}")
    return text[first:text.index(";", first) + 1]


def compare(name, original, proved):
    if original.split() != proved.split():
        raise SystemExit(f"{name} differs from the pinned leanVM source")
    print(f"checked {name}")


def pinned(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"{path.name} changed. Review the memory proof before updating its pin.")
    return data.decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("leanvm", type=Path, help="leanVM checkout at 9c35d8392")
    parser.add_argument("paged", nargs="?", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    source = pinned(args.leanvm / EXECUTOR, SOURCE)
    # Exclude the declarations in trait Machine. Its implementations remain.
    source = re.sub(r"^    fn (?:ensure|read|bump)\([^\n]+;$", "", source, flags=re.M)
    proved = (args.paged / "src/lib.rt").read_text(encoding="utf-8")
    for name in ("PAGE_LOG", "PAGE", "UNWRITTEN"):
        compare(name, constant(source, name), constant(proved, name))
    field = pinned(args.leanvm / FIELD, FIELD_SOURCE)
    first = field.index("impl F192 {")
    compare("F192::ZERO", constant(field[first:end(field, field.index("{", first))], "ZERO"),
            constant(proved, "ZERO"))
    # The projection omits repr(u8) and can omit the initial zero discriminant.
    state = start(proved, "enum State")
    if not STATE.match(proved, state):
        raise SystemExit("Expected Unwritten, Linked and Written in that order")
    for name in ("grow", "ensure", "at", "store", "reserve", "read", "bump"):
        original = method(source, name)
        if name == "reserve":
            original = original.replace("// SAFETY: all zero is a valid `Cell`, the unwritten one.", "")
            original = original.replace(ALLOCATION, "blank_page()")
        compare(name, original, method(proved, name))


if __name__ == "__main__":
    main()
