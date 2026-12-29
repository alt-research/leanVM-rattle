#!/usr/bin/env python3
"""Checks that the proved functions are leanVM's, word for word, but for their contracts.

  python3 -I verbatim.py LEANVM ENCODER

LEANVM is a checkout of leanVM at the commit that the README names, and ENCODER this folder. With
`../safe-mode.patch` applied to the checkout, this also checks the functions that the patch rewrites.
Of the verifier's field and the prover's extension field, it compares the whole files.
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
    ("crates/verifier/src/lib.rs", "../verifier/src/lib.rt"): ["require"],
    ("crates/verifier/src/whir.rs", "../verifier/src/whir.rt"): [
        "WhirConfig::new", "whir_queries", "derive_config",
        "subspace_roots", "Subspace::new", "Subspace::at", "novel_basis", "novel_eval", "fold_row", "induced_weight"],
    ("crates/verifier/src/keccak.rs", "../verifier/src/keccak.rt"): [
        "window", "byte_windows", "value_windows", "new", "push", "push_all", "get", "output_word_windows", "input_word_windows",
        "word_of", "output_words", "input_words",
        "along", "linear_transpose", "instance_weights", "layer_point", "weights_of", "output_weights", "input_weights"],
    ("crates/verifier/src/layout.rs", "../verifier/src/layout.rt"): ["col_index"],
    ("crates/verifier/src/hash.rs", "../verifier/src/hash.rt"): ["xor_block", "words", "halves"],
    ("crates/verifier/src/bytecode.rs", "../verifier/src/bytecode.rt"): [
        "is_valid_encoding_of_a_leanisa_program", "keccak_flags_are_valid"],
    ("crates/verifier/src/transcript.rs", "../transcript/src/transcript.rt"): [
        "Sponge::new", "Sponge::duplex", "Sponge::absorb", "Sponge::observe", "Sponge::sample", "Sponge::challenge", "Sponge::absorb_nonce",
        "Transcript::new", "Transcript::checked", "Transcript::sample", "Transcript::scalars_read", "Transcript::samples",
        "Transcript::bytes", "Transcript::word", "Transcript::back", "Transcript::next", "Transcript::next_digest",
        "Transcript::next_scalar", "Transcript::next_scalars", "Transcript::grind_check", "Transcript::sumcheck_round_poly",
        "Transcript::open_merkle", "Transcript::merkle", "Transcript::finish", "sumcheck"],
    ("crates/verifier/src/merkle.rs", "../transcript/src/merkle.rt"): ["find", "Opening::rows", "Opening::paths"],
    ("crates/verifier/src/da.rs", "../transcript/src/da.rt"): ["membership_challenge", "digest"],
}
# Files that are compared whole, but for what the proved copy leaves out: each item from its first line to its last brace.
WHOLE = {
    ("crates/verifier/src/field.rs", "../verifier/src/field.rt"): [
        "    pub fn to_bytes(self) -> [u8; 24] {", "    pub fn new(r: E) -> Self {"],
    ("crates/verifier/src/multilinear.rs", "../verifier/src/multilinear.rt"): [
        "pub fn eq_kernel(point: &[E]) -> Vec<E> {", "enum Scaler {", "impl Scaler {",
        "pub fn multilinear_eval<T: Copy + Into<E>>(mle: &[T], point: &[E]) -> Result<E, VerifierError> {",
        "pub fn stack_offsets(sizes: &[usize]) -> (Vec<u64>, usize) {"],
    ("crates/verifier/src/ring_switch.rs", "../verifier/src/ring_switch.rt"): [
        "pub fn ring_switch(point: Vec<E>, s: &[E], transcript: &mut Transcript) -> (E, impl Fn(&[E]) -> E + use<>) {"],
    ("crates/prover/primitives/src/field/gf2_64x3.rs", "primitives/src/gf2_64x3.rt"): [
        "impl Sum for F192 {", "impl<'a> Sum<&'a F192> for F192 {", "impl Product for F192 {",
        "impl<'a> Product<&'a F192> for F192 {", "unsafe impl crate::Plain for Weights8 {}"],
}
# Methods that the proved copy adds to leanVM's impls of `Sum` and `Product`, for Rattle's `sum` and `product` to go by.
ADDED = ["    fn start_sum() -> Option<Self> {", "    fn sum_one(so_far: &mut Self, term: Self) -> bool {",
         "    fn sum_one(so_far: &mut Self, term: &'a E) -> bool {", "    fn start_product() -> Option<Self> {",
         "    fn product_one(so_far: &mut Self, factor: Self) -> bool {",
         "    fn product_one(so_far: &mut Self, factor: &'a E) -> bool {"]
# leanVM's impls whose methods' bodies are also proved as functions of their own: the method, and that function.
BODIES = {
    "impl Sum for E {": ("sum", "sum"), "impl<'a> Sum<&'a E> for E {": ("sum", "sum_of_references"),
    "impl Product for E {": ("product", "product"),
    "impl<'a> Product<&'a E> for E {": ("product", "product_of_references")}
# Constants that both files have, by their names.
CONSTANTS = {
    ("crates/verifier/src/layout.rs", "../verifier/src/layout.rt"): [
        "K_BITS", "BUS_BITS", "MAX_LOG_BYTECODE", "MIN_STACKED_LOG", "MAX_STACKED_LOG", "OP_SET", "OP_DEREF", "OP_KECCAK", "N_TABLES",
        "KECCAK_DEPTH", "KECCAK_HEAD", "KECCAK_FLAG_IN_ODD", "KECCAK_FLAG_OUT_ODD", "KECCAK_FLAG_VAL", "KECCAK_FLAG_STATE",
        "KECCAK_FLAG_TWO", "KECCAK_FLAG_PLACE", "KECCAK_FLAGS", "KECCAK_FLAG_COL", "KECCAK_PART_B_COL", "KECCAK_PART_A_COL",
        "QKECCAK_SLOTS", "QKECCAK_SPARE"],
    ("crates/verifier/src/bytecode.rs", "../verifier/src/bytecode.rt"): ["KECCAK_BYTECODE_FLAG_SLOT"],
    ("crates/verifier/src/whir.rs", "../verifier/src/whir.rt"): [
        "MIN_LOG_INV_RATE", "MAX_LOG_INV_RATE", "INITIAL_FOLDING_FACTOR", "SUBSEQUENT_FOLDING_FACTOR",
        "RS_DOMAIN_INITIAL_REDUCTION_FACTOR", "RS_DOMAIN_SUBSEQUENT_REDUCTION_FACTOR", "RESIDUAL_MAX_LOG", "WHIR_QUERIES"],
    ("crates/verifier/src/hash.rs", "../verifier/src/hash.rt"): [
        "STATE_LANES", "RATE", "ROUNDS", "KECCAK_RC", "KECCAK_RHO", "KECCAK_PI"],
    ("crates/verifier/src/keccak.rs", "../verifier/src/keccak.rt"): [
        "PACK_BITS", "PACK", "EMBED_BITS", "PRODUCT_BITS", "BITS", "PIECE_LANE", "VALUE_BYTES", "PIECE_BITS", "VALUE_AT",
        "WINDOW_OFFSETS", "OUTPUT_WORDS", "OUTPUT_WINDOWS", "FLAG_SLOT", "PART_B_SLOT", "PART_A_SLOT", "VALUE_WORDS", "INPUT_WORDS",
        "IW_PART_LO", "INPUT_WINDOWS", "RMFE_EMBED", "POINT_OFFSET", "Y_INV"],
    ("crates/verifier/src/transcript.rs", "../transcript/src/transcript.rt"): ["DS_OBSERVE", "DS_POW_NONCE", "RATE_SCALARS"],
    ("crates/verifier/src/da.rs", "../transcript/src/da.rt"): ["LABEL"],
}
# Structs that both files have.
STRUCTS = {
    ("crates/verifier/src/hash.rs", "../verifier/src/hash.rt"): ["Digest"],
    ("crates/verifier/src/keccak.rs", "../verifier/src/keccak.rt"): ["Window", "WordWindows"],
    ("crates/verifier/src/whir.rs", "../verifier/src/whir.rt"): ["WhirConfig", "Subspace"],
    ("crates/verifier/src/merkle.rs", "../transcript/src/merkle.rt"): ["MerklePath", "Opening"],
    ("crates/verifier/src/transcript.rs", "../transcript/src/transcript.rt"): ["Sponge", "Read", "Transcript"],
}
# Phrases of leanVM's that Rattle can't take, or promises too little of, and what the proved copy has for each.
CHANGES = {
    # It promises nothing of a call through a function pointer. The proved copy takes any function.
    "fn weights_of(windows: fn(usize) -> &'static [Window], ":
        "fn weights_of<F: Fn(usize) -> &'static [Window]>(windows: F, ",
    # Here it takes the slice that both of leanVM's calls give it, and not any iterator.
    "fn word_of<'a>(windows: impl IntoIterator<Item = &'a Window>, slots: impl Fn(usize) -> u64) -> u64":
        "fn word_of<F: Fn(usize) -> u64>(windows: &[Window], slots: F) -> u64",
    # When a `zip` ends with its second iterator, it doesn't promise that the item it took from the first stays as it is.
    # A block has 17 words, so the loop never writes to the lanes that the proved copy leaves out.
    "in state.iter_mut().zip(block": "in state[..RATE / 8].iter_mut().zip(block",
    # It has no constant that depends on a parameter. The proved copy checks this when it runs.
    "const { assert!(N.is_multiple_of(8) && N <= RATE) };": "assert!(N.is_multiple_of(8) && N <= RATE);",
    # In Rust code, it promises nothing of what these do, since a type's order or equality may break the rules of one. The proved copy
    # calls them for types that keep the rules, in `lawful.rt`.
    "positions.sort_unstable();": "sort_unstable(&mut positions);",
    "positions.dedup();": "dedup(&mut positions);",
    "nodes.binary_search_by_key(&index, |node| node.0)": "binary_search(nodes, &index)",
    "|&(_, node)| node == root": "|&(_, node)| same(&node, &root)",
    # It promises nothing of a variable that a closure borrowed to change it, once that closure is dropped. So the proved copy has a
    # `match` for `unwrap_or_else`, and a loop for `map` and `collect`.
    """
        self.ground.take().unwrap_or_else(|| {
            self.duplex();
            self.challenge()
        })
""": """
        match self.ground.take() {
            Some(challenge) => challenge,
            None => {
                self.duplex();
                self.challenge()
            }
        }
""",
    """
        (0..count).map(|_| self.sample()).collect()
""": """
        let mut values = Vec::new();
        for _ in 0..count {
            values.push(self.sample());
        }
        values
""",
    """
        (0..count).map(|_| self.next_scalar()).collect()
""": """
        let mut values = Vec::new();
        for _ in 0..count {
            values.push(self.next_scalar()?);
        }
        Ok(values)
""",
}
# The proved copy has other paths to the same names, so the comparison takes no `use` line.
PATHS = {"verifier::field::E": "verifier::E"}
# leanVM's cast is generic. It is proved at the two types that the blob encoder has, and with the size of the slice
# written out, for which Rattle has no `size_of_val`.
CAST = ("crates/prover/primitives/src/lib.rs", "primitives/src/lib.rt", "cast_slice_mut", {
    "cast_slice_mut<A: Plain, B: Plain>(a: &mut [A]) -> &mut [B]": "cast_slice_mut(a: &mut [u128]) -> &mut [field::F64]",
    "core::mem::size_of_val(a)": "a.len() * size_of::<u128>()",
    "<B>": "<field::F64>",
})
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


def closing(text, start):
    """The end of the statement or item at `start`: its semicolon, or the brace that closes it."""
    depth, at = 0, start
    while True:
        depth += {"{": 1, "(": 1, "[": 1, "}": -1, ")": -1, "]": -1}.get(text[at], 0)
        at += 1
        if depth == 0 and text[at - 1] == ";":
            return at
        if depth == 0 and text[at - 1] == "}":
            return at + (text[at] == ";")


def holds(condition):
    """Whether a `#[cfg]` holds for a processor with none of the features that leanVM names, outside of tests and of
    the copies of a CPU tier (`leanvm_tier`)."""
    names = {"all": lambda *each: all(each), "any": lambda *each: any(each), "NOT": lambda it: not it}
    condition = re.sub(r'\w+ = "[^"]*"|\btest\b|\bleanvm_tier\b', "False", condition)
    return eval(condition.replace("not(", "NOT("), {"__builtins__": {}}, names)


def portable(text):
    """The text that is left for such a processor."""
    while choice := re.search(r"^( *)#\[cfg\((.*?)\)\]\n", text, re.M | re.S):
        above, start = text[:choice.start()], choice.end()
        if holds(choice[2]):
            if re.match(r" *\{\n", text[start:]):
                end = braces(text, start)
                block = text[start:end].splitlines()[1:-1]
                text = above + "".join(line[4:] + "\n" for line in block) + text[end + 1:]
            else:
                text = above + text[start:]
            continue
        lines = above.splitlines(keepends=True)
        while lines and lines[-1].strip().startswith(("///", "#[")):
            lines.pop()
        while skipped := re.match(r" *(//|#\[).*\n", text[start:]):
            start += skipped.end()
        text = "".join(lines) + text[closing(text, start):].lstrip("\n")
    return text


def without_contracts(text):
    while clause := re.search(r"\n\s*(ensures|requires|total_if|panics_only_if)\b[^{\n]*(?=\{)", text):
        rest = text[braces(text, clause.end()):]
        text = text[:clause.start()] + re.sub(r"^\s*\{", " {", rest)
    return text


def function(text, name):
    """`name` with its signature, its indentation taken off, and one blank before its body. `T::name` is that of `T`."""
    if "::" in name:
        of, name = name.split("::")
        start = re.search(rf"^impl(<.*>)? {of}\b[^\n]*\{{$", text, re.M).start()
        text = text[start:braces(text, start)]
    found = [m.start() for m in re.finditer(rf"^[ \t]*(pub(\([a-z]+\))? )?(const )?fn {name}[(<]", text, re.M)]
    if len(found) != 1:
        sys.exit(f"{name}: {len(found)} functions of that name")
    body = text[found[0]:braces(text, found[0])]
    indent = len(body) - len(body.lstrip())
    body = "\n".join(line[indent:] for line in body.splitlines()).replace("pub(crate) ", "pub ", 1)
    return re.sub(r"\s*\{", " {", body, count=1)


def constant(text, name):
    """The constant `name`, from its first word to its semicolon."""
    start = re.search(rf"^(pub )?(const|static) {name}: ", text, re.M).start()
    return text[start:closing(text, start)]


def struct(text, name):
    """The struct `name`, from its first word to its last brace or its semicolon."""
    start = re.search(rf"^(pub )?struct {name}\b", text, re.M).start()
    return text[start:closing(text, start)]


def without(text, item):
    """The text less `item`, with the comments and attributes above it."""
    at = text.index("\n" + item) + 1
    above = text[:at].splitlines(keepends=True)
    while above[-1].strip().startswith(("///", "#[")):
        above.pop()
    line = text[at:text.index("\n", at)]
    return "".join(above) + text[text.index("\n", at) if line.endswith(";") else braces(text, at):].lstrip("\n")


def whole(theirs, ours, left_out):
    """The difference between two whole files."""
    with open(theirs, encoding="utf-8") as f:
        source = portable(f.read())
    with open(ours, encoding="utf-8") as f:
        proved = without_contracts(f.read())
    for item in left_out:
        source = without(source, item)
    for item in ADDED:
        while "\n" + item in proved:
            proved = without(proved, item)
    proved = re.sub(r"\n *(ghost \w+ =|ghost) \{.*\};(?=\n)", "", re.sub(r" *#!\[dialect\(Rust\)\]\n", "", proved))
    for path, name in PATHS.items():
        proved = proved.replace(path, name)
    texts = [re.sub(r"^ *use .*;$|^// .*$", "", text, flags=re.M).split() for text in (source, proved)]
    return list(difflib.unified_diff(*texts, "leanVM", "proved", lineterm="", n=3))


def body(text, start):
    """What stands between the braces that open after `start`."""
    return text[text.index("{", start) + 1:braces(text, start) - 1].strip()


def bodies(leanvm, encoder):
    """Whether the functions in `sums.rt` have the bodies of leanVM's impls."""
    with open(f"{leanvm}/crates/verifier/src/field.rs", encoding="utf-8") as f:
        source = f.read()
    with open(f"{encoder}/../verifier/src/sums.rt", encoding="utf-8") as f:
        proved = without_contracts(f.read())
    for impl, (method, name) in BODIES.items():
        theirs = body(source, source.index(f"fn {method}<", source.index(impl))).replace("Self::", "E::")
        yield name, theirs == body(proved, proved.index(f"\nfn {name}<"))


def cast(leanvm, encoder):
    """Whether the proved cast is leanVM's at its two types."""
    theirs, ours, name, changes = CAST
    with open(f"{leanvm}/{theirs}", encoding="utf-8") as f:
        source = portable(f.read())
    with open(f"{encoder}/{ours}", encoding="utf-8") as f:
        proved = without_contracts(f.read())
    for old, new in changes.items():
        source = source.replace(old, new)
    return function(source, name) == function(proved, name)


def main(leanvm, encoder):
    failed = False
    patched = os.path.isdir(f"{leanvm}/crates/uninit")
    if not patched:
        # The patch has no such cast.
        failed = not cast(leanvm, encoder)
        print(f"{'DIFFERENT' if failed else 'same     '} {CAST[2]} at the types u128 and F64 ({CAST[0]})")
    for (theirs, ours), names in (FUNCTIONS | PATCHED if patched else FUNCTIONS).items():
        with open(f"{leanvm}/{theirs}", encoding="utf-8") as f:
            source = portable(f.read())
        for theirs_is, ours_is in CHANGES.items():
            source = source.replace(theirs_is, ours_is)
        with open(f"{encoder}/{ours}", encoding="utf-8") as f:
            proved = without_contracts(f.read())
        for name in names:
            same = function(source, name) == function(proved, name)
            failed |= not same
            print(f"{'same     ' if same else 'DIFFERENT'} {name} ({theirs})")
    for name, same in bodies(leanvm, encoder):
        failed |= not same
        print(f"{'same     ' if same else 'DIFFERENT'} the body of {name} for E (crates/verifier/src/field.rs)")
    for (theirs, ours), names in CONSTANTS.items():
        with open(f"{leanvm}/{theirs}", encoding="utf-8") as f, open(f"{encoder}/{ours}", encoding="utf-8") as g:
            source, proved = f.read(), g.read()
        for name in names:
            same = constant(source, name) == constant(proved, name)
            failed |= not same
            print(f"{'same     ' if same else 'DIFFERENT'} the constant {name} ({theirs})")
    for (theirs, ours), names in STRUCTS.items():
        with open(f"{leanvm}/{theirs}", encoding="utf-8") as f, open(f"{encoder}/{ours}", encoding="utf-8") as g:
            source, proved = f.read(), g.read()
        for name in names:
            same = struct(source, name) == struct(proved, name)
            failed |= not same
            print(f"{'same     ' if same else 'DIFFERENT'} the struct {name} ({theirs})")
    for (theirs, ours), left_out in WHOLE.items():
        difference = whole(f"{leanvm}/{theirs}", f"{encoder}/{ours}", left_out)
        failed |= bool(difference)
        print("\n".join(difference) or f"same      the whole file but for what WHOLE lists ({theirs})")
    sys.exit(failed)


main(*sys.argv[1:])
