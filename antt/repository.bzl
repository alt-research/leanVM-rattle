"""leanVM's own source, for Rattle to prove.

The files are leanVM's, at one commit, by the checksum of its archive. This adds a BUILD file and a proof file to each
crate that is to be proved, and applies the patches in `patches/`, which name every line of leanVM that is changed.
The guest program goes into its crate in parts, for `patches/aggregation.patch` to join.
"""

_BUILD = """load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "{name}",
    const_eval = True,
    crate_features = {features},
    # The verdict of a program has the proofs of every crate in it. On its own, a crate would be proved with its tests,
    # and some of leanVM's read files that Rattle doesn't let a crate read, outside its src/.
    proves_on_build = False,
    deps = {deps},
)
"""

# The longest string constant that Rattle can prove anything about has 65,536 bytes.
_PART = 60000

def _cut(text):
    """Cuts a text into parts of at most `_PART` bytes, each of whole lines."""
    parts, size = [[]], 0
    for line in text.splitlines(True):
        if size + len(line) > _PART:
            parts.append([])
            size = 0
        parts[-1].append(line)
        size += len(line)
    return ["".join(part) for part in parts]

def _leanvm_impl(ctx):
    ctx.download_and_extract(
        url = "https://github.com/leanEthereum/leanVM/archive/%s.tar.gz" % ctx.attr.commit,
        sha256 = ctx.attr.sha256,
        strip_prefix = "leanVM-" + ctx.attr.commit,
    )
    for patch in ctx.attr.patches:
        ctx.patch(patch, strip = 1)
    for i, part in enumerate(_cut(ctx.read("guests/lean_ethereum.py"))):
        ctx.file("crates/aggregation/src/guest/%d.py" % i, part, executable = False, legacy_utf8 = False)
    ctx.symlink(ctx.attr.tracing, "crates/tracing/src/lib.rs")
    ctx.file("BUILD.bazel", "")
    for name, below in ctx.attr.crates.items():
        deps = ["@rattle//library/std"] + ["//crates/" + dep for dep in below]
        ctx.file("crates/%s/BUILD.bazel" % name, _BUILD.format(
            name = name.split("/")[-1],
            deps = json.encode(deps),
            features = json.encode(["std"] if name in ctx.attr.with_std else []),
        ))
        ctx.symlink(ctx.attr.proofs, "crates/%s/proofs/Lib.antt" % name)

leanvm_repository = repository_rule(
    implementation = _leanvm_impl,
    attrs = {
        "commit": attr.string(mandatory = True),
        "crates": attr.string_list_dict(doc = "The crates to prove, each with those of leanVM that it uses.", mandatory = True),
        "patches": attr.label_list(allow_files = [".patch"]),
        "proofs": attr.label(doc = "The proof file that each crate gets.", allow_single_file = [".antt"], mandatory = True),
        "sha256": attr.string(mandatory = True),
        "tracing": attr.label(doc = "What stands in for the crate `tracing`.", allow_single_file = [".rs"], mandatory = True),
        "with_std": attr.string_list(doc = "The crates with a feature `std`, which leanVM's own build turns on."),
    },
)
