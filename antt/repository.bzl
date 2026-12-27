"""leanVM's own source, for Rattle to prove.

The files are leanVM's, at one commit, by the checksum of its archive. `safe-mode.patch` adds a build mode to them, the
feature `safe`, and that is the mode that Rattle builds. This rule then adds a BUILD file and a proof file to each crate
that is to be proved. `tracing.rs` takes the place of the crate `tracing`, which isn't leanVM's.
"""

_BUILD = """load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "{name}",
    const_eval = True,
    crate_env = {env},
    crate_features = {features},
    # The verdict of a program has the proofs of every crate in it. On its own, a crate would be proved with its tests,
    # and some of leanVM's read files that Rattle doesn't let a crate read, outside its src/.
    proves_on_build = False,
    deps = {deps},
)
"""

def _leanvm_impl(ctx):
    ctx.download_and_extract(
        url = "https://github.com/leanEthereum/leanVM/archive/%s.tar.gz" % ctx.attr.commit,
        sha256 = ctx.attr.sha256,
        strip_prefix = "leanVM-" + ctx.attr.commit,
    )
    ctx.patch(ctx.attr.patch, strip = 1)
    ctx.symlink(ctx.attr.tracing, "crates/tracing/src/lib.rs")
    ctx.file("BUILD.bazel", "")

    # What leanVM's build script tells the crate `aggregation`: where the compiled guest is, and its hash. The proved
    # program looks for the file from the folder that it runs in.
    digests = dict([line.split(" ") for line in ctx.read("guest/digests.txt").splitlines()])
    env = {"aggregation": {
        "LEANVM_COMPILED_GUEST_DIGEST": digests["compiled"],
        "LEANVM_COMPILED_GUEST_PATH": "guest/compiled.txt",
    }}
    for name, below in ctx.attr.crates.items():
        deps = ["@rattle//library/std"] + ["//crates/" + dep for dep in below]
        ctx.file("crates/%s/BUILD.bazel" % name, _BUILD.format(
            name = name.split("/")[-1],
            deps = json.encode(deps),
            env = json.encode(env.get(name, {})),
            features = json.encode(["safe"] + (["std"] if name in ctx.attr.with_std else [])),
        ))
        ctx.symlink(ctx.attr.proofs, "crates/%s/proofs/Lib.antt" % name)

leanvm_repository = repository_rule(
    implementation = _leanvm_impl,
    attrs = {
        "commit": attr.string(mandatory = True),
        "crates": attr.string_list_dict(doc = "The crates to prove, each with those of leanVM that it uses.", mandatory = True),
        "patch": attr.label(doc = "The change that adds the feature `safe`.", allow_single_file = [".patch"], mandatory = True),
        "proofs": attr.label(doc = "The proof file that each crate gets.", allow_single_file = [".antt"], mandatory = True),
        "sha256": attr.string(mandatory = True),
        "tracing": attr.label(doc = "What stands in for the crate `tracing`.", allow_single_file = [".rs"], mandatory = True),
        "with_std": attr.string_list(doc = "The crates with a feature `std`, which leanVM's own build turns on."),
    },
)
