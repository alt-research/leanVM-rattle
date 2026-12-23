#!/usr/bin/env python3
"""Check the link method against leanVM and optionally run the native regression tests."""

import argparse
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
EXECUTOR = Path("crates/prover/lean_vm_core/src/cpu/execute.rs")
SOURCE = "ae8fa272efcf138904941d84871a4fa4bbc2e5c3b998436fd423cc3a0e05eb5f"


def method(source):
    # The pinned function has a one-line signature and no nested block at the
    # indentation of its closing brace. Ignore visibility and the three contracts.
    found = re.findall(
        r"^    (?:pub )?(fn link\([^\n]*?\))"
        r"(?:\n        (?:requires|ensures) \{[^{}\n]*\})*"
        r"\s*(\{.*?^    \})$", source, re.M | re.S,
    )
    if len(found) != 1:
        raise SystemExit(f"Expected one link method, found {len(found)}")
    signature, body = found[0]
    return signature + " " + body


def check_source(root):
    original = (root / EXECUTOR).read_bytes()
    if hashlib.sha256(original).hexdigest() != SOURCE:
        raise SystemExit("The executor changed. Review the proof before updating the pin.")
    if method(original.decode()) != method((HERE / "src/lib.rt").read_text()):
        raise SystemExit("The checked link method differs from leanVM.")
    print("The link signature and body match leanVM at 9c35d8392.", flush=True)


def run_tests(root):
    tests = (HERE / "official.rs").read_text()
    with tempfile.TemporaryDirectory(prefix="leanisa-linked-") as directory:
        tmp = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(root / name, tmp / name)
        for name in (".cargo", "bench", "crates"):
            shutil.copytree(root / name, tmp / name, ignore=shutil.ignore_patterns("target"))
        # The tests need the private link map and memory methods.
        source = tmp / EXECUTOR
        if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE:
            raise SystemExit("The executor changed. Review the link proof before updating its pin.")
        with source.open("a") as module:
            module.write("\n" + tests)
        command = [
            "rustup", "run", os.environ.get("RUSTUP_TOOLCHAIN", "nightly-2026-08-15"),
            "cargo", "test", "--release", "--locked", "--offline", "-p", "lean_vm_core",
            "--lib", "cpu::execute::linked_cells::", "--", "--test-threads=1",
        ]
        result = subprocess.run(command, cwd=tmp, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "target")),
                                text=True, stdout=subprocess.PIPE)
        print(result.stdout, end="")
        result.check_returncode()
        count = tests.count("#[test]")
        if not count or f"test result: ok. {count} passed;" not in result.stdout:
            raise SystemExit("The Rust test harness did not run every linked cell test")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("leanvm", type=Path, help="root of the official leanVM checkout at 9c35d8392")
    parser.add_argument("--rust", action="store_true", help="run the tests on a temporary copy of leanVM")
    args = parser.parse_args()
    root = args.leanvm.resolve()
    if not (root / EXECUTOR).is_file():
        parser.error(f"Expected the official leanVM executor at {root / EXECUTOR}")
    check_source(root)
    if args.rust:
        run_tests(root)
