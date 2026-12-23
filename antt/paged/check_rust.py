#!/usr/bin/env python3
"""Exercise the pinned serial executor in a temporary Rust workspace."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
EXECUTOR = Path("crates/prover/lean_vm_core/src/cpu/execute.rs")
SOURCE = "ae8fa272efcf138904941d84871a4fa4bbc2e5c3b998436fd423cc3a0e05eb5f"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("leanvm", type=Path, help="root of the official leanVM checkout at 9c35d8392")
    root = parser.parse_args().leanvm.resolve()
    if not (root / EXECUTOR).is_file():
        parser.error(f"Expected the official leanVM executor at {root / EXECUTOR}")
    tests = (HERE / "official.rs").read_text()
    with tempfile.TemporaryDirectory(prefix="leanisa-paged-") as directory:
        tmp = Path(directory)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(root / name, tmp / name)
        for name in (".cargo", "bench", "crates"):
            shutil.copytree(root / name, tmp / name, ignore=shutil.ignore_patterns("target"))
        # The tests need the private page table and store method.
        source = tmp / EXECUTOR
        if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE:
            raise SystemExit("The executor changed. Review the memory proof before updating its pin.")
        with source.open("a") as module:
            module.write("\n" + tests)
        command = [
            "rustup", "run", os.environ.get("RUSTUP_TOOLCHAIN", "nightly-2026-08-15"),
            "cargo", "test", "--release", "--locked", "--offline", "-p", "lean_vm_core",
            "--lib", "cpu::execute::paged_memory::", "--", "--test-threads=1",
        ]
        result = subprocess.run(command, cwd=tmp, env=dict(os.environ, CARGO_TARGET_DIR=str(tmp / "target")),
                                text=True, stdout=subprocess.PIPE)
        print(result.stdout, end="")
        result.check_returncode()
        count = tests.count("#[test]")
        if not count or f"test result: ok. {count} passed;" not in result.stdout:
            raise SystemExit("The Rust test harness did not run every paged memory test")


if __name__ == "__main__":
    main()
