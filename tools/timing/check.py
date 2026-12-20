"""Finds what the time of each secret-key operation could depend on. tools/timing/check.sh runs it.

It runs `secret_timing` (tests/timing) under Valgrind, with the 32 bytes of the secret key marked as undefined.
Valgrind's Memcheck follows the mark through everything that is computed from the key, and reports each branch and each
address that depends on it. The program itself is not changed, so this works on a proved executable too.

A report isn't a leak if the value is public, or if the scheme calls for it. EXPECTED has each place where that is so,
with the reason. Anything else is printed as NEW, and gives exit status 1."""

import argparse
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATES = HERE.parents[1] / "crates"

# Nothing at all is expected of these.
CLEAN = ["xmss-key", "xmss-large-key", "sphincs-key", "vrf-key", "vrf-prove"]

SEARCH = "search: the scheme tries until a signature fits. What a try hashes is public, but not how many there were"
SHOWN = "public: the signature shows this position, and a verifier computes it again"
CACHE = "public: compares a public key, or a root, with the one given"

# By operation: what a report's place contains, and why it is there. A place is a line of the source, or the name of a
# function where the executable has no line numbers, as Rattle's don't.
EXPECTED = {
    "xmss-cache": {
        "if public_key.public_param != public_param => None": CACHE,
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]": CACHE,
        ".filter(|sk| sk.public_key == *public_key)": CACHE,
        "::eq_in_bulk": CACHE,
    },
    "xmss-sign": {
        "lean_xmss/src/wots.rs: (x.iter().map(|&d| usize::from(d)).sum::<usize>() == TARGET_SUM)": SEARCH,
        "lean_xmss::wots::codeword": SEARCH,
        # The digits of the signature's own codeword: how far along each chain its value is.
        "lean_xmss/src/wots.rs: (start..start + steps).fold(value,": SHOWN,
        "core::array::steps::step_through": SHOWN,
        "core::iter::iterator::Iterator::fold": SHOWN,
    },
    "sphincs-sign": {
        "if OtsKey::of_index(LAYERS - 1, idx).leaf >> KEPT_HEIGHT == 0": SEARCH,
        "if !carry {": SEARCH,
        "lean_sphincs::scheme::next_randomizer": SEARCH,
        "lean_sphincs/src/wots.rs: (x.iter().map(|&d| usize::from(d)).sum::<usize>() == TARGET_SUM)": SEARCH,
        "lean_sphincs::wots::codeword": SEARCH,
        # The leaf of each FORS tree, from the digest that a verifier computes too.
        "secret: secrets[s],": SHOWN,
        "path: core::array::from_fn(|z| levels[z][(s >> z) ^ 1]),": SHOWN,
        "let opening = ForsTreeOpening {": SHOWN,
        "core::iter::iterator::Iterator::collect": SHOWN,
        # The leaf in each layer's tree, from the same digest.
        "*node = levels[z][(ots.leaf as usize >> z) ^ 1];": SHOWN,
        'assert!(leaf >> KEPT_HEIGHT == 0, "a kept top leaf");': SHOWN,
        "*node = self.kept[z][(leaf as usize >> z) ^ 1];": SHOWN,
        "impl-LeanSphincsExpandedSecretKey::sign::closure": SHOWN,
        "impl-TopTree::path": SHOWN,
        # The digits of each layer's codeword.
        "lean_sphincs/src/wots.rs: (start..start + steps).fold(value,": SHOWN,
        "core::array::steps::step_through": SHOWN,
        "core::iter::iterator::Iterator::fold": SHOWN,
        "impl-LeanSphincsExpandedSecretKey::sign": SEARCH,
    },
    "vrf-cache": {
        "(key.root() == *root && opens(first_slot) && opens(last_slot))": CACHE,
        "keccak256::path_fold(leaf, slot as usize, &proof[1..], |_, _, [left, right]| {": CACHE,
        "::eq_in_bulk": CACHE,
    },
}


def place(frames):
    """The innermost line in `crates/`, or else the innermost function that isn't the program's own."""
    for frame in frames:
        if line := re.search(r"\((\w+/src/[\w/]+\.rs):(\d+)\)", frame):
            file, number = line[1], int(line[2])
            return f"{file}: {(CRATES / file).read_text().splitlines()[number - 1].strip()}"
    return re.sub(r" \(.*", "", frames[0])


def reports(log):
    """What Memcheck reported after the key was marked: a kind and the place, for each."""
    text = re.sub(r"^==\d+== ?", "", log, flags=re.M)
    before, marked, after = text.partition("MARKED 32 BYTES")
    if not marked:
        raise RuntimeError("the key was not marked")
    lines = after.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"(Conditional jump|Use of uninitialised|Syscall param|Invalid|Jump to|Source and|Argument)", line):
            frames = []
            for frame in lines[i + 1 :]:
                if not (frame := re.match(r"\s+(?:at|by) 0x[0-9A-F]+: (.*)", frame)):
                    break
                frames.append(frame[1])
            yield line.split(" depends")[0].split(" of size")[0], place(frames)


def run(program, operation, key):
    """The reports of one run, once it is clear that the mark reached the output and that the output is right."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "key").write_bytes(key)
        with open(folder / "key") as stdin:
            subprocess.run([program, operation, folder / "right"], stdin=stdin, check=True)
        gdb_server = f"--vgdb-prefix={folder}/vgdb"
        # Without debug information, as in Rattle's executables, only the innermost function is right. The others are
        # whatever the stack holds, and Valgrind would take them for millions of different reports.
        callers = 60 if b".debug_line" in program.read_bytes() else 1
        valgrind = ["valgrind", "--vgdb=yes", "--vgdb-error=0", gdb_server, "--error-limit=no"]
        valgrind += ["--default-suppressions=no", f"--num-callers={callers}", "--read-inline-info=yes"]
        valgrind += ["--fullpath-after=/crates/"]
        valgrind += [f"--log-file={folder}/log"]
        with open(folder / "key") as stdin, open(folder / "stderr", "w") as stderr:
            process = subprocess.Popen([*valgrind, program, operation, folder / "output"], stdin=stdin, stderr=stderr)
        try:
            while not list(folder.glob("vgdb*")) and process.poll() is None:
                time.sleep(0.1)
            attach = f"target remote | vgdb {gdb_server} --pid={process.pid}"
            gdb = ["gdb", "-q", "-batch", "-iex", "set confirm off", "-iex", "set auto-solib-add off"]
            gdb += ["-ex", attach, "-x", HERE / "mark.py", program]
            done = subprocess.run(gdb, capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL)
            if "marked 32 bytes" not in done.stdout:
                raise RuntimeError(f"gdb could not mark the key:\n{done.stdout}{done.stderr}")
            if process.wait(timeout=3600):
                raise RuntimeError(f"exit status {process.returncode}")
        finally:
            process.kill()
        if (folder / "output").read_bytes() != (folder / "right").read_bytes():
            raise RuntimeError("another output than without Valgrind")
        found = list(reports((folder / "log").read_text()))
    written = [report for report in found if report[0].startswith("Syscall param write")]
    if not written:
        raise RuntimeError("the mark did not reach the output")
    return [report for report in found if report not in written]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("program", type=Path, help="secret_timing, as cargo or Rattle builds it")
    parser.add_argument("--keys", type=int, default=3, help="how many random keys to try")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    options = parser.parse_args()
    draw = random.Random(options.seed)
    keys = [draw.randbytes(32) for _ in range(options.keys)]
    operations = [*CLEAN, *EXPECTED]
    new = 0
    with ThreadPoolExecutor(options.jobs) as pool:
        program = options.program.resolve()
        runs = {operation: [pool.submit(run, program, operation, key) for key in keys] for operation in operations}
        for operation, results in runs.items():
            places = defaultdict(set)
            for result in results:
                for kind, where in result.result():
                    places[where].add(kind)
            if not places:
                print(f"{operation}: nothing depends on the key")
                continue
            print(f"{operation}:")
            for where, kinds in places.items():
                reasons = [why for text, why in EXPECTED.get(operation, {}).items() if text in where]
                new += not reasons
                print(f"  {where}\n    {reasons[0] if reasons else 'NEW: ' + ', '.join(sorted(kinds))}")
    print(f"timing: {len(operations)} operations with {len(keys)} keys each, {new} new places")
    sys.exit(new > 0)


if __name__ == "__main__":
    main()
