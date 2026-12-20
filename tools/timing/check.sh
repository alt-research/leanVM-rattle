#!/bin/bash
# tools/timing/check.sh [PROGRAM] [--keys 3] [--seed 1] [--jobs N]: what the time of the operations with a secret key
# could depend on, according to Valgrind. check.py says how. PROGRAM is tests/timing, as Rattle builds it:
#
#   bazel build //tests/timing:secret_timing
#   tools/timing/check.sh bazel-bin/tests/timing/secret_timing.verdict
#
# Without one, it builds the program with cargo. It needs x86-64 Linux with Valgrind, gdb and Python 3.11 or newer. It
# exits with 1 if a branch or an address depends on the key in a place that check.py doesn't expect.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $# = 0 || $1 = -* ]]; then
  # The line numbers are for the report, and don't change the code.
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only cargo build -q --release -p secret_timing --target-dir target/timing
  set -- target/timing/release/secret_timing "$@"
fi
python3 tools/timing/check.py "$@"
