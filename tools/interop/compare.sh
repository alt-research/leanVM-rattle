#!/bin/bash
# tools/interop/compare.sh [--cases 100] [--seed 1] [--jobs N]: compares this port's signatures and VRF, as rustc builds
# it, with code outside this repository, on random keys and messages. compare.py says what that code is.
#
# It downloads two Python files from GitHub, at the commits whose known answers the port's tests use, and py-lean-pq
# from PyPI, each checked against its SHA-256 (requirements.txt for the package). It needs curl, Python 3.11 or newer
# with venv, and an x86-64 or arm64 processor. What it downloads and builds goes to `target/interop`. It exits with 1
# if there is any difference.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$PWD/target/interop
mkdir -p "$work/reference"

# fetch REPOSITORY COMMIT PATH SHA256
fetch() {
  local to=$work/reference/${3##*/}
  echo "$4  $to" | shasum -a 256 -c --status 2> /dev/null && return
  curl -sSfL -o "$to" "https://raw.githubusercontent.com/$1/$2/$3"
  echo "$4  $to" | shasum -a 256 -c
}
fetch ethereum/lean-xmss 3b90ffe0b12ca3686240cb4024d1c30a3e7bc345 evm/xmss.py \
  6f73b6b06c5944654752e751cb163ca080553f2ef946f4c392eae47780930474
fetch ethereum/lean-sphincs d06a1ad1e1173ff2a8fcdcfd7233e633ab85423f evm/sphincs.py \
  d6fab46e5a78d1fffe5c4c21644849a7136e82b73b13c361567d2594a171f27e

[ -x "$work/venv/bin/pip" ] || python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q --disable-pip-version-check --only-binary :all: --require-hashes \
  -r tools/interop/requirements.txt

CARGO_TARGET_DIR=$work/cargo cargo build -q --release --manifest-path tools/interop/Cargo.toml
PORT=$work/cargo/release/interop PYTHONPATH=$work/reference \
  "$work/venv/bin/python" tools/interop/compare.py "$@"
