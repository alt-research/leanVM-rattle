#!/bin/bash
# tools/guest.sh: downloads the compiled guest of the aggregation (12 MB) from leanVM's release into guest/compiled.txt.
#
# The hash in the file's name is the one that `crates/aggregation/src/guest.rs` checks each time it reads the file, so a
# wrong download is refused there.
set -euo pipefail
cd "$(dirname "$0")/.."
digest=$(sed -n 's/^const COMPILED_GUEST_DIGEST: &str = "\([0-9a-f]\{64\}\)";$/\1/p' crates/aggregation/src/guest.rs)
[ -n "$digest" ]
mkdir -p guest
curl -fsSL --retry 3 --connect-timeout 10 --max-time 300 -o guest/compiled.txt.part \
  "https://github.com/leanEthereum/leanVM/releases/download/compiled-guests/guest-$digest.txt"
mv guest/compiled.txt.part guest/compiled.txt
echo "guest/compiled.txt: $(wc -c < guest/compiled.txt) bytes"
