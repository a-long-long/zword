#!/bin/bash
# Copy the worktree to a Linux-native directory (builds on /mnt/c are slow)
# and build the fuzzer there.
#   sync.sh            copy and build
#   sync.sh --lock     copy, then rewrite fuzz-local/Cargo.lock offline
set -e
export PATH=$HOME/.cargo/bin:$PATH
HERE=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${ZFUZZ_HOME:-/root/zfuzz}
mkdir -p "$DEST/src" "$DEST/patched"
# Keep the patched files of the last sync, so a file whose patched content
# did not change keeps its time stamp and cargo does not rebuild zword.
for p in "$HERE"/fuzz-local/findings/patches/*.patch; do
  for f in $(sed -n 's#^+++ b/##p' "$p"); do
    [ -f "$DEST/src/$f" ] && mkdir -p "$(dirname "$DEST/patched/$f")" && cp -p "$DEST/src/$f" "$DEST/patched/$f"
  done
done
rsync -a --delete --exclude .git --exclude target \
  --exclude '/fuzz-local/findings' --exclude '/fuzz-local/target' \
  --exclude '/fuzz/Cargo.lock' --exclude '/fuzz/corpus' --exclude '/fuzz/artifacts' \
  "$HERE/" "$DEST/src/"
# The patches under fuzz-local/findings/patches target the old bf9cf70b
# campaign tree. Their fixes are already in the current tree; applying them
# again duplicates code (types_debug.patch redefines max_expansion). Opt in
# only when reproducing that original campaign.
if [ "${ZFUZZ_APPLY_PATCHES:-0}" = "1" ]; then
  for p in "$HERE"/fuzz-local/findings/patches/*.patch; do
    [ -f "$p" ] || continue
    # A Windows checkout has CRLF files; the patches are LF.
    for f in $(sed -n 's#^+++ b/##p' "$p"); do tr -d '\r' <"$DEST/src/$f" >"$DEST/src/$f.lf" && mv "$DEST/src/$f.lf" "$DEST/src/$f"; done
    (cd "$DEST/src" && patch -s -p1 --forward <"$p") || echo "patch failed: $p"
    for f in $(sed -n 's#^+++ b/##p' "$p"); do
      cmp -s "$DEST/src/$f" "$DEST/patched/$f" 2>/dev/null && touch -r "$DEST/patched/$f" "$DEST/src/$f"
    done
  done
fi
cd "$DEST/src/fuzz-local"
if [ "$1" = "--lock" ]; then
  taskset -c 8-19 cargo metadata --offline --format-version 1 >/dev/null
  cp Cargo.lock "$HERE/fuzz-local/Cargo.lock"
  exit 0
fi
CARGO_TARGET_DIR="$DEST/target" nice -n 19 taskset -c 8-11 \
  cargo build --offline --locked --profile fuzz -j 2 "$@" 2>&1 |
  grep -v '^\s*Compiling\|^\s*Fresh' | tail -${ZFUZZ_TAIL:-80}
