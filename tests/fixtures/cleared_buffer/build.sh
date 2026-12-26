#!/bin/sh
# build.sh DIR: compile cleared.c for both CPUs.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
for level in O2 Os; do
    clang-18 --target=aarch64-linux-gnu -$level -fPIC -shared -nostdlib -fuse-ld=lld-18 -fno-stack-protector -o "$1/a64-$level.so" "$here/cleared.c"
    clang-18 --target=x86_64-linux-gnu -$level -fPIC -shared -nostdlib -fuse-ld=lld-18 -fno-stack-protector -o "$1/x64-$level.so" "$here/cleared.c"
done
