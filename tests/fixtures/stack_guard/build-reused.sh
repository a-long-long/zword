#!/bin/sh
# build-reused.sh DIR: assemble the functions with a register used once more.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
common="-nostdlib -shared -s -Wl,--build-id=none -Wl,-z,max-page-size=4096"
aarch64-linux-gnu-gcc $common "$here/reused-a64.s" -o "$1/reused-a64.so"
arm-linux-gnueabihf-gcc $common "$here/reused-a32.s" -o "$1/reused-a32.so"
x86_64-linux-gnu-gcc $common "$here/reused-x64.s" -o "$1/reused-x64.so"
