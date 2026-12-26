#!/bin/sh
# build.sh DIR: compile shared.c for A32, Thumb-2 and AArch64 at each level.
# -fno-ipa-ra: a caller must not rely on what its callee happens to keep.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
for level in O0 O1 O2 Os; do
    flags="-$level -shared -nostdlib -fno-stack-protector -fno-ipa-ra -Wl,--build-id=none -Wl,-Bsymbolic"
    arm-linux-gnueabihf-gcc -marm $flags "$here/shared.c" -o "$1/a32-$level.elf"
    arm-linux-gnueabihf-gcc -mthumb $flags "$here/shared.c" -o "$1/t32-$level.elf"
    aarch64-linux-gnu-gcc $flags "$here/shared.c" -o "$1/a64-$level.elf"
done
