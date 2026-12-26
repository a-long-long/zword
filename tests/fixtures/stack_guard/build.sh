#!/bin/sh
# build.sh DIR: compile guard.c with a stack protector.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
common="-nostdlib -s -fstack-protector-strong -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-z,max-page-size=4096"
# The PowerPC file is a program: a shared library calls the check through a
# local function without a name.
for name in one three none evaluate report __stack_chk_fail; do
    printf 'void %s(void) {}\n' "$name"
done > "$1/callees.c"
powerpc-linux-gnu-gcc -O2 -shared -fPIC -nostdlib -fno-builtin -Wl,-soname,callees.so "$1/callees.c" -o "$1/callees.so"
for level in O0 O2; do
    shared="-$level -shared -fPIC $common -Wl,-Bsymbolic"
    aarch64-linux-gnu-gcc $shared "$here/guard.c" -o "$1/a64-$level.so"
    arm-linux-gnueabihf-gcc -marm $shared "$here/guard.c" -o "$1/a32-$level.so"
    arm-linux-gnueabihf-gcc -mthumb $shared "$here/guard.c" -o "$1/t32-$level.so"
    powerpc-linux-gnu-gcc -$level -no-pie -fno-pic $common -rdynamic -Wl,-e,buffer "$here/guard.c" "$1/callees.so" -o "$1/ppc32-$level.elf"
done
rm "$1/callees.c" "$1/callees.so"
