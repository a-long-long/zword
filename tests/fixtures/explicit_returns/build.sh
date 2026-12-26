#!/bin/sh
# Rebuilds the explicit-returns fixtures into the directory given as $1.
# Needs GCC (x86-64), Clang and LLD (the AArch64 file is cross-linked with
# LLD, so no AArch64 GCC or sysroot is needed). The checked files were built
# with GCC 13.3.0, GNU ld 2.42 and Clang/LLD 18.1.3 on Ubuntu 24.04.
# Nothing of a C library is linked in: `libc_stub.c` gives the linker the
# imported names.
set -eu
out=${1:?usage: build.sh <output directory>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
free="-nostdlib -ffreestanding -fno-builtin -fasynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,main -Wl,--eh-frame-hdr"
a64="--target=aarch64-linux-gnu -fuse-ld=lld"
a64be="--target=aarch64_be-linux-gnu -fuse-ld=lld"

gcc -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/x64-libc.so.6" "$here/libc_stub.c"
clang $a64 -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/a64-libc.so.6" "$here/libc_stub.c"
clang $a64be -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/a64be-libc.so.6" "$here/libc_stub.c"

gcc $free -O2 -fno-reorder-functions -fPIE -pie -o "$out/returns-gcc-O2.x64" "$here/returns.c" "$tmp/x64-libc.so.6"
clang $a64 $free -O2 -fPIE -pie -o "$out/returns-clang-O2.a64" "$here/returns.c" "$tmp/a64-libc.so.6"
# The same source for a big-endian image, whose sweep plans another key.
clang $a64be $free -O2 -fPIE -pie -o "$out/returns-clang-O2.a64be" "$here/returns.c" "$tmp/a64be-libc.so.6"
# A result no caller reads; it imports nothing.
clang $a64 $free -O2 -fPIE -pie -o "$out/ignored-clang-O2.a64" "$here/ignored.c"
# From inside the output directory, so the listings name no build path.
cd "$out"
objdump -d --no-show-raw-insn returns-gcc-O2.x64 > returns-gcc-O2.x64.objdump.txt
llvm-objdump -d --no-show-raw-insn returns-clang-O2.a64 > returns-clang-O2.a64.objdump.txt
llvm-objdump -d --no-show-raw-insn returns-clang-O2.a64be > returns-clang-O2.a64be.objdump.txt
llvm-objdump -d --no-show-raw-insn ignored-clang-O2.a64 > ignored-clang-O2.a64.objdump.txt
