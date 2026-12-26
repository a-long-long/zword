#!/bin/sh
# Rebuild the Wii U test files. Ubuntu 24.04: clang 18, lld 18 and
# gcc-powerpc-linux-gnu 13.3 with binutils 2.42.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
common="-O2 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables -fno-stack-protector"
powerpc-linux-gnu-as -mregnames imports.s -o "$work/imports.o"
# GNU: small data through r13 and r2 (R_PPC_EMB_SDA21).
powerpc-linux-gnu-gcc $common -mcpu=750 -meabi -msdata=eabi -mno-relocatable -c demo.c -o "$work/gnu.o"
powerpc-linux-gnu-ld -q -n --no-relax -T link.ld "$work/gnu.o" "$work/imports.o" -o demo-gnu.elf
# LLVM: another compiler and linker for the same source.
clang --target=powerpc-none-eabi -mcpu=750 $common -c demo.c -o "$work/llvm.o"
ld.lld -q -n -T link.ld "$work/llvm.o" "$work/imports.o" -o demo-llvm.elf
python3 make_rpx.py demo-gnu.elf demo-gnu.rpx --hide checksum
python3 make_rpx.py demo-llvm.elf demo-llvm.rpl --rpl
python3 make_rpx.py demo-llvm.elf demo-partial.rpx --extra 251@countdown --extra 68@small_counter
