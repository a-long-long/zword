#!/bin/sh
# Clang and LLD 18. The header gets the flags of the PlayStation 2 ABI2.
set -e
clang-18 --target=mips64el-linux-gnuabin32 -march=mips3 -mabi=n32 -O2 -fno-pic \
  -mno-abicalls -G0 -ffreestanding -c code.c -o code.o
ld.lld-18 -N -static --build-id=none -Ttext=0x100000 code.o -o r5900.elf
printf '\000' | dd of=r5900.elf bs=1 seek=7 conv=notrunc 2> /dev/null
printf '\040\000\222\040' | dd of=r5900.elf bs=1 seek=36 conv=notrunc 2> /dev/null
rm code.o
