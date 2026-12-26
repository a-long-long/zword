#!/bin/sh
# Rebuild the stripped ARM32 mode fixtures (WSL Ubuntu 24.04: Ubuntu clang
# 18.1.3 and LLD 18.1.3; arm-linux-gnueabihf-gcc 13.3.0 with Binutils 2.42).
# See README.md.
set -eu
cd "$(dirname "$0")"
clang --target=thumbv7m-none-eabi -mcpu=cortex-m3 -O1 -ffreestanding -nostdlib \
    -fuse-ld=lld -Wl,-T,cortex_m.ld -Wl,--build-id=none -Wl,-z,max-page-size=0x100 -o cortex-m.elf cortex_m.c
arm-linux-gnueabihf-gcc -march=armv7-a+fp -O1 -ffreestanding -nostdlib -static \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none -o cortex-a.elf cortex_a.c
for f in cortex-m.elf cortex-a.elf; do
    # The symbolized link is the reference; the fixture itself is stripped.
    llvm-readelf -h -S -s -A "$f" > "$f.readelf.txt"
    llvm-objdump -d --triple=$( [ "$f" = cortex-m.elf ] && echo thumbv7m || echo armv7a ) "$f" > "$f.objdump.txt"
    llvm-strip --strip-all "$f"
done
arm-linux-gnueabihf-gcc -march=armv7-a+fp -O1 -ffreestanding -nostdlib -fPIE -pie \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-z,norelro -Wl,--hash-style=gnu \
    -o cortex-a-pie.elf cortex_a_pie.c
llvm-readelf -h -S -s -r -A cortex-a-pie.elf > cortex-a-pie.elf.readelf.txt
llvm-objdump -d --triple=armv7a cortex-a-pie.elf > cortex-a-pie.elf.objdump.txt
llvm-strip --strip-all cortex-a-pie.elf
arm-linux-gnueabihf-gcc -march=armv7-a+fp -marm -O2 -ffreestanding -nostdlib -fno-pic -mword-relocations -pie \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-z,norelro -Wl,--hash-style=gnu \
    -Wl,-e,_start -o cortex-a-vectors.elf cortex_a_vectors.S cortex_a_vectors.c
llvm-readelf -h -S -s -r -A cortex-a-vectors.elf > cortex-a-vectors.elf.readelf.txt
llvm-objdump -d --triple=armv7a cortex-a-vectors.elf > cortex-a-vectors.elf.objdump.txt
llvm-strip --strip-all cortex-a-vectors.elf
arm-linux-gnueabihf-gcc -march=armv7-a+fp -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
    -o cortex-a-branches.elf cortex_a_branches.S
llvm-readelf -h -S -s -A cortex-a-branches.elf > cortex-a-branches.elf.readelf.txt
llvm-objdump -d --triple=armv7a cortex-a-branches.elf > cortex-a-branches.elf.objdump.txt
llvm-strip --strip-all cortex-a-branches.elf
arm-linux-gnueabihf-gcc -march=armv7-a+fp -marm -O1 -ffreestanding -nostdlib -static -fno-pic -mword-relocations \
    -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,_start -o cortex-a-uniform.elf cortex_a_uniform.c
llvm-readelf -h -S -s -A cortex-a-uniform.elf > cortex-a-uniform.elf.readelf.txt
llvm-objdump -d --triple=armv7a cortex-a-uniform.elf > cortex-a-uniform.elf.objdump.txt
llvm-strip --strip-all cortex-a-uniform.elf
