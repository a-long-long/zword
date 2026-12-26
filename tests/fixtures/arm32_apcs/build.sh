#!/bin/sh
# Rebuild the ARM32 APCS frame fixtures (WSL Ubuntu 24.04:
# arm-linux-gnueabihf-gcc 13.3.0 with Binutils 2.42). See README.md.
set -eu
cd "$(dirname "$0")"
CC=arm-linux-gnueabihf-gcc
BASE="-march=armv7-a -marm -mfloat-abi=soft -mabi=aapcs-linux -fno-pic -fno-pie -ffreestanding \
    -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-common -fno-inline -g0 -w"
FRAME="-mapcs-frame -fno-omit-frame-pointer -mno-sched-prolog"
$CC $BASE -c stubs.S -o stubs.o
for opt in O0 O2; do
    $CC $BASE -$opt $FRAME -c apcs.c -o apcs-$opt.o
    $CC $BASE -$opt $FRAME -pg -c apcs.c -o pg-$opt.o
    for kind in apcs pg; do
        $CC -nostdlib -static -Wl,--build-id=none -Wl,-Ttext=0x10000 -Wl,-z,max-page-size=0x1000 \
            -Wl,-e,_start $kind-$opt.o stubs.o -o $kind-$opt.elf
        arm-linux-gnueabihf-objdump -d $kind-$opt.elf > $kind-$opt.elf.objdump.txt
        arm-linux-gnueabihf-objdump -dr $kind-$opt.o > $kind-$opt.o.objdump.txt
    done
done
rm stubs.o
# Calls that only look like profiling calls, and frame loads without a
# frame push (idiom.c, idiom.S).
$CC $BASE -O2 $FRAME -c idiom.c -o idiom-c.o
$CC $BASE -c idiom.S -o idiom-s.o
$CC -nostdlib -static -Wl,--build-id=none -Wl,-Ttext=0x10000 -Wl,-z,max-page-size=0x1000 \
    -Wl,-e,_start idiom-c.o idiom-s.o -o idiom.elf
arm-linux-gnueabihf-objdump -d idiom.elf > idiom.elf.objdump.txt
rm idiom-c.o idiom-s.o
