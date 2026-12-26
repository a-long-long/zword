#!/bin/sh
# Rebuild the ARM32 kernel-module-shaped fixtures (WSL Ubuntu 24.04:
# arm-linux-gnueabihf-gcc 13.3.0 with Binutils 2.42). See README.md.
set -eu
cd "$(dirname "$0")"
CC=arm-linux-gnueabihf-gcc
LD=arm-linux-gnueabihf-ld
BASE="-march=armv7-a -mfloat-abi=soft -mabi=aapcs-linux -fno-pic -fno-pie -ffreestanding \
    -fno-stack-protector -fno-common -fno-strict-aliasing -fno-dwarf2-cfi-asm -g0 -w -O2"
# CONFIG_FRAME_POINTER and CONFIG_FUNCTION_TRACER: APCS frames, mcount calls.
ARM="-marm -mapcs-frame -fno-omit-frame-pointer -mno-sched-prolog -pg \
    -fno-asynchronous-unwind-tables -fno-unwind-tables"
# CONFIG_THUMB2_KERNEL (with CONFIG_ARM_UNWIND): Thumb-2 and unwind tables.
THUMB="-mthumb -funwind-tables -pg"
build() {
    name=$1
    shift
    $CC $BASE "$@" -c kmod.c -o $name.o
    $CC $BASE "$@" -c kmod.mod.c -o $name.mod.o
    $LD -r $name.o $name.mod.o -o $name.ko
    arm-linux-gnueabihf-objdump -dr $name.ko > $name.ko.objdump.txt
    arm-linux-gnueabihf-readelf -SsrW $name.ko > $name.ko.readelf.txt
    rm $name.o $name.mod.o
}
# -mlong-calls (kernels without CONFIG_ARM_MODULE_PLTS build modules this
# way): no BL to an undefined symbol. ARMv7 loads the address with
# movw/movt, ARMv5 from a literal pool; both call through the register.
LONG="-marm -mlong-calls -fno-asynchronous-unwind-tables -fno-unwind-tables"
build kmod-arm $ARM
build kmod-thumb $THUMB
build kmod-longcalls $LONG
build kmod-longcalls-v5 $LONG -march=armv5te
