#!/bin/sh
# Rebuilds the images. Ubuntu 24.04: arm-linux-gnueabihf-gcc 13.3.0 with Binutils 2.42.
set -eu
cd "$(dirname "$0")"
image() { # NAME FLAGS
    name=$1; shift
    arm-linux-gnueabihf-gcc -O2 -ffreestanding -fno-ident -fno-asynchronous-unwind-tables -mfloat-abi=soft "$@" \
        -nostdlib -Wl,--build-id=none -Wl,-e,start -Wl,-z,max-page-size=4096 -o "$name.elf" strings.c
}
fixed="-fno-pic -no-pie -static"
shared="-fPIE -static-pie"
image thumb-shared -mthumb -march=armv7-a $shared
image thumb-fixed -mthumb -march=armv7-a $fixed
image a32-shared -marm -march=armv7-a $shared
image a32-fixed -marm -march=armv7-a $fixed
image a32-fixed-pool -marm -march=armv5te $fixed
