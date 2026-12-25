#!/bin/sh
# GNU cross tools, arm-linux-gnueabihf.
set -e
cd "$(dirname "$0")"
CC=${CC:-arm-linux-gnueabihf-gcc}
build() {
    out=$1; shift
    $CC "$@" -march=armv7-a+fp -shared -nostdlib -Wl,--build-id=none -Wl,-Bsymbolic \
        -o "$out" room.S
}
build room.arm -marm
build room.thumb -mthumb -DTHUMB
# The calling convention without floating-point registers.
build room.soft -mthumb -DTHUMB -mfloat-abi=soft
