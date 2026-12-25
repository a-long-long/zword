#!/bin/sh
# GNU cross tools, arm-linux-gnueabihf. The unknown import stays undefined.
set -e
cd "$(dirname "$0")"
CC=${CC:-arm-linux-gnueabihf-gcc}
for mode in arm thumb; do
    define=; [ $mode = thumb ] && define=-DTHUMB
    $CC -O2 -m$mode -march=armv7-a -mfpu=vfpv3-d16 -fPIC -fno-asynchronous-unwind-tables \
        $define -shared -nostartfiles -Wl,--build-id=none -Wl,-Bsymbolic \
        -o second.$mode second.c calls.S -lc
done

# Calls with nothing in r1.
for mode in arm thumb; do
    define=; [ $mode = thumb ] && define=-DTHUMB
    $CC -m$mode -march=armv7-a -mfpu=vfpv3-d16 $define -shared -nostdlib \
        -Wl,--build-id=none -Wl,-Bsymbolic -o gaps.$mode gaps.S
done

# Calls with nothing in r0.
for mode in arm thumb; do
    define=; [ $mode = thumb ] && define=-DTHUMB
    $CC -m$mode -march=armv7-a -mfpu=vfpv3-d16 $define -shared -nostdlib \
        -Wl,--build-id=none -Wl,-Bsymbolic -o floats.$mode floats.S
done

# A32 and Thumb functions that call each other, with symbols and without.
$CC -nostdlib -static -Wl,--build-id=none -Wl,-Ttext=0x10000 -o modes modes.S
arm-linux-gnueabihf-strip -o modes.stripped modes
