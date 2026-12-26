#!/bin/sh
# execute.sh DIR: compile the pseudocode pseudocode.py wrote to DIR, link it
# with the original functions and compare the two under qemu-arm.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
flags="-O1 -marm -march=armv7-a -mfpu=vfpv3 -fno-strict-aliasing -fwrapv -w"
arm-linux-gnueabihf-gcc $flags -c decompiled.c -o decompiled.o
arm-linux-gnueabihf-gcc $flags -static -I. -o execute "$here/execute.c" "$here/forms.S" decompiled.o
qemu-arm ./execute
