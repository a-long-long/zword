#!/bin/sh
# GCC 13.3 and GNU binutils for x86-64 Linux.
set -e
cd "$(dirname "$0")"
gcc -O2 -fPIC -fno-asynchronous-unwind-tables -c kept.c -o kept.o
gcc -c shapes.s -o shapes.o
gcc -shared -nostdlib -s -Wl,--build-id=none -Wl,-z,noseparate-code -o kept.x64 kept.o shapes.o
rm kept.o shapes.o
