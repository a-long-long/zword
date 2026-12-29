#!/bin/sh
# GCC 13.3 and GNU binutils for x86-64 Linux, and GCC 13 of MinGW-w64.
set -e
cd "$(dirname "$0")"
gcc -c shapes.s -o shapes.o
gcc -shared -nostdlib -s -Wl,--build-id=none -Wl,-z,noseparate-code -o jumps.x64 shapes.o
x86_64-w64-mingw32-gcc -c shapes_pe.s -o shapes.o
x86_64-w64-mingw32-gcc -shared -nostdlib -s -Wl,--no-insert-timestamp \
    -Wl,--entry=0 -o jumps.pe shapes.o -lmsvcrt
rm shapes.o
