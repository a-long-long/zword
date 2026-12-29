#!/bin/sh
# Builds the two libraries from stubs.c with clang and lld 18.
set -e
cd "$(dirname "$0")"
here=$(pwd)
work=$(mktemp -d)
for cpu in arm64 x86_64; do
    clang-18 -target $cpu-apple-macos13 -O2 -fno-stack-protector -c stubs.c -o "$work/$cpu.o"
    cp libobjc.tbd "$work"
    (cd "$work" && ld64.lld-18 -arch $cpu -platform_version macos 13.0 13.0 -dylib \
        "$cpu.o" libobjc.tbd -o stubs.dylib)
    mv "$work/stubs.dylib" "$here/$cpu.dylib"
done
rm -r "$work"
