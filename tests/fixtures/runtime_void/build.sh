#!/bin/sh
# Builds the four libraries from runtime.c with clang and lld 18.
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
for cpu in arm64 x86_64; do
    clang-18 -target $cpu-apple-macos13 -O2 -fno-stack-protector -c runtime.c -o "$work/$cpu.o"
    (cd "$work" && ld64.lld-18 -arch $cpu -platform_version macos 13.0 13.0 -dylib \
        -undefined dynamic_lookup "$cpu.o" -o runtime.dylib)
    mv "$work/runtime.dylib" $cpu.dylib
done
for cpu in aarch64 x86_64; do
    clang-18 -target $cpu-linux-gnu -O2 -fPIC -fvisibility=protected -fno-stack-protector \
        -fno-asynchronous-unwind-tables -c runtime.c -o "$work/$cpu.o"
    ld.lld-18 -shared --build-id=none -z noseparate-code -s "$work/$cpu.o" -o $cpu.so
done
rm -r "$work"
