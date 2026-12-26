#!/bin/sh
# Rebuild calls-O2.dll and calls-Os.dll (x86_64-w64-mingw32-gcc).
set -eu
cd "$(dirname "$0")"
for level in O2 Os; do
    x86_64-w64-mingw32-gcc "-$level" -fno-builtin -fno-asynchronous-unwind-tables \
        -fno-stack-protector -ffp-contract=off -nostdlib -shared -s \
        -Wl,--no-insert-timestamp,-e,DllMain -o "calls-$level.dll" calls.c -lmsvcrt
done
