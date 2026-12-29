#!/bin/sh
# Builds the libraries of this folder with GCC 13.3.0 of Ubuntu 24.04.
set -e
FLAGS="-O2 -g0 -fPIC -shared -nostdlib -fcf-protection=none -Wl,--build-id=none -Wl,-z,now -Wl,-z,max-page-size=4096"
gcc $FLAGS -o x86_64.so stubs.c
aarch64-linux-gnu-gcc $(echo "$FLAGS" | sed 's/-fcf-protection=none//') -o aarch64.so stubs.c
strip --strip-unneeded x86_64.so
aarch64-linux-gnu-strip --strip-unneeded aarch64.so
