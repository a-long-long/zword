#!/bin/sh
# Builds the library of this folder with GCC 13.3.0 of Ubuntu 24.04.
set -e
aarch64-linux-gnu-gcc -O2 -g0 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-z,now -Wl,-z,max-page-size=4096 -o aarch64.so lists.c
aarch64-linux-gnu-strip --strip-unneeded aarch64.so
