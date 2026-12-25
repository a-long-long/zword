#!/bin/sh
# Builds the fixture with GCC for x86-64 Linux; see README.md.
set -eu
cd "$(dirname "$0")"
gcc -O2 -fno-stack-protector -fcf-protection=none -nostdlib -static \
    -Wl,--build-id=none -Wl,--eh-frame-hdr -o caller_gaps.x64 caller_gaps.S
