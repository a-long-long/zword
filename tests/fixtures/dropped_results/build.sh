#!/bin/sh
# Clang and GNU as for x86-64 Linux.
# The functions without a definition here stay undefined.
set -e
cd "$(dirname "$0")"
flags="-O2 -w -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident"
clang --target=x86_64-linux-gnu $flags -c -o one_path.x64 one_path.c
as --64 -o shapes.x64 shapes.s
