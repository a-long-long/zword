#!/bin/sh
# Rebuild names-gcc-O2.so from names.cpp: GCC 13.3 and GNU Binutils 2.42 on
# x86-64 (the checked build used Ubuntu 24.04).
#
#   sh build.sh /path/to/new-output
#
# The object is for analysis only. It links nothing but its one source, has
# no runtime library dependency, and leaves the `ext` names undefined: they
# are its imports.
set -eu
export LC_ALL=C

source_dir=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "${1:?usage: build.sh OUTPUT_DIRECTORY}"
output_dir=$(cd "$1" && pwd -P)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

cxx=${ELF_CXX:-g++-13}
linker=${ELF_LD:-ld}

cd "$source_dir"
"$cxx" -O2 -g0 -ffreestanding -fPIC -fno-stack-protector -fno-exceptions \
    -fno-rtti -fno-asynchronous-unwind-tables -c names.cpp -o "$scratch/names.o"
"$linker" -shared --hash-style=both --build-id=none -z noexecstack -z relro \
    -z now "$scratch/names.o" -o "$output_dir/names-gcc-O2.so"
