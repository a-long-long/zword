#!/bin/sh
# Builds the files with the assembler and the linker of a Rust toolchain
# into the directory given, or beside this file; see README.md. No target has
# to be installed for it.
set -eu
out=$(cd "${1:-$(dirname "$0")}" && pwd)
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
lld=$(ls "$(rustc --print sysroot | tr '\\' /)"/lib/rustlib/*/bin/rust-lld* | head -n 1)
build() {
    file=$1 target=$2
    name=${file%.*}
    shift 2
    tr -d '\r' < "$name.S" > "$work/$name.S"
    ASM_SOURCE="$work/$name.S" RUSTC_BOOTSTRAP=1 rustc --edition 2021 \
        --target "$target" --crate-type lib --crate-name fixture \
        --emit obj -o "$work/$name.o" assemble.rs
    "$lld" -flavor gnu -z max-page-size=4096 -z common-page-size=4096 \
        --build-id=none "$@" -o "$out/$file" \
        "$work/$name.o"
}
library() {
    build "$@" -shared -Bsymbolic
}
library aarch64.so aarch64-unknown-linux-gnu
library arm.so armv7-unknown-linux-gnueabihf
library i686.so i686-unknown-linux-gnu
library powerpc.so powerpc-unknown-linux-gnu --strip-all
library riscv64.so riscv64gc-unknown-linux-gnu
library x86_64.so x86_64-unknown-linux-gnu
library half_aarch64.so aarch64-unknown-linux-gnu
library half_arm.so armv7-unknown-linux-gnueabihf
library half_powerpc.so powerpc-unknown-linux-gnu
build mips.elf mips-unknown-linux-gnu -e counts_then_sets
