#!/bin/sh
# Builds the libraries with the assembler and the linker of a Rust toolchain
# into the directory given, or beside this file; see README.md. No target has
# to be installed for it.
set -eu
out=$(cd "${1:-$(dirname "$0")}" && pwd)
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
lld=$(ls "$(rustc --print sysroot | tr '\\' /)"/lib/rustlib/*/bin/rust-lld* | head -n 1)
build() {
    name=$1
    shift
    tr -d '\r' < "$name.S" > "$work/$name.S"
    ASM_SOURCE="$work/$name.S" RUSTC_BOOTSTRAP=1 rustc --edition 2021 \
        --target aarch64-unknown-linux-gnu --crate-type lib --crate-name "$name" \
        --emit obj -o "$work/$name.o" assemble.rs
    "$lld" -flavor gnu -shared -z max-page-size=4096 -z common-page-size=4096 \
        --build-id=none "$@" -o "$out/$name.a64" "$work/$name.o"
}
build calls -Bsymbolic
build stubs
