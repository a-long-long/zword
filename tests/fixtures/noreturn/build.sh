#!/bin/sh
# Rebuilds the ELF fixtures of issue #24 into the directory given as $1.
# Needs GCC (x86-64), Clang and LLD (the AArch64 files are cross-linked with
# LLD, so no AArch64 GCC or sysroot is needed). The checked files were built
# with GCC 13.3.0, GNU ld 2.42 and Clang/LLD 18.1.3 on Ubuntu 24.04, and the
# objects of `mac-x64.rs` with Rust 1.98.1 (targets x86_64-apple-darwin and
# aarch64-apple-darwin).
# Nothing of a C library is linked in: `libc_stub.c` gives the linker the
# imported names.
set -eu
out=${1:?usage: build.sh <output directory>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
free="-nostdlib -ffreestanding -fno-builtin -fasynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,main -Wl,--eh-frame-hdr"
a64="--target=aarch64-linux-gnu -fuse-ld=lld"

gcc -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/x64-libc.so.6" "$here/libc_stub.c"
clang $a64 -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/a64-libc.so.6" "$here/libc_stub.c"

# The chain of the issue, GCC and Clang, x86-64 and AArch64.
gcc $free -O2 -fno-reorder-functions -fPIE -pie -o "$out/chain-gcc-O2.x64" "$here/noreturn_chain.c" "$tmp/x64-libc.so.6"
clang $free -O2 -fPIE -pie -o "$out/chain-clang-O2.x64" "$here/noreturn_chain.c" "$tmp/x64-libc.so.6"
clang $a64 $free -O2 -fPIE -pie -o "$out/chain-clang-O2.a64" "$here/noreturn_chain.c" "$tmp/a64-libc.so.6"
# The same without symbols: the unwind rows alone bound the functions.
gcc $free -O2 -fno-reorder-functions -fPIE -pie -s -o "$out/chain-gcc-O2-stripped.x64" "$here/noreturn_chain.c" "$tmp/x64-libc.so.6"
# A callee that is not proven: the path must end at the function's end.
gcc $free -O2 -fno-reorder-functions -fPIE -pie -o "$out/unproven-gcc-O2.x64" "$here/unproven.c" "$tmp/x64-libc.so.6"
gcc $free -O2 -fno-reorder-functions -fPIE -pie -s -o "$out/unproven-gcc-O2-stripped.x64" "$here/unproven.c" "$tmp/x64-libc.so.6"
clang $a64 $free -O2 -fPIE -pie -o "$out/unproven-clang-O2.a64" "$here/unproven.c" "$tmp/a64-libc.so.6"
# Cycles of functions that do not return, with callers that catch.
cxx="-O1 -g0 -fPIC -shared -nostdlib -fexceptions -fasynchronous-unwind-tables -Wl,--build-id=none -Wl,--eh-frame-hdr"
g++ $cxx -fno-reorder-functions -fcf-protection=none -o "$out/cycles-gcc-O1.x64" "$here/cycles.cpp"
clang++ $a64 $cxx -fno-optimize-sibling-calls -o "$out/cycles-clang-O1.a64" "$here/cycles.cpp"
# Mach-O: the callee is compiled apart, so that its callers do not know that it
# never returns.
macho="-target arm64-apple-macos13 -O1 -fno-inline -fno-builtin -nostdinc++ -fexceptions"
clang++ $macho -DCALLEE -c -o "$tmp/callee.o" "$here/handlers.cpp"
clang++ $macho -c -o "$tmp/caller.o" "$here/handlers.cpp"
ld64.lld -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _main -o "$out/handlers-clang-O1.macho" "$tmp/callee.o" "$tmp/caller.o" "$here/libc++.tbd"
# The same for Intel, in C++ and in Rust, and both for AArch64.
for name in x64 a64; do
    case $name in
    x64) arch=x86_64 rust=x86_64 ;;
    a64) arch=arm64 rust=aarch64 ;;
    esac
    macho="-target $arch-apple-macos13 -O1 -fno-inline -fno-builtin -nostdinc++ -fexceptions"
    mac="-arch $arch -platform_version macos 13.0 13.0 -no_uuid -no_adhoc_codesign"
    sed "s/x86_64/$arch/g" "$here/libc++-x64.tbd" > "$tmp/libc++.tbd"
    clang++ $macho -DCALLEE -c -o "$tmp/callee.o" "$here/mac-x64.cpp"
    clang++ $macho -c -o "$tmp/caller.o" "$here/mac-x64.cpp"
    ld64.lld $mac -e _main -o "$out/mac-$name-clang-O1.macho" "$tmp/callee.o" "$tmp/caller.o" "$tmp/libc++.tbd"
    clang++ $macho -DCALLEE -c -o "$tmp/callee.o" "$here/mac-traps.cpp"
    clang++ $macho -c -o "$tmp/caller.o" "$here/mac-traps.cpp"
    ld64.lld $mac -e _main -o "$out/mac-$name-traps-O1.macho" "$tmp/callee.o" "$tmp/caller.o" "$tmp/libc++.tbd"
    RUSTC_BOOTSTRAP=1 rustc --edition 2021 --target $rust-apple-darwin -C opt-level=2 -C panic=unwind -C codegen-units=1 --emit=obj -o "$tmp/rust.o" "$here/mac-x64.rs"
    ld64.lld $mac -dylib -install_name "@rpath/mac-$name-rust-O2.dylib" -undefined dynamic_lookup -o "$out/mac-$name-rust-O2.dylib" "$tmp/rust.o"
done
# 32-bit ARM, as Thumb and as A32 code. The first also with its symbols.
arm="--target=armv7-linux-gnueabihf -O2 -fPIC -mno-movt -fno-builtin -fno-optimize-sibling-calls"
for mode in thumb arm; do
    clang++ $arm -m$mode -c -o "$tmp/$mode.o" "$here/arm32.cpp"
    ld.lld -shared -Bsymbolic -z max-page-size=4096 --build-id=none -o "$tmp/$mode.so" "$tmp/$mode.o"
    llvm-strip -o "$out/arm32-$mode.so" "$tmp/$mode.so"
done
cp "$tmp/thumb.so" "$out/arm32-thumb-names.so"
arm-linux-gnueabihf-gcc -nostdlib -shared -s -Wl,--build-id=none -Wl,-z,max-page-size=4096 -o "$out/arm32-words.so" "$here/arm32-words.s"
