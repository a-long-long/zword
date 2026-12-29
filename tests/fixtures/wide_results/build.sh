#!/bin/sh
# GCC and Clang for x86-64 Linux, and Clang for other processors and the Apple
# Watch; own code only, no library is linked.
set -e
cd "$(dirname "$0")"
options="-Os -fPIC -shared -nostdlib -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -fcf-protection=none -Wl,--build-id=none"
gcc $options -s -o gcc.x64 wide_results.c
clang $options -fuse-ld=lld -s -o clang.x64 wide_results.c
other() {
    image=$1 target=$2
    shift 2
    clang --target="$target" "$@" -O2 -fPIC -shared -nostdlib -ffreestanding -fno-asynchronous-unwind-tables -fuse-ld=lld -Wl,--build-id=none -s -o "$image" other_cpus.c
}
other mips64le.elf mips64el-linux-gnuabi64
other mipsn32le.elf mips64el-linux-gnuabin32
other ppc64le.elf powerpc64le-linux-gnu
other rv64.elf riscv64-linux-gnu -mno-relax
other sparc64.elf sparc64-linux-gnu
work=$(mktemp -d)
ln -s "$(readlink -f "$(command -v ld.lld)")" "$work/ld64.lld"
clang --target=arm64_32-apple-watchos5 -O2 -ffreestanding -c other_cpus.c -o "$work/watch.o"
"$work/ld64.lld" -arch arm64_32 -platform_version watchos 5 5 -dylib -install_name other_cpus -x \
    -o arm64_32.dylib "$work/watch.o"
echo "intermediate files: $work"
