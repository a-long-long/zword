#!/bin/sh
# clang 20 and lld 20. Every file is static (the DLLs import nothing) and
# keeps no more than the symbols of table.c.
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
flags="-O2 -ffreestanding -fno-builtin -fno-asynchronous-unwind-tables -fno-stack-protector"

elf() {
    name=$1
    shift
    clang-20 "$@" $flags -fno-pic -c table.c -o "$work/$name.o"
    ld.lld-20 -static --build-id=none --strip-debug -e _start -o "$name" "$work/$name.o"
    llvm-objcopy-20 --remove-section=.comment --remove-section=.note.GNU-stack "$name"
}
dll() {
    name=$1 machine=$2 entry=$3
    shift 3
    clang-20 "$@" $flags -c table.c -o "$work/$name.o"
    ld.lld-20 -m "$machine" -shared --export-all-symbols --no-insert-timestamp -s -e "$entry" \
        -o "$name" "$work/$name.o"
}
elf x86_64 --target=x86_64-linux-gnu
elf aarch64 --target=aarch64-linux-gnu
elf armhf --target=arm-linux-gnueabihf -mfloat-abi=hard -march=armv7-a
elf armsf --target=arm-linux-gnueabi -mfloat-abi=soft -march=armv7-a -DSOFT
elf i386 --target=i386-linux-gnu -march=i686 -mno-sse
elf riscv64 --target=riscv64-linux-gnu -march=rv64gc -mabi=lp64d
elf riscv64sf --target=riscv64-linux-gnu -march=rv64imac -mabi=lp64 -DSOFT
elf mips --target=mips-linux-gnu -mhard-float
elf mipsel --target=mipsel-linux-gnu -mhard-float
elf mipselsf --target=mipsel-linux-gnu -msoft-float -DSOFT
elf mips64el --target=mips64el-linux-gnuabi64 -mhard-float
elf powerpc --target=powerpc-linux-gnu -mhard-float
elf powerpcsf --target=powerpc-linux-gnu -msoft-float -DSOFT
elf ppc64 --target=powerpc64-linux-gnu -mabi=elfv2
elf ppc64le --target=powerpc64le-linux-gnu
elf sparc64 --target=sparc64-linux-gnu
dll x86_64win i386pep _start --target=x86_64-w64-windows-gnu
dll i386win i386pe __start --target=i686-w64-windows-gnu -march=i686 -mno-sse
dll aarch64win arm64pe _start --target=aarch64-w64-windows-gnu
