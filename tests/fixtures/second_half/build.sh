#!/bin/sh
# Builds halves.* from halves.c and behind.* from behind.S in the current directory.
# Clang 20, LLD 20 and llvm-objcopy 20 (https://apt.llvm.org).
set -e
here=$(dirname "$0")
for cpu in i386:i386-linux-gnu: mips32:mips-linux-gnu:-mips32r2 mipsel:mipsel-linux-gnu:-mips32r2 \
    ppc:powerpc-linux-gnu: a32:armv7a-linux-gnueabihf:-mcpu=cortex-a15 t32:thumbv7a-linux-gnueabihf:"-mthumb -mcpu=cortex-a15" \
    soft:armv5te-linux-gnueabi:-DNO_DIVISION; do
    name=${cpu%%:*} rest=${cpu#*:}
    # shellcheck disable=SC2086
    clang-20 --target="${rest%%:*}" ${rest#*:} -O2 -ffreestanding -fno-pic -fno-asynchronous-unwind-tables \
        -fno-vectorize -fno-slp-vectorize -fno-unroll-loops -c "$here/halves.c" -o "halves.$name.o"
    ld.lld-20 --no-pie -nostdlib -e reads --build-id=none -z noseparate-code "halves.$name.o" -o "halves.$name"
    llvm-objcopy-20 --remove-section=.comment --remove-section=.note.GNU-stack "halves.$name"
    rm "halves.$name.o"
done
for cpu in a32:armv7a-linux-gnueabihf: t32:thumbv7a-linux-gnueabihf:-DTHUMB; do
    name=${cpu%%:*} rest=${cpu#*:}
    # shellcheck disable=SC2086
    clang-20 --target="${rest%%:*}" ${rest#*:} -c "$here/behind.S" -o "behind.$name.o"
    ld.lld-20 --no-pie -nostdlib -e leaf --build-id=none -z noseparate-code "behind.$name.o" -o "behind.$name"
    rm "behind.$name.o"
done
