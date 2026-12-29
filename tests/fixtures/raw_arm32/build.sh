#!/bin/sh
# Rebuilds the images and the lists of their functions. Ubuntu 24.04:
# arm-none-eabi-gcc 13.2.1 with Binutils 2.42.
# Usage: build.sh [DIR]   (DIR keeps the ELF files; default: a temporary one)
set -eu
cd "$(dirname "$0")"
out=${1:-$(mktemp -d)}
mkdir -p "$out"
flags="-march=armv7-a -O2 -ffreestanding -fno-pic -fno-tree-loop-distribute-patterns -fno-ident"
link="-nostdlib -static -Wl,--build-id=none -Wl,-Ttext=0x20040100 -Wl,--section-start=.start=0x20040000"

image() { # NAME FLAGS
    name=$1; shift
    arm-none-eabi-gcc $flags "$@" $link -o "$out/$name.elf" start.S body.c
    arm-none-eabi-objcopy -O binary -j .start -j .text -j .rodata "$out/$name.elf" "$name.bin"
    # Address, instruction set and name of every function symbol.
    arm-none-eabi-readelf -sW "$out/$name.elf" | awk '$4 == "FUNC" {
        state = $2 ~ /[13579bdf]$/ ? "thumb" : "arm"
        sub(/.$/, state == "thumb" ? sprintf("%x", index("0123456789abcdef", substr($2, 8)) - 2) : "&", $2)
        print $2, state, $8
    }' | sort > "$name.functions.txt"
}
image thumb -mthumb
image a32 -marm
image both -mthumb -DBOTH
