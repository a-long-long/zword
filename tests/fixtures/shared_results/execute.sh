#!/bin/sh
# execute.sh DIR: compile the pseudocode of each image in DIR, link it with
# the original source and compare the two under qemu-arm or qemu-aarch64.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
for list in "$1"/*/list.h; do
    dir="$(dirname "$list")"
    case "$(basename "$dir")" in
        a32*) cc="arm-linux-gnueabihf-gcc -marm"; run=qemu-arm ;;
        t32*) cc="arm-linux-gnueabihf-gcc -mthumb"; run=qemu-arm ;;
        *) cc=aarch64-linux-gnu-gcc; run=qemu-aarch64 ;;
    esac
    flags="-O1 -std=gnu11 -fno-strict-aliasing -fwrapv -w -I$dir"
    $cc $flags -static -o "$dir/execute" "$here/execute.c" "$here/shared.c" "$dir/decompiled.c"
    printf '%s: ' "$(basename "$dir")"
    $run "$dir/execute" || true
done
