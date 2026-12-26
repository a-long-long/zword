#!/bin/sh
# Build only. Neither shared object is loaded or run.
set -eu
out=${1:?usage: build.sh <output directory>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
tmp=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -f "$tmp/cold.o" "$tmp/hot.o" "$tmp/sections.list"; rmdir "$tmp"' EXIT
flags="-O2 -g0 -fPIC -fexceptions"
link="-shared -nostdlib -Wl,--build-id=none -Wl,--eh-frame-hdr"
g++-13 $flags $link -fno-reorder-blocks-and-partition "$here/gcc-pad.cpp" -o "$out/gcc-pad.elf"

# Put the cleanup in a cold part, then keep it hot and split off the
# retry instead. Clang 18 numbers the retry block 2 and the cleanup 3.
clang++-18 $flags -fsplit-machine-functions -mllvm -mfs-split-ehcode=true \
    -c "$here/clang-split.cpp" -o "$tmp/cold.o"
printf '!hot_pad_sample\n!!0 1 4 3\n' > "$tmp/sections.list"
clang++-18 $flags -Dsplit_sample=hot_pad_sample -fbasic-block-sections=list="$tmp/sections.list" \
    -c "$here/clang-split.cpp" -o "$tmp/hot.o"
clang++-18 $link -fuse-ld=lld "$tmp/cold.o" "$tmp/hot.o" -o "$out/clang-split.elf"
nm "$out/clang-split.elf" | grep -q ' t split_sample\.cold$'
nm "$out/clang-split.elf" | grep -q ' t hot_pad_sample\.cold$'
for arch in aarch64 riscv64; do
    clang++-18 $flags -std=c++14 --target=$arch-linux-gnu -c "$here/pads.cpp" -o "$tmp/pads.o"
    ld.lld-18 -shared --build-id=none --eh-frame-hdr "$tmp/pads.o" -o "$out/pads-$arch.elf"
    rm -f "$tmp/pads.o"
done
# Without an index of the frame descriptions. The code of MIPS and SPARC
# has absolute addresses there, which LLD takes in an executable only.
while read -r name target link; do
    clang++-18 $flags -std=c++14 --target=$target -c "$here/pads.cpp" -o "$tmp/pads.o"
    ld.lld-18 $link --build-id=none --no-eh-frame-hdr "$tmp/pads.o" -o "$out/pads-$name.elf"
    rm -f "$tmp/pads.o"
done <<'TARGETS'
x86_64-noindex x86_64-linux-gnu -shared
i386 i386-linux-gnu -shared
arm armv7-linux-gnueabihf -shared
mips mips-linux-gnu --unresolved-symbols=ignore-all -e caught
sparcv9 sparcv9-linux-gnu --unresolved-symbols=ignore-all -e caught
TARGETS
# Mach-O: compact unwind descriptors, and with -DFRAMED frame descriptions.
for mode in compact framed; do
    [ "$mode" = compact ] && defines= || defines=-DFRAMED
    clang++-18 $flags $defines -std=c++14 --target=x86_64-apple-macos11 \
        -c "$here/pads.cpp" -o "$tmp/pads.o"
    ld64.lld-18 -dylib -arch x86_64 -platform_version macos 11.0 11.0 \
        -undefined dynamic_lookup -no_uuid -no_adhoc_codesign \
        "$tmp/pads.o" -o "$out/pads-$mode.dylib"
    rm -f "$tmp/pads.o"
done
sha256sum "$out"/*.elf "$out"/*.dylib
