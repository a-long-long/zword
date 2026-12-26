#!/bin/sh
# Build shapes.cpp (and slot.c and imports.c, see there) as freestanding shared objects, each with its relative
# relocations in DT_RELA (plain), in DT_RELR (relr) or DT_ANDROID_RELR
# (android), with the others in Android's older packing (android-packed), or
# with all in that packing (android-older, and older for the other sources).
# Usage: build.sh OUTPUT_DIRECTORY. A linker that is missing or cannot pack
# is named and skipped.
set -eu
export LC_ALL=C
source_dir=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "${1:?usage: build.sh OUTPUT_DIRECTORY}"
out=$(cd "$1" && pwd -P)
objects=$(mktemp -d)
trap 'rm -rf "$objects"' EXIT
cd "$source_dir"

link() { # name, linker, flags
    name=$1; shift
    if "$@" -shared -Bsymbolic -z relro -z now -z noexecstack --hash-style=gnu \
        --build-id=none -o "$out/$name" 2>"$objects/log" \
        && ! grep -qi 'ignored\|unknown' "$objects/log"; then
        echo "built $name"
    else
        rm -f "$out/$name"
        echo "skipped $name: $(head -1 "$objects/log")"
    fi
}

for arch in x86_64 aarch64; do
    object=$objects/$arch.o
    # --apply-dynamic-relocs: GNU ld stores the addend in the slot as well.
    # Clang builds both, so that one C++ compiler is enough.
    clang++ --target="$arch-linux-gnu" -std=c++17 -O2 -g0 -ffreestanding -fPIC -fno-exceptions \
        -fno-asynchronous-unwind-tables -fno-stack-protector -c shapes.cpp -o "$object"
    ld=$arch-linux-gnu-ld
    link "$arch-gnu-plain.so" "$ld" "$object"
    link "$arch-gnu-relr.so" "$ld" "$object" -z pack-relative-relocs
    if command -v ld.lld >/dev/null; then
        link "$arch-lld-plain.so" ld.lld "$object" --pack-dyn-relocs=none \
            --apply-dynamic-relocs
        link "$arch-lld-relr.so" ld.lld "$object" --pack-dyn-relocs=relr
        link "$arch-lld-android.so" ld.lld "$object" --pack-dyn-relocs=relr \
            --use-android-relr-tags
        link "$arch-lld-android-packed.so" ld.lld "$object" \
            --pack-dyn-relocs=android+relr --use-android-relr-tags
        link "$arch-lld-android-older.so" ld.lld "$object" --pack-dyn-relocs=android
    else
        echo "skipped lld: not installed"
    fi
done

# Unwind tables, because the result of a function is judged with them.
compile() { # target, source, flags
    target=$1; source=$2; shift 2
    clang --target="$target" -O2 -g0 -ffreestanding -fPIC -fno-stack-protector \
        "$@" -c "$source" -o "$object"
}
command -v ld.lld >/dev/null || exit 0
object=$objects/other.o
compile x86_64-linux-gnu slot.c -fasynchronous-unwind-tables
link x86_64-lld-slot-plain.so ld.lld "$object" --pack-dyn-relocs=none
link x86_64-lld-slot-relr.so ld.lld "$object" --pack-dyn-relocs=relr
link x86_64-lld-slot-older.so ld.lld "$object" --pack-dyn-relocs=android
for arch in x86_64 aarch64; do
    compile "$arch-linux-gnu" imports.c -fasynchronous-unwind-tables
    link "$arch-lld-imports-plain.so" ld.lld "$object" --pack-dyn-relocs=none \
        --apply-dynamic-relocs
    link "$arch-lld-imports-older.so" ld.lld "$object" --pack-dyn-relocs=android
    link "$arch-lld-imports-packed.so" ld.lld "$object" \
        --pack-dyn-relocs=android+relr --use-android-relr-tags
done
compile x86_64-linux-gnu imports.c -fasynchronous-unwind-tables -fno-plt
link x86_64-lld-noplt-plain.so ld.lld "$object" --pack-dyn-relocs=none \
    --apply-dynamic-relocs
link x86_64-lld-noplt-older.so ld.lld "$object" --pack-dyn-relocs=android
compile armv7a-linux-androideabi21 imports.c
link arm-lld-imports-plain.so ld.lld "$object" --pack-dyn-relocs=none
link arm-lld-imports-older.so ld.lld "$object" --pack-dyn-relocs=android
