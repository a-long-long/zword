#!/bin/sh
# build.sh DIR: compile calls.c for AArch64, hard-float A32 and Thumb-2 and
# soft-float ARM32 (ELF), and for AArch64 as Apple's and Microsoft's
# conventions have it; formats.c for AArch64 at -O2; own_plt.c for AArch64,
# A32 and Thumb-2 at -O2.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
for level in O0 O2; do
    flags="-$level -shared -nostdlib -fPIC -s -fno-stack-protector -fno-ipa-ra -Wl,--build-id=none -Wl,-Bsymbolic -Wl,-z,max-page-size=4096"
    aarch64-linux-gnu-gcc $flags "$here/calls.c" -o "$1/a64-$level.elf"
    arm-linux-gnueabihf-gcc -marm $flags "$here/calls.c" -o "$1/a32-$level.elf"
    arm-linux-gnueabihf-gcc -mthumb $flags "$here/calls.c" -o "$1/t32-$level.elf"
    arm-linux-gnueabihf-gcc -mthumb -mfloat-abi=softfp $flags "$here/calls.c" -o "$1/s32-$level.elf"
done
aarch64-linux-gnu-gcc $flags "$here/formats.c" -o "$1/a64-formats.elf"
# Calls of functions that hand what they got to the C library.
library="-O2 -shared -nostdlib -fPIC -s -fno-builtin -fno-stack-protector -fno-ipa-ra -Wl,--build-id=none -Wl,-z,max-page-size=4096"
aarch64-linux-gnu-gcc $library "$here/library.c" -o "$1/a64-library.elf"
arm-linux-gnueabihf-gcc -marm $library "$here/library.c" -o "$1/a32-library.elf"
arm-linux-gnueabihf-gcc -mthumb $library "$here/library.c" -o "$1/t32-library.elf"
# The file calls its own functions through import stubs.
flags="-O2 -shared -nostdlib -fPIC -s -fno-stack-protector -fno-ipa-ra -Wl,--build-id=none -Wl,-z,max-page-size=4096"
aarch64-linux-gnu-gcc $flags "$here/own_plt.c" -o "$1/a64-plt.elf"
arm-linux-gnueabihf-gcc -marm $flags "$here/own_plt.c" -o "$1/a32-plt.elf"
arm-linux-gnueabihf-gcc -mthumb $flags "$here/own_plt.c" -o "$1/t32-plt.elf"
# An integer that the callee only hands on, by a call without a stub.
arm-linux-gnueabihf-gcc -marm $flags "$here/chain.c" -o "$1/a32-chain.elf"
arm-linux-gnueabihf-gcc -mthumb $flags "$here/chain.c" -o "$1/t32-chain.elf"
clang -O2 -target arm64-apple-macos11 -c "$here/calls.c" -o "$1/apple-O2.o"
ld64.lld-20 -dylib -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup \
    -install_name calls.dylib "$1/apple-O2.o" -o "$1/apple-O2.dylib"
rm "$1/apple-O2.o"
printf 'LIBRARY msvcrt.dll\nEXPORTS\nprintf\nsin\nldexp\natan2f\nunknown_import\nsink DATA\nhook DATA\n' > "$1/imports.def"
llvm-lib-20 /machine:arm64 "/def:$1/imports.def" "/out:$1/imports.lib"
clang-20 -O2 --target=aarch64-pc-windows-msvc -c "$here/calls.c" -o "$1/windows-O2.obj"
lld-link-20 /dll /noentry /nodefaultlib /machine:arm64 /Brepro /noimplib \
    "$1/windows-O2.obj" "$1/imports.lib" "/out:$1/windows-O2.dll"
rm "$1/windows-O2.obj" "$1/imports.def" "$1/imports.lib"
# 8 bytes behind one word.
flags="-O2 -shared -nostdlib -fPIC -s -fno-stack-protector -fno-ipa-ra -Wl,--build-id=none -Wl,-z,max-page-size=4096"
arm-linux-gnueabihf-gcc -marm $flags "$here/pairs.c" -o "$1/a32-pairs.elf"
arm-linux-gnueabihf-gcc -mthumb $flags "$here/pairs.c" -o "$1/t32-pairs.elf"
arm-linux-gnueabihf-gcc -mthumb -mfloat-abi=softfp $flags "$here/pairs.c" -o "$1/s32-pairs.elf"
# Declared offsets of 8 bytes.
arm-linux-gnueabihf-gcc -marm $flags "$here/offsets.c" -o "$1/a32-offsets.elf"
arm-linux-gnueabihf-gcc -mthumb $flags "$here/offsets.c" -o "$1/t32-offsets.elf"
