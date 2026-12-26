#!/bin/sh
# Rebuild the files of this directory. Ubuntu 24.04: clang 18, lld 18 and
# llvm 18 (not all of them on PATH), gcc-aarch64-linux-gnu and
# gcc-m68k-linux-gnu 13.3 with binutils 2.42. Intermediate files stay in the
# folder named at the end.
set -eu
cd "$(dirname "$0")"
llvm=/usr/lib/llvm-18/bin
work=$(mktemp -d)
for tool in lld-link ld64.lld; do ln -s "$llvm/$tool" "$work/$tool"; done
common="-ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident"
# Nothing but the program and the names of its functions: no debug data, no
# names of tools.
bare() { "$llvm/llvm-objcopy" --strip-debug -R .comment "$1"; }
object() { # NAME TARGET FLAGS
    name=$1 target=$2; shift 2
    clang --target="$target" -O1 $common "$@" -c mix.c -o "$work/$name.o"
}
elf() { # NAME TARGET FLAGS
    object "$@"
    ld.lld -static -e entry --unresolved-symbols=ignore-all "$work/$1.o" -o "$1.elf"
    bare "$1.elf"
}
elf x64 x86_64-linux-gnu -fno-pic
elf x32 x86_64-linux-gnux32 -fno-pic
elf i386 i386-linux-gnu -fno-pic -mno-sse
elf a64 aarch64-linux-gnu -fno-pic
elf a64be aarch64_be-linux-gnu -fno-pic
elf a32 armv7a-linux-gnueabihf -fno-pic
elf m7 thumbv7em-none-eabihf -fno-pic -mfpu=fpv5-d16
"$llvm/llvm-objcopy" --strip-all m7.elf
elf rv64 riscv64-linux-gnu -fno-pic -march=rv64gc -mabi=lp64d -mno-relax
elf ppc32 powerpc-linux-gnu -fno-pic
elf ppc64 powerpc64-linux-gnu -fno-pic
elf ppc64le powerpc64le-linux-gnu -fno-pic
elf mips1 mipsel-linux-gnu -fno-pic -march=mips1 -mno-abicalls -msoft-float
elf mips2 mipsel-linux-gnu -fno-pic -march=mips2 -mno-abicalls
elf mips64el mips64el-linux-gnu -fno-pic -mno-abicalls
elf sparc64 sparcv9-linux-gnu -fno-pic
elf avr avr -mmcu=atmega328p
aarch64-linux-gnu-gcc -mabi=ilp32 -O1 $common -fno-pic -mno-outline-atomics -c mix.c -o "$work/ilp32.o"
aarch64-linux-gnu-ld -m aarch64linux32 -static -e entry "$work/ilp32.o" -o ilp32.elf
aarch64-linux-gnu-objcopy --strip-debug -R .comment ilp32.elf
aarch64-linux-gnu-gcc -mabi=ilp32 -mbig-endian -O1 $common -fno-pic -mno-outline-atomics -c mix.c -o "$work/ilp32be.o"
aarch64-linux-gnu-ld -EB -m aarch64linux32b -static -e entry "$work/ilp32be.o" -o ilp32be.elf
aarch64-linux-gnu-objcopy --strip-debug -R .comment ilp32be.elf
# Relocatable objects keep the symbols their relocations and functions need.
for name in x64 a64; do
    "$llvm/llvm-objcopy" --strip-unneeded -R .comment "$work/$name.o" "$name.o"
done
# PlayStation 4: the flags programs for it are built with, and the section its
# loader reads the parameters from.
object orbis x86_64-pc-freebsd12-elf -fPIC -O2
clang --target=x86_64-scei-ps4 -c param.s -o "$work/param.o"
ld.lld -m elf_x86_64 -static -e entry "$work/orbis.o" "$work/param.o" -o orbis.elf
objcopy --rename-section .data=.data.sce_process_param orbis.elf
bare orbis.elf
# Containers no linker here writes.
ld.lld -static -e entry --unresolved-symbols=ignore-all -N -Ttext=0x80010000 "$work/mips1.o" -o "$work/psx.elf"
python3 pack.py psx "$work/psx.elf" mips1.psx
object xbox i386-linux-gnu -fno-pic -msse2 -mfpmath=sse
ld.lld -static -e entry -Ttext=0x11000 "$work/xbox.o" -o "$work/xbox.elf"
python3 pack.py xbe "$work/xbox.elf" mix.xbe
python3 pack.py ppu ppc64.elf ppu.elf
python3 pack.py ne - ne.exe
python3 pack.py spu - spu.elf
python3 pack.py xtensa - xtensa.elf
# Raw images: the code alone, its entry first.
printf '.text\n.globl _start\n_start: bl entry\n b .\n' > "$work/first.s"
raw() { # NAME TARGET
    clang --target="$2" -c "$work/first.s" -o "$work/first.o"
    ld.lld -static -e _start -Ttext=0x8000 --unresolved-symbols=ignore-all "$work/first.o" "$work/$1.o" -o "$work/$1.raw"
    "$llvm/llvm-objcopy" -O binary --only-section=.text "$work/$1.raw" "$1.raw"
}
raw a64 aarch64-linux-gnu
raw a32 armv7a-linux-gnueabihf
printf '.text\n.globl _start\n_start: bsr.w entry\n bra.s .\n' > "$work/first68k.s"
m68k-linux-gnu-gcc -m68020 -m68881 -O2 $common -nostdlib -Wl,-Ttext=0x400000 -Wl,-e,_start \
    -Wl,--build-id=none "$work/first68k.s" mix.c -o "$work/m68k.elf"
m68k-linux-gnu-objcopy -O binary -j .text -j .rodata "$work/m68k.elf" m68k.raw
# Windows.
pe() { # NAME TARGET MACHINE FLAGS
    name=$1 target=$2 machine=$3; shift 3
    clang --target="$target" -O1 -ffreestanding -fno-builtin -fno-stack-protector -fno-ident "$@" -c mix.c -o "$work/$name.obj"
    "$work/lld-link" /nologo /force:unresolved /entry:entry /subsystem:console /nodefaultlib \
        "/machine:$machine" "/out:$name.exe" "$work/$name.obj" 2> "$work/log" || { cat "$work/log"; exit 1; }
}
pe pe64 x86_64-pc-windows-msvc x64
pe pea64 aarch64-pc-windows-msvc arm64
pe peec arm64ec-pc-windows-msvc arm64ec
pe pe32 i386-pc-windows-msvc x86 -msse2
cp "$work/pe64.obj" "$work/pea64.obj" .
# Apple.
macho() { # NAME ARCH TARGET PLATFORM VERSION
    clang --target="$3" -O1 $common -c mix.c -o "$work/$1.o"
    "$work/ld64.lld" -arch "$2" -platform_version "$4" "$5" "$5" -dylib -install_name mix -x \
        -o "$1.dylib" "$work/$1.o"
}
macho mx64 x86_64 x86_64-apple-macos12 macos 12
macho ma64 arm64 arm64-apple-macos12 macos 12
macho mwatch arm64_32 arm64_32-apple-watchos5 watchos 5
# A program with a stack protector. All it asks of the system is named here.
cat > "$work/libSystem.tbd" <<'END'
--- !tapi-tbd
tbd-version: 4
targets: [ x86_64-macos ]
install-name: '/usr/lib/libSystem.B.dylib'
exports:
  - targets: [ x86_64-macos ]
    symbols: [ ___stack_chk_fail, ___stack_chk_guard, dyld_stub_binder ]
...
END
clang --target=x86_64-apple-macos12 -O1 $common -fstack-protector-strong -c mix.c -o "$work/stack.o"
"$work/ld64.lld" -arch x86_64 -platform_version macos 12 12 -e _entry -fixup_chains -x \
    -o "$work/stack.macho" "$work/stack.o" "$work/libSystem.tbd"
python3 pack.py chained "$work/stack.macho" mx64.macho
echo "intermediate files: $work"
