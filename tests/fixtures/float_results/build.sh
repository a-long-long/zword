#!/bin/sh
# GNU tools for x86-64 and AArch64; the functions without a definition here stay
# undefined.
set -e
cd "$(dirname "$0")"
build="gcc -O2 -fstack-protector-explicit -fPIC -shared -nostdlib -Wl,--build-id=none"
$build -Wl,-Bsymbolic -o float_results.x64 float_results.c calls.S
# Calls of the image's own exports go through its PLT.
$build -o float_results_plt.x64 float_results.c calls.S
# Results whose width only the callers or the function called last show.
$build -Wl,-Bsymbolic -o widths.x64 widths.S
# The same questions for AArch64 Linux.
aarch64-linux-gnu-gcc -O2 -fno-stack-protector -fPIC -shared -nostdlib -Wl,--build-id=none \
    -o handed_on.a64 handed_on.c
# What a call through a pointer returned, for both.
$build -o pointers.x64 pointers.c
aarch64-linux-gnu-gcc -O2 -fno-stack-protector -fPIC -shared -nostdlib -Wl,--build-id=none \
    -o pointers.a64 pointers.c
# A result that stays in its register over a call, for the three.
$build -Wl,-Bsymbolic -o over_a_call.x64 over_a_call.c
aarch64-linux-gnu-gcc -O2 -fno-stack-protector -fPIC -shared -nostdlib -Wl,--build-id=none \
    -o over_a_call.a64 over_a_call.c
arm-linux-gnueabihf-gcc -O2 -marm -march=armv7-a -mfpu=neon -fno-stack-protector -fPIC -shared \
    -nostdlib -Wl,-Bsymbolic -Wl,--build-id=none -o over_a_call.a32 over_a_call.c -lgcc
# Both for hard-float ARM32 Linux, in A32 and in Thumb code, and numbers that go
# from call to call; only the imports are called through stubs.
for set in arm:a32 thumb:t32; do
    for name in handed_on pointers nested; do
        arm-linux-gnueabihf-gcc -O2 -m${set%:*} -march=armv7-a -mfpu=neon -fno-stack-protector -fPIC \
            -shared -nostdlib -Wl,-Bsymbolic -Wl,--build-id=none -o $name.${set#*:} $name.c -lgcc
    done
done
# Instructions with a condition in front of the last call or the return.
arm-linux-gnueabihf-gcc -shared -nostdlib -Wl,-Bsymbolic -Wl,--build-id=none -o conditions.a32 conditions.S
# clang 20 and lld 20 for the CPUs whose text shows no floating-point result.
if command -v clang-20 > /dev/null; then
    for one in mips32:mips-linux-gnu mips64le:mips64el-linux-gnuabi64 ppc:powerpc-linux-gnu \
        ppc64:powerpc64-linux-gnu ppc64le:powerpc64le-linux-gnu sparcv9:sparc64-linux-gnu; do
        file=handed_down.${one%%:*}
        abi=
        [ "${one%%:*}" = ppc64 ] && abi=-mabi=elfv2
        clang-20 --target=${one#*:} $abi -O2 -ffreestanding -fno-builtin -fno-pic \
            -fno-asynchronous-unwind-tables -fno-stack-protector -c -o $file.o handed_down.c
        ld.lld-20 -static --build-id=none --strip-debug -e _start -o $file $file.o
        llvm-objcopy-20 --remove-section=.comment $file
        rm $file.o
    done
fi
# A counter beside the value, for hard-float ARM32 Linux: by clang, which leaves
# the address of the counter in R0.
if command -v clang > /dev/null; then
    clang --target=armv7-linux-gnueabihf -mfloat-abi=hard -mfpu=vfpv3-d16 -fno-pic -O2 \
        -fvisibility=hidden -nostdlib -static -fuse-ld=lld -Wl,-e,0 -o beside.a32 beside.c
fi
# x64 Windows; the imports come from a library that does not exist.
if command -v "${PE:=x86_64-w64-mingw32-gcc}" > /dev/null; then
    ${PE%gcc}dlltool -d float_results_pe.def -l libsupport.a
    $PE -O2 -shared -nostdlib -Wl,--no-insert-timestamp -Wl,--no-seh -Wl,-e,0 \
        -o float_results_pe.x64 float_results_pe.c libsupport.a
    rm libsupport.a
fi
