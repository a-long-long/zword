#!/bin/sh
# GCC 13.3, GNU ld 2.42 and LLD 18.1 (Ubuntu 24.04).
set -eu
cd "$(dirname "$0")"
gcc=arm-linux-gnueabihf-gcc
ld=arm-linux-gnueabihf-ld.bfd
work=$(mktemp -d)
for mode in arm thumb; do
    $gcc -O2 -fPIC -fno-asynchronous-unwind-tables -m$mode -march=armv7-a+fp -c plt.c -o "$work/$mode-c.o"
    $gcc -fPIC -m$mode -march=armv7-a+fp -c cond.S -o "$work/$mode-s.o"
done
$gcc -O2 -fPIC -fno-asynchronous-unwind-tables -mthumb -mcpu=cortex-m4 -c plt.c -o "$work/m-c.o"
$gcc -fPIC -mthumb -mcpu=cortex-m4 -c cond.S -o "$work/m-s.o"
flags="-shared -z max-page-size=4096"
$ld $flags "$work"/arm-?.o -o arm-ld.so
$ld $flags --long-plt "$work"/arm-?.o -o arm-ld-long.so
$ld $flags "$work"/thumb-?.o -o thumb-ld.so
$ld $flags "$work"/m-?.o -o m4-ld.so
ld.lld $flags "$work"/arm-?.o -o arm-lld.so
ld.lld $flags -z rela "$work"/arm-?.o -o arm-lld-rela.so
$gcc -O2 -fPIC -fno-asynchronous-unwind-tables -fstack-protector-all -mthumb -march=armv7-a+fp -c guard.c -o "$work/guard.o"
$ld $flags "$work/guard.o" -o guard-ld.so
# Arm GNU toolchain 13.2 (Ubuntu's gcc-arm-none-eabi) for the base variant.
arm-none-eabi-gcc -O2 -fPIC -fno-builtin -marm -march=armv7-a -mfloat-abi=soft -c floats.c -o "$work/soft.o"
$gcc -O2 -fPIC -fno-builtin -fno-asynchronous-unwind-tables -marm -march=armv7-a+fp -c floats.c -o "$work/hard.o"
$ld $flags "$work/soft.o" -o floats-soft.so
$ld $flags "$work/hard.o" -o floats-hard.so
arm-none-eabi-gcc -O2 -fPIC -fno-builtin -marm -march=armv7-a+fp -mfloat-abi=softfp -c words.c -o "$work/words-softfp.o"
$gcc -O2 -fPIC -fno-builtin -fno-asynchronous-unwind-tables -marm -march=armv7-a+fp -c words.c -o "$work/words-hard.o"
$ld $flags "$work/words-softfp.o" -o words-softfp.so
$ld $flags "$work/words-hard.o" -o words-hard.so
rm -r "$work"
for file in *.so; do
    { arm-linux-gnueabihf-objdump -d "$file"; arm-linux-gnueabihf-readelf -rW "$file"; } > "$file.txt"
    arm-linux-gnueabihf-strip "$file"
done
