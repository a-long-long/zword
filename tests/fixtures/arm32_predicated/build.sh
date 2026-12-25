#!/bin/sh
# Rebuild forms.elf and ways.elf (WSL Ubuntu 24.04: arm-linux-gnueabihf-gcc 13.3.0 with
# Binutils 2.42). See README.md.
set -eu
cd "$(dirname "$0")"
for name in forms ways; do
    arm-linux-gnueabihf-gcc -marm -c "$name.S" -o "$name.o"
done
arm-linux-gnueabihf-ld --build-id=none -Ttext=0x10000 -e p_ldr -z noexecstack -o forms.elf forms.o
arm-linux-gnueabihf-ld --build-id=none -Ttext=0x10000 -e b_other -z noexecstack -o ways.elf ways.o
rm forms.o ways.o
