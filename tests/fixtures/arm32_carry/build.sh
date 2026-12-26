#!/bin/sh
# Rebuild forms.elf (WSL Ubuntu 24.04: arm-linux-gnueabihf-gcc 13.3.0 with
# Binutils 2.42). See README.md.
set -eu
cd "$(dirname "$0")"
arm-linux-gnueabihf-gcc -marm -c forms.S -o forms.o
arm-linux-gnueabihf-ld --build-id=none -Ttext=0x10000 -e w_add64 -z noexecstack -o forms.elf forms.o
rm forms.o
