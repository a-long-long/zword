#!/bin/sh
# Writes the ELF files that are in the test folder already as Intel HEX and
# S-records (WSL Ubuntu 24.04, binutils-arm-none-eabi 2.42 and binutils 2.42).
set -eu
cd "$(dirname "$0")"
elf=../arm32_modes/cortex-m.elf
arm-none-eabi-objcopy -O ihex "$elf" cortex-m.hex
arm-none-eabi-objcopy -O srec "$elf" cortex-m.srec
arm-none-eabi-objcopy -O srec --srec-forceS3 --srec-len=64 "$elf" cortex-m.s37
# A32 code: two address ranges, 32-bit addresses.
elf=../arm32_modes/cortex-a-vectors.elf
arm-none-eabi-objcopy -O ihex "$elf" cortex-a-vectors.hex
arm-none-eabi-objcopy -O srec "$elf" cortex-a-vectors.srec
