#!/bin/sh
# Builds the PlayStation Vita test modules of this directory with
# arm-none-eabi-gcc (13.2.1 here) and mkvita.py. Nothing in them comes from
# VitaSDK, a console or a game: mkvita.py and tables.S follow the PS Vita Open
# SDK Specification 1.21 and, where it is silent, the conventions read in the
# sources of the VitaSDK toolchain (see src/vita.rs). No code of it is used.
set -e
cd "$(dirname "$0")"
out=$(mktemp -d)
flags="-mcpu=cortex-a9 -mfpu=neon -mfloat-abi=hard -O2 -ffreestanding -fno-builtin -funwind-tables -nostdlib"
arm-none-eabi-gcc $flags -mthumb -c thumb.c -o "$out/thumb.o"
arm-none-eabi-gcc $flags -marm -c arm.c -o "$out/arm.o"
for form in PLAIN TOOL ROWS24; do
    arm-none-eabi-gcc $flags -D$form -c tables.S -o "$out/tables.o"
    arm-none-eabi-gcc $flags -T link.ld -Wl,-q,--no-merge-exidx-entries,--no-warn-rwx-segments \
        "$out/thumb.o" "$out/arm.o" "$out/tables.o" -o "$out/$form.elf"
    python3 mkvita.py "$out/$form.elf" . $form > "$out/$form.txt"
done
mv "$out/PLAIN.txt" linked.txt
rm -r "$out"
