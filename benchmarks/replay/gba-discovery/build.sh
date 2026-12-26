#!/bin/sh
# Builds the 50 ROMs that measure.py reads: build.sh OUTPUT_FOLDER
# Each gets a list of its symbols (.sym) and where its copied code goes (.map).
set -e
here=$(cd "$(dirname "$0")" && pwd)
fixture=$here/../../../tests/fixtures/gba
mkdir -p "$1"
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 "$here/generate.py" "$work"
cp "$here/a.c" "$here/big.c" "$work"
cd "$work"

cpu="-mcpu=arm7tdmi -mthumb-interwork"
arm-none-eabi-as -mthumb-interwork "$fixture/crt0.s" -o crt0.o
arm-none-eabi-as -mthumb-interwork "$fixture/bios.s" -o bios.o
arm-none-eabi-gcc $cpu -marm -O2 -c "$fixture/arm.c" -o arm.o
# newlib has constructors.
sed 's/\*(.data .data.\*)/*(.data .data.* .init_array .fini_array)/' "$fixture/gba.ld" > big.ld

for level in O0 O1 O2 O3 Os; do
    for state in thumb arm; do
        define=
        [ $state = arm ] || define=-DTH
        for name in a c d e big; do
            rom=${name}_${state}_$level
            if [ $name = big ]; then
                arm-none-eabi-gcc $cpu -$level -m$state -I "$fixture" -w -c big.c -o program.o
                arm-none-eabi-gcc $cpu -m$state -nostartfiles -Wl,--gc-sections -T big.ld \
                    crt0.o program.o arm.o bios.o -lm -lc -lgcc -o rom.elf 2>/dev/null
            else
                arm-none-eabi-gcc $cpu -$level -m$state $define -ffreestanding -w -c $name.c -o program.o
                arm-none-eabi-gcc $cpu -m$state -nostdlib -T "$fixture/gba.ld" \
                    crt0.o program.o -lgcc -o rom.elf
            fi
            arm-none-eabi-objcopy -O binary rom.elf "$out/$rom.gba"
            arm-none-eabi-readelf -sW rom.elf > "$out/$rom.sym"
            arm-none-eabi-objdump -h rom.elf | grep '\.iwram ' > "$out/$rom.map" || true
            # The header's complement check.
            python3 - "$out/$rom.gba" <<'PY'
import sys
rom = bytearray(open(sys.argv[1], "rb").read())
rom[0xBD] = (-sum(rom[0xA0:0xBD]) - 0x19) & 0xFF
open(sys.argv[1], "wb").write(rom)
PY
        done
    done
done
ls "$out"/*.gba | wc -l
