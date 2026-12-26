#!/bin/sh
# Rebuilds the images and their function lists.
# Usage: build.sh [DIR]   (DIR keeps the ELF files; default: a temporary one)
set -e
cd "$(dirname "$0")"
out=${1:-$(mktemp -d)}
mkdir -p "$out"
cflags="-mcpu=arm7tdmi -mthumb-interwork -O2 -ffreestanding -fno-toplevel-reorder -Wall"

arm-none-eabi-gcc $cflags -mthumb -c main.c -o "$out/main.o"
arm-none-eabi-gcc $cflags -marm -c arm.c -o "$out/arm.o"
arm-none-eabi-as -mthumb-interwork crt0.s -o "$out/crt0.o"
arm-none-eabi-as -mthumb-interwork bios.s -o "$out/bios.o"
arm-none-eabi-gcc -mcpu=arm7tdmi -mthumb -mthumb-interwork -nostdlib -T gba.ld \
    "$out/crt0.o" "$out/main.o" "$out/arm.o" "$out/bios.o" -lgcc -o "$out/mixed.elf"

arm-none-eabi-as -mthumb-interwork asm.s -o "$out/asm.o"
arm-none-eabi-ld -T asm.ld "$out/asm.o" -o "$out/asm.elf"

for name in cases frames paths; do
    arm-none-eabi-as -mthumb-interwork $name.s -o "$out/$name.o"
    arm-none-eabi-ld -T cases.ld "$out/$name.o" -o "$out/$name.elf"
done
arm-none-eabi-as -mthumb-interwork multiboot.s -o "$out/multiboot.o"
arm-none-eabi-ld -Ttext 0x02000000 -e _start "$out/multiboot.o" -o "$out/multiboot.elf"

for name in mixed asm cases frames paths multiboot; do
    arm-none-eabi-objcopy -O binary "$out/$name.elf" "$name.gba"
    # The header's complement check.
    python3 - "$name.gba" <<'PY'
import sys
rom = bytearray(open(sys.argv[1], "rb").read())
rom[0xBD] = (-sum(rom[0xA0:0xBD]) - 0x19) & 0xFF
open(sys.argv[1], "wb").write(rom)
PY
    # Address, state and name of every function symbol; mapping symbols and
    # zero-size aliases collapse onto one line per address.
    arm-none-eabi-readelf -sW "$out/$name.elf" | python3 -c '
import sys
functions = {}
for line in sys.stdin:
    field = line.split()
    if len(field) >= 8 and field[3] == "FUNC":
        value = int(field[1], 16)
        state = "thumb" if value & 1 else "arm"
        functions.setdefault((value & ~1, state), []).append(field[7])
for (address, state), names in sorted(functions.items()):
    print(f"{address:08x} {state} {sorted(names)[0]}")
' > "$name.functions.txt"
done
