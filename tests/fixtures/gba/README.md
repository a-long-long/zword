# Game Boy Advance fixtures

Six images written and built for zword's tests. Nothing is derived
from an existing ROM, and nothing here is ever run by the tests: zword only
reads the bytes. The boot logo is left blank, so none would start on a
console.

| File | What it is |
| --- | --- |
| `crt0.s`, `main.c`, `arm.c`, `bios.s`, `gba.h`, `gba.ld`, `mixed.gba` | 2,012 bytes. Thumb code compiled from `main.c`, ARM code from `arm.c`, start-up code and BIOS wrappers in assembly. It copies an interrupt handler and two ARM functions to IWRAM, uses SWIs, DMA, a table of function pointers and a jump table, and holds the save ID `SRAM_V113`. |
| `asm.s`, `asm.ld`, `asm.gba` | 604 bytes of assembly: ARM start-up code that enters Thumb code, calls through a table that holds both states, `BX PC`, a jump table, and an overlay copied to EWRAM. Save ID `FLASH1M_V102`. |
| `cases.s`, `cases.ld`, `cases.gba` | 3,316 bytes of assembly, a function for each rule that a wrong answer would hide in plausible code: devices read or written twice, the GPIO port, resets, a literal pool that is written, far calls and far jumps. |
| `frames.s`, `frames.gba` | 8,536 bytes of assembly: far jumps in functions with large frames, the linker's veneers to work RAM, calls under a condition, loads that are not aligned, and functions nothing leads to beside data. It is linked with `cases.ld`. |
| `paths.s`, `paths.gba` | 892 bytes of assembly, linked with `cases.ld`: register jumps whose meaning one instruction before them gives, reached in a second way, in both orders of reading; DMA transfers to and from the stack; RAM reached through another copy of it; and code that stores to its own literal pool. |
| `multiboot.s`, `multiboot.gba` | 328 bytes with a cartridge header, linked for EWRAM as a multiboot program. |
| `*.functions.txt` | Every function symbol of the ELF files the images were made from: address, instruction set, name. The tests compare discovery with these lists. |
| `*.pseudocode.txt` | The pseudocode of every function, with its address and status, as a sweep gives it when the copied code is mapped. Each was read against the sources when it was recorded. |
| `build.sh` | Rebuilds the images and the lists, and writes the header checksum. |

`mixed.gba` also contains `__udivsi3`, `__aeabi_uidivmod` and `__aeabi_idiv0`
from libgcc, as every program GCC links for this processor does. They are
covered by the GCC Runtime Library Exception.

## Copied code

| Image | In the ROM | Runs at | Size |
| --- | --- | --- | --- |
| `mixed.gba` | 0x08000734 | 0x03000000 | 0xa4 |
| `asm.gba` | 0x080001fc | 0x02000000 | 0x60 |
| `cases.gba` | 0x08000ca4 | 0x03000000 | 0x50 |
| `frames.gba` | 0x08002148 | 0x03000000 | 0x10 |
| `paths.gba` | 0x08000334 | 0x03000000 | 0x48 |

## Toolchain

Ubuntu 24.04 distribution packages: `gcc-arm-none-eabi` 13.2.1 (15:13.2.rel1-2)
and `binutils-arm-none-eabi` 2.42.
