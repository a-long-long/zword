# Raw ARM32 fixtures

Three images of one small program, written and built for zword's tests. Nothing
is derived from existing firmware, and nothing here is ever run by the tests:
zword only reads the bytes. Each starts at 0x20040000 in A32 state, without a
header, a symbol or a section.

| File | What it is |
| --- | --- |
| `start.S` | The start: `CPSID`, a coprocessor write, `CLREX`, two changes of the processor mode, a stack for each, and a call of `main` through a constant of the literal pool. |
| `body.c` | The program: functions called directly, through a table, through a pointer passed on, and two that nothing leads to. |
| `thumb.bin` | 828 bytes. All of `body.c` is Thumb code. |
| `a32.bin` | 1,048 bytes. All of it is A32 code. |
| `both.bin` | 904 bytes. The functions marked `OTHER` are A32 code, the others Thumb code. |
| `*.functions.txt` | Every function symbol of the ELF files the images were made from: address, instruction set, name. The tests compare discovery with these lists. |
| `build.sh` | Rebuilds the images and the lists. |

## Toolchain

Ubuntu 24.04 distribution packages: `gcc-arm-none-eabi` 13.2.1 (15:13.2.rel1-2)
and `binutils-arm-none-eabi` 2.42.
