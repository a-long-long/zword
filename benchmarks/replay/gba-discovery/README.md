# Function discovery in Game Boy Advance ROMs

A ROM lists no functions, so Zword infers where they start ([Game Boy Advance ROMs](../../../docs/gba.md)). This compares what it lists with the symbols of the ELF files that 50 ROMs are made from. The ROMs are not committed; `build.sh` makes them again, byte for byte with the same toolchain.

```sh
sudo apt install gcc-arm-none-eabi libnewlib-arm-none-eabi python3
sh benchmarks/replay/gba-discovery/build.sh /tmp/roms
python3 benchmarks/replay/gba-discovery/measure.py target/release/zword /tmp/roms result.tsv
```

Nothing here runs a ROM.

| File | What it is |
| --- | --- |
| `a.c` | Small functions of the kinds games have: device polling, DMA, save memory, 64-bit and floating-point arithmetic, callbacks, `switch`, code in IWRAM, calls between ARM and Thumb code. |
| `big.c` | A program that uses newlib and soft floating point (`malloc`, `qsort`, `snprintf`, `strtol`, `sinf`). |
| `generate.py` | Writes `c.c` (calls to functions that never return, and functions of several KiB), `d.c` and `e.c` (60 functions each, most too long for `B`; those of `e.c` have a frame of 800 bytes), and `calls.h`. The seeds are fixed. |
| `build.sh` | Builds each of the five programs in ARM and in Thumb state at `-O0`, `-O1`, `-O2`, `-O3` and `-Os`. Start-up code, BIOS wrappers and the linker script come from `tests/fixtures/gba`. |
| `measure.py` | Sweeps each ROM into a fresh store and compares. It maps the code that the program copies to IWRAM. |

The sources were written for Zword. libgcc and newlib are linked from the toolchain and are not part of this repository.

In the result, `functions` are the addresses with a function symbol and `listed` those Zword lists; `found` are in both. `recall` is `found / functions`, and `precision` is `found / listed`. `other` counts what is listed without a symbol.

[Recorded result](../../results/gba-discovery-1/README.md)
