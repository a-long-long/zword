# ARM32 code that uses strings

Images of one small program, written and built for zword's tests. Nothing here
is ever run: zword only reads the bytes. The source says which function uses
which string, and `tests/arm32_strings.rs` compares with that.

| File | What it is |
| --- | --- |
| `strings.c` | Functions that pass strings on: directly, by a condition, in a `switch`, and out of a table. |
| `thumb-shared.elf` | Position-independent Thumb code: a distance from a literal pool and `add rX, pc`. The `switch` uses `tbb`. |
| `thumb-fixed.elf` | Thumb code linked for one address: `movw` and `movt`. |
| `a32-shared.elf` | Position-independent A32 code: `add rX, pc, rX`. The `switch` jumps into a table of branches. |
| `a32-fixed.elf` | A32 code linked for one address: `movw` and `movt`. The `switch` uses a table of addresses. |
| `a32-fixed-pool.elf` | The same for ARMv5, which has no `movw`: the addresses are in literal pools. |
| `build.sh` | Rebuilds the images. |

## Toolchain

Ubuntu 24.04 distribution packages: `gcc-13-arm-linux-gnueabihf` 13.3.0
(13.3.0-6ubuntu2~24.04.2) and `binutils-arm-linux-gnueabihf` 2.42.
