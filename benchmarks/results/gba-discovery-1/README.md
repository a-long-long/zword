# Function discovery in Game Boy Advance ROMs, run 1

Zword at commit f75f914af (release build, Windows x86-64) on the 50 ROMs of [gba-discovery](../../replay/gba-discovery/README.md), 23 December 2026.

| | Lowest ROM | Highest ROM | All ROMs |
| --- | ---: | ---: | ---: |
| Functions | 20 | 256 | 5,021 |
| Recall | 95.0% | 100% | 99.6% (4,999 of 5,021) |
| Precision | 97.3% | 100% | 98.9% (4,999 of 5,055) |
| Listed without a symbol | 0 | 7 | 56 |
| of these, `complete` | 0 | 0 | 0 |

[result.tsv](result.tsv) has a row for each ROM, with its SHA-256. The 56 starts without a symbol are pieces of three of libgcc's assembly routines (double multiplication and division, `__divsi3`).

Toolchain: Ubuntu 24.04 packages `gcc-arm-none-eabi` 15:13.2.rel1-2 (GCC 13.2.1), `binutils-arm-none-eabi` 2.42-1ubuntu1+23, `libnewlib-arm-none-eabi` 4.4.0.20231231-2, and Python 3.12.3. Two builds with it gave the same bytes.

These programs were written for the purpose and share start-up code. The result says nothing about games or other compilers.
