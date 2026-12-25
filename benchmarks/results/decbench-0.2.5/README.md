# Zword 0.2.5 on DecBench

Scored from its C output alone, Zword 0.2.5 reached a Union score of **38.4%** on the sample set, **60.4%** on unoptimized code and **41.4%** on optimized code. The [0.2.4 results](../decbench-0.2.4/README.md) were 38.4%, 60.0% and 41.1% using the same C-only method, scoring rules and Union denominators. These are local runs of the [DecBench](https://decbench.com) scorer, not official leaderboard entries.

## Reading the scores

**Union** counts a function once if it matches the source perfectly on at least one of three metrics. **GED** compares control flow, **Type** compares recovered variable types with DWARF debug information, and **Byte** checks for identical machine code after recompilation. Higher percentages are better.

The scorer uses a shared set of eligible functions for each column. A missing result for an eligible function counts as a miss. The number of eligible functions differs by metric. [scores.txt](scores.txt) gives all numerators and denominators for the other published entries too, along with compilation and error counts.

| Set | Binaries | Input functions | Zword decompiled | Union matches | GED matches | Type matches | Byte matches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sample | 223 | 250 | 250 | 96/250 | 87/246 | 21/236 | 7/158 |
| Unoptimized | 256 | 34,505 | 34,505 | 20,708/34,260 | 19,177/32,762 | 3,974/31,723 | 886/21,765 |
| Optimized | 257 | 35,399 | 35,396 | 14,555/35,173 | 13,156/33,563 | 2,112/32,537 | 1,235/20,462 |

Against 0.2.4, with the same denominators, the sample set has the same matches on all four measures. Unoptimized code gained 147 Union, 126 GED and 98 Byte matches, and optimized code 108, 93 and 56. **Type fell on both**, by 7 matches on unoptimized code and by 4 on optimized code.

## Gained and lost functions

Counted per function, some matches of 0.2.4 are lost and more are gained:

| Set | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | +0 −0 | +0 −0 | +0 −0 | +0 −0 |
| Unoptimized | +167 −20 | +142 −16 | +16 −23 | +99 −1 |
| Optimized | +155 −47 | +116 −23 | +36 −40 | +56 −0 |

Both runs have output for the same functions. 61 of the 67 lost Union matches, 34 of the 39 lost GED matches and 59 of the 63 lost Type matches are in 32-bit ARM firmware. [changes-from-0.2.4.json](changes-from-0.2.4.json) has the counts by metric, architecture and project, and names every lost function.

**Type.** We compared the old and new function headers of all 63 losses with the number of variables the scorer expects:

- In 48 of them, all 32-bit ARM, 0.2.4 listed more parameters than the source has, usually all four argument registers, and the first ones happened to have the right type.
  - In 36, 0.2.5 no longer lists the registers it finds no use of. That also leaves out one or two parameters that the source has. 17 of these are one small function, `rcc_wait_for_osc_ready`, in 17 libopencm3 programs.
  - In 8, the parameters and their types are the same as before, but 0.2.5 marks them `/*?*/`, because the code does not show for certain that they are parameters. The scorer no longer counts them as matches.
  - In 2 (`sdcard_beginWriteBlocks`), 0.2.5 lists one register fewer and marks the rest.
  - In 2 (`motorIsMotorEnabled`), it does the same and also shows a `uint8_t` parameter as `uint32_t`, which is a step back.
- The other 15 are steps back: 0.2.4 had the right number of parameters and the right types, and 0.2.5 has a less exact type for one of them. In 12 a pointer became a plain integer (10 in crazyflie, `sv_mail` in bash and `puts` in u-boot). In 3 the width is wrong (`rl_vi_next_word` and `rl_vi_prev_word` in bash, `gzseek` in zlib).

**GED.** In 14 of the 39 losses, the text of 0.2.4 left out code it could not read and marked the place with `__opaque`. Its control flow matched the source all the same. 0.2.5 reads that code, and the fuller text no longer matches. We did not sort the other 25 by cause.

**Byte.** The one loss, `separator_string` in coreutils `pr` on unoptimized code, comes from a `__no_fallthrough()` marker behind a call that does not return.

## C-only results

The tables show percentages rounded to one decimal place. Among the six traditional decompilers compared, Zword leads on Union and GED across all three sets. It also leads on Type for the sample set, with 21 matches against Kuna's 19, and on Byte for optimized code, with 1,235 matches against Kuna's 1,158. It shares the Byte lead on the sample set with angr. On unoptimized code, angr leads on Type and Byte. On optimized code, Binary Ninja leads on Type.

### Sample set

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.5** | **38.4** | **35.4** | **8.9** | **4.4** |
| Kuna | 35.2 | 32.5 | 8.1 | 2.5 |
| angr | 32.0 | 28.0 | 6.8 | **4.4** |
| IDA Pro | 30.8 | 27.6 | 6.4 | 2.5 |
| Binary Ninja | 28.0 | 25.2 | 6.4 | 0.6 |
| Ghidra | 26.4 | 22.4 | 6.4 | 2.5 |

### Unoptimized (`-O0`)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.5** | **60.4** | **58.5** | 12.5 | 4.1 |
| Kuna | 51.4 | 48.4 | 11.6 | 5.4 |
| IDA Pro | 49.1 | 46.0 | 10.0 | 3.6 |
| angr | 47.5 | 42.4 | **12.7** | **7.1** |
| Binary Ninja | 37.9 | 32.7 | 12.2 | 2.5 |
| Ghidra | 37.5 | 32.4 | 10.6 | 3.9 |

### Optimized (`-O2`, no inlining)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.5** | **41.4** | **39.2** | 6.5 | **6.0** |
| Kuna | 37.3 | 35.4 | 5.1 | 5.7 |
| IDA Pro | 37.0 | 34.1 | 6.9 | 3.5 |
| angr | 36.9 | 33.3 | 7.2 | 4.6 |
| Ghidra | 31.5 | 27.7 | 7.0 | 4.6 |
| Binary Ninja | 30.7 | 27.0 | **8.1** | 2.0 |

### Entries that score higher

The tables above compare traditional decompilers. DecBench also ranks other entries, AI agents among them, and some score higher than Zword 0.2.5 where DecBench ran them: up to 62.4% Union on the sample set and 72.1% on optimized code. [decbench.com](https://decbench.com) has their results. [scores.txt](scores.txt) leaves them out.

## With VariableInfo sidecars

A `VariableInfo` sidecar is a `.vars.json` file that gives the evaluator the variable types and frame offsets Zword recovered alongside the C output. For this run each sidecar was written from the stored C text. This is a separate local-run mode, scored under the same rules as the tables above, and is not compared with the other tools here.

| Zword 0.2.5 with sidecars | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 39.2% (98/250) | 35.4% | 10.2% (24/236) | 4.4% |
| Unoptimized | 61.9% (21,220/34,260) | 58.5% | 16.0% (5,063/31,723) | 4.1% |
| Optimized | 41.4% (14,571/35,173) | 39.2% | 6.5% (2,131/32,537) | 6.0% |

On unoptimized code, the sidecars add 1,089 Type and 512 Union matches, because they name variables that the September rules skip in plain C and give the stack offsets of frame variables. They add three Type and two Union matches on the sample set, and 19 Type and 16 Union matches on optimized code.

## Rules

Zword is scored with decbench `14e14b8` and rust-joern `9fd97f5`, the revisions that give the other tools' published values again. The [corrected 0.2.2 page](../decbench-0.2.2/README.md#correction-14-december-2026) explains how they differ from later revisions. The rules for Byte did not change.

For reference only, Zword 0.2.5's C under DecBench's current rules (decbench `a8819ed` with rust-joern `6b85a04`) scores as below. No other tool's published results use these rules, so no comparison is made.

| Zword 0.2.5, C only, current rules | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 42.8% (107/250) | 38.6% | 11.9% (28/236) | 4.4% |
| Unoptimized | 63.9% (21,908/34,260) | 61.0% | 15.9% (5,034/31,723) | 4.1% |
| Optimized | 43.3% (15,231/35,173) | 40.6% | 7.6% (2,463/32,537) | 6.0% |

## Method and provenance

- The C was produced and scored on 25 December 2026, 21:07 to 21:30 (UTC+7), on Ubuntu 24.04 under WSL with the profile-guided release build of `674ace3f9` (Rust 1.98.1), which reports `zword 0.2.5 (commit 674ace3f9b62, x86_64-unknown-linux-gnu)`. The executable's SHA-256 is `e6d7ac133be25f449a9686d4d8d4f2d7389f1174bfb3608d35527eb691fcfe44`. The 0.2.4 run used a build without profile-guided optimization.
- An earlier 0.2.5 build (`165fac49f`) was scored in full the same day. For the 722 of 736 binaries where this build wrote the same C, the current-rules and Byte results of that run were reused. The other 14 were scored again. The evaluation under the published rules, which gives GED and Type, ran over all 736.
- Every function was decompiled with `zword decompile` on its own, as the [DecBench scripts](../../replay/decbench/README.md) do; no sweep was used. All 250 sample functions and all 34,543 unoptimized targets have output. On optimized code, three of 35,436 targets have none: `dwSetUserdata` in two crazyflie binaries and `rcc_peripheral_enable_clock` in libopencm3 `miniblink`, where Zword answered with an error. No call timed out.
- The scripts cover the three configurations `sample-set`, `unoptimized` and `optimized`. The scorer combines Zword's evaluations with DecBench's published per-function results for the other tools. The scripts stop if the two were made with different rules. It excludes Zword-only GED and Byte values where no published tool has a measurement. The rows for the five peers match the 0.2.4 comparison.
- The headline comparison uses only the stored `.c` files from each release. The 0.2.4 figures are those of its [score file](../decbench-0.2.4/scores.txt). The chart and [scores.txt](scores.txt) use the C-only evaluation.
- The dataset contains malware. Keep it isolated and never execute a sample. This directory contains aggregate results and chart files only. The score files for this run cover each configuration as a whole.

## Chart

The [chart](../../../docs/assets/zword-decbench.png) uses the rounded Union percentages in [chart-data.json](chart-data.json). To reproduce it from this directory with Python and Matplotlib, run

```sh
python render_chart.py chart-data.json ../../../docs/assets/zword-decbench.png
```
