# Zword 0.2.4 on DecBench

Scored from its C output alone, Zword 0.2.4 reached a Union score of **38.4%** on the sample set, **60.0%** on unoptimized code and **41.1%** on optimized code. The [0.2.3 results](../decbench-0.2.3/README.md) were 38.0%, 58.8% and 40.7% using the same C-only method, scoring rules and Union denominators. These are local runs of the [DecBench](https://decbench.com) scorer, not official leaderboard entries.

## Reading the scores

**Union** counts a function once if it matches the source perfectly on at least one of three metrics. **GED** compares control flow, **Type** compares recovered variable types with DWARF debug information, and **Byte** checks for identical machine code after recompilation. Higher percentages are better.

The scorer uses a shared set of eligible functions for each column. A missing result for an eligible function counts as a miss. The number of eligible functions differs by metric. [scores.txt](scores.txt) gives all numerators and denominators for the other published entries too, along with compilation and error counts.

| Set | Binaries | Input functions | Zword decompiled | Union matches | GED matches | Type matches | Byte matches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sample | 223 | 250 | 250 | 96/250 | 87/246 | 21/236 | 7/158 |
| Unoptimized | 256 | 34,505 | 34,505 | 20,561/34,260 | 19,051/32,762 | 3,981/31,723 | 788/21,765 |
| Optimized | 257 | 35,399 | 35,396 | 14,447/35,173 | 13,063/33,563 | 2,116/32,537 | 1,179/20,462 |

Against 0.2.3, with the same denominators, Zword gained 1, 413 and 140 Union matches on the three sets and 4, 814 and 147 Type matches. GED gained 0, 2 and 55 matches, and Byte 0, 13 and 17.

Counted per function, unoptimized code gained 414 Union matches and lost one, and gained 822 Type matches and lost eight. Optimized code gained 140 Union matches and lost none, and gained 156 Type matches and lost nine. No GED or Byte match was lost on any set. On optimized code, 0.2.4 decompiles 291 input functions that the 0.2.3 run left without output, 289 of them in u-boot, and 57 of the Union gains are among them. Two of those functions, `strnvis_openbsd` and `strnunvis_openbsd` in libbsd, have output on both unoptimized and optimized code only because the DecBench scripts changed after the 0.2.3 run. On each of the two sets they account for 2 Union, 2 GED and 1 Byte match, which is all of the GED gain on unoptimized code. [changes-from-0.2.3.json](changes-from-0.2.3.json) has these counts by metric and architecture.

## C-only results

The tables show percentages rounded to one decimal place. Among the six traditional decompilers compared, Zword leads on Union and GED across all three sets. It also leads on Type for the sample set, with 21 matches against Kuna's 19, and on Byte for optimized code, with 1,179 matches against Kuna's 1,158. It shares the Byte lead on the sample set with angr. On unoptimized code, angr leads on Type and Byte. On optimized code, Binary Ninja leads on Type.

### Sample set

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.4** | **38.4** | **35.4** | **8.9** | **4.4** |
| Kuna | 35.2 | 32.5 | 8.1 | 2.5 |
| angr | 32.0 | 28.0 | 6.8 | **4.4** |
| IDA Pro | 30.8 | 27.6 | 6.4 | 2.5 |
| Binary Ninja | 28.0 | 25.2 | 6.4 | 0.6 |
| Ghidra | 26.4 | 22.4 | 6.4 | 2.5 |

### Unoptimized (`-O0`)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.4** | **60.0** | **58.1** | 12.5 | 3.6 |
| Kuna | 51.4 | 48.4 | 11.6 | 5.4 |
| IDA Pro | 49.1 | 46.0 | 10.0 | 3.6 |
| angr | 47.5 | 42.4 | **12.7** | **7.1** |
| Binary Ninja | 37.9 | 32.7 | 12.2 | 2.5 |
| Ghidra | 37.5 | 32.4 | 10.6 | 3.9 |

### Optimized (`-O2`, no inlining)

| Decompiler | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| **Zword 0.2.4** | **41.1** | **38.9** | 6.5 | **5.8** |
| Kuna | 37.3 | 35.4 | 5.1 | 5.7 |
| IDA Pro | 37.0 | 34.1 | 6.9 | 3.5 |
| angr | 36.9 | 33.3 | 7.2 | 4.6 |
| Ghidra | 31.5 | 27.7 | 7.0 | 4.6 |
| Binary Ninja | 30.7 | 27.0 | **8.1** | 2.0 |

### Entries that score higher

The tables above compare traditional decompilers. DecBench also ranks other entries, AI agents among them, and some score higher than Zword 0.2.4 where DecBench ran them: up to 62.4% Union on the sample set and 72.1% on optimized code. [decbench.com](https://decbench.com) has their results. [scores.txt](scores.txt) leaves them out.

## With VariableInfo sidecars

A `VariableInfo` sidecar is a `.vars.json` file that gives the evaluator the variable types and frame offsets Zword recovered alongside the C output. For this run each sidecar was written from the stored C text. This is a separate local-run mode, scored under the same rules as the tables above, and is not compared with the other tools here.

| Zword 0.2.4 with sidecars | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 38.8% (97/250) | 35.4% | 9.7% (23/236) | 4.4% |
| Unoptimized | 61.5% (21,076/34,260) | 58.1% | 16.0% (5,061/31,723) | 3.6% |
| Optimized | 41.1% (14,461/35,173) | 38.9% | 6.5% (2,130/32,537) | 5.8% |

On unoptimized code, the sidecars add 1,080 Type and 515 Union matches, because they name variables that the September rules skip in plain C and give the stack offsets of frame variables. They add two Type matches and one Union match on the sample set and 14 of each on optimized code.

## Rules

Zword is scored with decbench `14e14b8` and rust-joern `9fd97f5`, the revisions that give the other tools' published values again. The [corrected 0.2.2 page](../decbench-0.2.2/README.md#correction-14-december-2026) explains how they differ from later revisions. The rules for Byte did not change.

For reference only, Zword 0.2.4's C under DecBench's current rules (decbench `a8819ed` with rust-joern `6b85a04`) scores as below. No other tool's published results use these rules, so no comparison is made.

| Zword 0.2.4, C only, current rules | Union | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: |
| Sample | 42.4% (106/250) | 38.2% | 11.4% (27/236) | 4.4% |
| Unoptimized | 63.5% (21,766/34,260) | 60.6% | 15.9% (5,034/31,723) | 3.6% |
| Optimized | 43.0% (15,121/35,173) | 40.3% | 7.6% (2,461/32,537) | 5.8% |

## Method and provenance

- The C was produced on 21 December 2026 on Ubuntu 24.04 under WSL with a `dist` build of `64b25df59` (Rust 1.98.1, without profile-guided optimization), which reports `zword 0.2.4 (commit 64b25df59984, x86_64-unknown-linux-gnu)`. The executable's SHA-256 is `12084ba016676714b941f7446312b9471309212816b2161ff3b34b7dcc936752`.
- Every function was decompiled with `zword decompile` on its own, as the [DecBench scripts](../../replay/decbench/README.md) do; no sweep was used. All 250 sample functions and all 34,543 unoptimized targets have output. On optimized code, three of 35,436 targets have none: `dwSetUserdata` in two crazyflie binaries and `rcc_peripheral_enable_clock` in libopencm3 `miniblink`, where Zword answered with an error. No call timed out.
- The scripts cover the three configurations `sample-set`, `unoptimized` and `optimized`. The scorer combines Zword's evaluations with DecBench's published per-function results for the other tools. The scripts stop if the two were made with different rules. It excludes Zword-only GED and Byte values where no published tool has a measurement. The rows for the five peers match the 0.2.3 comparison.
- The headline comparison uses only the stored `.c` files from each release. The 0.2.3 figures are those of its [score file](../decbench-0.2.3/scores.txt). The chart and [scores.txt](scores.txt) use the C-only evaluation.
- The dataset contains malware. Keep it isolated and never execute a sample. This directory contains aggregate results and chart files only. The score files for this run cover each configuration as a whole.

## Chart

The [chart](../../../docs/assets/zword-decbench.png) uses the rounded Union percentages in [chart-data.json](chart-data.json). To reproduce it from this directory with Python and Matplotlib, run

```sh
python render_chart.py chart-data.json ../../../docs/assets/zword-decbench.png
```
