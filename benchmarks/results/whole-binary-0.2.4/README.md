# Whole-binary results for Zword 0.2.4

Across eight binaries, Zword 0.2.4 took **58.01 seconds** of wall time. The released 0.2.3 CLI took **62.27 seconds** in the same measurement session. The sums of the median wall time, CPU time and peak resident memory fell by 6.8%, 7.5% and 4.1%.

| Sum of eight medians | 0.2.3 | 0.2.4 | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 62.27 s | 58.01 s | 6.8% |
| CPU time | 57.32 s | 53.04 s | 7.5% |
| Peak RSS | 297.1 MiB | 285.1 MiB | 4.1% |

The second half of the session ran faster. Borer, the same executable in both halves, took 2.3% less wall time and 2.3% less CPU time when it ran beside 0.2.4 than beside 0.2.3, so part of Zword's reduction in time may come from the session rather than the build. User-space instruction counts do not depend on host load: summed over the eight binaries, 0.2.4 executed 7.1% fewer instructions than 0.2.3, and fewer on every binary ([instruction counts](#instruction-counts)).

Both builds processed **74,777 candidates**. Partial results rose from **7,310 to 8,111**, all on the two Mach-O arm64 binaries, where sweeps now check floating-point registers as `decompile` does ([coverage](#coverage)). In the separate [native replay](#native-replay), 0.2.4 passed **1,233 of 1,600** samples, as 0.2.3 did.

## Timing and memory

Each cell is the median of three fresh runs. Times are in seconds and peak resident set size (RSS) in MiB. Totals use the unrounded medians, so adding the displayed cells can give a different last digit. The reduction for each metric is the difference between the totals divided by the 0.2.3 total.

| Binary | Wall 0.2.3 | Wall 0.2.4 | CPU 0.2.3 | CPU 0.2.4 | RSS 0.2.3 | RSS 0.2.4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.52 | 0.48 | 0.46 | 0.41 | 37.4 | 35.5 |
| elf-x64-tar | 1.25 | 1.16 | 1.12 | 1.04 | 24.7 | 23.7 |
| macho-arm64-gofmt | 3.98 | 3.81 | 3.66 | 3.46 | 27.8 | 26.2 |
| elf-a64-gofmt | 3.63 | 3.55 | 3.34 | 3.21 | 26.3 | 24.6 |
| pe-x64-ntdll.dll | 6.92 | 6.39 | 6.43 | 5.84 | 38.0 | 36.3 |
| elf-x64-python3.12 | 13.41 | 12.45 | 12.44 | 11.51 | 38.2 | 36.5 |
| macho-arm64-BootabilityBrain | 10.81 | 10.23 | 10.00 | 9.41 | 39.1 | 38.9 |
| pe-x64-shell32.dll | 21.75 | 19.94 | 19.88 | 18.15 | 65.5 | 63.4 |

All three medians fell on every binary: wall time by 2.4% to 8.3%, CPU time by 3.9% to 9.2% and peak RSS by 0.5% to 6.6%. The control ran first, at a one-minute WSL load average of 0.34. The candidate started right after the control's Borer trials, at 1.90.

The eight binaries ran separately. Summed peaks describe memory use across the corpus. The largest per-binary median peak was on shell32.dll in both runs, **65.5 MiB** for 0.2.3 and **63.4 MiB** for 0.2.4. The largest individual trials reached 65.7 and 63.6 MiB respectively.

No interleaved check was run. The release procedure alternates the two builds only on binaries whose median rose in the sequential run, and none did.

### Instruction counts

On the same two executables, `perf stat -e instructions:u` counted the user-space instructions of `sweep-run --all --workers 1` for each binary, from a fresh store after `import` and `sweep-prepare`. Each build ran twice per binary in the order 0.2.3, 0.2.4, 0.2.4, 0.2.3. Each build gave the same sweep export in both of its runs. This measurement is separate from the timed run above and does not include `import` or `sweep-prepare`.

| Binary | Change |
| --- | ---: |
| pe-x64-notepad.exe | -8.5% |
| elf-x64-tar | -5.9% |
| macho-arm64-gofmt | -5.0% |
| elf-a64-gofmt | -4.1% |
| pe-x64-ntdll.dll | -9.4% |
| elf-x64-python3.12 | -7.5% |
| macho-arm64-BootabilityBrain | -6.1% |
| pe-x64-shell32.dll | -7.9% |
| **Sum of medians** | **-7.1%** |

### Coverage

Zword found the same number of candidates per binary in both runs. Each count was stable across all three trials. Neither run reported any candidates as `failed`, `unsupported` or `pending`. A partial result can contain pseudocode with gaps or unresolved evidence. The 0.2.3 counts equal those of the [published 0.2.3 run](../whole-binary-0.2.3/README.md#coverage).

| Binary | Candidates each | Complete 0.2.3 | Partial 0.2.3 | Complete 0.2.4 | Partial 0.2.4 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 522 | 512 | 10 | 512 | 10 |
| elf-x64-tar | 1,038 | 960 | 78 | 960 | 78 |
| macho-arm64-gofmt | 3,254 | 3,063 | 191 | 3,012 | 242 |
| elf-a64-gofmt | 3,181 | 2,925 | 256 | 2,925 | 256 |
| pe-x64-ntdll.dll | 6,351 | 4,373 | 1,978 | 4,373 | 1,978 |
| elf-x64-python3.12 | 12,247 | 7,994 | 4,253 | 7,994 | 4,253 |
| macho-arm64-BootabilityBrain | 13,905 | 13,751 | 154 | 13,001 | 904 |
| pe-x64-shell32.dll | 34,279 | 33,889 | 390 | 33,889 | 390 |
| **Total** | **74,777** | **67,467** | **7,310** | **66,666** | **8,111** |

The partial counts rose only on the two Mach-O arm64 binaries, by 51 on gofmt and 750 on BootabilityBrain. This is a change in what the sweep reports, not in the decompiler. A 0.2.3 sweep of a Mach-O arm64 image chose each function's rules from an earlier dispatcher than a one-function `decompile`, and that dispatcher never checks the floating-point registers. A function that leaves a `double` in `v0`, or takes a floating-point argument its text does not show, was `complete` in the sweep and `partial` when asked for alone. New 0.2.4 sweeps of these images (sweep version v201) use the dispatcher of `decompile`, so such rows are now `partial` in the sweep as well. The [changelog](../../../CHANGELOG.md) describes the change.

A separate untimed sweep of the two binaries with each build, followed by `read-decompilation-diagnostics` on 0.2.4, confirms this. All 52 rows of gofmt and all 770 rows of BootabilityBrain that went from `complete` to `partial` give a floating-point reason. The reasons are a floating-point return value or call argument that is not rendered, or an order between integer and floating-point parameters that the registers the body reads do not determine. One row of gofmt and 20 of BootabilityBrain went from `partial` to `complete`. [status-changes.tsv](status-changes.tsv) gives the counts for each reason; a row can give more than one.

### Borer in the same runs

The harness also ran the same Borer 0.3.0 executable in both timing windows. Its `index` step reported 72,559 indexed functions and two panics on python3.12 in each round. The harness counts indexed functions using Borer's own discovery rules. Both sets of timings are included to show variation between the two windows.

| Timing window (UTC+7) | Wall sum | CPU sum | Sum of peak RSS | Largest median peak |
| --- | ---: | ---: | ---: | ---: |
| 21 December, with 0.2.3 | 340.53 s | 314.27 s | 1,415.5 MiB | 384.2 MiB |
| 21 December, with 0.2.4 | 332.66 s | 307.07 s | 1,416.7 MiB | 382.9 MiB |

Borer's wall and CPU sums were 2.3% lower in the second window, with the same executable and inputs. Its summed peak memory was 0.1% higher.

### Earlier comparisons

The [published 0.2.3 comparison](../whole-binary-0.2.3/README.md) recorded **61.65 s** on 15 December 2026 for the same 0.2.3 executable. In this session it took 62.27 s, 1.0% longer. The speed changes above use only the control measured in the same session. Ghidra and Kuna were not rerun. Their published figures remain dated to their original runs.

| Earlier run | Date in 2026 | Wall sum | Sum of peak RSS |
| --- | --- | ---: | ---: |
| Zword 0.2.3 | 15 December | 61.65 s | 297.8 MiB |
| Zword 0.2.2 | 13 December | 55.65 s | 298.6 MiB |
| Ghidra 12.2 | 9 December | 2,340.8 s | 13,158 MiB |
| Kuna 1.1017 | 10 December | 3,712.8 s | 3,331 MiB |

## Conditions and method

- **Builds.** The measured CLI was `zword 0.2.4 (commit 1ba4e3e21b6c, x86_64-unknown-linux-gnu)`, built with Rust 1.98.1 and [profile-guided optimization](../../../scripts/pgo-build.sh) using the `dist` profile. Unlike 0.2.3, it links with 64 KiB segment alignment (`-z max-page-size=65536`). Its SHA-256 is `fc5818a25f5b90d1fe32f7d7fa049f96c1c297c1dda37ae6b8777980e6e6071b`. The commits after `1ba4e3e21`, including those that add these pages, change documentation, results and charts only. The timing control was the released `zword 0.2.3` CLI at `abdeadf781fd`, the executable the [0.2.3 comparison](../whole-binary-0.2.3/README.md) measured, also a profile-guided `dist` build, with SHA-256 `b8f455d7d841cb8437b746cd8e62464851a467a770c1d11696cf708210157677`. Both executables were copied fresh before the run, so both started in the same page-cache state. The MCP server was not timed.
- **Machine.** AMD Ryzen 9 9950X3D, Ubuntu 24.04 under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`. Measured processes ran serially on logical CPU 16. The harness defaults to CPU 18 for the driver. Each sandbox had read-only inputs, a fresh writable directory and no network access.
- **Timing windows.** The control ran on 21 December 2026 from 20:38:11 to 20:57:04 and the candidate from 20:57:04 to 21:15:22 (UTC+7, including setup). The one-, five- and fifteen-minute WSL load averages were 0.34, 0.42 and 1.16 when the control started and 1.90, 1.70 and 1.51 when the candidate started, right after the control's Borer trials. The logs record load at step boundaries only, so there is no reading after the candidate's last trial. No Windows CPU time series was recorded with these runs.
- **Work.** The [timing script](../../replay/ghidra-compare/run_kuna_timing.sh) ran `setup` and `peers_m1` with three rounds. For each input the [driver](../../replay/ghidra-compare/compare.py) ran three Zword trials, then three Borer trials. Each Zword trial used a fresh store for `import`, `sweep-prepare` and `sweep-run --all --workers 1 --time-budget 900`. A separate untimed `sweep-progress` supplied the status counts. Each Borer trial ran `index` with fresh state. Both runs used the harness at `0d18e4020`, copied as an archive, so the run records its commit beside the run directory instead of in `logs/harness-commit.txt`. Its timing code is unchanged since the 0.2.3 measurement at `abdeadf78`.
- **Accounting.** The [timer](../../replay/ghidra-compare/timer.py) measures elapsed time with `perf_counter` and user plus system CPU time with `wait4`. The [sandbox adapter](../../replay/ghidra-compare/ghidra_adapter.py) takes the larger of GNU time's single-process high-water mark and the peak summed RSS of the sandbox process tree sampled every 10 ms. Zword's three commands contribute their combined times and the maximum of their peaks. The three medians for each binary are taken independently.

## Native replay

The [replay harness](../../replay/native-replay/README.md) used the same [gate inventory](../borer-compare-batch11) and seeds as the 0.2.3 comparison. It drew 100 functions per binary for each seed. The two samples can overlap, giving 1,560 distinct binary and address pairs in 1,600 slots. Replay checks whether the compiled pseudocode agrees with the original on calls, arguments, return values, memory writes and outcomes for every defined input. Of the 1,600 slots, 1,296 had replayable inputs. The denominator includes all 1,600.

For this untimed test, the 0.2.3 figures are those of the published 0.2.3 replay of the build `ded78abf2`. The 0.2.4 replay ran on 21 December from 19:47 to 19:54 (UTC+7) on the timed executable itself, with the harness at `1ba4e3e21`. Its translator differs from the one at `ded78abf2` by commit `3dd1ff669`, which passes AArch64 system-register accesses (`MRS`, `MSR`) and barriers to the replay shim's stop for unsupported effects instead of translating them as calls. The 0.2.4 replay ran its binaries in four CPU groups instead of six; each sample's budget is an instruction count. Both runs drew the same samples, and Borer's counts are the same as in the 0.2.3 replay.

0.2.4 passed and failed the same samples as 0.2.3 and compiled as many. One sample passed in both but is no longer counted as structured: elf-a64-gofmt at `0x4f1d0` with seed 20261119. Where 0.2.3 printed `return;` on paths that hand back a value, 0.2.4 prints `return v4;` and `return v1;`, and the new text uses a `goto`.

| Build | Compiled | Passed, seed 20261119 | Passed, seed 20261120 | Passed, total | Structured and passed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Zword 0.2.3 | 1,590 | 624 | 609 | 1,233 | 823 |
| Zword 0.2.4 | 1,590 | 624 | 609 | 1,233 | 822 |
| Borer 0.3.0 | 1,480 | 466 | 456 | 922 | 510 |

The structure rule requires a control keyword, no `goto` and no raw fallback.

## Data files

- [manifest.json](manifest.json) records the builds, hashes, hardware, timing windows and eight input sizes and SHA-256 hashes, with the replay builds under `native_replay`.
- [trials.tsv](trials.tsv) contains all 96 successful timing trials. The session column identifies the Zword version paired with Borer. Wall and CPU times are in seconds, and RSS is in KiB.
- [summary.json](summary.json) gives per-binary medians, function counts, sums and percentage reductions for Zword and for Borer between the two windows. Divide KiB by 1,024 to obtain MiB.
- [host-load.tsv](host-load.tsv) gives the recorded one-, five- and fifteen-minute WSL load averages.
- [instructions.tsv](instructions.tsv) gives the user-space instruction count of each `sweep-run`, two runs per build and binary.
- [status-changes.tsv](status-changes.tsv) gives the status changes on the two Mach-O arm64 binaries and the reasons the new partial rows give.
- [replay.tsv](replay.tsv) gives the counts per binary, tool and seed.

This directory contains only measurements and provenance. It includes no input binaries, code listings or tool transcripts.

## Charts and the comparison with Ghidra and Kuna

The README speed chart still shows the 0.2.2 run of 13 December, at 55.65 s, because this session's 58.01 s for 0.2.4 is slower. For reference, this session's Zword 0.2.4 and Borer 0.3 medians stand as follows beside the recorded Ghidra 12.2 and Kuna 1.1017 runs in [kuna-compare-0.2.1](../kuna-compare-0.2.1/README.md). Ghidra was measured on 9 December 2026 and Kuna on 10 December with the same harness, machine and pinned core. Neither was rerun.

| Sum over eight binaries | Zword 0.2.4 | Borer 0.3 | Kuna 1.1017 | Ghidra 12.2 |
| --- | ---: | ---: | ---: | ---: |
| Wall time | 58.01 s | 332.7 s | 3,712.8 s | 2,340.8 s |
| CPU time | 53.04 s | 307.1 s | 3,510.5 s | 2,323.7 s |
| Peak RSS | 285.1 MiB | 1,416.7 MiB | 3,331 MiB | 13,158 MiB |
| Ratio to Zword: wall, CPU, memory | | 5.7, 5.8, 5.0 | 64, 66, 12 | 40, 44, 46 |

The sessions differ in host load. The ratios to Ghidra and Kuna belong to this session only; the README keeps the figures of the 0.2.2 run. On 10 December, when Kuna ran, the Windows host was busy and Zword 0.2.1 took 78.2 s. On 9 December, when Ghidra ran, the load average was 1.0 to 3.8.

- `python render_speed_chart.py speed-chart-data.json OUT.png` draws a chart in the layout of `docs/assets/zword-vs-ghidra.png` from this session's figures.
