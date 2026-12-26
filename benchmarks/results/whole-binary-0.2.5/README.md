# Whole-binary results for Zword 0.2.5

Across eight binaries, Zword 0.2.5 took **60.43 seconds** of wall time. The released 0.2.4 CLI took **54.86 seconds** in the same measurement session. 0.2.5 is slower and uses more memory: the sums of the median wall time, CPU time and peak resident memory rose by 10.1%, 10.3% and 27.6%.

| Sum of eight medians | 0.2.4 | 0.2.5 | Change |
| --- | ---: | ---: | ---: |
| Wall time | 54.86 s | 60.43 s | +10.1% |
| CPU time | 50.67 s | 55.89 s | +10.3% |
| Peak RSS | 285.2 MiB | 363.9 MiB | +27.6% |

Two binaries account for most of the added time: BootabilityBrain (+2.23 s) and python3.12 (+1.71 s). To show the arguments and results of a call, 0.2.5 reads the body of the function called, and in these two programs it does so most often. Borer, the same executable in both halves of the session, differed by 0.2%, so the change comes from the build and not from the session.

Both builds processed **74,777 candidates** without failures. Partial results rose from **8,111 to 9,434**, nearly all in BootabilityBrain ([coverage](#coverage)). In the separate [native replay](#native-replay), 0.2.5 passed **1,229 of 1,600** samples and 0.2.4 passed 1,233.

## Timing and memory

Each cell is the median of three fresh runs. Times are in seconds and peak resident set size (RSS) in MiB. Totals use the unrounded medians, so adding the displayed cells can give a different last digit.

| Binary | Wall 0.2.4 | Wall 0.2.5 | CPU 0.2.4 | CPU 0.2.5 | RSS 0.2.4 | RSS 0.2.5 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.46 | 0.48 | 0.41 | 0.42 | 35.5 | 39.5 |
| elf-x64-tar | 1.12 | 1.18 | 1.00 | 1.04 | 23.7 | 29.6 |
| macho-arm64-gofmt | 3.61 | 3.56 | 3.34 | 3.25 | 26.1 | 32.6 |
| elf-a64-gofmt | 3.33 | 3.37 | 3.07 | 3.10 | 24.4 | 30.8 |
| pe-x64-ntdll.dll | 6.04 | 6.48 | 5.61 | 6.02 | 36.5 | 43.5 |
| elf-x64-python3.12 | 11.88 | 13.59 | 11.04 | 12.66 | 36.5 | 50.2 |
| macho-arm64-BootabilityBrain | 9.71 | 11.93 | 9.01 | 11.06 | 38.9 | 56.3 |
| pe-x64-shell32.dll | 18.71 | 19.85 | 17.20 | 18.34 | 63.6 | 81.4 |

Wall time changed by -1.4% (gofmt, Mach-O arm64) to +22.9% (BootabilityBrain). The eight binaries ran separately. The largest per-binary median peak was on shell32.dll in both runs, **63.6 MiB** for 0.2.4 and **81.4 MiB** for 0.2.5. The largest individual trials reached 63.7 and 82.7 MiB.

### Alternating check

The two builds were then alternated run by run, three runs each, on the two binaries that slowed most and on one that did not. The medians confirm the sequential run.

| Binary | Wall | CPU |
| --- | ---: | ---: |
| macho-arm64-BootabilityBrain | +19.9% | +20.3% |
| elf-x64-python3.12 | +14.1% | +14.3% |
| elf-a64-gofmt | -0.5% | -0.6% |

This check times `sweep-run` alone, without `import` and `sweep-prepare`.

### Instruction counts

On the same two executables, `perf stat -e instructions:u` counted the user-space instructions of `sweep-run --all --workers 1` for each binary, from a fresh store after `import` and `sweep-prepare`. Each build ran twice per binary in the order 0.2.4, 0.2.5, 0.2.5, 0.2.4.

| Binary | Change |
| --- | ---: |
| pe-x64-notepad.exe | -0.2% |
| elf-x64-tar | -0.2% |
| macho-arm64-gofmt | -8.6% |
| elf-a64-gofmt | -8.3% |
| pe-x64-ntdll.dll | +0.4% |
| elf-x64-python3.12 | +6.2% |
| macho-arm64-BootabilityBrain | +11.6% |
| pe-x64-shell32.dll | -3.5% |
| **Sum of medians** | **+1.5%** |

The count understates the added time. 0.2.5 keeps more data in memory, and on BootabilityBrain the processor missed its caches 38% more often, so each instruction took longer on average.

### Coverage

Zword found the same number of candidates per binary in both runs. Each count was stable across all three trials. Neither run reported any candidates as `failed`, `unsupported` or `pending`. A partial result can contain pseudocode with gaps or unresolved evidence. The 0.2.4 counts equal those of the [published 0.2.4 run](../whole-binary-0.2.4/README.md#coverage).

| Binary | Candidates each | Complete 0.2.4 | Partial 0.2.4 | Complete 0.2.5 | Partial 0.2.5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 522 | 512 | 10 | 508 | 14 |
| elf-x64-tar | 1,038 | 960 | 78 | 955 | 83 |
| macho-arm64-gofmt | 3,254 | 3,012 | 242 | 2,973 | 281 |
| elf-a64-gofmt | 3,181 | 2,925 | 256 | 2,890 | 291 |
| pe-x64-ntdll.dll | 6,351 | 4,373 | 1,978 | 4,369 | 1,982 |
| elf-x64-python3.12 | 12,247 | 7,994 | 4,253 | 8,011 | 4,236 |
| macho-arm64-BootabilityBrain | 13,905 | 13,001 | 904 | 11,791 | 2,114 |
| pe-x64-shell32.dll | 34,279 | 33,889 | 390 | 33,846 | 433 |
| **Total** | **74,777** | **66,666** | **8,111** | **65,343** | **9,434** |

A separate untimed sweep with each build shows which rows changed: 1,683 went from `complete` to `partial`, 1,496 of them in BootabilityBrain, and 360 went the other way. 0.2.5 checks more before it calls a function `complete`. Of the 1,683 rows, 1,100 say that a floating-point argument of a call is not shown, 399 that a register the called function reads holds a value that is not known, 142 that a second register may hold half of the result, and 141 that the text reads an unknown value. A row can give more than one reason. [status-changes.tsv](status-changes.tsv) has all counts.

### Borer in the same runs

The harness also ran the same Borer 0.3.0 executable in both timing windows. Its `index` step reported 72,559 indexed functions and two panics on python3.12 in each round. The harness counts indexed functions using Borer's own discovery rules.

| Timing window (UTC+7) | Wall sum | CPU sum | Sum of peak RSS | Largest median peak |
| --- | ---: | ---: | ---: | ---: |
| 26 December, with 0.2.4 | 313.38 s | 292.02 s | 1,414.6 MiB | 384.4 MiB |
| 26 December, with 0.2.5 | 312.90 s | 291.33 s | 1,417.1 MiB | 385.2 MiB |

### Earlier comparisons

The [published 0.2.4 comparison](../whole-binary-0.2.4/README.md) recorded 58.01 s on 21 December 2026 for the same 0.2.4 executable. In this session it took 54.86 s. The changes above use only the control measured in the same session.

## Conditions and method

- **Builds.** The measured CLI was `zword 0.2.5 (commit 674ace3f9b62, x86_64-unknown-linux-gnu)`, built with Rust 1.98.1 and [profile-guided optimization](../../../scripts/pgo-build.sh) using the `dist` profile. Its SHA-256 is `e6d7ac133be25f449a9686d4d8d4f2d7389f1174bfb3608d35527eb691fcfe44`. The commits after `674ace3f9` change documentation, results and charts only. The control was the released `zword 0.2.4` CLI at `1ba4e3e21b6c`, the executable the 0.2.4 comparison measured, with SHA-256 `fc5818a25f5b90d1fe32f7d7fa049f96c1c297c1dda37ae6b8777980e6e6071b`. Both executables were copied fresh before the run. The MCP server was not timed.
- **Machine.** AMD Ryzen 9 9950X3D, Ubuntu 24.04 under WSL2, kernel `6.18.58.1-microsoft-standard-WSL2`. Measured processes ran serially on logical CPU 16, the harness driver on CPU 18. Each sandbox had read-only inputs, a fresh writable directory and no network access.
- **Timing windows.** The control ran on 26 December 2026 from 03:10:11 to 03:27:33 and the candidate from 03:27:33 to 03:45:10 (UTC+7, including setup). The one-minute WSL load average was 0.60 when the control started and 1.60 when the candidate started, right after the control's Borer trials. In the first 30 seconds of the control's trials, short process listings and a file search still ran on another core. No Windows CPU time series was recorded.
- **Work.** The [timing script](../../replay/ghidra-compare/run_kuna_timing.sh) ran `setup` and `peers_m1` with three rounds. For each input the [driver](../../replay/ghidra-compare/compare.py) ran three Zword trials, then three Borer trials. Each Zword trial used a fresh store for `import`, `sweep-prepare` and `sweep-run --all --workers 1 --time-budget 900`. A separate untimed `sweep-progress` supplied the status counts. Each Borer trial ran `index` with fresh state. Both runs used the harness at `7c2a4b5f2`, whose timing code is unchanged since the 0.2.4 measurement.
- **Accounting.** The [timer](../../replay/ghidra-compare/timer.py) measures elapsed time with `perf_counter` and user plus system CPU time with `wait4`. The [sandbox adapter](../../replay/ghidra-compare/ghidra_adapter.py) takes the larger of GNU time's single-process high-water mark and the peak summed RSS of the sandbox process tree sampled every 10 ms. Zword's three commands contribute their combined times and the maximum of their peaks. The three medians for each binary are taken independently.

## Native replay

The [replay harness](../../replay/native-replay/README.md) used the same [gate inventory](../borer-compare-batch11) and seeds as earlier comparisons. It drew 100 functions per binary for each seed. The two samples can overlap, giving 1,560 distinct binary and address pairs in 1,600 slots. Replay checks whether the compiled pseudocode agrees with the original on calls, arguments, return values, memory writes and outcomes for every defined input. Of the 1,600 slots, 1,296 had replayable inputs. The denominator includes all 1,600.

Both builds ran on 25 December 2026, on the timed executables, with the harness at `f0a80e3bc`. They drew the same samples.

| Build | Compiled | Passed, seed 20261119 | Passed, seed 20261120 | Passed, total | Structured and passed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Zword 0.2.4 | 1,590 | 624 | 609 | 1,233 | 822 |
| Zword 0.2.5 | 1,590 | 621 | 608 | 1,229 | 818 |
| Borer 0.3.0 | 1,480 | 466 | 456 | 922 | 510 |

0.2.5 gains two samples in ntdll and loses six. In five of the six, all in BootabilityBrain, the new text shows more than the old: three show the variable arguments that Apple code passes on the stack, and two show an argument in a floating-point register. The harness compares these with integer registers and reports a difference. The sixth, in notepad, used the result of a function that returns nothing; 0.2.5 marks that value as unknown, and the harness stops there.

The structure rule requires a control keyword, no `goto` and no raw fallback.

## Comparison with Ghidra and Kuna

The README speed chart shows this session's Zword 0.2.5 and Borer 0.3 medians beside the recorded Ghidra 12.2 and Kuna 1.1017 runs in [kuna-compare-0.2.1](../kuna-compare-0.2.1/README.md). Ghidra was measured on 9 December 2026 and Kuna on 10 December with the same harness, machine and pinned core. Neither was rerun.

| Sum over eight binaries | Zword 0.2.5 | Borer 0.3 | Kuna 1.1017 | Ghidra 12.2 |
| --- | ---: | ---: | ---: | ---: |
| Wall time | 60.43 s | 312.9 s | 3,712.8 s | 2,340.8 s |
| CPU time | 55.89 s | 291.3 s | 3,510.5 s | 2,323.7 s |
| Peak RSS | 363.9 MiB | 1,417.1 MiB | 3,331 MiB | 13,158 MiB |
| Ratio to Zword: wall, CPU, memory | | 5.2, 5.2, 3.9 | 61, 63, 9.2 | 39, 42, 36 |

The sessions differ in host load. On 10 December, when Kuna ran, the Windows host was busy and Zword 0.2.1 took 78.2 s. On 9 December, when Ghidra ran, the load average was 1.0 to 3.8.

- `python render_speed_chart.py speed-chart-data.json OUT.png` draws `docs/assets/zword-vs-ghidra.png`.

## Data files

- [manifest.json](manifest.json) records the builds, hashes, hardware, timing windows and eight input sizes and SHA-256 hashes, with the replay builds under `native_replay`.
- [trials.tsv](trials.tsv) contains all 96 successful timing trials. The session column identifies the Zword version paired with Borer. Wall and CPU times are in seconds, and RSS is in KiB.
- [summary.json](summary.json) gives per-binary medians, function counts, sums and percentage reductions (negative where a value rose). Divide KiB by 1,024 to obtain MiB.
- [host-load.tsv](host-load.tsv) gives the recorded one-, five- and fifteen-minute WSL load averages.
- [instructions.tsv](instructions.tsv) gives the user-space instruction count of each `sweep-run`, two runs per build and binary.
- [status-changes.tsv](status-changes.tsv) gives the status changes per binary and the reasons the new partial rows give.
- [replay.tsv](replay.tsv) gives the counts per binary, tool and seed.

This directory contains only measurements and provenance. It includes no input binaries, code listings or tool transcripts.
