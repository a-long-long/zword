# Whole-binary results for Zword 0.2.7

Zword 0.2.7 is about as fast as 0.2.6. Across eight binaries, 0.2.7 took **60.78 seconds** of wall time and 0.2.6 **59.83 seconds** in the same session on 29 December 2026. When the two builds were alternated run by run, the difference was 0.3%.

| Sum of eight medians | 0.2.6 | 0.2.7 | Change |
| --- | ---: | ---: | ---: |
| Wall time | 59.83 s | 60.78 s | +1.6% |
| CPU time | 56.76 s | 56.95 s | +0.3% |
| Peak RSS | 362.5 MiB | 369.4 MiB | +1.9% |

0.2.6 ran first and 0.2.7 after it. Borer 0.3, the same executable in both halves, took 306.77 s and then 311.20 s (+1.4%), so most of the added wall time comes from the session and not from the build.

This is a check of one version against the other, not a new comparison with other tools. The chart in the README and the figures for Ghidra, Kuna and Borer stay those of [0.2.5](../whole-binary-0.2.5/README.md).

## Each binary

Each cell is the median of three fresh runs. Times are in seconds and peak resident set size (RSS) in MiB.

| Binary | Wall 0.2.6 | Wall 0.2.7 | CPU 0.2.6 | CPU 0.2.7 | RSS 0.2.6 | RSS 0.2.7 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.49 | 0.47 | 0.44 | 0.42 | 40.1 | 41.4 |
| elf-x64-tar | 1.22 | 1.27 | 1.08 | 1.04 | 30.0 | 30.2 |
| macho-arm64-gofmt | 3.46 | 3.46 | 3.28 | 3.25 | 32.5 | 32.7 |
| elf-a64-gofmt | 3.27 | 3.41 | 3.09 | 3.24 | 30.9 | 31.3 |
| pe-x64-ntdll.dll | 6.47 | 6.45 | 6.18 | 6.11 | 43.8 | 44.7 |
| elf-x64-python3.12 | 13.42 | 13.85 | 12.84 | 12.70 | 49.6 | 50.6 |
| macho-arm64-BootabilityBrain | 11.57 | 12.16 | 11.04 | 11.53 | 55.9 | 56.0 |
| pe-x64-shell32.dll | 19.92 | 19.70 | 18.81 | 18.67 | 79.8 | 82.4 |

The runs, with those of Borer, are in [trials.tsv](trials.tsv).

### Alternating check

Right after that, the two builds were alternated on all eight binaries, three runs each. Other jobs could run beside this check, so its seconds are higher.

| Sum of eight medians | 0.2.6 | 0.2.7 | Change |
| --- | ---: | ---: | ---: |
| Wall time | 63.95 s | 64.18 s | +0.3% |
| CPU time | 60.22 s | 60.69 s | +0.8% |
| Peak RSS | 361.5 MiB | 369.0 MiB | +2.1% |

BootabilityBrain, which took 4.4% more CPU time in the session above, took 0.8% less here. shell32.dll took 2.4% more here and 0.8% less above. The runs are in [alternating.tsv](alternating.tsv).

## Three programs with 16 workers

These programs change more than the eight above. The table shows the median wall time of `sweep-run --workers 16` over five rounds.

| Program | 0.2.6 | 0.2.7 | Change |
| --- | ---: | ---: | ---: |
| jq 1.7.1, Mac with Apple silicon | 0.924 s | 0.986 s | +6.7% |
| jq 1.7.1, Mac with Intel | 0.572 s | 0.578 s | +1.1% |
| ripgrep 14.1.1, Mac with Apple silicon | 2.239 s | 2.645 s | +18.1% |

For ripgrep, 0.2.7 reads exception tables that 0.2.6 refused, and shows the code behind them ([release page](../../../docs/release-0.2.7.md)). The runs are in [workers-16.tsv](workers-16.tsv).

## Coverage

Both builds processed the same **74,777 candidates**, none of them failed, unsupported or pending. The counts were the same in all three trials.

| Binary | Candidates | Complete 0.2.6 | Partial 0.2.6 | Complete 0.2.7 | Partial 0.2.7 |
| --- | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 522 | 508 | 14 | 508 | 14 |
| elf-x64-tar | 1,038 | 955 | 83 | 955 | 83 |
| macho-arm64-gofmt | 3,254 | 2,973 | 281 | 2,973 | 281 |
| elf-a64-gofmt | 3,181 | 2,890 | 291 | 2,890 | 291 |
| pe-x64-ntdll.dll | 6,351 | 4,369 | 1,982 | 4,370 | 1,981 |
| elf-x64-python3.12 | 12,247 | 8,011 | 4,236 | 8,013 | 4,234 |
| macho-arm64-BootabilityBrain | 13,905 | 11,791 | 2,114 | 11,721 | 2,184 |
| pe-x64-shell32.dll | 34,279 | 33,846 | 433 | 33,906 | 373 |
| **Total** | **74,777** | **65,343** | **9,434** | **65,336** | **9,441** |

In BootabilityBrain, more functions are `partial` because they read the result register behind a call that returns nothing. In shell32.dll, more are `complete` because a value kept in a register over a call is now known.

## Native replay

0.2.7 passes **1,229 of 1,600** samples, the same ones as 0.2.5. No sample was gained or lost. The harness, the samples and the two seeds are those of the [0.2.5 replay](../whole-binary-0.2.5/README.md#native-replay). 0.2.6 writes the same text as 0.2.5 for these binaries and was not run again.

| Build | Compiled | Passed, seed 20261119 | Passed, seed 20261120 | Passed, total | Structured and passed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Zword 0.2.7 | 1,590 | 621 | 608 | 1,229 | 818 |
| Borer 0.3.0 | 1,480 | 466 | 456 | 922 | 510 |

## How it was measured

- **Builds.** Both are profile-guided Linux release builds: 0.2.6 from commit `52b9f0bb7`, `zword` SHA-256 `91c5fa53fcd342d4c969e1d2e676b965496672b990e50bb6350cd482257128af`; 0.2.7 from commit `76e77fa14`, `zword` SHA-256 `0106b9e9f0901b494cbd52e5d39bd7796e7d5cfef2db74d70faa91a8c5428831`. They are the project's development commits. The commits after `76e77fa14` change documents and results only. Both executables were copied to new files first.
- **Machine.** AMD Ryzen 9 9950X3D, Ubuntu 24.04 under WSL 2. In the first session, runs were serial and pinned to one CPU core, with the [timing script](../../replay/ghidra-compare/run_kuna_timing.sh) and three rounds. Each trial is `import`, `sweep-prepare` and `sweep-run --all --workers 1` with a new store.
- **Timing windows.** 0.2.6 ran from 02:56:01 to 03:13:54 and 0.2.7 from 03:13:54 to 03:32:04 (UTC+7). The one-minute load of the Linux machine was 0.48 at the start, 1.61 between the two and 1.73 at the end.
- **Beside it.** On Windows, a file search and a cloud storage client used about one of 32 logical processors each. They ran before the first trial of 0.2.6, and the search still ran after the last of 0.2.7.
