# Whole-binary results for Zword 0.2.6

Zword 0.2.6 is as fast as 0.2.5. Across the eight binaries of the [0.2.5 comparison](../whole-binary-0.2.5/README.md), 0.2.6 took **57.16 seconds** of wall time and 0.2.5 **56.88 seconds**, run in turn on the same machine on 26 December 2026.

| Sum of eight medians | 0.2.5 | 0.2.6 | Change |
| --- | ---: | ---: | ---: |
| Wall time | 56.88 s | 57.16 s | +0.5% |
| CPU time | 56.14 s | 56.16 s | +0.0% |
| Peak RSS | 363.1 MiB | 360.6 MiB | -0.7% |

This is a check of one version against the other, not a new comparison with other tools. The chart in the README and the figures for Ghidra, Kuna and Borer stay those of 0.2.5. Do not set the seconds here beside the ones measured there: the sessions differ, and so does the harness.

## The text is the same

For these eight binaries, 0.2.6 writes the same pseudocode and the same status as 0.2.5 for all **74,777 candidates**. The C it writes for DecBench is byte-identical too: 223 files of the sample set, 256 unoptimized and 257 optimized ones. So the coverage, the native replay and the DecBench scores published for 0.2.5 hold for 0.2.6.

## Each binary

Each cell is the median of three fresh runs. Times are in seconds and peak resident set size (RSS) in MiB.

| Binary | Wall 0.2.5 | Wall 0.2.6 | CPU 0.2.5 | CPU 0.2.6 | RSS 0.2.5 | RSS 0.2.6 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pe-x64-notepad.exe | 0.44 | 0.45 | 0.42 | 0.43 | 39.8 | 39.7 |
| elf-x64-tar | 1.09 | 1.10 | 1.06 | 1.06 | 29.6 | 29.6 |
| macho-arm64-gofmt | 3.29 | 3.29 | 3.25 | 3.23 | 32.2 | 32.3 |
| elf-a64-gofmt | 3.14 | 3.24 | 3.08 | 3.08 | 30.2 | 30.3 |
| pe-x64-ntdll.dll | 6.14 | 6.17 | 6.09 | 6.06 | 43.8 | 43.4 |
| elf-x64-python3.12 | 12.86 | 12.92 | 12.74 | 12.72 | 50.7 | 49.3 |
| macho-arm64-BootabilityBrain | 11.10 | 11.05 | 10.98 | 10.96 | 55.9 | 55.2 |
| pe-x64-shell32.dll | 18.81 | 18.93 | 18.51 | 18.62 | 80.8 | 80.7 |

The runs are in [trials.tsv](trials.tsv).

## One function of a large program

Twelve functions spread over `librustc_driver` (106,813 functions), each decompiled to its end by a `decompile` call of its own with a new store, three rounds in turn:

| | 0.2.5 | 0.2.6 |
| --- | ---: | ---: |
| Sum of the medians | 69.21 s | 69.26 s |
| Slowest function | 5.94 s | 6.05 s |
| CPU time | 68.52 s | 68.55 s |
| Peak RSS | 354 MB | 355 MB |

The runs are in [single-decompile.txt](single-decompile.txt).

## A large program as a whole

`librustc_driver` (106,813 functions) on eight workers, the two versions in turn. The table shows the medians of three rounds without an export and the means of two rounds with one:

| | 0.2.5 | 0.2.6 |
| --- | ---: | ---: |
| `sweep-run`, wall time | 59.1 s | 54.2 s |
| `sweep-run`, CPU time | 346.9 s | 320.6 s |
| `sweep-run`, peak RSS | 447 MB | 444 MB |
| `sweep-export`, wall time | 90.7 s | 62.7 s |
| `sweep-export`, peak RSS | 538 MB | 548 MB |

0.2.5 began a large export again from the store after the analysis, and 0.2.6 writes the rows while it analyzes. The rounds of `sweep-run` with 0.2.5 spread from 56.7 to 65.3 s, so its gain is about 8% and not more exact than that. The runs are in [librustc_driver.txt](librustc_driver.txt).

## A very large program

A [generated](gen.py) ELF program of **379,892 functions**, eight workers, at most 1,024 open files when the run starts: the analysis is done after **268 s** and the export 2 s later, with a peak of 837 MB. This is [one run](generated-379892.txt). 0.2.5 needed 1,919 s for the analysis in one earlier run on the same day, while other jobs ran and with 100,000 open files allowed. With 10,240 it stopped with "Too many open files". The two were not run in turn, so take the pair as an order of magnitude and not as a factor.

## How it was measured

- For the eight binaries, both builds are profile-guided Linux release builds: 0.2.5 from commit `5bc62df01`, `zword` SHA-256 `3a076fe3309623740e737f45c6177ad4a578b8568a009b5f5991440d621cb877`; 0.2.6 from commit `8f356c418`, `zword` SHA-256 `cdbb5e4a9f218451d14875480a2e80393df24651c0bcabec1467eddf57efdde7`. They are the project's development commits. The commits after `8f356c418` change documents only. The runs over `librustc_driver` use the published 0.2.5 download.
- Each trial is `import`, `sweep-prepare` and `sweep-run --all --workers 1` with a new store, on one CPU core of an AMD Ryzen 9 9950X3D under WSL 2. Wall and CPU time are the sums of the three steps, and the peak is the largest of them.
- The order of the two builds changes every round. Both executables were copied to new files first, and one run before the first trial is not counted.
- The one-minute load of the Linux machine was 2.99 before the trials and 1.25 after them.
