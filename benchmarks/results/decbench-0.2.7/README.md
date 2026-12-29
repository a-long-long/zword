# DecBench check of Zword 0.2.7

0.2.7 has the same Union scores as [0.2.5](../decbench-0.2.5/README.md) and 0.2.6. This was checked under DecBench's current rules (decbench `a8819ed` with rust-joern `6b85a04`), from the C output alone:

| Set | Union 0.2.6 | Union 0.2.7 | GED | Type | Byte |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sample | 107/250 | 107/250 | 95/246 | 28/236 | 7/158 |
| Unoptimized | 21,908/34,260 | 21,908/34,260 | 19,978/32,762 | 5,034/31,723 | 886/21,765 |
| Optimized | 15,231/35,173 | 15,231/35,173 | 13,629/33,563 | 2,464/32,537 | 1,235/20,462 |

GED, Type and Byte are those of 0.2.7. 0.2.6 has the same, except for one Type match fewer on optimized code (2,463).

The C of 681 of the 736 files is byte-identical to that of 0.2.6: all 223 of the sample set, 251 of 256 unoptimized and 207 of 257 optimized ones.

These figures are not comparable with the published scores of other tools, which were made with older rules. The README compares the tools under those older rules, with the scores of 0.2.5. 0.2.7 was not scored again under them.

The run used a profile-guided release build of commit `76e77fa14ec6` on 28 December 2026, on Ubuntu 24.04 under WSL. It is a local run, not a leaderboard entry. The dataset contains malware: never execute a sample.
