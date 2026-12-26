# Zword 0.2.5

This release corrects pseudocode. Calls show the arguments the called function takes, results no longer go missing, and names and types from debug information stand on the right parameters. Functions end where they end on more CPUs, and 32-bit x86 and ARM code is read much further. Game Boy Advance ROMs, unencrypted PlayStation Vita modules and Wii U executables open directly. A function that still lacks something says so: some functions that 0.2.4 called `complete` are `partial` now, with the reason.

## Upgrading a store

**Native sweeps prepared by 0.2.4 must be prepared again for 0.2.5.** Keep the existing store and binary IDs. To finish a sweep under its original rules, use 0.2.4. To use 0.2.5, run the following commands, substituting your stored binary ID and the sweep ID returned by the first command.

```sh
zword sweep-prepare "$BINARY_ID" --store "$STORE"
zword sweep-run "$BINARY_ID" "$NEW_SWEEP_ID" --store "$STORE" --all --workers 1
```

The equivalent first MCP call is `prepare_sweep`. Preparing a new plan preserves the original plan and its pending work. The same file need not be imported again. If you use a reference index, build it again after the sweep (`build_reference_index`, `zword xref-build`).

- **Names you gave to local variables stay where the text did.** Zword compares the stored text of both versions line for line. Where the text changed, the name waits and the answer says so. Function names, types and comments stay with the binary.
- **The DWARF of an ELF file is read once more** if an earlier version imported it. What you declared, named or removed stays so.
- **A PDB you removed stays removed**, also if you removed it with an earlier version. `types-load` loads it again.
- **0.2.4 cannot read what 0.2.5 saves.** Pseudocode and control-flow graphs that 0.2.5 writes into a store stay closed to 0.2.4, which calls some of them damaged. They are not. If you may want to go back, copy the store first, or use a new one with 0.2.4.
- **The first sweep over an old store is fast.** It no longer opens the older results once per function.

Saved printed text and derived graphs have different compatibility rules. A graph or an intermediate document that needs an older analyzer can be unavailable even when the saved pseudocode can still be read. Keep the original executable for exact historical inspection. A new plan can discover a different function set or produce different text.

## Packages

There is no prebuilt archive for Intel Macs. The release has archives for Windows and Linux on x86-64 and ARM64, and for macOS on Apple silicon. Intel Macs [build from source](install.md#macos).

## Release measurements

**0.2.5 takes about 10% more time and 28% more memory than 0.2.4.** To show the arguments and results of a call, it reads the body of the function called. The [whole-binary comparison](../benchmarks/results/whole-binary-0.2.5/README.md) decompiled every function of eight binaries with both releases in one session on 26 December 2026, one CPU core each, medians of three runs.

| Sum of per-binary medians | 0.2.4 | 0.2.5 | Change |
| --- | ---: | ---: | ---: |
| Wall time | 54.86 s | 60.43 s | +10.1% |
| CPU time | 50.67 s | 55.89 s | +10.3% |
| Peak resident memory | 285.2 MiB | 363.9 MiB | +27.6% |

The added time depends on the program. Two gofmt builds took about as long as before, python3.12 took 14% longer and a large Apple arm64 program 23% longer. The largest median memory peak for a single binary rose from 63.6 to 81.4 MiB. In these eight programs the store on disk is about 8% larger.

Both releases processed 74,777 candidates without failures. Partial results rose from 8,111 to 9,434, nearly all in the Apple program: 0.2.5 checks more before it calls a function `complete`, above all whether every floating-point argument of a call is shown ([coverage](../benchmarks/results/whole-binary-0.2.5/README.md#coverage)).

0.2.5 passes **1,229 of 1,600** [native replay samples](../benchmarks/results/whole-binary-0.2.5/README.md#native-replay), four fewer than 0.2.4. It gains two and loses six. In five of the six the new text shows more arguments than the old, in places the replay does not compare correctly; the sixth used the result of a function that returns nothing.

The [DecBench comparison](../benchmarks/results/decbench-0.2.5/README.md) used only the stored C output for both releases, under the rules of the other tools' published results. Union scores rose from 60.0% to **60.4%** on unoptimized code and from 41.1% to **41.4%** on optimized code, and stayed at **38.4%** on the sample set. Type matches fell slightly, from 3,981 to 3,974 on unoptimized code and from 2,116 to 2,112 on optimized code. Among the six traditional decompilers compared, Zword has the highest Union and GED scores on all three sets, the highest Type score on the sample set and the highest Byte score on optimized code (1,235 matches against Kuna's 1,158), and shares the highest Byte score on the sample set with angr. angr leads on Type and Byte for unoptimized code, and Binary Ninja on Type for optimized code. This is a local run, not an official leaderboard entry.

## Desktop preview

The Windows desktop preview `Zword-Windows-Preview-0.2.5.zip` pairs with `zword-mcp` 0.2.5. Keep `zword-gui.exe` beside the `zword-mcp.exe` from the matching engine archive. The preview still accepts `zword-mcp` 0.2.2 or newer, is unsigned and is a preview.

## New inputs

- **Game Boy Advance ROMs** (`.gba`). Tested on ROMs built from the sources in the repository, not on commercial games. See [Game Boy Advance ROMs](gba.md).
- **PlayStation Vita modules** (SELF and SCE ELF). An encrypted module is reported as encrypted and `unsupported`. Not tested on commercial modules. See [PlayStation Vita modules](playstation-vita.md).
- **Wii U executables and libraries** (`.rpx`, `.rpl`). Floating-point and paired-single arithmetic is not lifted. Tested with files made by Zword's own test script only. See [Wii U](wiiu.md).
- **Jump tables in Mach-O x86-64 code** print as `switch`.

## Which answers changed

| Input | What to look for |
| --- | --- |
| All CPUs | Calls list the arguments the called function takes, and leave out what the caller only had in a register. Results that a path, a later call or the caller's caller needs are shown. A `partial` answer lists its reasons in `partial_reasons`. |
| Files with debug information | Names stand on the registers of their parameters, in the text as well as in the header. Declared types no longer change the value of an expression, and steps of a pointer count what the code counts. |
| 32-bit x86 | Jump tables, divides, string instructions, SSE, exchanges and bit tests are read. Functions of patchable Windows files start at `mov edi, edi`. 64-bit and floating-point results are no longer shown as 32 bits. |
| 32-bit ARM | Imports have their names. Instructions under a condition, two-word arithmetic and shifts by a register are read. Results in two registers are shown, or the function says that it leaves one. |
| AArch64 | Exception handlers of ELF files are shown. Functions that return a structure through `x8` show the address. |
| i386, ARM32, RISC-V and PowerPC ELF | A function ends at a call that does not return, and no longer runs on into the next one. |
| Stripped MIPS and SPARC ELF | Many more functions are found, by the code that opens them. |
| x86-64 | Fences are shown, and memory accesses stay on their side of a locked instruction. |
| PlayStation 2 | Functions are `partial`, because their parameters and results are not known. |

Plans prepared by 0.2.4 are answered as [Upgrading a store](#upgrading-a-store) says, and pseudocode saved by 0.2.4 is not rewritten. The [changelog](../CHANGELOG.md) describes every change and its limits, and [pseudocode semantics](pseudocode-semantics.md) gives the individual rules.

## Reading incomplete results

- **Expect more `partial` functions in some files.** They are no less decompiled than before; the earlier text left something out without saying so. This is most visible in Mach-O arm64 code that calls functions with variable arguments, in 32-bit ARM code built with `-mfloat-abi=softfp`, where a `double` travels in two core registers, and in PlayStation 2 code. The [changelog](../CHANGELOG.md) gives numbers.
- `/*?*/` in front of an argument or a parameter means that the code does not show for certain that it is one.
- `/* , more arguments unknown */` ends a list that may be longer.
- **A call can still lack an argument that its function only hands on untouched.** In `return get(s->p, i);` the code does nothing with `i`, and the text can show `get(s->p)`, on some CPUs without a remark. 0.2.4 does the same.
- **A 32-bit Windows function that returns 64 bits can show only the lower 32**, and be called `complete` all the same. The compiler's division helpers `_alldiv`, `_allrem` and `_alldvrm`, linked into many programs, are such functions. 0.2.4 showed no result for them and called them `partial`.
- Exception handlers of 32-bit x86, ARM, MIPS, SPARC and RISC-V programs are listed with their address and kind, and the function is `partial`.
