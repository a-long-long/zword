# Zword 0.2.6

This release corrects 0.2.5. A sweep of Intel Mac programs, Apple shared caches and some other files no longer marks a function `complete` whose floating-point values it lost. A program gives the same text in every run, sweeps of very large programs finish and take much less time, a `switch` in x86-64 code tests its index again, and the text of an Intel Mac function ends where the function ends.

## Upgrading a store

**Native sweeps prepared by 0.2.5 must be prepared again for 0.2.6.** Keep the existing store and binary IDs. To finish a sweep under its original rules, use 0.2.5. To use 0.2.6, run the following commands, substituting your stored binary ID and the sweep ID returned by the first command.

```sh
zword sweep-prepare "$BINARY_ID" --store "$STORE"
zword sweep-run "$BINARY_ID" "$NEW_SWEEP_ID" --store "$STORE" --all --workers 1
```

The equivalent first MCP call is `prepare_sweep`. Preparing a new plan preserves the original plan and its pending work. The same file need not be imported again. If you use a reference index, build it again after the sweep (`build_reference_index`, `zword xref-build`).

**0.2.5 does not read what 0.2.6 saves.** For a sweep it says that a newer version made it. For a single saved text it reports `invalid storage layout`. It never shows such a text as its own. Each version still reads its own sweeps in the same store. If you may want to go back, copy the store first.

Coming from 0.2.4 or earlier, read [the notes for 0.2.5](release-0.2.5.md#upgrading-a-store) too.

**Sweep the files named below again, whichever version swept them.** In 0.2.4 and 0.2.5, and in a build of the source that was tagged v0.2.6 on 26 December 2026, before this release, functions that calculate with floating-point values could come out empty and `complete` in a sweep of these files: Intel Mac programs of up to 8 MiB with the compiler's stack check and chained fixups, the Intel part of universal programs, images of a dyld shared cache or a kernel collection, split arm64 kernelcaches, watchOS programs for arm64_32, PlayStation 4 programs, and ELF files for big-endian AArch64, AArch64 ILP32 and x32. A sweep made before keeps the text it has. The [changelog](../CHANGELOG.md) has the numbers.

## Speed and memory

**0.2.6 is as fast as 0.2.5.** Eight binaries take 57.16 s against 56.88 s on one worker, run in turn, with the same CPU time and 0.7% less memory. Decompiling one function of a large program takes the same time as well. The pseudocode of the eight binaries and the C for DecBench are the same as those of 0.2.5, so its published results hold. A generated program of 379,892 functions is analyzed in 268 s on eight workers. The details are in the [release measurements](../benchmarks/results/whole-binary-0.2.6/README.md).

## Known limits

- **A floating-point result kept over a second call** (#174). Compilers can leave a `double` in its register while a small function runs that does not touch it. The function that made it shows its result. The call that uses it later can lack the value and still be in a function marked `complete`.
- **Two floating-point results of which one is an unchanged parameter** (#167). A function that returns a structure such as `{s * 2, t}` can show the first value only and be marked `complete`. This applies to x86-64, AArch64 and ARM32.
- **Continuing a very large sweep where few files may be open.** Zword raises its own limit on open files as far as the system allows. Where the hard limit is low (`ulimit -Hn` shows 1,024, for example) and a run over tens of thousands of functions was interrupted, continuing it can stop with "too many open files". Nothing is lost. Raise the hard limit, or continue in smaller steps.
- **Disk space for `sweep-export`.** While a large program is exported, a temporary file of up to 4 GiB can stand beside the output.
- **A sweep does not apply the types a file carries.** `decompile` loads DWARF from an ELF file or the matching PDB of a PE file, and adds what the C++ classes tell. A sweep and `sweep-export` do neither, so texts and states can differ. `decompile --no-debug-info` (for a PE file also `--no-pdb`) gives the text of the sweep in a new store, `--no-types` also in one into which the types were loaded before; a C++ program needs `--no-classes` as well. See [the command reference](cli-reference.md).
- **A `switch` behind a stack check in the Intel part of a universal Mac program** can stay unresolved, in a sweep and in `decompile` alike. Zword needs proof of where the check for a damaged stack goes, and so far it makes that proof only for thin programs in the newer link format (chained fixups), not for a part of a universal file, a library or a program in the older format. Such a function is `partial` or shows less, never something wrong. In jq 1.7.1, packed as a universal file, the text of 10 of 1,544 functions is another one than for the thin file, and 5 of them are `partial` where the thin file gives `complete`. Take the Intel part out with `lipo -thin x86_64` and open that file.
- **A `switch` behind a byte table in 32-bit Windows code** can still test the byte read from the table instead of the index. We know one function, in `msvcrt.dll`, and it is marked `partial`.
- **64-bit results of 32-bit Windows functions.** The limit [named for 0.2.5](release-0.2.5.md) still applies.

## Desktop preview

The Windows desktop preview `Zword-Windows-Preview-0.2.6.zip` pairs with `zword-mcp` 0.2.6. Keep `zword-gui.exe` beside the `zword-mcp.exe` from the matching engine archive. The preview still accepts `zword-mcp` 0.2.2 or newer, is unsigned and is a preview.
