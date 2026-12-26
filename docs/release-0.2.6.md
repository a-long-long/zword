# Zword 0.2.6

This release corrects 0.2.5. A program gives the same text in every run, sweeps of very large programs finish and take much less time, a `switch` in x86-64 code tests its index again, and the text of an Intel Mac function ends where the function ends.

## Upgrading a store

**Native sweeps prepared by 0.2.5 must be prepared again for 0.2.6.** Keep the existing store and binary IDs. To finish a sweep under its original rules, use 0.2.5. To use 0.2.6, run the following commands, substituting your stored binary ID and the sweep ID returned by the first command.

```sh
zword sweep-prepare "$BINARY_ID" --store "$STORE"
zword sweep-run "$BINARY_ID" "$NEW_SWEEP_ID" --store "$STORE" --all --workers 1
```

The equivalent first MCP call is `prepare_sweep`. Preparing a new plan preserves the original plan and its pending work. The same file need not be imported again. If you use a reference index, build it again after the sweep (`build_reference_index`, `zword xref-build`).

**0.2.5 does not read what 0.2.6 saves.** For a sweep it says that a newer version made it. For a single saved text it reports `invalid storage layout`. It never shows such a text as its own. Each version still reads its own sweeps in the same store. If you may want to go back, copy the store first.

Coming from 0.2.4 or earlier, read [the notes for 0.2.5](release-0.2.5.md#upgrading-a-store) too.

## Speed and memory

**0.2.6 is as fast as 0.2.5.** Eight binaries take 57.16 s against 56.88 s on one worker, run in turn, with the same CPU time and 0.7% less memory. Decompiling one function of a large program takes the same time as well. The pseudocode of the eight binaries and the C for DecBench are the same as those of 0.2.5, so its published results hold. A generated program of 379,892 functions is analyzed in 268 s on eight workers. The details are in the [release measurements](../benchmarks/results/whole-binary-0.2.6/README.md).

## Known limits

- **A floating-point result kept over a second call** (#174). Compilers can leave a `double` in its register while a small function runs that does not touch it. The function that made it shows its result. The call that uses it later can lack the value and still be in a function marked `complete`.
- **Two floating-point results of which one is an unchanged parameter** (#167). A function that returns a structure such as `{s * 2, t}` can show the first value only and be marked `complete`. This applies to x86-64, AArch64 and ARM32.
- **Continuing a very large sweep where few files may be open.** Zword raises its own limit on open files as far as the system allows. Where the hard limit is low (`ulimit -Hn` shows 1,024, for example) and a run over tens of thousands of functions was interrupted, continuing it can stop with "too many open files". Nothing is lost. Raise the hard limit, or continue in smaller steps.
- **Disk space for `sweep-export`.** While a large program is exported, a temporary file of up to 4 GiB can stand beside the output.
- **A `switch` behind a byte table in 32-bit Windows code** can still test the byte read from the table instead of the index. We know one function, in `msvcrt.dll`, and it is marked `partial`.
- **64-bit results of 32-bit Windows functions.** The limit [named for 0.2.5](release-0.2.5.md) still applies.

## Desktop preview

The Windows desktop preview `Zword-Windows-Preview-0.2.6.zip` pairs with `zword-mcp` 0.2.6. Keep `zword-gui.exe` beside the `zword-mcp.exe` from the matching engine archive. The preview still accepts `zword-mcp` 0.2.2 or newer, is unsigned and is a preview.
