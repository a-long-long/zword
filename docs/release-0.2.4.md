# Zword 0.2.4

This release lays out ARM32 relocatable objects and kernel modules, reads more Apple kernel caches and arm64e.x1 dyld caches, and exports a decompiled function as C. ELF x86-64 pseudocode prints C++ names decoded in full, and sweeps of Mach-O arm64, raw ARM32 firmware, Windows ARM64, COFF objects and Mach-O x86-64 give the same status and text as `decompile`. It recovers more parameter and variable types on x86-64 and ARM, and shows the value an ARM return hands back where the text left it out. Browser-based agents can use the HTTP server, and reference index builds can raise their bounds.

## Upgrading a store

**Native sweeps prepared by 0.2.3 must be prepared again for 0.2.4.** Keep the existing store and binary IDs. To finish a sweep under its original rules, use 0.2.3. To use 0.2.4, run the following commands, substituting your stored binary ID and the sweep ID returned by the first command.

```sh
zword sweep-prepare "$BINARY_ID" --store "$STORE"
zword sweep-run "$BINARY_ID" "$NEW_SWEEP_ID" --store "$STORE" --all --workers 1
```

The equivalent first MCP call is `prepare_sweep`. Asking 0.2.4 for progress, a page or a resume on a plan from 0.2.3 returns `unsupported` with `made_by` set to `0.2.3`. Preparing a new plan preserves the original plan and its pending work. The same file need not be imported again.

- **Function indexes of images with C++ function names are rebuilt on first use.** The index now stores full C++ decodings, so the first call that reads the index of such an image builds it again. Other indexes are kept. 0.2.3 does not read an index written by 0.2.4, and 0.2.4 rebuilds one that 0.2.3 wrote for an image with C++ names, so two versions that share a store rebuild each other's index.
- **Mach-O fileset members can get a new binary ID.** A fresh selection of an ordinary arm64e member of an arm64e.x1 fileset (`fileset-select`, one-call commands with `--kext`, `kernel-sweep`) creates a V2 view with its own `binary_id`. Prepare new sweeps under that ID. Annotations and user-defined function starts stay under the original ID, and 0.2.3 cannot open V2 views. See [Mach-O fileset members](cli-reference.md#mach-o-fileset-members).
- **Reference indexes above the default bounds are new.** An index built with `--max-graphs`, `--max-instructions` or `--max-references` above the default is not read by 0.2.3 or earlier.

Saved printed text and derived graphs have different compatibility rules. A graph or an intermediate document that needs an older analyzer can be unavailable even when the saved pseudocode can still be read. Keep the original executable for exact historical inspection. A new plan can discover a different function set or produce different text.

## Release measurements

The [whole-binary comparison](../benchmarks/results/whole-binary-0.2.4/README.md) used the profile-guided 0.2.4 build at `1ba4e3e21` and the released 0.2.3 CLI at `abdeadf78` in the same session on 21 December 2026. The harness ran three trials per binary with one worker on one logical CPU.

| Sum of per-binary medians | 0.2.3 | 0.2.4 | Reduction |
| --- | ---: | ---: | ---: |
| Wall time | 62.27 s | 58.01 s | 6.8% |
| CPU time | 57.32 s | 53.04 s | 7.5% |
| Peak resident memory | 297.1 MiB | 285.1 MiB | 4.1% |

Median wall time, CPU time and peak memory fell on every binary, so no interleaved check was needed. The 0.2.4 half of the session ran second and faster: Borer, the same executable in both halves, took 2.3% less wall time and 2.3% less CPU time in it, so part of the time reduction may come from the session. User-space instruction counts, which host load does not affect, fell by 7.1% summed over the eight binaries, and on every binary. The largest median memory peak for a single binary fell from 65.5 to 63.4 MiB. Both versions processed 74,777 candidates without failures. Partial results rose from 7,310 to 8,111, all on the two Mach-O arm64 binaries: sweeps of those images now check floating-point registers as `decompile` does, so functions that `decompile` already reported as `partial` are now `partial` in the sweep too ([coverage](../benchmarks/results/whole-binary-0.2.4/README.md#coverage)).

0.2.4 passed **1,233 of 1,600** [native replay samples](../benchmarks/results/whole-binary-0.2.4/README.md#native-replay), the same samples as 0.2.3. One sample that passes in both now prints the values its returns hand back and uses a `goto`, so it no longer counts as structured.

The [DecBench comparison](../benchmarks/results/decbench-0.2.4/README.md) used only the stored C output for both releases, under the scoring rules of the other tools' published results. Zword 0.2.4 scored **38.4%** on the sample set, **60.0%** on unoptimized code and **41.1%** on optimized code. The corresponding 0.2.3 Union scores were 38.0%, 58.8% and 40.7%. Union credits a perfect match on at least one of control flow, variable types or recompiled bytes. Among the six traditional decompilers compared, Zword has the highest Union and GED scores on all three sets, the highest Type score on the sample set and the highest Byte score on optimized code, and shares the highest Byte score on the sample set with angr. angr leads on Type and Byte for unoptimized code, and Binary Ninja on Type for optimized code.

## Desktop preview

The Windows desktop preview `Zword-Windows-Preview-0.2.4.zip` pairs with `zword-mcp` 0.2.4. Keep `zword-gui.exe` beside the `zword-mcp.exe` from the matching engine archive. The preview still accepts `zword-mcp` 0.2.2 or newer, is unsigned and is a preview.

## Sweeps that agree with decompile

A sweep and a one-function request could choose a function's rules from different points, so a sweep row could show another status or other text than `decompile` for the same function. New sweeps of these inputs take the rules a one-function request uses:

- **Mach-O arm64 and arm64e** (v201; v202 for arm64e.x1). The sweep now checks the floating-point registers. A function that leaves a `double` in `v0`, or takes a floating-point argument its text does not show, is `partial` with `floating-point return value is not rendered` or `floating-point call argument is not rendered`, as it is when asked for alone.
- **Raw ARM32 firmware views** (v203). Rows declare the register arguments their bodies read, calls get their arguments, and `cpsid`, `cpsie` and `wfi` are no longer `unsupported`. More functions are `complete`.
- **Windows ARM64 images and ARM64 COFF objects** (v204). The floating-point registers are checked, as on Mach-O arm64.
- **x86-64 COFF objects** (v205). Objects are analysed with the rules of a PE x64 image, so a jump table prints as a `switch` where the row was `partial`.
- **Thin Mach-O x86-64 images** (v206). Rows print the conditions and tail-call notes that `decompile` prints.

**Expect more `partial` rows on Mach-O arm64 and Windows ARM64.** Those functions are no less decompiled than before. The earlier text also left the floating-point value out, and the row now says so. Members of kernel collections, images of a dyld shared cache, split kernelcaches, x86-64 slices of a universal file and Mach-O x86-64 images with early stack-failure slots keep their earlier sweep profiles, and a row there can still differ from `decompile`.

## Which answers changed

| Input | What to look for |
| --- | --- |
| Mach-O arm64, raw ARM32, Windows ARM64, COFF, Mach-O x86-64 | Sweeps give the status and text of `decompile` (v201 to v206, above). |
| Apple kernel caches | Split ARM64 kernelcaches also cover each extension's declared instruction sections (v193). A fileset start table is followed across a backward step in section addresses (v196). V2 views of arm64e.x1 filesets use the x1 decoder, and their sweeps (v200) print an `LDG` as an intrinsic (bit 109). See [Apple kernelcaches](kernelcache.md). |
| Mach-O x86-64 views | x86-64 fileset and dyld images use the x86-64 rules (v194). A universal slice that is not arm64 uses the CPU of its image (v195). |
| Stripped Cortex-M ELF | v197 can propose Thumb function starts from two distinct `BL` instructions. They are speculative and listed in `arm32_thumb_calls`. |
| ARM32 ELF | Parameter types from calls, `float arm_d0` for a lone S0 input and output pointers (bit 116). Thumb parameters take the width their callers pass (bit 95). APCS frames and the `-pg` profiling call are lifted (bit 97). Relocatable objects (`.o`, `.ko`) are new. |
| ARM32 and AArch64 ELF | A return that hands the first argument back shows it (bit 99). |
| AArch64 ELF and Mach-O | Parameter types from calls and conversion helper names (bit 117). |
| ELF x86-64 | C++ names decoded in full, and PLT stub headers named `<target>_plt` (bit 98). Loop counters are `i`, `j` and `k` (bit 93). Pointer types come from comparisons, format strings and pointer arrays (bit 94), from the functions a parameter is handed on to (bit 96), through wrapper functions (bit 107) and from structure calls (bit 108). String cursors are `char **` (bit 113). PLT tail exports show their arguments (bit 103). Frame variables are declared one per line (bit 106). |
| x86-64 | Scalar SSE leaf functions show `float` and `double` (bit 118). |
| ELF i386 | Incoming stack words of short leaf functions are named (bit 104). |
| Windows x64 | A register a callee only clears is not shown as an argument (bit 119). |
| SSA documents | Where the order of integer and floating-point parameters is unknown, the SSA provenance document says `partial` too (bit 105). |
| DEX | An unused array payload of an unusual width no longer stops the method's decoding (DEX pseudocode v5). |

Plans prepared by 0.2.3 are answered as [Upgrading a store](#upgrading-a-store) says, and pseudocode saved by 0.2.3 is not rewritten. Within 0.2.4, each rule applies to plans prepared under it. The [changelog](../CHANGELOG.md) describes every change and its limits, and [pseudocode semantics](pseudocode-semantics.md) gives the individual rules.

## Reading incomplete results

- More sweep rows on Mach-O arm64 and Windows ARM64 are `partial` because a floating-point value is not rendered. The reason names it.
- In an ARM32 object, a function that holds, loads or forms the address of a relocation site that was not applied is `partial`, and `decompile` names the relocation in `graph.unapplied_relocations`. A site reached only through a pointer the function receives, gets back from a call or loads from memory the file does not hold is not followed. In x86-64 and AArch64 objects, a branch whose relocation was not applied calls `__zword_unresolved_relocation`, and the layout warnings name it. The function's status does not change there. Big-endian ARM objects remain `unsupported`.
- An `LDG` printed as an intrinsic leaves its function `partial`, because the tag value is not modeled.
- When a bound on decoding an image's C++ names is reached, the names it left keep their mangled spelling. A name search that could miss a name is `partial` with `decoded_names.state: "bounded"`. A function's status and `unknowns` do not change.
- A first `decompile` answer cut short by the call's budget carries `refinement` with what is missing and the call to repeat. Its `status` describes the decompilation it returns. An answer without `refinement` lacks nothing.
- A reference index build that stops at a bound reports `coverage.limit_hit` with the bound, its value and the option that raises it.
- Thumb function starts proposed in stripped Cortex-M ELF files are speculative, and discovery stays `partial`.
- On ARM32 and AArch64 ELF, a return of a register that an unmodeled instruction left unknown prints the unknown, and the function is `partial`.
