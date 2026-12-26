# Public comparison status

Zword analyzes native, managed, bytecode, firmware, and media artifacts through different paths. Accepting a format does not establish complete function recovery or a speed lead. No redistributable matched receipt currently establishes a release-wide ranking for this source candidate.

| Workload family | Public comparison status | Required evidence |
| --- | --- | --- |
| Native executable discovery and decompilation | Pseudocode readability measured against Ghidra 12.2: Zword 53, Ghidra 33, 18 ties over 105 functions ([scorecard](scorecard/README.md)). Speed and coverage ranking: unranked | Discovered and missed starts, complete and partial functions, unsupported and failed cases, unexplored executable bytes, operand checks, and durable reopen. |
| Android applications and DEX | Unranked | The same app version and method-body deliverable, verified bodyless definitions, complete and partial methods, semantics, and recovery. |
| Apple applications, caches, and firmware | Unranked | Matched image or member selection, original-byte and answer checks, complete and partial coverage, and restart results. A known-entry answer does not qualify a whole image. |
| Console executables and media | Unranked | Separate checks for catalog, extracted clear payload, executable analysis, encrypted or unsupported members, and saved code results. |
| 16-bit NE modules | Unranked (functional evaluation only; the input is not redistributable) | The acquisition recipe and digests of the install disks, the per-module discovery and sweep counters, and the partial-reason census below. |

A scored result must name a redistributable input and its terms; input digest; Zword commit, executable and archive digests; peer edition, version, command and supported route; host; cold or warm state; and equal deliverable. Report wall time, p95, CPU, peak RAM, retained bytes, tool calls and tokens where relevant. Include original-byte and independent answer checks, coverage denominators, explicit partial and failed states, and offline reopen after restart. Publish the per-case losses and exclusions alongside aggregate results. Until those receipts exist, implementation tests and historical diagnostics are not a public leaderboard.

## Partial reason census

A `partial` answer is not one condition, so a total count cannot direct the next fix. Before changing an analysis rule, collect a census from a fixed, digest-named corpus. The reasons live in two places, and neither is a `partial_reasons` field of `decompile`:

- The **per-function** reasons are stated in the pseudocode either as an inline opaque or bounded effect (`/* opaque memory: <reason> */`, legacy flat listing) or as the first argument of `__opaque("<reason>", ...)` (native C-like emitter); the `// assumes: <text>` header line separately records the assumptions the body rests on. `sweep-export` writes four tab-separated fields per row — address, status suffix, base64 pseudocode and a JSON details object with `decompilation_artifact_id` (`../src/sweep/export.rs:1272-1293`) — so counting them needs no further call: decode the base64 body and read the reasons and assumptions off it.
- The **index-level** reasons are what the function index states for the module: `unreached_executable_bytes` and the metadata warnings. `zword function-at <file-or-binary-id> <address>` reports them under `partial_reasons`.

Keep the export digest and one answer digest per address; record one line per reason and publish the per-case losses with the aggregate, as the method above requires. `../scripts/partial-reasons.py` implements this: `python scripts/partial-reasons.py <tsv> <target> --store DIR --index-reasons --output report.json`. It validates the four TSV fields, skips non-partial rows, counts both inline and `__opaque` reasons plus `// assumes:` headers of every partial body, adds the index reasons of the module with `--index-reasons`, and writes totals, assumptions and per-address reasons with the TSV digest.

The 0.2.3 whole-binary run is the available baseline but not a census: 7,310 of 74,777 candidates are `partial`, concentrated in `elf-x64-python3.12` (4,253) and `pe-x64-ntdll.dll` (1,978) ([coverage](results/whole-binary-0.2.3/README.md#coverage)). It does not break the total down by reason. Reason tokens currently emitted or reported by the engine include `unreached_executable_bytes` and `data_runs_missing` (`src/onecall.rs:1805,2033`), `unwind_part` and `x87_result` (`src/onecall.rs:7544-7553`), `code_unsupported`, `functions_without_graph`, `sweep_incomplete` and `layout_incomplete` (`src/search.rs:906,1375,1378,1602`), `function_count_limit`, `function_name_bytes_limit`, `address_name_count_limit` and `address_name_bytes_limit` (`src/i64/functions.rs:126,162,191,199`), and `time_limit` (`src/libsig.rs:464`). A change should name the reason it targets and show the before/after count for that reason, not only the total.

## 16-bit NE corpus receipt

This is a functional evaluation, not a scored comparison: Microsoft Windows 3.1 and Windows for Workgroups 3.11 are not redistributable, so the corpus stays out of the public inputs and the result carries no numeric lead claim.

**Input.** The retail install disks of two releases, as six 1.44 MB FAT12 floppy images each:

| Release | Media | Media SHA-256 |
| --- | --- | --- |
| Microsoft Windows 3.1 (3.10.103) (3.5) | `Microsoft Windows 3.1 (3.10.103) (3.5).7z` | `1669bd0a505024ed1b852c1d77a71fcbcbd6dcf4fddd78163e780c7778225cd5` |
| Microsoft Windows 3.11 (Retail Full) (3.5) | `Microsoft Windows 3.11 (Retail Full) (3.5).7z` | `4fadab322aa3e41fa02cb0bc01d572762653f3bf62876efaeed7cac9e6775f2f` |

Both are WinWorld archives. The 3.1 disks hold the setup files in the SZDD form (`compress.exe`), which the Windows `expand.exe` restores; the 3.11 disks hold them in the KWAJ form (`compress.exe` with the "Jeff Johnson" LZ and Huffman method), which `expand.exe` does not read. The corpus is every restored file whose header is an NE module:

| Corpus | Modules | Manifest SHA-256 (module names and their own digests, in name order) |
| --- | --- | --- |
| Windows 3.1 | 243 | `365209d09399df887fc6441d4f4a5cba400e3e1ab0d38b5059a9b7dedb06b8f2` |
| Windows for Workgroups 3.11 | 245 | `cb63890abf7bc1265c47758bb957e4351c2a92f387d7627a544d7cd4076935f6` |

It includes `WINFILE.EXE`, the Paintbrush pair `PBRUSH.EXE`/`PBRUSH.DLL`, `USER.EX`, `GDI.EX`, `SHELL.DLL`, `COMMDLG.DLL`, `MMSYSTEM.DLL`, `DDEML.DLL` and `TOOLHELP.DLL`. Neither release ships `KERNEL32.DLL` or `MSPAINT.DLL`: those are 32-bit Windows 95 DLLs. The 16-bit equivalents are `KRNL286.EX`, `KRNL386.EX`, `USER.EX` and `GDI.EX` for the system, and Paintbrush for the paint program.

**Run.** Zword at commit `b4cfe2a` (before), `15f5838` (after) and `c49b411`, plus the working tree at profiles 93 and 94 (IR schemas 69 and 70), `zword inspect`, `zword sweep-prepare`, `zword sweep-run --all` and `zword sweep-export` per module, each over its own store. The `c49b411` and working-tree runs used `zword 0.2.3 (aarch64-unknown-linux-gnu)` with the current `scripts/partial-reasons.py` (which counts native `__opaque` reasons and `// assumes:` headers).

**Result.** Before: 12,485 sweep candidates over 488 modules, 639 `complete` (5.1%), 11,846 `partial` (94.9%), 0 `failed`, 0 `unsupported`. The Windows 3.1 corpus yields 5,825 candidates (323 complete) and the Windows for Workgroups 3.11 corpus 6,660 (316 complete). After: 32,224 candidates, 2,434 `complete` (7.6%), 29,790 `partial` (92.4%), 0 `failed`, 0 `unsupported` — the Windows 3.1 corpus 15,116 (1,211 complete) and the Windows for Workgroups 3.11 corpus 17,108 (1,223 complete). At `c49b411`: 32,224 candidates, 7,599 `complete` (23.6%), 24,625 `partial` (76.4%), 0 `failed`, 0 `unsupported` — the Windows 3.1 corpus 15,116 (3,565 complete) and the Windows for Workgroups 3.11 corpus 17,108 (4,034 complete). Profile 93: 32,224 candidates, 7,753 `complete` (24.06%), 24,471 `partial` (75.94%), 0 `failed`, 0 `unsupported` — the Windows 3.1 corpus 15,116 (3,642 complete) and the Windows for Workgroups 3.11 corpus 17,108 (4,111 complete). Current (profile 94): 32,224 candidates, 7,753 `complete` (24.06%), 24,471 `partial` (75.94%), 0 `failed`, 0 `unsupported` — the same per-release counts; profile 94 changes which reasons the partial rows report, not the complete/partial split. 122 modules produced no candidate in every run, 120 of them font resources with no code. The candidate totals are unchanged from `15f5838`, so the discovery seeds are identical and the 5,319 additional `complete` functions come from newly modeled 16-bit semantics rather than more code reached.

The two changes between the before and after runs are the two the corpus found missing: the exported entry points of the entry table seed discovery (the v194 plan), and the 16-bit `cx` counter of `jcxz`/`loop`/`loope`/`loopne` is lowered by the SSA instead of being refused. Between `15f5838` and `c49b411`, profiles 87–92 add the assumed and inferred 16-bit call convention, exact far returns and segment bases, the named indirect-far relocation resolution, inferred `__pascal` argument bytes on relocated imports, recovered stack arguments and the remaining common scalar and operand-size forms — which removes the two call-stack/ABI boundaries that dominated the `15f5838` census. Profile 93 makes register-form `XCHG` between same-root byte aliases publish one 16-bit byte swap instead of two conflicting writes to the same root variable, which removes all 591 `conflicting writes` and turns 154 more functions `complete` (sweep v201). Profile 94 completes the trailing immediate or far pointer of an instruction at a segment's file-backed edge with the loader's zero-filled tail (`memory_size` past `file_size`), so 507 of the 551 `source bytes do not decode` boundaries decode as exact `retf imm16` / `retn imm16` / `jmp far ptr16:16`; the 44 that remain are genuinely invalid byte sequences (`f0 f1`, `fe df`, `fe ff`, `ff ff`), and 88 later instructions are reached and named as unmodeled forms (sweep v202).

**Census.** The per-function reasons over the partial rows:

| Reason | Before | After | `c49b411` | Profile 93 | Current (profile 94) |
| --- | --- | --- | --- | --- | --- |
| `16-bit call stack and ABI effects are not modeled` | 24,294 | 62,479 | 0 | 0 | 0 |
| `16-bit far call stack and ABI effects are not modeled` | 369 | 957 | 0 | 0 | 0 |
| `malformed effect` | 960 | 0 | 0 | 0 | 0 |
| `far call or jump target is not modeled for 16-bit x86` | 0 | 74 | 0 | 0 | 0 |
| `instruction or operand form is not modeled for 16-bit x86` | — | — | 4,870 | 4,870 | 4,958 |
| `out dx, ax writes an I/O port; device effects are not modeled` | — | — | 1,866 | 1,866 | 1,866 |
| `out dx, al writes an I/O port; device effects are not modeled` | — | — | 1,343 | 1,343 | 1,343 |
| `int 0x21 enters a handler; its register, flag and memory effects are not modeled` | 543 | 666 | 1,039 | 1,039 | 1,039 |
| `pushf stores FLAGS on the stack; 16-bit interrupt and flags state is not modeled` | — | — | 798 | 798 | 798 |
| `conflicting writes` | — | — | 591 | 0 | 0 |
| `source bytes do not decode to the recorded 16-bit instruction` | 200 | 391 | 551 | 551 | 44 |
| `in al, dx reads an I/O port; the port value is not modeled` | — | — | 529 | 529 | 529 |
| `sti sets IF; 16-bit interrupt and flags state is not modeled` | — | — | 447 | 447 | 447 |
| `cli clears IF; 16-bit interrupt and flags state is not modeled` | — | — | 368 | 368 | 368 |
| `popf loads FLAGS from the stack; 16-bit interrupt and flags state is not modeled` | — | — | 345 | 345 | 345 |
| `in ax, dx reads an I/O port; the port value is not modeled` | — | — | 183 | 183 | 183 |
| `int 0x2f enters a handler; its register, flag and memory effects are not modeled` | 47 | 69 | 151 | 151 | 151 |
| `int 0x31 enters a handler; its register, flag and memory effects are not modeled` | — | — | 121 | 121 | 121 |
| `control flow form is not modeled for 16-bit x86` | 40 | 52 | 22 | 22 | 22 |

`malformed effect` was an internal SSA failure — the 16-bit count branch was refused because the counter was not the 64-bit `rcx` — and is now zero. In the `15f5838` run the other reasons grew with the 2.6 times more code the export seeds reach, and the far-transfer reasons appeared as newly reached code made such transfers. In the `c49b411` run the two call-stack/ABI boundaries are gone (62,479 + 957 → 0), so the remaining partial functions are bounded by explicit device, interrupt, flags and unmodeled-operand effects; `int 0x21` and `source bytes do not decode` rise because functions that previously stopped at the call boundary now reach those effects. A `—` means that reason was not broken out in the earlier census, not that its count was measured as zero.

The index-level reasons, counted once per module with code, are unchanged from `15f5838`: `warning` (770 over the Windows 3.1 corpus; 794 over 3.11) and `unreached_executable_bytes` (181 over 3.1; 183 over 3.11), with `symbol_tables_partial` on two modules per release. The current counts name the next work: unmodeled 16-bit operand forms, port I/O, interrupts and FLAGS state, rather than the call-stack and ABI effects that dominated `15f5838`, the `conflicting writes` that `c49b411` left, or the truncated segment-tail instructions that profile 93 left.
