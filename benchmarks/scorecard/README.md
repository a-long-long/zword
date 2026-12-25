# Pseudocode scorecard: the fast regression gate

One command and one comparable scorecard. On the 32-CPU WSL host the steps take:

- readability, sweeps and agent proxy: about 10 s;
- with `--replay`: about 60 s;
- with a pin-test rebuild after a source change: about 3.5 to 4.5 min.

The scorecard covers: readability against a frozen Ghidra 12.2 reference, correctness gates that must never regress, and an agent-route proxy that replays recorded agent calls without a model.

```sh
python benchmarks/scorecard/run.py --zword <linux zword-mcp> --out <dir> \
    [--baseline benchmarks/scorecard/baseline-674ace3f9-m4.json] \
    [--src <zword checkout> --pin-tests run | --pin-tests skip | --pin-tests <cargo test log>] [--replay]
```

On Windows the script re-runs itself under WSL with translated paths. Exit status: 0 PASS, 2 REGRESSION (no gate failed), 3 FAIL. Output: `scorecard.json`, a one-page `SCORECARD.md`, `worst15.md` (both texts side by side) and `texts/` (every function's text, both tools). Write `--out` under `.tmp/`: the texts include third-party pseudocode and must not be committed.

## Pinned inputs and reference (outside the repository)

- **Inputs:** `.tmp/scorecard-inputs/` in the main checkout holds `elf-x64-tar`, `pe-x64-notepad.exe`, `pe-x64-ntdll.dll`, `macho-arm64-BootabilityBrain` and `elf-x64-python3.12`, copied once from WSL `/root/zword-bench/corpus/`. Each is checked against its SHA-256 in `common.py` (the agent-clue-holdout oracle digests) on every run.
- **Ghidra reference:** `.tmp/scorecard-reference/ghidra-<input>.json`, generated once by `freeze_ghidra.py` and never re-run by the scorecard. Each file's SHA-256 is pinned in the committed `function-set.json`; a mismatch stops the run.
  - The sample is made by `ZwScore.java`, a headless post-script run with `-process -noanalysis -readOnly` on the saved, default-analysed ghidra-compare-1 projects (`/tmp/ghidra-compare-1-work{,-b}/proj/*`).
  - It takes 20 functions per input: non-external, non-thunk, with 16 to 8192 body addresses, ranked by SHA-256 of `scorecard:20261205:<input>:<entry>`.
  - The task function is added to each input, with the text recorded in ghidra-compare-1. For python3.12 that text comes after the analyst's create-function step, since Ghidra's analysis left no function there.
  - That gives 105 functions. One python3.12 sample timed out in Ghidra and is unscored.
- **Agent routes:** `agent-routes.json` was frozen by `extract_routes.py` from the 35df cohort traces `35df-<task>-agent40/NN-zword/events.jsonl`, traces 01 to 10.
  - It keeps the first 6 calls of each trace: tool names and arguments only, never replies.
  - `path` arguments become the pinned input and `binary_id` arguments its SHA-256.

## 1. Readability vs Ghidra

Zword decompiles every function of the set: `decompile path=<input> address=<entry> assume_entry=true`, with paged replies joined. There is one fresh-store server per input, and the five inputs run in parallel.

`metrics.py` measures both texts by the same lexical rules. Comments are removed and string literals emptied first, so `"text" /* 0x35ccad */` counts no address.

| metric | rule |
|---|---|
| type_definitions, type_definition_lines | structure and union definitions before the function (Zword's recovered structures), and their non-blank lines; informational, and removed before every other metric is measured |
| lines | non-blank lines after comments are removed |
| statements | `;` in the body, less `for` headers and declarations without an initialiser, plus `if`/`while`/`for`/`switch`/`do` |
| max_nesting | maximum brace depth inside the body (unbraced single-statement arms are not counted) |
| gotos, labels | `goto` statements; `name:` lines |
| casts | `(type)` or `(type *)` before an operand, where the type is a C, `_t`, Ghidra-generic or all-caps typedef name, or any pointer type |
| untyped | parameters, return type and local declarations whose type states only a width: `uintN_t`, `intN_t`, `undefinedN`, `uint`, `ulong`, `longlong`, `byte`, and C's integer names in any combination (`char`, `short`, `int`, `long`, `signed`/`unsigned` with them, `long long`, Ghidra's `unsigned_int`); pointers to these too, except `char *`, C's string type for both tools; `extern` and `static` declarations count |
| untyped_frame_locals | the untyped locals that name a stack-frame slot or a fixed-address global: Zword's `local_<hex>` and `g_<hex>`, Ghidra's `local_<hex>`, `local_res<hex>` and `<prefix>Stack_<hex>` (also counted in untyped) |
| raw_addresses | hex literals of 0x1000 or more that fall inside the image's mapped ranges (Ghidra's rebased tar literals less 0x100000) |
| raw_named_addresses | raw_addresses where a symbol, a function start (ELF symtab/dynsym, PE exports and `.pdata`, Mach-O symtab and `LC_FUNCTION_STARTS`) or a printable NUL-terminated string of 4 or more bytes is: a name the reader would rather see |
| anonymous_data_names | Ghidra `DAT_`/`PTR_` names (informational) |
| unknowns | Zword `unknown_*`/`__unknown_*`; Ghidra `in_*`, `unaff_*`, `extraout_*`, `UNRECOVERED_JUMPTABLE`, `halt_baddata` |
| helper_calls | `__aarch64_*`, `__a64_*`, `__shift_*`, `__x86_*`, `__u128`, ...; Ghidra `SUBn`, `ZEXTn`, `SEXTn`, `CONCATn`, `CARRYn`, `SBORROWn`, ... |
| calls, named_callees, anonymous_callees | calls (helpers excluded); anonymous means `sub_<hex>`, `FUN_<hex>` or `thunk_FUN_<hex>` |

**Composite, per function.** Six metrics are compared: lines (with a 10% margin), gotos, casts, untyped, raw_named_addresses and unknowns.

- Each metric is a point to the tool with the smaller value.
- The function is a **win** if Zword has more points, a **loss** if fewer, otherwise a **tie**.
- A function Zword could not decompile is a loss.
- The worst 15 are the losses with the lowest score, with ties broken by the summed relative excess `(z - g) / max(1, g)` over the metrics Zword lost.

Medians and totals of every metric over the compared functions are in the scorecard. Changing a rule bumps `METRICS_VERSION`, and scorecards of different versions are not comparable. Version 2 added `untyped_frame_locals` and counts `extern`/`static` declarations; every version 1 total of `09a95784` is unchanged under it. Version 3 classifies the same C meaning alike for both tools: a plain `char` is the one-byte integer (Ghidra's name for the signed byte Zword prints as `int8_t`, which was untyped while Ghidra's `char` counted as typed), as `short` is the two-byte one, and multi-word integer names (`long long`, `unsigned long long`, `signed char`, `unsigned_int`) are width-only like their one-word forms; `char *` stays typed for both. On `09a95784` it moves Ghidra's untyped total from 681 to 696 (14 `char` parameters and locals and one `char` frame slot) and no Zword total; wins, ties and losses are unchanged (26/26/52). Version 4 measures the function's text alike for both tools when Zword defines the structures it recovers above the function (`struct s_<entry>_<n> { ... };`, the struct-types layer): those definitions are type definitions, which Ghidra keeps in its data type manager and never prints, so they are counted apart (`type_definitions`, `type_definition_lines`, informational) and not as lines, declarations or a header; and `struct s_...` is a type name, not one of Ghidra's `s_<text>_<address>` string names. A pointer to a structure is typed for both tools (`struct s_1_1 *`, Ghidra's `astruct *`), as before. On `09a95784`, which prints no definitions, every total is unchanged.

## 2. Correctness gates (must never regress)

- **(a) Task oracles.** The agent-clue-holdout byte oracles (`../replay/agent-clue-holdout/oracles.py`) run on the pinned inputs.
  - The task function's Zword text must be decompiled at the oracle's function address and must not have failed.
  - It must also show every fact the oracle derives. The spellings follow `docs/pseudocode-semantics.md`: decimal below 10, else hex.
  - tar: the syscall number, the `syscall(` call and the errno compare.
  - notepad: the read size, `ReadFile(`, the three marks, the third byte and the results.
  - BootabilityBrain: the depth limit, the message (literal or address) and the rejected return.
  - python3.12: the `sysconf` argument and call, and the fallback object.
  - ntdll: the multiplier, increment and modulus, and the seed store.
- **(b) Whole-binary counts.** Each input gets a full `start_sweep` on a fresh store (`--jobs 6 --sweep-jobs 5`), with all five running in parallel. This is the whole binary, not a sample: it takes 1 to 7 s per input on the 32-CPU host.
  - The gate reports candidates and complete, partial and failed counts.
  - Against a baseline, **FAIL** if `failed` rises or `complete` falls.
  - A legitimate discovery change that moves counts needs a new baseline, with the reason in the commit.
- **(c) Byte-identity pins.** `pin_tests.sh` runs `decompile::tests::pipeline_reproduces_every_legacy_profile_byte_for_byte` and `decomp_store::tests::profile_36_pins_the_artifact_of_every_fixture`.
  - The build is `cargo test --release --lib` in the shared Linux target (`/mnt/c/.../.tmp/shared-target/linux`).
  - That build takes about 4.5 minutes after a source change and runs in parallel with the rest.
  - `--pin-tests <log>` reads an earlier run's log instead.
- **(d) Executed replay.** This step is opt-in (`--replay`) because it is the slow step.
  - It runs `../replay/fast_gate.sh` with `FAST_ONLY=elf-x64-tar,pe-x64-notepad.exe FAST_GHIDRA=0 FAST_SPEED=0`.
  - It needs `BORER_BIN` (default `~/zword-bench/peers/borer-v0.3.0/borer`), the competitor cache and `clang`/`ld.lld`/`perf`.
  - The driver collects the 2 seeds Ã— 2 binaries native-replay jobs (`jobs/<binary>/m5-<seed>/raw/m5-native/`) as soon as they exist, then stops the fast gate. It does not wait for the fast gate's own fixture job: on `09a95784` that job (`m5_replay.py`) hung with its `zword-mcp --listen` server holding the pipe, until its 900 s step timeout.
  - It reports the zword counts per binary and seed: sampled, replayable, compiled, ran and passed.
  - **FAIL** if a job produced no result or, against a baseline, the passed count of any binary and seed fell.
  - Duration: 41 to 75 s per job and about 60 s of wall time, run in parallel with the other steps. On `09a95784` it found 40 and 40 passed for tar, and 56 and 56 for notepad.

## 3. Agent-route proxy (no model)

Each of the 50 recorded traces (10 per task) is replayed: its first 6 calls on a fresh-store `zword-mcp --tools compact` server, 8 servers at a time, repeating a call while it answers `preparing`.

Each task's **canonical route** is replayed alone. It is the first 4 calls of trace 01. The ntdll agents answered in 2 calls, so ntdll's route has 2.

The proxy reports:

- the reply bytes per tool: calls, median, max and total;
- the canonical route's bytes per call and in total;
- the `initialize` reply and instructions bytes, and the `tools/list` bytes;
- every error: an RPC error, `isError`, or a reply with `error` or `status: failed`.

This catches token and round-trip regressions, such as instruction text growing or a reply that stops fitting, without a live model.

## Baseline comparison

`--baseline <scorecard.json>` adds a diff table to `SCORECARD.md` and `baseline_diff` to the JSON.

- **FAIL:** any task oracle that does not pass, a sweep whose failed count rose or complete count fell, a pin test or replay that failed.
- **REGRESSION:** any of the following.
  - Readability wins fell, or losses rose, by more than 2 functions.
  - A Zword total of a lower-is-better metric rose by more than 2% and at least 2. The metrics are lines, statements, nesting, gotos, labels, casts, untyped, raw and raw-named addresses, unknowns, helper calls and anonymous callees. For untyped the rule applies to the declarations other than `untyped_frame_locals` when both scorecards have that metric: declaring a frame slot or a global is what printing its accesses without a cast costs, a cost Ghidra's text pays as well, so those declarations are reported on a row of their own and do not count as a regression.
  - A canonical route's reply bytes, the instructions or the `tools/list` bytes rose by more than 5%.
  - The agent error count rose.

`baseline-09a95784.json` holds the numbers of `09a95784` under metrics version 1: no texts and no binary bytes. `baseline-09a95784-m2.json` holds the same build's numbers under version 2, measured with the replay translator that reads a pointer parameter's register (so its replay counts are those of the current harness: 49 and 50 passed for tar, 57 and 56 for notepad); the pin result is that of the version 1 run, the same build. `baseline-09a95784-m3.json` is the same build measured under version 3 (zword-mcp SHA-256 `72fb070c0fce975e`, replay 49 and 50 for tar, 57 and 56 for notepad, the pin result of the version 1 run). `baseline-09a95784-m4.json` is the same binary measured under version 4: every readability total, sweep count and task result equals version 3's; its replay counts are those of the current harness with the type shim (67 and 74 passed for tar, 86 and 84 for notepad). Regenerate the baseline only on purpose, and keep the old file for the record.

`baseline-238ab611-m4.json` was the baseline until 0.2.4: `238ab611` (zword-mcp SHA-256 `d4dcff50b26e49c6`) under version 4, with replay 81 and 82 passed for tar and 88 and 87 for notepad, and both pin tests from that commit's full test run. It replaces `baseline-09a95784-m4.json` because the whole-binary complete counts of GNU tar and Python 3.12 fell on purpose: the earlier counts (1009 and 11478) included functions whose floating-point values the text did not disclose. From semantic row 83 those functions are partial, so tar has 1002 complete and 36 partial, and Python 3.12 has 11106 and 1141; notepad (505 and 17), ntdll (5929 and 422) and BootabilityBrain (13452 and 453) are unchanged. The max_nesting total is 169 (160 in the old baseline): a tail shared by both ways out of an `if` is printed once, inside an `else` arm. One row was changed later, on purpose and with the user's approval (2026-12-10): BootabilityBrain's whole-binary sweep expects 13405 complete and 500 partial (was 13452 and 453). The pair-results layer reports 47 functions partial, 46 of them outlined fragments (`OUTLINED_FUNCTION_*`): each returns with a value it wrote in X1, and no evidence says whether that value is the second half of a pair result.

`baseline-1ba4e3e21-m4.json` was the baseline for 0.2.4: the 0.2.4 release build `1ba4e3e21` (profile-guided, zword-mcp SHA-256 `44d6b277a9761d25`) under version 4, measured against `baseline-238ab611-m4.json` on 21 December 2026, with replay 81 and 83 passed for tar and 88 and 87 for notepad (339) and both pin tests from that commit's full Linux test run. That run fails the old baseline's whole-binary gate on four inputs, and the reasons are on purpose:
- GNU tar (1002 to 960 complete), ntdll (5929 to 4373) and Python 3.12 (11106 to 7994) moved before 0.2.4. Released 0.2.3 (`abdeadf78`), run through the same scorecard, has the same counts as 0.2.4 on these three inputs, and the same readability totals the old baseline reports as regressions (121 `goto`s against 92, 42 labels against 36, 4618 lines against 4296). Their partial counts rose in 0.2.2 ([whole-binary-0.2.2](../results/whole-binary-0.2.2/README.md): tar 32 to 81, ntdll 422 to 1,982, Python 3.12 1,135 to 4,332 in the one-worker sweep), moved slightly in 0.2.3 and are unchanged in 0.2.4.
- BootabilityBrain (13751 complete and 154 partial in 0.2.3, 13001 and 904 in 0.2.4): Mach-O arm64 sweeps now choose each function's rules from the dispatcher one-function requests use (sweep v201), which checks the floating-point registers. A function that leaves a value in `v0`, takes a floating-point argument its text does not show, or is a bare `ret` that hands `v0` through is now `partial` in the sweep, as it already was when asked for alone.
Against 0.2.3 the readability split moved by one function (66 wins, 22 ties and 16 losses in 0.2.3; 66, 21 and 17 in 0.2.4), with 27 more lines over six GNU tar functions.

`baseline-674ace3f9-m4.json` is the current baseline: the 0.2.5 release build `674ace3f9` (profile-guided, zword-mcp SHA-256 `af1eaf8dadebceaa`) under version 4, measured against `baseline-1ba4e3e21-m4.json` on 25 December 2026, with replay 81 and 83 passed for tar and 88 and 86 for notepad (338) and both pin tests passed. All five task oracles pass and no sweep has a failed function. Against the 0.2.4 baseline the run has the verdict FAIL:
- **Whole-binary gate, BootabilityBrain** (13001 to 11791 complete, 904 to 2114 partial). On purpose: 0.2.4 marked functions `complete` although their calls lacked variable arguments on the stack or registers set by outlined parts. They are now `partial`, some of them too carefully; the [changelog](../../CHANGELOG.md) has the counts.
- **Whole-binary gate, three other inputs:** GNU tar (960 to 955 complete), notepad (512 to 508) and ntdll (4373 to 4369). In these three, 23 functions went from `complete` to `partial` and 10 the other way. Sorted by how their text changed, 12 of the 23 used a "result" of a function that returns nothing (`free`, `RtlFreeAnsiString`, `OutputDebugStringW` and others), which 0.2.5 no longer shows. Three in tar have a return value that may be a `double`, one shows a `__sprintf_chk` call with fewer arguments than its format asks for, and seven have other reasons. Python 3.12 rose from 7994 to 8011.
- **Replay gate, notepad** (87 to 86 passed with seed 20261120). `0x14000647c` returned the "result" of `ReleaseSRWLockShared`, which has none. 0.2.5 marks that value as unknown, and the replay stops there.
- **Readability regression** (66 wins, 21 ties and 17 losses in 0.2.4; 63, 24 and 17 in 0.2.5). Five functions changed sides. Three wins became ties: notepad `0x14000accc` has one more cast, and BootabilityBrain `0x23af78` and `0x2371e8` are five lines longer each. The tie at notepad `0x140001bf4` became a loss, because its result is now shown and has a width-only type. The loss at BootabilityBrain `0x1da7a4` became a tie. The totals moved little: 4652 lines against 4645, 16 unknown values against 17, and the same 121 `goto`s, 42 labels and 984 casts.

All five sweep times in this file are longer than in the previous one (1.47 to 14.70 s against 0.51 to 8.96 s), and the machine was busier (load average 4.6 against 1.4 at the start). One run of each is not a speed comparison.

## Files

`run.py` (driver), `metrics.py` (text metrics and composite), `imagemap.py` (mapped ranges, symbols, strings), `mcpclient.py` (stdio MCP client), `common.py` (pins, oracles), `pin_tests.sh`, `freeze_ghidra.py` + `ZwScore.java` (one-time reference), `extract_routes.py` (one-time routes), `function-set.json`, `agent-routes.json`, `baseline-09a95784.json`, `baseline-09a95784-m2.json`, `baseline-09a95784-m3.json`, `baseline-09a95784-m4.json`, `baseline-238ab611-m4.json`, `baseline-1ba4e3e21-m4.json`, `baseline-674ace3f9-m4.json`, `test_scorecard.py` (`python -m unittest benchmarks/scorecard/test_scorecard.py`).
