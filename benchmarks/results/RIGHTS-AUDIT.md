# Rights audit of `benchmarks/results`

Prepared on 2026-12-06 on branch `agent/results-clean`, from `agent/readability-7` at `87d8431c`, for a possible public release of the repository. It records, for every run folder, what was analysed, what the folder holds, and whether it can be published. Everything that was removed or redacted was first copied byte for byte (the committed Git blob) to a private archive outside the repository, `zword-private/benchmarks-results/` next to the checkout, with the same relative paths. That archive also holds `MANIFEST.sha256` and `MANIFEST.git-blobs.tsv`: path, Git blob, SHA-256 and decision for every file. Every copy was verified against a second read of its blob, and `sha256sum -c MANIFEST.sha256` passes.

## Rules applied

- **Move private:** files whose content is a code listing (pseudocode or disassembly) of a proprietary input. The proprietary inputs of the gate corpus are `pe-x64-notepad.exe`, `pe-x64-ntdll.dll` and `pe-x64-shell32.dll` (Microsoft Windows) and `macho-arm64-BootabilityBrain` (Apple). This applies whichever tool produced the listing: zword, Ghidra, Borer, radare2, rizin, angr, RetDec, or one of the 45 Rust peers.
- **Redact:** files that hold useful numbers but also embed such listings, for example the `text_head` of a timing record, an agent reply, or a Markdown example. Each listing is replaced in place by `[redacted: third-party code listing, N lines, B bytes, sha256 H; original in the private archive]`. The hash lets anyone with the archive match the original. Counts, timings, statuses and verdicts are unchanged.
- **Keep:**
  - aggregate numbers, timings, counts, hashes, addresses, names and verdicts;
  - zword's own notes, scripts and sources;
  - listings of open-source inputs: GNU tar (GPL-3.0-or-later), CPython 3.12 (PSF-2.0), gofmt (Go, BSD-3-Clause), BusyBox (GPL-2.0), Newtonsoft.Json (MIT), sql.js (MIT) and SQLite (public domain);
  - listings of fixtures built from this repository's own sources.
  - De-minimis quotations of proprietary code are kept and listed below. These are functions of two or three instructions, or a handful of disassembly lines shown to explain a decoder fix.
- **How files were classified:** by content, not by name. A scanner read every file, decompressing `.gz`. It counted lines that look like C pseudocode or disassembly in each JSON string, in each array of text lines, and in plain text, including JSON text nested in strings.
  - A string or line array is a listing at 5 such lines or more.
  - Text and pseudocode files under `raw/<proprietary binary>/texts/`, `samples/<proprietary binary>/` and `raw/ghidra-texts/<proprietary binary>.json.gz` were moved whole.
  - A JSON file whose listings are more than 60% of its bytes was moved. Other JSON files with listings were redacted.
  - Every flagged file without a proprietary marker was checked by hand. All of them are open-source or own-fixture inputs and were kept.
  - A second full scan after the clean-up found no remaining listing tied to a proprietary input. The only flag left, `readable-batch10/examples.md`, keeps only its tar, python3.12 and gofmt examples.
- Each folder was also sampled by hand: notes, two or more random files, and every flagged file.
- **Line endings:** the archive holds the committed LF bytes. A Windows checkout with `core.autocrlf=true` shows CRLF copies of the same content.

## Totals

| | files | MiB (committed bytes) |
|---|---:|---:|
| kept unchanged | 6477 | 310.1 |
| kept with redaction | 406 | 6.5 (before redaction) |
| moved private (removed from the tree) | 1050 | 24.7 |
| total before | 7933 | 341.3 |

| decision | content | files | MiB |
|---|---|---:|---:|
| move | Ghidra 12.2 decompiler output (`raw/ghidra-texts/<binary>.json.gz`) | 12 | 1.9 |
| move | metric 4 full texts of both tools (`raw/m4-quality/<binary>.texts.json.gz`) | 32 | 7.1 |
| move | per-tool pseudocode/disassembly texts (`raw/<binary>/texts/*`) | 846 | 15.1 |
| move | side-by-side function samples (`samples/<binary>/*.txt`) | 160 | 0.6 |
| redact-json | JSON with embedded listing strings (timings, counts kept) | 403 | 5.8 |
| redact-text | Markdown/text with embedded listings | 3 | 0.7 |

## Per folder

"Gate corpus (8)" means the eight binaries of `benchmarks/replay/borer-compare/corpus.json`. Four are open source: `elf-x64-tar`, `elf-x64-python3.12`, `elf-a64-gofmt` and `macho-arm64-gofmt`. Four are proprietary: `pe-x64-notepad.exe`, `pe-x64-ntdll.dll`, `pe-x64-shell32.dll` and `macho-arm64-BootabilityBrain`. No folder holds a copy of an input binary: inputs appear only by name, path, size and SHA-256. The exception is the own `.o` fixtures in `robustness-3/inputs/`.

| folder | inputs (origin / licence) | content | kept | redacted | moved | verdict |
|---|---|---|---:|---:|---:|---|
| `a64sys-batch10` | gate corpus; iOS kernelcache (Apple); own example .so | notes, scripts, sweep counts, opaque-instruction summaries, emulator checks on own examples | 35 | 0 | 0 | keep |
| `aarch64-arithmetic-v1` | Apple kernelcache Libm member (Apple) | qualification counts, timings, hashes | 7 | 0 | 0 | keep |
| `aarch64-fp-rounding-v1` | Apple kernelcache Libm member (Apple) | qualification counts, timings, hashes | 7 | 0 | 0 | keep |
| `aarch64-scalar-fp-v1` | Apple kernelcache Libm member (Apple) | qualification counts, timings, hashes | 7 | 0 | 0 | keep |
| `aarch64-vector-fp-v1` | Apple kernelcache Libm member (Apple); own ELF | counts, function-start addresses, timings | 9 | 0 | 0 | keep |
| `aarch64-whole-v1` | own clang fixture corpus-aarch64.elf | captures of zword/Borer/Kuna text on the own fixture, counts | 11 | 0 | 0 | keep |
| `agent-batch7` | gate corpus (8) | notes, scripts, agent-route timings; two raw agent captures with pseudocode replies | 20 | 2 | 0 | keep-with-redaction |
| `annot-batch10` | gate corpus (8) | notes, annotation sessions, fast-gate summaries (tables only) | 18 | 0 | 0 | keep |
| `apple-batch12` | iOS 27.2.1 IPSW kernelcache and dyld shared cache (Apple) | ObjC/Swift metadata counts and five-name lists, sweep counts, timings; one-line pseudocode heads only | 40 | 0 | 0 | keep |
| `baseline-e2ba425` | gate corpus (8) | notes, peer unit timings, fast-gate summaries | 20 | 0 | 0 | keep |
| `batch7-fast-gate` | gate corpus (8) | fast-gate summaries (tables) | 5 | 0 | 0 | keep |
| `batch9-integration` | gate corpus (8) | gate notes | 8 | 0 | 0 | keep |
| `bigfn-batch9` | gate corpus (8) | memory and instruction counts, scripts, patches of zword | 185 | 0 | 0 | keep |
| `borer-compare-agent-review` | gate corpus (8) | gate raw JSON (counts, timings, agent verdicts); agent replies with pseudocode | 46 | 6 | 0 | keep-with-redaction |
| `borer-compare-agent-track` | gate corpus (8) | same layout as agent-review | 38 | 6 | 0 | keep-with-redaction |
| `borer-compare-baseline` | gate corpus (8) | summary tables, raw per-metric JSON, samples/<binary>/*.txt side-by-side zword/Borer pseudocode | 113 | 8 | 24 | keep-with-redaction |
| `borer-compare-batch1` | gate corpus (8) | as borer-compare-baseline | 79 | 8 | 24 | keep-with-redaction |
| `borer-compare-batch11` | gate corpus (8) | as borer-compare-baseline, plus competitor-cache proofs and the fast-gate baseline | 157 | 5 | 24 | keep-with-redaction |
| `borer-compare-batch2` | gate corpus (8) | as borer-compare-baseline | 80 | 6 | 24 | keep-with-redaction |
| `borer-compare-batch3` | gate corpus (8) | as borer-compare-baseline | 91 | 5 | 24 | keep-with-redaction |
| `borer-compare-batch4` | gate corpus (8) | as borer-compare-baseline | 102 | 5 | 24 | keep-with-redaction |
| `borer-compare-batch5` | gate corpus (8) | as borer-compare-baseline | 102 | 5 | 24 | keep-with-redaction |
| `borer-compare-batch6` | gate corpus (8) | as borer-compare-baseline | 110 | 5 | 24 | keep-with-redaction |
| `busybox-armhf-strlen-*.json` | BusyBox (GPL-2.0) | oracle, qualification, timing | 3 | 0 | 0 | keep |
| `catchrefs-batch9` | gate corpus; own Mach-O catch fixture | notes, scripts, guard counts | 103 | 0 | 0 | keep |
| `cil-newtonsoft-v1` | Newtonsoft.Json (MIT) | CIL decompile pins and rows | 12 | 0 | 0 | keep |
| `complete-batch7` | gate corpus (8) | partial-cause tallies | 19 | 0 | 0 | keep |
| `complete-share-1` | gate corpus (8) | partial-cause tallies, seeds | 23 | 0 | 0 | keep |
| `cpp-batch10` | own class fixtures (hier-*); gate corpus | class-recovery comparisons, fast-gate summaries | 36 | 0 | 0 | keep |
| `dataflow-batch10` | gate corpus (8) | notes, measurements, check scripts | 5 | 0 | 0 | keep |
| `debug-batch10` | own test programs; gate corpus | notes, own C sources, fast-gate summary | 16 | 0 | 0 | keep |
| `diff-batch10` | two ntdll versions, gofmt, kernelcache | notes with diff counts | 1 | 0 | 0 | keep |
| `dogfix-batch12` | elf-a64-gofmt | notes | 1 | 0 | 0 | keep |
| `dogfood-1` | gate corpus (8) | notes and call log (reply heads, single-line) | 3 | 0 | 0 | keep |
| `dogfood-2` | gate corpus; iOS IPSW | notes, call log, gate runs | 102 | 10 | 0 | keep-with-redaction |
| `dogfood-3` | gate corpus (8) | notes, call log, decisions, client | 8 | 2 | 0 | keep-with-redaction |
| `dogfood-4` | gate corpus (replies kept are tar, python3.12, gofmt) | notes and reply captures | 35 | 0 | 0 | keep |
| `emu-batch10` | gate corpus; own examples | emulator replay verdicts (no code), own example C | 15 | 0 | 0 | keep |
| `fast-gate-proof-bbf46c8` | gate corpus (8) | fast-gate summaries and proofs | 36 | 0 | 0 | keep |
| `first-answer-*.json` | own x86/ARM fixtures; PS5 sprx (Sony) | first-answer timing; PS5 case holds a 3-line Ghidra text of a 2-instruction function | 3 | 0 | 0 | keep |
| `friction-batch9` | gate corpus (8) | notes, doc checks, MCP replies | 31 | 2 | 0 | keep-with-redaction |
| `function-corpus-*.json` | own clang fixture | specimen lists and texts of the own fixture | 2 | 0 | 0 | keep |
| `ghidra-compare-1` | gate corpus (8) | summary tables, Ghidra counts/timings, ghidra-texts (Ghidra 12.2 pseudocode), peer counts | 112 | 8 | 4 | keep-with-redaction |
| `ghidra-compare-2` | gate corpus (8) | as ghidra-compare-1 | 123 | 10 | 4 | keep-with-redaction |
| `ghidra-compare-3` | gate corpus (8) | as ghidra-compare-1; fast-gate Ghidra baseline | 108 | 10 | 4 | keep-with-redaction |
| `handlers-batch9` | Windows System32 PE files (Microsoft) | per-function handler classifications (addresses, verdicts), no code | 191 | 0 | 0 | keep |
| `interop-batch10` | gate corpus (8) | notes, IDA/Ghidra script proofs, fast-gate summaries | 9 | 0 | 0 | keep |
| `libm-selected-preview-v1` | Apple kernelcache Libm member (Apple) | qualification, timings; 12-byte oracle and 3-line texts of a 3-instruction function | 16 | 0 | 0 | keep |
| `libsig-batch10` | own test programs; gate corpus | signature proofs, fast-gate summaries | 31 | 0 | 0 | keep |
| `losses-batch12` | gate corpus (8) | notes and gate tables | 4 | 0 | 0 | keep |
| `macho-batch9` | gate corpus; Apple dylibs (Apple) | notes, scripts, sweep counts, inline-data evidence (addresses) | 61 | 0 | 0 | keep |
| `mainstream-compare-1` | gate corpus (8) | summary tables, per-tool JSON (timings, counts, text heads), texts/ of zword, Ghidra, radare2, rizin, angr, RetDec, Borer | 364 | 38 | 110 | keep-with-redaction |
| `mainstream-compare-2` | gate corpus (8) | as mainstream-compare-1 | 348 | 26 | 110 | keep-with-redaction |
| `mainstream-compare-3` | gate corpus (8) | as mainstream-compare-1 | 337 | 26 | 110 | keep-with-redaction |
| `memory-batch9` | gate corpus (8) | memory measurements, scripts | 181 | 0 | 0 | keep |
| `mipsbe-batch10` | own synthetic MIPS objects; gate corpus | notes, own decompile samples | 33 | 0 | 0 | keep |
| `names-batch7` | gate corpus (8) | name precision tallies, fast-gate summary | 20 | 0 | 0 | keep |
| `native-directory-durability-v1` | Apple Libm member; BusyBox; own ELF | durability counts, timings | 16 | 0 | 0 | keep |
| `native-entry-preview-v1` | BusyBox (GPL-2.0); own ELF | counts, timings | 14 | 0 | 0 | keep |
| `native-graph-overlap-v1` | Apple Libm member; own ELF | counts, timings | 16 | 0 | 0 | keep |
| `native-slice-sync-v1` | Apple Libm member; own ELF | counts, timings | 11 | 0 | 0 | keep |
| `native-sweep-publication-v1` | BusyBox; own ELF | counts, syscall profile | 9 | 0 | 0 | keep |
| `native-sweep-storage-v2` | own ELF | storage counts | 17 | 0 | 0 | keep |
| `patch-batch10` | own test program; gate corpus | patch proofs, fast-gate summaries | 26 | 0 | 0 | keep |
| `peer-compare-1` | gate corpus (8) | summary tables, per-tool JSON (timings, counts, text heads), texts/ of 45 Rust tools, zword and Borer | 911 | 104 | 258 | keep-with-redaction |
| `peer-compare-2` | gate corpus (8) | as peer-compare-1 | 930 | 108 | 258 | keep-with-redaction |
| `procs-batch10` | own synthetic programs; gate corpus | notes, own decompile samples | 33 | 0 | 0 | keep |
| `ps5-native-preview-v1` | PS5 firmware module libSceVshBrotli.sprx (Sony) | qualification, timings; replies show one 2-instruction function | 14 | 0 | 0 | keep |
| `readable-batch10` | gate corpus | before/after pseudocode examples (tar, python3.12, gofmt, ntdll) | 1 | 1 | 0 | keep-with-redaction |
| `real-firmware-v1` | Apple TV, macOS kernelcache, PS5 update (Apple, Sony) | acquisition records, hashes, counts | 7 | 0 | 0 | keep |
| `replaydet-batch9` | gate corpus (8) | replay determinism data, scripts | 49 | 0 | 0 | keep |
| `riscv-batch10` | own synthetic programs; gate corpus | notes, own decompile samples | 19 | 0 | 0 | keep |
| `robustness-1` | 632 local files: Windows System32, Apple, open-source (paths and hashes only) | manifests, outcome tables | 8 | 0 | 0 | keep |
| `robustness-2` | as robustness-1 | outcome tables | 10 | 0 | 0 | keep |
| `robustness-3` | as robustness-1; own big.c objects | outcome tables, own inputs | 20 | 0 | 0 | keep |
| `robustness-4` | as robustness-1 plus extra corpus | outcome tables | 20 | 0 | 0 | keep |
| `robustness-5` | robustness-4 corpus | outcome tables | 6 | 0 | 0 | keep |
| `robustness-6` | robustness-4 corpus, batch 10 inputs | outcome tables | 16 | 0 | 0 | keep |
| `search-batch10` | gate corpus; chrome.dll (Google, paths only) | search timings, scripts | 12 | 0 | 0 | keep |
| `single-graph-lookup.json` | own fixture | timing | 1 | 0 | 0 | keep |
| `sparcetc-batch10` | own synthetic SPARC/AVR/Xtensa programs; gate corpus | notes, own decompile samples | 84 | 0 | 0 | keep |
| `speed-batch11-floor` | gate corpus (8) | speed measurements, scripts | 107 | 0 | 0 | keep |
| `speed-batch11-indexes` | gate corpus (8) | speed measurements, scripts | 32 | 0 | 0 | keep |
| `speed-batch11-readtime` | gate corpus (8) | read-time measurements | 65 | 0 | 0 | keep |
| `speed-batch7` | gate corpus (8) | speed measurements | 148 | 0 | 0 | keep |
| `speed-profile-1` | gate corpus (8) | profiles (function-level counts), scripts | 99 | 0 | 0 | keep |
| `stripped-*.json` | own clang fixtures | specimen lists and texts of the own fixtures | 6 | 0 | 0 | keep |
| `types-batch10` | SQLite (public domain); gate corpus | type proofs on SQLite | 16 | 0 | 0 | keep |
| `wasm-sql-js-v1` | sql.js (MIT) | wasm decompile and wabt output | 15 | 0 | 0 | keep |
| `whole-image-*.json` | own clang fixtures | whole-image texts of the own fixtures | 2 | 0 | 0 | keep |
| `wintests-batch9` | none (Windows test runs) | test probes and logs | 41 | 0 | 0 | keep |
| `worker-isolation-1` | gate corpus (8) | memory notes, script | 5 | 0 | 0 | keep |
| `xrefhang-batch10` | gate corpus; fuzzed ELF | notes, fuzz scripts | 9 | 0 | 0 | keep |

No folder is moved whole. Every folder's summaries, tables and numeric raw records stay, so the numbers that `README.md`, `docs/` and the benchmark notes cite are still in the tree.

## Kept on purpose: de-minimis or factual items about proprietary inputs

- `ps5-native-preview-v1/raw-replies.json.gz`, `peer-preflight.json.gz` and `first-answer-ps5.json` show one Sony function of two instructions (`return 0x30000`), as pseudocode and as disassembly.
- `libm-selected-preview-v1/oracle.json`, `raw-replies.json.gz`, `kuna-preflight.json` and `smoke-replay.json.gz` show Apple Libm `Libm_start`: 12 bytes, three instructions (`BTI C; MOV W0,#0; RET`) and `return 0`.
- `macho-batch9/NOTES.md` quotes about eight disassembly lines of an Apple dylib jump table to explain a decoder fix. `annot-batch10/NOTES.md` quotes three pseudocode lines of shell32 to show an annotation.
- Manifests and inventories list file paths, sizes, SHA-256, function addresses, names, sizes and counts. These are facts, not code. Examples: `robustness-*/manifest.json`, `handlers-batch9/review/*`, `raw/inventory/*`, `ghidra-texts/*.inventory.json.gz`, `apple-batch12/raw/*`, `real-firmware-v1/*`.
- One-line pseudocode heads (`first_line`, the truncated `head` of a reply) in call logs such as `dogfood-*/calls.jsonl` and `apple-batch12/raw/ipsw-mcp.jsonl`.

## References fixed

- No file in `README.md`, `docs/`, `benchmarks/`, `src/`, `tests/` or `scripts/` named a removed file. A search for every removed path's last two components, and for the removed directory patterns, finds nothing.
- `benchmarks/replay/{peer,mainstream,borer,ghidra}-compare/README.md` describe the raw-results layout. Each now says that the texts of the proprietary inputs are in the private archive.
- `borer-compare-baseline/README.md` says the same in its layout table.
- `benchmarks/replay/ghidra-compare/ghidra_cache.py seed` read `raw/ghidra-texts/<binary>.json.gz` of a finished comparison unconditionally. It now records a refusal for a binary whose texts are absent and seeds the rest. Its unit tests pass.
- `fast_gate.py` and `compare_baseline.py` read `borer-compare-batch11` and `ghidra-compare-3`: `summary.json`, `manifest.json`, `targets.json`, `raw/m1-sweep`, `m2-first`, `m3-warm`, `m4-quality/<binary>.json`, `m5-native*`, `m5-replay` and `m6-agent`. All of these stay. Redaction changed only text fields that the facts do not read: `compare_baseline.gate_facts` and `gc_facts` return the same 2,182 and 1,128 facts, all equal, before and after. The scorecard (`benchmarks/scorecard`) reads nothing under `benchmarks/results`.

## Report-only findings (owner's decision needed; nothing changed)

These areas feed gates or tests, so they were audited but left as they are.

### 1. `benchmarks/scorecard/`

- **What is committed:** scripts (`run.py`, `metrics.py`, `freeze_ghidra.py`, `ZwScore.java`, ...), `function-set.json` (seed, the SHA-256 of each frozen Ghidra reference, the function addresses), `agent-routes.json` (tool names and arguments of recorded agent calls, no replies), and four `baseline-09a95784*.json` files (per-function metrics, counts and verdicts).
- **What is not committed:** the frozen Ghidra 12.2 reference texts of notepad, ntdll, BootabilityBrain, tar and python3.12 (`.tmp/scorecard-reference/ghidra-<input>.json`) and the inputs themselves (`.tmp/scorecard-inputs/`). `run.py` writes per-function texts only under `--out`, and the README says to keep that under `.tmp/`.
- **Contents checked:** the baselines hold numbers, addresses and verdicts and no multi-line text. The only pseudocode in the folder is the synthetic snippets in `test_scorecard.py`.
- **Finding:** no rights problem in the tracked files. The gate depends on Microsoft and Apple binaries and on Ghidra output of them that only the owner holds. A public clone can run the metrics and the unit tests but not the readability gate.
- **Recommendation:** keep as is. Publish the README's statement that the inputs and the reference are private. Optionally add a public-input variant of the gate (tar, python3.12, gofmt only) so outside contributors can run it.

### 2. Test binaries (`tests/fixtures/`, `fuzz-local/`, `benchmarks/results/robustness-3/inputs/`)

- **`tests/fixtures/`** (1.4 MiB) holds only fixtures built from sources in the repository, each with a README giving the toolchain:
  - `classes/` (GCC, MinGW and clang-cl builds of `hier.cpp`);
  - `types/pdb/` (clang/lld-link builds of `t.c`, `c.cpp` and `m.cpp`, freestanding, with no C runtime, and rustc builds of `r.rs`, which hold a few small functions of Rust's `core`, MIT or Apache-2.0);
  - `types/dwarf/`, `macho_catch/`, `macho_fixups/` and `relocatable/` (all from local C/C++ sources);
  - `apple_platform/` (synthetic XZ, AAR and PBZX streams from `generate.py`; the `usr/lib/dyld` entry is generated data, not Apple's dyld);
  - `fuzz/` (three crafted inputs).
- **Points to confirm:**
  - `classes/hier-msvc-O0.exe` targets the MSVC ABI but, per its README, is built (byte for byte) with LLVM/LLD 18.1.3, so it holds no Microsoft code.
  - `relocatable/*.objdump.txt` and `*.readelf.txt` are binutils listings of the local objects, so they are fine.
  - `macho_catch/libc++.tbd` is a hand-written stub (nine symbol names).
- **`fuzz-local/findings/**`** (2 MiB) holds crashing inputs from `zfuzz`.
  - The sampled `info.txt` files give their origin as zfuzz's built-in synthetic seeds (for example `fileset:macho-fileset`), not vendor files.
  - **Recommendation:** keep. Before release, confirm that no finding came from a `--corpus` run over vendor images (the `origin:` line of each `info.txt` says so).
- **`benchmarks/results/robustness-3/inputs/`:** `big.c`, `big64.c` and the objects built from them (local code). Keep.

### 3. `benchmarks/replay/`

- **Private game DLL material (decided 2026-12-06: moved private).** A task set, oracles, task harnesses and measured results were derived from a proprietary game DLL that the owner may use for private, noncommercial purposes only. See "Owner decisions of 2026-12-06" below.
- **`agent-clue-holdout/`:**
  - `oracles.py` derives answers from the Microsoft and Apple corpus binaries at run time. It holds addresses and constants (multiplier, modulus, sizes), not code. Keep.
  - `trial.py` holds the shared trial, resource and scoring machinery, `test_trial.py` its tests with a synthetic answer fixture.
- **`borer-compare`, `ghidra-compare`, `mainstream-compare`, `peer-compare` and the other harnesses** are zword's own scripts, adapters and READMEs.
  - Their input manifests name the vendor binaries with hashes. Keep.
  - `ghidra-compare/ZwBench.java` and the adapters are zword's own code.
- **`ps5-preview`, `real-firmware` and `libm-preview`** hold their scripts and expected hashes. Their results are trivial texts of Sony and Apple functions of two or three instructions (see the per-folder table). Keep, but the owner should confirm.

### 4. Prototype tables (`src/decompile/protos/win32.rs`, `libc.rs`)

- **What they are:** generated tables of API facts: names, parameter and return types, parameter names, calling convention, `noreturn` and the declaring header. They come from the MinGW-w64 14.0.0 headers (`docs/prototype-sources.md`).
- **Licences of the contributing headers:**
  - public domain (`DISCLAIMER.PD`): 9,029 rows;
  - Zope Public License 2.1: 3,882 rows;
  - ReactOS/w32api public domain: 2,198 rows;
  - MIT: 15 rows.
- **Wine-derived LGPL rows: replaced (branch `agent/proto-relicense`).** The 418 rows from the 29 MinGW-w64 headers with a GNU LGPL 2.1-or-later notice (in the header or in its WIDL source IDL) are gone.
  - `zword-protogen regen` now refuses function declarations from any header or source IDL whose text has an LGPL notice, and checks that the base of the replacement unit reaches none.
  - 404 of the functions are declared again from Microsoft's API documentation (MicrosoftDocs/sdk-api and MicrosoftDocs/win32: code MIT, prose CC-BY-4.0; Learn reference pages), by `scripts/prototypes/msdocs_windows.py`. Only names, parameter and return types are kept. The rows are flagged `Manual` and name the documented header.
  - 14 undocumented exports (nine WinHTTP proxy functions, `XInputGetStateEx`, `XInputGetCapabilitiesEx`, `XAudio2CreateWithVersionInfo`, `GetdfDIJoystick`, `CryptCATGetCatAttrInfo`) have no row any more.
  - Microsoft's win32metadata was not used: its `.winmd` ships under the Windows SDK licence terms, not the repository's MIT licence.
  - The 29 LGPL notice blocks were removed from `licenses/prototypes/MinGW-w64-14.0.0-header-notices.txt`; `MicrosoftDocs-LICENSE-CODE.txt` was added. Row-by-row comparison: `scripts/prototypes/msdocs-windows-diff.tsv`; sources and rules: `docs/prototype-sources.md`.
  - Not changed: the other units still preprocess Wine-derived headers, so a typedef or struct-tag name used by a remaining permissive row can resolve through a definition there (type names only, no declarations; not measured).
- **Notices:** they ship in `licenses/prototypes/`, together with musl (MIT), FreeBSD (BSD-2/BSD-3/ISC), zlib, Expat and libselinux for `libc.rs`.
- **Windows forwarders:** 82 rows of `win32.rs` were derived by reading forwarder entries of the generation machine's `kernel32.dll`, `advapi32.dll`, `user32.dll` and `shell32.dll`. These are facts (export names), not code.
- **Finding:** the API facts are generally not copyrightable, and the notices are present. The Windows table has no LGPL-derived declaration left.
- **glibc/libxcrypt-derived LGPL `posix` rows: replaced (branch `agent/posix-relicense`).** The 2,838 rows from glibc headers and the 10 from libxcrypt `crypt.h` (both LGPL-2.1+) are gone; no glibc, libxcrypt or Linux UAPI header is read any more.
  - The table (`libc.rs`, now 2,067 rows) comes from the musl 1.2.6 release (MIT, 1,453 rows; tarball SHA-256 pinned), FreeBSD release/15.1.0 headers (BSD/ISC, 117 rows; per-file SHA-256 pinned), zlib/Expat/libselinux headers (345 rows, unchanged), 106 declarations written as facts from POSIX, the LSB and the man pages (`scripts/prototypes/posix-facts.h`), and 46 glibc ABI aliases. glibc ABI types where musl differs are written as facts in `scripts/prototypes/posix-abi.h`.
  - `zword-protogen regen` fails if a POSIX unit reads a file outside the prepared inputs or one with an LGPL or GNU C Library notice.
  - 1,160 rows with no permissive source and no benchmark import were dropped; every one of the 563 glibc-derived names the benchmark binaries import still has a row. Old-vs-new comparison of every row: `scripts/prototypes/posix-diff.tsv`; no arity, convention, variadic or noreturn change.
  - The glibc/libxcrypt notice files and `LGPL-2.1.txt` were removed from `licenses/prototypes/`; musl and FreeBSD notices were added.
  - The glibc and libxcrypt shared objects are still read for export names (facts that select rows), not for declarations.
- **Recommendation:** keep both tables; no LGPL-derived prototype data remains.

### 5. Other observations

- **User paths and machine names (decided 2026-12-06: rewritten).** See "Owner decisions of 2026-12-06" below.
- **No LLM or Codex transcripts** were found under `benchmarks/results`:
  - The dogfood `calls.jsonl` and `decisions.jsonl` files are tool-call logs with arguments, timings and reply heads.
  - `codex` appears only in a branch name and in `codex mcp add` documentation checks.
- **Scripts written by the agents** contained scratchpad paths of the workstation. They now read `$SCRATCH` (default `/tmp`).

## Owner decisions of 2026-12-06

### Decision 1: the private game DLL material is moved private

The owner licensed a proprietary game DLL, and content derived from it, for private, noncommercial use only. All of it leaves the tree. Docs and results that stay keep their numbers but describe the input generically ("a proprietary game DLL (private)", "the private game DLL") and do not name it.

- **Archive:** every affected file was first copied as its committed Git blob (from `a4144008`) to its own directory of the private archive next to the checkout (`zword-private/<private-dll>/`), with the same relative paths. `MANIFEST.sha256` and `MANIFEST.git-blobs.tsv` (path, blob, SHA-256, decision) cover all 49 files. Each copy was verified against a second read of its blob and against `git hash-object` of the copy, and `sha256sum -c MANIFEST.sha256` passes. `HISTORY-PATHS.txt` there is the matching `git filter-repo` path list.
- **Moved private (15 files, removed from the tree):** the dedicated task harness and its tests, the static oracle and clue oracle, the two DLL-specific cold-gate drivers, the native receipt checker and its README, the semantic review, the inventory result, the two whole-export records and their Ghidra runner. Nothing that stays imports or links them.
- **Redacted in place (34 files):**
  - `agent-clue-holdout/`: the DLL task left the cohort (`cohort.py` now runs five tasks; `--input` of the removed default path is gone). The trial, resource and scoring machinery that `holdout.py` imported from the removed harness is kept unchanged as `trial.py`. Its tests moved to `test_trial.py`, whose answer fixture now uses synthetic addresses and bytes. The parity test in `test_holdout.py` uses that fixture.
  - 23 benchmark notes and READMEs (`competition-leaderboard.md`, the `whole-pseudocode/*` notes and others): name, file name, input SHA-256, function addresses and graph pins of the DLL removed; timings, ratios, counts and receipt hashes kept. Private evidence archive names now read `<private-dll>` where they named the DLL; their SHA-256 values are unchanged. Links to the removed records point to "private record".
  - `windows-fh4-rethrows.md`: the reproduction command now runs the Shell32 half only.
  - `Cargo.toml` (package exclude entry), a test comment in `src/decompile/xmm_values_tests.rs` and this audit.
- **Binaries and listings:** a search of every tracked file, including the decompressed content of `.gz` files and UTF-16LE text, for the DLL's name, the game's name, the DLL's SHA-256, its known function addresses and the task's clue string found nothing beyond these 49 files. No tracked binary holds a copy of the DLL.

### Decision 2: personal paths are rewritten

The workstation account's home directory appeared in 110 tracked files and the machine name in 16. Paths now use neutral placeholders in data and documents, and environment variables with defaults in scripts.

| category | files | rewrite |
|---|---:|---|
| JSON, JSONL and `.gz` records | 26 | path strings only: `<repo>` (the checkout), `<inputs>` (the local corpus), `<home>`, `<tmp>`, `<private>`; every other value unchanged (checked by parsing before and after) |
| Markdown notes (and this audit) | 7 | the same placeholders |
| shell scripts | 58 | `${ZWORD_ROOT:-$PWD}` (the checkout), `${SCRATCH:-/tmp}`, `${WIN_HOME:-$HOME}`, `${ZWORD_CORPUS:-$HOME/zword-corpus}`; `pin_tests.sh` derives the shared target from the checkout as `common.zword_root()` does |
| cmd and PowerShell scripts | 9 | `%USERPROFILE%` / `$env:USERPROFILE`; `cd` to `%ZWORD_ROOT%` (default the current directory) |
| Python scripts | 6 | `ZWORD_ROOT`, `ZWORD_CORPUS` and `SCORECARD_G1_RAW` from the environment, defaulting to the current directory, `~\zword-corpus` and the checkout's `.tmp` |
| Rust harnesses | 4 | `#[path]` relative to the repository |
| machine name | 16 | `<host>` in the recorded `uname`/host strings |

- **Other identifiers searched:** no e-mail addresses outside licence notices, no `/home/<user>` paths, and no other host names. `icloud` occurs only in Apple symbol names of the BootabilityBrain symbol tables. `sai2fast`, the GitHub organisation of the repository, appears in `SECURITY.md`, `docs/install.md` and a release-guide test as the project's own address; it was kept. Commit authors in history were not changed.

### Publication check

`python scripts/publication_check.py` fails (exit 1) on any finding not covered by `scripts/publication-allow.txt`. In addition to the earlier categories it now has:

- `private-subject`: the private game DLL's name, the game's name, the DLL's SHA-256 or the task's clue, in any tracked file's content (ASCII or UTF-16LE, `.gz` decompressed) or file name.
- `proprietary-listing`: five or more lines of C pseudocode or disassembly in a JSON string or line array, a Markdown code block or a text file under `benchmarks/`, `tests/fixtures/` or `docs/`, tied to a proprietary input by the file name, an enclosing JSON key or short field, the block itself or the lines just before it (the rules of this audit).

`scripts/publication-allow.txt` allows, by directory, only the categories this audit decided to keep: file names that name a proprietary subject, other tools' result records, and vendor or tool names in benchmark records. `user-path`, `host-name`, `email`, `private-subject` and `proprietary-listing` have no directory-wide entry; any exception there is one reviewed file per line. `scripts/test_publication_check.py` tests the detectors on synthetic input. CI runs both in the `publication` job of `.github/workflows/ci.yml`.

### Listings found by the check (2026-12-06)

The first run of `proprietary-listing` found listings that the earlier pass missed, and they were redacted in place with the placeholder of this audit (`[redacted: third-party code listing, N lines, B bytes, sha256 H; original in the private archive]`, H the SHA-256 of the removed text):

- `peer-compare-1/raw/` and `peer-compare-2/raw/`: 20 `*.ask.json` records of other tools on notepad, ntdll and shell32. Their `text_head` or `disassembly` field under `steps.first_answer.result` and `steps.warm_read.result` held the tool's listing. Timings, counts and verdicts are unchanged.
- `replay/borer-compare/testdata/onecall-replies.json`: the BootabilityBrain pseudocode in `decompile_json.brief` and `.full` (one 18-line string, twice). The replay tests do not read it.

The 21 original files (committed blobs of `a4144008`) are in the private archive under `zword-private/listings-2/` with `MANIFEST.sha256` and `MANIFEST.git-blobs.tsv`, verified like the archive of Decision 1. Two findings were reviewed and allowed one file each: `cpp-batch10/NOTES.md` (zword's output for the repository's own `hier.cpp` fixture) and `macho-batch9/NOTES.md` (the de-minimis jump table listed above).
