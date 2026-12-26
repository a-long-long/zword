# Benchmarks and evidence

## Current result: pseudocode readability against Ghidra 12.2

The [pseudocode scorecard](../benchmarks/scorecard/README.md) compares Zword with a frozen Ghidra 12.2 reference. The set is 105 functions from five binaries: GNU tar, Python 3.12, notepad.exe, ntdll.dll and an Apple arm64 Mach-O. On the 0.2.5 release build (`674ace3f9`, Linux, 32 CPUs, metrics v4, recorded in [baseline-674ace3f9-m4.json](../benchmarks/scorecard/baseline-674ace3f9-m4.json)), Zword wins 63 functions, Ghidra wins 17 and 24 tie.

The same run checks correctness:
- All five task oracles pass.
- Whole-binary sweeps of all five inputs decompile 34,063 functions with none failed.
- Executed replay of decompiled tar and notepad functions passes 338 functions.

The scorecard README has the metric definitions and the command to reproduce the run.

## Earlier diagnostics

Zword has also been exercised on native executables, Android bytecode, Apple artifacts and console formats. Those private diagnostics helped find regressions and define test tasks. Their inputs and raw receipts are not part of the public source, and they are not used for the ranking above. See [public comparison status](../benchmarks/evidence-status.md) and the [corpus policy](../benchmarks/corpus-policy.md).

## Measurement rules

A useful result names the exact input and its acquisition or generation recipe, redistribution terms, digest, Zword source and executable digests, peer edition and version, host, commands, and cache state. The tools must deliver the same task. For function questions, check the answer against original bytes and an independent oracle. For a whole-artifact comparison, report discovered starts, complete and partial results, unsupported and failed results, and unexplored executable ranges. A returned pseudocode body alone does not establish semantic correctness.

Record wall time, CPU time, peak resident memory, and retained output size for the full stated boundary. For agent workflows, record tool calls and total and uncached tokens. Report p95 when enough trials support it. Separate startup, import, preparation, first answer, warmed answer, full export, and restart replay. Include unsuccessful and timed-out trials in the receipt; state the limits used for each tool. Validate saved graph and pseudocode pages after the input copy and captured snapshot are unavailable.

Use matched builds and identical input bytes when evaluating a code change. Rotate run order, use fresh stores for cold trials, and record OS cache and background-load conditions. Distinguish a process tree's peak RSS from macOS peak memory footprint. A small authored fixture can validate a particular instruction or parser behavior; it does not establish whole-binary coverage or a broad researcher-workflow lead.

## Historical native comparison

Private native experiments compared Zword with Ghidra, Borer, and other tools on selected PE, ELF, and Mach-O inputs. Their older source revisions, local system binaries, raw observations, and result tables do not qualify the current candidate for a public rank. The experiments used different discovery inventories and, in some cases, different process boundaries or concurrent host load. Reproduce each task with an exact public corpus and a common answer oracle before publishing numbers. The [public comparison status](../benchmarks/evidence-status.md) tracks this gate.

### Inputs and replay procedure

Obtain inputs from their publishers or build authored fixtures under applicable terms. Hash the exact bytes used by each tool. Pin the selected Mach-O image or slice and each Android DEX member separately. A path, package name, or operating-system version alone is not an input identity. Keep source revision, locked dependencies, executable hashes, peer downloads, and command lines in the receipt.

The historical replay drivers and raw results are withheld from the proposed public source snapshot. A fresh comparison needs a reviewed, runnable driver with explicit tool paths, local corpus layout, exact input pins, and a published answer oracle. A command run on a different corpus does not reproduce an archived result. Record the actual deliverable and qualification checks alongside each new trial.

### Sampled native replay

An independent behavior check can execute the original function and a controlled translation of each tool's pseudocode on the same generated inputs. Specify the entry state, calls, returns, memory writes, unsupported instructions, and translation rules. Publish the selected function list and every failure. Sampled replay does not substitute for a census of undiscovered or partial functions.

## Mainstream comparison

The earlier multi-tool exercise included tools with different supported formats, discovery behavior, and process costs. Some jobs ran alongside other work, and several did not finish the selected sweep. Its numerical table is withheld from this public guide. A new result should use the same artifact and task, retain unsupported and timed-out outcomes, and report resource use and answer quality per tool without dropping losses. [Evidence requirements](../benchmarks/evidence-status.md) apply to Ghidra, Borer, JADX, and every other peer.

## Rust peer comparison

Historical Rust-tool comparisons separated persisted, live, and file-only reads. Preserve those boundaries in a rerun: a warm lookup from a previously built store has a different cost and deliverable from a first import or a complete sweep. Compare the same answer and original-byte witnesses before ranking latency.

## Robustness sweep

For a broad input campaign, predeclare the corpus and limits, then count every input as complete, partial, unsupported, failed, or budget-stopped. Retain parser crashes and explicit refusals as outcomes. A one-call MCP check is a separate workload from a durable whole-binary sweep. The historical corpus counts are withheld because their original inputs and full receipts are not in the proposed public source. New public campaigns should follow the [corpus policy](../benchmarks/corpus-policy.md).

## Historical Apple collection checks

Apple kernelcaches, dyld shared caches, IPSWs, and application slices require separate input identities and tasks. An outer IPSW inventory is not a kernelcache decompilation. A selected dyld image is not the full cache. Report selected members, discovered candidates, partial states, unexamined bytes, and any encrypted or unavailable payloads. Historical aggregate coverage numbers are withheld pending a redistributable receipt. See the [kernelcache workflow](kernelcache.md) and [dyld shared cache workflow](dyld-shared-cache.md).

## Selected console coverage

Console media cataloging, clear-member extraction, executable discovery, and decompilation are distinct checks. A format probe does not imply access to encrypted game or firmware payloads. For PS3, PS4, PS5, and other platforms, report the exact sample, visible members, unsupported regions, function coverage, and saved-result replay separately. The private console counts in the older guide do not establish public platform-wide coverage. See the [corpus policy](../benchmarks/corpus-policy.md).

## Apple Silicon package retest

To test a downloaded Mac package, record its archive and executable hashes and verify the target system-binary slice's offset, size, subtype, and hash. Use a new store and output path for each trial. A whole-sweep timing should include process launch, import, discovery, analysis, and export if that is the promised workflow. Compare the output hash, complete and partial counts, and original-byte witnesses before comparing time. Do not transfer an older package's timing to a new source revision.

For an authorized local slice, time the CLI sweep-export command with Darwin time -l, one worker, a fresh store, and a fresh TSV output. Save the timing record, TSV, input digest, status counts, and tool version. Darwin reports maximum resident set size and peak memory footprint separately.

For DEX, time preparation and execution separately or include both in the stated boundary. Use the binary and sweep IDs printed by the current build. Report definitions without code items separately from complete, partial, and failed method bodies. For APKs with multiple DEX members, qualify each member and the package aggregate. An interruption test should restart the process and compare method statuses and saved IDs with an uninterrupted control.

## Corrected Apple Silicon local comparison

Historical local builds used different toolchains, link settings, and profile-guided training. Those variables can change wall time and memory. A matched rerun builds both revisions with the same toolchain, lockfile policy, target, profile, linker, and training inputs, then rotates their order across fresh stores. Keep the per-trial distributions and output equivalence checks. The old local numerical comparison is withheld; no current package claim follows from it.

### Matched builds and warm reads

Build settings must be recorded independently of source revision. Compare both peak RSS and macOS peak footprint, and check exported rows and saved pages before interpreting memory changes. Time an initialized MCP session separately from a fresh CLI process. State whether import, analysis, session initialization, and JSON parsing are inside each measured interval.

### Matched signed-comparison builds

For two local builds, alternate run order and use one fresh store and output path per trial. Compare candidate addresses, graph IDs, status, instruction coverage, and export bytes before timing. Inspect changed pseudocode through saved decompilation IDs and original instructions. Keep the exact build and input digests with every trial; a historical signed-rule measurement is not a current release result.

## Same-source Apple Silicon PGO comparison

A PGO comparison should build plain and trained executables from the same source and toolchain. Pin the profile-training manifest and digest, then measure equivalent whole-sweep outputs across rotated trials. The bundled [macOS sweep benchmark](../scripts/benchmark-macos-sweeps.py) targets particular local system slices and refuses mismatched hashes; it is a replay aid on matching inputs, not a portable result or current speed claim.

### Run the bundled benchmark

On a host with exact slices accepted by the script, run the benchmark with a verified local Zword executable and fresh stores. Its JSON should retain input and CLI digests, host, per-trial wall and CPU time, both memory metrics, export digest, and coverage states. Compare a second executable only after verifying both builds and matching outputs. A different macOS build may need a new corpus definition and cannot be scored against a historical receipt merely by reusing the command.

## arm64e conditional-store regression

An authored Mach-O fixture checks that a returned value reaches both a conditional branch and its guarded store. This is a narrow semantic regression, not a coverage or speed comparison. The source checkout includes the [synthetic coverage verifier](../scripts/verify-arm64e-call-coverage.py). Inspect the fixture's original instructions, saved graph, and pseudocode before citing the behavior of a separate system binary.
