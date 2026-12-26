# Reproduce a whole-kernelcache sweep

Use Python 3.8 or later with the standard library. Run beside
`kernel_receipt.py`, `kernel_sweep_receipt.py` and `kernel_sweep_pages.py`.
Set `ZWORD` to a trusted Zword executable and `CACHE` to a local kernelcache
or collection. Leave both files unchanged. Keep firmware and stores private.
Each invocation runs the entire collection in a new temporary store. A large
cache can take hours and require substantial temporary space.

```sh
python3 test_kernel_sweep_receipt.py
python3 kernel_sweep_receipt.py --zword "$ZWORD" "$CACHE" > sweep.json
python3 kernel_sweep_receipt.py --zword "$ZWORD" --check sweep.json "$CACHE"
```

The script runs `kernel-sweep` twice with one worker and default budgets.
It checks that the responses match apart from elapsed time. It reuses the
[structural checks](README.md) for the summary, metadata and fixups.
Filesets have a sweep per selected image. Prelinked collections have one
collection sweep even when the metadata lists many extensions.

For each sweep it checks progress and all candidate, integrity,
unexplored-range and inferred-inline-data pages in batches of 128.
A zero count still requires an empty page.

The recorder checks each selected fileset member's binary ID.
It requires the outer `cpu_type` and `cpu_subtype` from CLI version 0.2.4
onward. For older versions that omit both fields it assumes V1. For an
arm64e.x1 fileset it checks each selected member with `fileset-image` on
the collection ID. Only an ordinary arm64e member of that fileset uses
`ZWFSV002`. Every other selection uses `ZWFSV001`. The ID is the SHA-256
of that prefix, the decoded collection's lowercase hexadecimal SHA-256
in ASCII and the zero-based ordinal as a little-endian 64-bit integer.
The recorder rejects a sweep ID shared by V1 and V2 members of a collection.
Members of the same descriptor version can share a sweep ID.

The receipt includes ordered SHA-256 digests for addresses, candidates,
outcomes, result metadata, member records, gaps and inline evidence.
It omits paths, names, raw bytes, warning text and generated code.
The temporary store is removed on exit.

Every sweep digest includes each swept member's ordinal and binary ID.
A change from V1 to V2 can change even the address digest for identical
addresses. To compare builds, match members by collection digest and
ordinal and compare their rows and coverage separately.

Read `sweep_status` even after a successful check. Only durable sweeps
with checked progress count toward `reopened_sweeps`. A terminal error
without rows yields a null sweep. Member selection failures appear in
`images_without_sweep`. Candidate totals distinguish partial, unsupported,
failed and pending work, and split complete results by recorded assumptions.
An observed start may lie in a discovery gap. The gap counts describe those
rows separately. A complete decompilation can account for a partial graph.

The outer byte count is the union of executable virtual ranges, each
limited to the smaller of its file and virtual sizes. Fileset member ranges
use reported virtual sizes. The script checks candidate starts, extents and
gaps for containment and rejects overlaps between swept members.

- `undecoded_executable_bytes` subtracts discovery's decoded bytes from the
  outer total. This includes gaps and bytes outside reported discovery scope.
- `unassigned_executable_bytes` subtracts the union of supplied candidate
  extents from the outer total. Candidates missing an extent contribute
  no interval and count toward `candidates_without_extent`.
- `extent_gap_bytes` counts discovery gaps inside extents.
  `decoded_outside_extent_bytes` counts decoded bytes outside the union.

The script relies on reported headers and decoded identity. It never opens a
path supplied by a reply. These checks cannot independently verify wrapper
expansion, exact instruction boundaries, signatures or semantic accuracy.
Each reply is limited to 16 MiB. Candidates and gaps each have a limit of
1,048,576 per sweep and 4,194,304 per collection. Inline records are limited
to 512 per sweep and 1,048,576 per collection. Invalid or oversized replies
fail the check.

## Optional measurement on idle Linux

```sh
taskset -c "$CPU" python3 kernel_sweep_receipt.py --idle --zword "$ZWORD" --check sweep.json "$CACHE" > measured.json
```

Set `CPU` to one available CPU and use an executable temporary filesystem.
The script reads and hashes the input and original CLI, syncs a fresh CLI
copy, then checks its digest after the first run. The store starts empty.
Input pages may be warm. For the first `kernel-sweep` process only,
`cold_metrics` reports wall seconds around launch and wait, user and system
CPU seconds, Linux peak RSS in KiB and CPU affinity. Reopen and page
validation are excluded. `--check` compares every field except `cold_metrics`.
For comparisons, record the host, OS, build and affinity, alternate builds,
keep individual runs and compare medians only after checking equivalent
coverage and work. These measurements cover the collection command,
including input handling and discovery.
