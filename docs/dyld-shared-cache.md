# dyld shared cache support

zword reads a dyld shared cache (arm64e, arm64, arm64_32 metadata, x86_64;
split caches with `.01`, `.02`, ... subcaches and a `.symbols` file) by
position: every read is a positional read of exactly the bytes asked for,
so memory follows the image being analyzed, never the cache size. Layouts
follow Apple's [dyld_cache_format.h], [loader.h], and objc4's
[objc-shared-cache.h] and [objc-runtime-new.h].

Zword recognizes the macOS 27 and iOS 27 arm64e.x1 cache by its exact
`dyld_v1arm64ex1` signature followed by a NUL. The supported layout has a
568-byte header, cache type 2, and CPU type and subtype `0x0100000c` and
`0x8000000c` at offsets 552 and 556. The Mach-O header of a selected
image must agree. A file name such as `dyld_shared_cache_arm64e_x1`
does not establish its architecture.

The reader accepts x1 slide info v5 with one start per 16 KiB page.
Other x1 header and slide layouts are `unsupported`. Missing or rejected
companions, unresolved TPRO ranges and unknown mapping flags leave the
cache summary `partial`. The image inventory lives in the main file and
can still be paged. Selecting an x1 image for a sweep uses v147, the v117
profile with x1 decoding and semantic profile bit 63. Since 0.2.6 a new
sweep of any image of a cache reads and shows its functions by the rules
`decompile` uses ([architecture](architecture.md#plans-that-share-the-rules-of-one-function-commands)).

When the main x1 header declares a TPRO table, full cache `info` reports
`tpro_mappings`. The reader checks up to 64 regions. Each row gives the
unslid virtual address and size. A unique match to an admitted mapping
with the expected flags and protections supplies the source index, file
offset and flags in `backing`. An unresolved row has `backing: null`.
These checks describe the files on disk. They cannot establish runtime
memory protections.

An image selection can pin a subset of a complete family. In copy and
in-place selections, `omitted_files` counts available files left out of
that view. Missing source files produce separate warnings.

## Asking about a cache

```
zword dyld-cache <main cache> <action> [--image I] [--query Q] [--address 0x..] [--function F] ...
```

The MCP `dyld_cache` tool takes the same fields (`path`, `action`, `image`,
`query`, `address`, `function`, `exact`, `cross_image`, `cursor`,
`max_images`, `offset`, `limit`). An image is named by index, install name,
basename, or a unique install-name substring. Use `action:"images"` and
optionally `query` to find the index. If the row says `"index":3`, pass
`"image":"3"` to `symbols` or another per-image action. On the CLI, use
`dyld-cache <cache> images` followed by the action and `--image 3`.

| action | answer |
|---|---|
| `info` | cache counts and selection size by default in MCP. CLI or MCP `detail:"full"` also lists verified files and their roles, mappings with slide info versions, local symbols location, and ObjC optimization tables |
| `images` | paged inventory, `--query` filters install names |
| `image` | segments (and which file backs each), sections, dependencies, name sources |
| `symbols` | names by substring or `--exact`, each with its source; with `--address`, the function containing it |
| `exports` | the export trie including re-exports (ordinal, library, imported name) and stub-and-resolver entries; `--query` finds a part of a name in either case, with `--exact` a whole name |
| `resolve` | the slide-decoded pointer at an address and where a branch to it leads through stubs and islands |
| `pointers` | decoded pointers with raw value, target, encoding (rebase, plain with high8, auth with key, diversity, address diversity) and provenance |
| `callers` | callers of a function in its image and, with `--cross-image`, in every image that links its install name or a library re-exporting it (transitively, as libSystem re-exports libsystem_kernel); paged by `next_cursor` |
| `callees` | calls of a function resolved to `image!symbol` |
| `strings` | C strings containing `--query` and the functions forming their address |
| `stubs` | every stub of an image and its target |
| `objc` | ObjC optimization header, selector references (and whether they hit the shared selector table), classes; `--offset` and `--limit` page both lists, with a total for each |
| `select` | pins the image as a cache-aware view over the cache files in place (`--copy` stores them, `--sparse` stores verified ranges) and returns its `binary_id` and address mapping |

The one-call commands (`decompile`, `xrefs`, `callers`, `callees`,
`find-function`, `function-at`, `find-string`, `metadata`, `prepare`) accept
the cache path with `--image`, or the `binary_id` from `select`. Sweeps
(`sweep-prepare`, `sweep-run`, `sweep-progress`) use that `binary_id`; they
are durable and resumable like every other native sweep.

## What is observed and what is inferred

- Slide info (v1 bitmaps, v2 and v4 delta chains with page extras, v3 and v5
  arm64e chains) is decoded page by page at slide zero. A pointer read
  reports the stored bytes, the decoded unslid target, the encoding and
  `slide_info_vN` provenance; a page whose chain leaves the page or whose
  extras do not end is `failed` and named, never looped over.
- Names record their source: `export_trie`, `image_symtab`,
  `cache_local_symbols` (main file or `.symbols`, 64-bit entries keyed by
  VM offset, legacy 32-bit entries keyed by file offset), `objc_method`.
  `<redacted>` entries are dropped.
- A call target is `observed` when instruction bytes, slide info, and a name
  at the exact address establish it, and `inferred` when the name is the
  nearest preceding one (`image!symbol+0x10`) or a stub slot holds zero.
- In a stored view, stub pointer slots become import rows named by the
  symbol their decoded pointer reaches in another image, so `xrefs` and
  `callers` accept those names; decompiled calls through stubs, islands and
  direct cross-image branches print `image!symbol` names.
- ObjC metadata of a cache image is parsed by the shared ObjC parser over
  slide-decoded pointers; relative method lists with direct selectors name
  their selectors from the cache's relative method selector base, and their
  type encodings too where the list has the flag 0x20000000. Method
  lists of lists (`relative_list_list_t`, bit 0 of `baseMethods`: u32
  entry size 8, u32 count, entries whose low 16 bits are an image index and
  whose signed high 48 bits are the list offset) are followed; only
  implementations inside the image are named, since such lists also carry
  categories from other images. `metadata` with kind `class` counts those
  lists in `method_lists_of_other_images`. A superclass in another image has
  the kind `other_image`.
- Delay-init stubs (`__delay_stubs`, 64 bytes: `adrp x16; add; ldar w16;
  cbnz w16, +48; <call the image's lazy helper>`, then an auth GOT load at
  +48) resolve through their tail like an `__auth_stubs` entry.

Missing companions are reported, not guessed: a missing subcache leaves the
cache `partial` and its addresses unreadable; a missing `.symbols` file is
reported and cache-local names are absent.

## Storage

`select` has three storage modes. All three verify every byte they pin.

The cache builder stores each selector, class name and method type once, in
strings that all images share, and current caches keep them in a subcache
where the image itself has nothing. Selection reads the image's Objective-C
classes, categories, protocols and selector references once and also pins
what they need there: the file in the first two modes, blocks of 64 KiB in the
third. The classes that code only refers to do not count, since they lead to
most of the frameworks an image uses; their names can be missing. If the names
do not fit in `max_cache_bytes` or in the capture limit, or lie in a file of
more than `max_input_bytes`, the image is selected without them and `warnings`
says so. A view selected by an earlier release stays as it is: select the image
again to get the names.

- **In place (default)**, `src/dyld_inplace.rs`: the main cache, the
  subcaches that back the image's segments or hold its Objective-C names, and
  the `.symbols` file are
  stream-hashed from the admitted handles (up to four at once) and nothing is
  copied. `select` publishes the same `ZWDYV002` descriptor, so the same
  `binary_id`, that a copy selection publishes, plus one small record per
  file digest under `<store>/dyld-inplace/` (original path, size, and a
  `snapshot_verify` record). A one-call request with a cache `path` and
  `image` (MCP, and CLI `--image`) selects in place too.
- **Copy** (`--copy`, MCP `copy:true`): imports those same files into the
  content-addressed store. Same `binary_id`; the view then no longer needs
  the originals, because store objects are always preferred.
- **Sparse** (`--sparse`, MCP `sparse:true`): the bounded `ZWDYV003` range
  view described below.

When an in-place view is opened and the store holds no object for a member
digest, the original file is served only after it is verified again: it must
be a regular file (no link or reparse point) of the recorded size, and either
its verification record still holds (Unix only: size, device, inode, mtime,
ctime, a keyed 32-page sample, the racy-clean rule below) or a full SHA-256
matches. Windows rehashes on the first open in a process. A missing or
changed file fails verification and the diagnostic identifies the expected
digest. Selecting again pins the current bytes as a new view.

Each time Zword resolves a view, it checks the descriptor and every backing
file before reusing a previous verification. The checks include file
identity, size and timestamps, including change time where available. On
systems that report the new file identity, replacing a file invalidates the
cached view even if its length and mtime stay the same. `ZWORD_FULL_VERIFY=1`
bypasses both in-process view caches and requests a full hash on each
resolution.

Keep the source files stable throughout selection and analysis. In-place
views provide no isolation from concurrent writes. Library callers should
resolve the descriptor again after replacing a file. On Unix, an edit of
unsampled pages by a writer who can also restore ctime can escape detection
without full verification. Use copy mode to keep a snapshot independent of
the originals.

`select` replies carry `residency` (`in_place` or `store`), the hashed and
stored bytes, per-source `verification` (`full_hash` or `identity_record`, the
latter meaning pages outside the sample were not re-read since the recorded
hash) and `address_mapping`: the image base, each segment's unslid VM range,
and the cache file and offset behind it. Addresses are the cache's unslid VM
addresses; the runtime slide is not in the cache files (`slide` is `0x0`),
so slid = unslid + slide. Read-only `dyld-cache` actions import nothing.
Existing `ZWDYV001` and `ZWDYV002` descriptors retain their released
semantics.

The sparse `ZWDYV003` view is chosen with `--sparse` on CLI
`dyld-cache ... select` or `sparse:true` on MCP `dyld_cache` with
`action:"select"`. V3
captures bounded verified ranges in durable packs while retaining the original
source offsets. It reads each selected original file fully once to verify its
SHA-256 on a fresh selection; this avoids the whole-file store copy, not the
cold source read. A same-path warm selection checks source identity and bounded
samples, reopens the verified descriptor and packs, and copies zero bytes.
Windows does a full source check instead of using that warm shortcut.

Example: `zword dyld-cache /path/to/dyld_shared_cache_arm64e select --image <image-index-or-install-name> --sparse --store .zword`. Pass the returned `binary_id` to `instructions-at`, `function-at` or `decompile`. Missing source ranges return explicit unavailable-range errors or make the relevant query `partial`; a selected view is not a complete cache-wide index.

What is copied, how large it is and where it goes is reported, before and
when it happens:

- `info` reports a conservative full-family `select_copies_into_store` upper
  bound without importing files. A selected image can need fewer files. Use
  MCP `detail:"full"` for the same full inventories as the CLI.
- On MCP `dyld_cache` with `action:"select"`, `max_cache_bytes` limits the
  whole selected-file footprint with `copy:true`. With `sparse:true`, it limits
  captured V3 range bytes, while `max_input_bytes` still limits each original
  source. A warm hit rechecks the current limits. In-place selection copies
  no cache bytes; `max_input_bytes` still limits each source.
- In-place `select` reports `cache_files`, `cache_bytes`, `hashed_bytes`,
  `stored_bytes` and `sources`. Copy `select` reports `cache_files`,
  `cache_bytes`, `imported` and
  `imported_bytes`. V3 reports `descriptor_version:"ZWDYV003"`,
  `captured_bytes`, `copied_bytes`, `source_files`, `source_logical_bytes`,
  `omitted_files` and warnings. Warm V3 returns `copied_bytes:0`.
- A one-call tool with `image` on a cache path (MCP) reports
  `image_selection.read_in_place` (files, bytes, `hashed_by_this_call`,
  sources), `address_mapping`, and `store_copy` with zero cache bytes.
- MCP `select_dyld_image` pins a main cache and supplied companion
  snapshots already in the store. Use `dyld_cache` with `action:"select"`
  when starting with a cache path and its files on disk.

The copy mode writes `<store>/objects/<2 hex>/<digest>/input.bin`, one object
per selected cache file, like every imported input. The time budget of a one-call
tool (`budget_ms`) bounds index building, not this copy, and hard links
to the cache files in the import root do not make it smaller: the store
owns its inputs.

V3 stores verified range packs rather than depending on the original pathname
after selection. Its descriptor, manifests and packs reopen without the cache
files. The current capture limit is 64 MiB per selected view, and reopened
packs have a 64 MiB aggregate resident limit. A source that changes during
planning or capture is rejected. The Unix warm record checks device, inode,
size, mtime, ctime and bounded samples for the full admitted family, then
verifies the stored descriptor and packs again. A privileged writer able to
forge ctime or a malicious same-user writer racing store replacement is outside
that shortcut's threat model; use a fresh full-source check for that threat.

The range planner reads at most 2,048 resolved foreign targets. If the image has
more, `select` keeps a bounded partial view and reports how many targets were
omitted; an incomplete upstream scan is called out separately. An oversized
`__OBJC_RO` segment can likewise be omitted with its byte count while the
image's executable and other captured ranges remain queryable. Queries that
need omitted bytes remain partial.

Earlier store versions hashed a snapshot on each open. Now
(`src/snapshot_verify.rs`) the full
SHA-256 is computed once, at import or at the first open, and recorded
beside the snapshot as `<snapshot>.verify`: digest, size, file identity
(last-write and creation times and attribute bits on Windows; device,
inode, mtime and ctime on Unix) and the hash of a keyed sample of 4 KiB
pages (the first, the last and 30 chosen by a random per-record key). A
later open accepts the snapshot only if all of these still match;
anything else (no record, a different size, identity or sample) falls back
to the full hash, and a successful full hash rewrites the record.

A record is also refused when it is *racy* (git's "racily clean" rule):
the record keeps the moment the content was proven (the start of the full
hash), and if the file's last-write time is not at least 2 s older than
that moment, a write in the same timestamp tick (a kernel tick on Linux,
2 s on FAT) could have left the time unchanged, so the record is never
written or accepted. The store backdates the last-write time of the copies
it writes itself by 3 s while they are still private (import, materialized
children), so a fresh import is accepted at once and any later write sets
a time that cannot match.

Detected without a full hash: any size change; any write through the file
system after the content was proven, including one in the same clock tick
and one through another hard link (it moves the mtime, and on Unix the
ctime, which unprivileged users cannot set); replacing the file; clearing the read-only attribute the store
sets; a change to any sampled page even with forged timestamps. Not
detected: an in-place edit of unsampled pages whose author also restores
the timestamps (possible on Windows, which exposes no change time through
std; the sample key is in the record, so such an author can avoid the
sampled pages), a write to the raw device below the file system, a write
through a memory mapping whose time update is still pending, or a wall
clock set back by more than 2 s between the proof and the write. Set
`ZWORD_FULL_VERIFY=1` to hash in full on every open.

## Real-cache workflow and evidence

An Apple system image can contain a dyld shared cache family with a main cache,
subcaches and a separate symbols file. Use `dyld_cache` with `action: "info"`
to inspect the family and its reported status. Page `action: "images"` for an
inventory, then use `action: "select"` to capture one image's backing files or
a bounded sparse view. Pass the returned binary ID to function, reference,
metadata and decompilation tools. Check each reply's `status`, skipped ranges,
and image-selection limits before making an absence claim.

The implementation includes readers for mappings, local symbols, exports,
Objective-C optimization data, Swift metadata, compressed cache members and
cross-image caller discovery. These readers have separate partial and
unsupported states; a successful outer inventory does not establish that
every image, symbol or function was recovered. Cross-image callers scan a
bounded set of dependent images on demand. They are not a persisted
whole-cache call index.

Private real-cache diagnostics informed these readers, but their source
artifacts and matched receipts are not part of this public source proposal.
No current whole-cache completeness, latency or peer ranking follows from
those diagnostics. See [evidence status](../benchmarks/evidence-status.md)
and [corpus policy](../benchmarks/corpus-policy.md).

## Limits and open work

- Direct cross-image branches are named in pseudocode and by the cache
  `callers` action, but the per-view reference index records only targets
  inside the image, so `callers <view> _write` lists calls through stubs and
  not direct branches into another image.
- There is no persisted whole-cache cross-image call index: cross-image
  callers are found by scanning at most `max_images` dependent images per
  call. Record the selected count, wall time, CPU and peak RAM for any
  performance comparison.
- The class and protocol hash tables of the ObjC optimization header are not
  decoded (the selector table is).
- Swift demangling remains partial for unsupported symbol productions; those
  names keep their raw spelling and state `swift_partial`.

[dyld_cache_format.h]: https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/dyld_cache_format.h
[loader.h]: https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h
[objc-shared-cache.h]: https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-shared-cache.h
[objc-runtime-new.h]: https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-runtime-new.h
