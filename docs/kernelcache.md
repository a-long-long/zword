# Apple kernelcaches

zword reads Apple kernelcaches directly from an IM4P wrapper (LZFSE or
`complzss`), from a raw decompressed kernelcache, or from a macOS kernel
collection. The modules are:

| Module | Role |
| --- | --- |
| `src/kernelcache.rs` | Layout: `MH_FILESET` collections, prelinked kernels with `__PRELINK_INFO`, standalone kernels; kext enumeration; address and pointer reads with a bounded page cache |
| `src/xnu_plist.rs` | Bounded XML plist reader for `_PrelinkInfoDictionary` (IDs, IDREFs, hex integers) |
| `src/kernel_fixups.rs` | Chained fixups of kernel collections: `DYLD_CHAINED_PTR_ARM64E_KERNEL` (7), `64_KERNEL_CACHE` (8), `X86_64_KERNEL_CACHE` (11) |
| `src/thread_starts.rs` | Threaded rebases of iOS 12 to 14 kernels (`__TEXT,__thread_starts`) |
| `src/xnu_tables.rs` | Public XNU tables: `syscalls.master`, `syscall_sw.c` Mach traps, MIG subsystem IDs and routine order, the `ptrauth_string_discriminator` hash |
| `src/kernel_symbols.rs` | Symbolication and cross-kext call resolution |
| `src/kernel_query.rs` | CLI and MCP queries, kext selection for the one-call tools, the per-kext sweep driver |

## Inputs and layouts

Zword saves the complete IM4P wrapper and its decoded kernel as separate
snapshots in `<store>/objects`. A record in `<store>/kernel-inputs` uses
the wrapper's full SHA-256. A later query checks the decoded snapshot's
ID and size before reuse. For a supported `complzss` payload with
a trailing arm64 image, `secondary_payload` records the second
image's offsets, length, entry and digest. Its bytes stay outside the
kernel sweep and the compressed kernel's Adler-32 check.

* **Fileset collections** use one image per `LC_FILESET_ENTRY`. The entry
  supplies a bundle identifier and the member's header location. The
  collection plist can add versions and `kmod_info` addresses.
* **Merged prelinked caches** can describe modules by `ModuleIndex`.
  Zword checks each index against the `__kmod_info` and `__kmod_start`
  tables. The plist supplies the bundle identifier. Consecutive verified
  start pointers give inferred executable intervals. There is no
  independent member header for these intervals.
* **Split prelinked caches** have embedded Mach-O headers. Zword checks
  instruction sections against the collection's file offsets and virtual
  addresses before adding them to discovery. Padding between extensions
  stays outside those sections. Missing or inconsistent member metadata
  can leave the result partial.

* **Standalone kernels** can reserve both `__PRELINK_TEXT` and `__PRELINK_INFO`
  without storing any extensions. The kernel reader checks the load commands,
  section owners and declared sizes, and requires executable bytes beyond the
  header. A failed read alone cannot establish an empty reservation.
  Selecting the kernel in such an image keeps the whole image.

A prelinked cache uses one durable sweep for the whole image. The
kernel is image 0. A difference between load and source addresses is
reported. Without a usable plist, a scan of `__PRELINK_TEXT` can provide
inferred member headers with partial status.

## Pointers

`Kernelcache::read_pointer` returns the stored raw value, the static (slide
0) target, the PAC key, diversity and address-diversity bit of signed
pointers, the collection level of cross-collection pointers, and their
provenance. Possible values are `chained_fixup`, `threaded_rebase`, `unfixed_raw` (an image
without fixup metadata), `not_a_fixup` (a complete table excludes the
slot) or `incomplete_fixups` (the stored bytes are known but the table
does not establish a target). An unreadable table or overlapping chained
slots leave the collection partial. The compact index withholds all slots
on overlap. For a cut chain, previously verified slots remain available.
Fixup slots are stored as 32-bit offsets (4 bytes per slot).

The general loader-fixup decoder `macho_fixups` materializes one row
per slot. For large collections,
`kernel_fixups` keeps a compact index and decodes on demand. A
test checks that both decoders agree on every slot of the synthetic
collection, and `AuthInfo` converts from `macho_fixups::PointerAuth`.
Formats other than 7, 8 and 11 are reported as unsupported by the compact kernel reader.

A standalone ARM64 kernel with these empty reservations can have a plain
format 7 rebase split across two 4 KiB pages. The kernel reader can retain
this final slot when the preceding link reaches it and the next page has
a separate start clear of all eight bytes. The slot must lie in a single
file-backed, non-executable mapping. The starts directory can omit only
a final non-executable `__LINKEDIT` segment. If any cut remains unexplained,
the original partial result and diagnostics stand. The general loader and
the function index keep their earlier interpretation. Kernel queries use
a separate analysis key for images with empty reservations.

Intel collections can have a `__HIB` segment below `__TEXT`. A chain
start is relative to the header of the image that declared it. A target
offset is relative to its collection's base. The kernel reader checks
member fixup tables against the outer collection's `__LINKEDIT`. It
retains the level and offset for references to other collections. It
does not open those collections or invent a target address.

## Names

Every name records its source and a confidence:

| Confidence | Sources |
| --- | --- |
| `observed` | `LC_SYMTAB` of the kernel and kexts; `kmod_info` start/stop pointers |
| `inferred_high` | `sysent` (validated by the argument counts and return types of syscalls 1-7), `mach_trap_table` (traps 0-9 share `kern_invalid`, 26-29 take no arguments, 31 takes 7), MIG routines of transcribed subsystems, OSMetaClass constructor calls, `getMetaClass`, vtable slots whose PAC diversity equals the discriminator of a known mangled method in the class's lineage |
| `inferred_medium` | other vtable slots (`Class::vmethod_N`, or a compatible parent label), MIG routines without a transcribed name, `nosys` (sysent entry 0) and `enosys` (the most shared handler; a handler shared by several numbers takes no per-call name), the OSMetaClass constructor itself |
| `inferred_low` | the function containing a call whose format argument starts with `%s:` and whose next argument is an identifier string, when no other function's panic prints the same name (an inlined helper's panic prints the helper's name in every function it was inlined into) |

`Class::getMetaClass` is found as the three-instruction function
`ADRP x0; ADD x0; RET` returning the class's metaclass; the vtable is the run
of code-pointer slots around the slot that holds it, preceded by two zero
words.
Zword stores one copy of an inherited slot when the target and
diversity agree with the parent. It keeps differing slot metadata on
the child, even if both entries point to the same function.

The code scan reads executable memory in 1 MiB chunks and tracks constants
through `ADRP`, `ADR`, `ADD`, `MOVZ`, `MOVK`, `MOV`, `LDR` (immediate and
literal, resolved through fixups) so that a call's first four arguments
are known when they are addresses or small integers. Calls through
`ADRP x16; LDR x16; BR x16` stubs and arm64e `ADRP x17; ADD x17; LDR x16,
[x17]; BRAA x16, x17` stubs resolve to the GOT target, which is how kext
calls into the kernel and other kexts are attributed. x86_64 collections
get layout, fixups, symbols, `sysent`, Mach traps, MIG and `kmod_info`; the
code-pattern parts report `unsupported`.

The analysis is saved as JSON under `<store>/kernel-analysis-v1/`, keyed by
the analysis version and the SHA-256 of the entire decoded collection.
A stored snapshot can reuse its digest when an authenticated verification
record matches the open file. Otherwise Zword hashes the full file.
Keep raw inputs unchanged for the entire query or lifetime of an open
collection. File identity and cached page checks detect some edits but
cannot guarantee a consistent view during concurrent writes.

## Agent use

```
zword kernel <kc> --view summary|kexts|syscalls|mach-traps|mig|classes|names|find|pointer|callers [--kext ID] [--query TEXT] [--address 0x..]
zword decompile <kc> --kext com.apple.iokit.IOSurface <name-or-0xaddress>
zword xrefs|callers|callees|find-function|find-string|function-at <kc> --kext <ID> ...
zword kernel-sweep <kc> [--kext ID ...] [--workers N] [--time-budget S]
```

MCP offers the same views through `kernelcache`. The `binary_id` from
`kernelcache_select_kext` works with the one-call tools. Kernel names enter
the function index of a selected kext with `inferred` confidence, so `find_function` and
`decompile` accept them. Each row gives the name's source and confidence as
`name_inferred_from` and `name_confidence`; name searches match the name
itself, never these.

`kernel-sweep` saves a durable sweep under each fileset member ID.
For the same ID and plan, it resumes interrupted work and reads back
completed members.
The report lists every kext with its candidate, complete, partial, failed
and pending counts.

For filesets, `kernel <kc> --view summary` reports the outer header's raw
`cpu_type` and `cpu_subtype` in `result.kernelcache`. The `architecture`
label can say `arm64` for an arm64e.x1 collection (`0xc000000c`).
For the member's own `header.cpu_type` and `header.cpu_subtype`, use
`fileset-image <collection-binary-id> <ordinal>`. An ordinary arm64e
member (for example `0xc0000002`) in that collection keeps its subtype
and pointer authentication ABI. Fresh selections of that member use
the x1 decoder under a V2 binary ID. Use the
[original IDs](cli-reference.md#mach-o-fileset-members) to resume a V1
sweep with the version that prepared it or to read the original annotations.

## Limits and open work

* The decompiler does not yet print C++ virtual calls by method name.
* The C replay shim recognizes AArch64 system-register reads and writes,
  barriers and an explicit PAC `pc_modifier` operand. Replay stops on those
  effects. It cannot reproduce kernel signing keys or privileged state.
  A repeated X30 register can still have the same spelling as a single
  operand. An unresolved external with the exact spelling and arguments
  of a helper can also be ambiguous.
* MIG routine names are inferred from message IDs in the supported
  interfaces. For an unknown routine ID, use the subsystem and message ID.
  See [the subsystem tables](../src/xnu_tables.rs) for the XNU versions
  checked and the treatment of skipped IDs.
* The method list covers selected declarations in OSMetaClassBase,
  OSObject, IORegistryEntry, IOService and IOUserClient. A name inferred
  from a short discriminator is a hypothesis. Collisions and conflicts
  in the recovered class hierarchy can leave a structural slot name.
* A standalone kernel from a restore image does not establish coverage
  of a Kernel Debug Kit. A Boot or System collection does not establish
  coverage of a locally generated Auxiliary collection.

## Verification scope

The fixtures in `tests/kernelcache.rs` and `tests/kernel_system.rs`
exercise layout, fixups, names and member selection. Compare the raw
member and pointer counts separately from sweep outcomes. A sweep with no
pending entries can still contain partial functions or leave executable
bytes unexplored. Record the input digest, selected members, discovery
scope and status counts. Reopen the results in a new process. See
[evidence status](../benchmarks/evidence-status.md) and
[corpus policy](../benchmarks/corpus-policy.md).

A fileset `LC_UNIXTHREAD` entry point outside the selected member is dropped
instead of being treated as code. An encrypted kernelcache without a
supported decoding path is reported as `unsupported`.
