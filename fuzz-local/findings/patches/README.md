# Suggested patches for files this fuzzing branch does not own

Each patch is a `git diff` against `bf9cf70b`. They were written during the
fuzz campaign and reverted from this branch because other agents own the
files. The fixes are already in the current tree, so `sync.sh` does not apply
these patches by default; reapplying them duplicates code (for example,
`types_debug.patch` redefines `max_expansion`). Set `ZFUZZ_APPLY_PATCHES=1`
only when reproducing the original campaign. To apply one manually, use
`git apply fuzz-local/findings/patches/<name>.patch`.
Reproduce a finding with
`fuzz-local/scripts/zf.sh repro --target <target> --stack-kb 2048 --mem-mb 2048 --timeout-ms 10000 <input>`
(the `zfuzz` binary built from `fuzz-local/`, profile `fuzz`, which keeps
overflow checks on).

## classes.patch and classes_itanium.patch (owner: classes/discovery fix agent)

Reproducer: `fuzz-local/findings/panic/session-a4d08896bbbe8f75/min.bin`
(target `session`), panic `attempt to add with overflow at
src/classes/itanium.rs:103:64`. `mingw_pseudo_relocations` adds an image
base taken from the PE optional header to 32-bit RVAs read from the image
(`base + u64::from(sym)`), and every block reader computes `start + len` from
a section address. A base or segment address near `u64::MAX` overflows: a
panic with overflow checks, a wrapped address (and so a wrong import match)
without them. The patch drops blocks that reach the top of the address space
in `Data` (marking the data incomplete) and uses checked arithmetic for the
header scan and the base + RVA sums in the pseudo-relocation walk.

## discovery.patch (owner: classes/discovery fix agent)

Reproducers: `fuzz-local/findings/panic/native-674af31c7dc0a33a/input.bin`
(target `native`), `fuzz-local/findings/panic/preview-f82022f851bcb7f1/input.bin`
(target `preview`), `fuzz-local/findings/panic/real-554a8b7254d20793/input.bin`
(target `real`); all panic `attempt to add with overflow at
src/discovery.rs:2335:21`. The gap scan in `Traversal` advances
`cursor += step` past a rejected candidate; a gap that ends at the top of
the address space (a section placed at `0xffff_ffff_ffff_fxxx`) overflows.
The patch saturates the cursor, which ends the loop because `cursor` then
reaches the gap end.

## macho_fixups.patch (owner: integrator)

Reproducer: `fuzz-local/findings/panic/session-a5af04de7c0945d3/input.bin`
(target `session`), panic `attempt to add with overflow at
src/macho_fixups.rs:1896:8`. `opcode_location` checks that a bind/rebase
opcode offset lies inside the segment's size but then returns
`segment.vmaddr + offset`; a segment whose `vmaddr + vmsize` wraps passes the
size check and overflows on the sum. The patch returns an error with
context instead.

## unwind_fragments.patch (owner: integrator)

Reproducer: `fuzz-local/findings/panic/session-6e98df690d7c97f4/min.bin`
(target `session`), panic `attempt to add with overflow at
src/unwind_fragments.rs:277:24`. A CIE or FDE augmentation length is a
ULEB128 the parser casts to `usize` and adds to the cursor
(`cursor.at + data`); a length near `usize::MAX` overflows, and without
overflow checks the wrapped end lets the cursor move backwards. `skip`,
`cie_of` and the FDE field address have the same shape. The patch uses
checked arithmetic, refuses augmentation data that runs past the entry,
and adds the regression test `an_augmentation_length_past_the_entry_is_refused`.

## types_debug.patch (owner: unowned-findings fix agent)

Reproducers: `fuzz-local/findings/mem/debuginfo-39c5b9c2447e2eb6/input.bin`
(target `debuginfo`) and `fuzz-local/findings/mem/session-d1b8f265719b3683/input.bin`
(target `session`): a 704-byte ELF whose SHF_COMPRESSED `.debug_info`
declares 268,435,533 (resp. 553,648,205) uncompressed bytes.
`elf_dwarf` (src/types/debug.rs:205-227) checks the declared size only
against `MAX_SECTION_BYTES` (1 GiB), and `object`'s `decompress()` reserves
the declared size with `try_reserve_exact` before reading a byte, so a tiny
file reserves hundreds of MB per section (nine sections: several GiB). The
patch refuses a declared size beyond 65,536:1 of the stored bytes (deflate
reaches 1032:1, zstd about 43,700:1) and records a problem, with the
regression test `types::debug::fuzz_regressions::a_compressed_section_larger_than_its_bytes_can_expand_to_is_refused`.
It was committed as part of `ba640716` and moved here when the file's
ownership changed. The fuzzed WSL tree keeps it applied.
