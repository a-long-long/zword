# Relocatable objects with debug information

ELF relocatable objects whose DWARF has not been linked: the addresses and
the offsets between debug sections are places of relocations. They test
`src/elf_rel_dwarf.rs` and what `load_debug_info` imports from such objects.

`gears.c`, `axle.c` and `far.c` were written for these tests and include no
header. Nothing here is ever run: zword only reads the bytes.

| File | Units | What it exercises |
| --- | --- | --- |
| `one-x86_64.o` | `gears.c` (DWARF 5) | The output of the assembler: RELA rows, zeros in the sections, a name at offset 0 of `.debug_str`. |
| `pair-x86_64.o` | `gears.c` (DWARF 5), `axle.c` (DWARF 4) | `ld -r`: each unit has abbreviations of its own; `.debug_str` and `.debug_line_str`; `axle_check` has its cold part in `.text.unlikely`, so it has a range list; `axle_spin` is thread-local, and its `R_X86_64_DTPOFF32` states no address. |
| `sections-x86_64.o` | the same with `-ffunction-sections` | Every function is at offset 0 of a section of its own; `axle_total` is a common symbol. |
| `compressed-x86_64.o` | as `pair-x86_64.o` | Debug sections compressed with zlib (`SHF_COMPRESSED`). |
| `pair-aarch64.o` | `gears.c` (DWARF 4), `axle.c` (DWARF 5) | `R_AARCH64_ABS64` and `R_AARCH64_ABS32`. |
| `pair-arm.o` | `gears.c` (A32, DWARF 5), `axle.c` (Thumb, DWARF 4) | `SHT_REL`: `R_ARM_ABS32` with the value in the section. |
| `clang-x86_64.o` | both (DWARF 5, clang) | `.debug_info` names strings and addresses by their number: `.debug_str_offsets` and `.debug_addr`, where the two units start at different places. Every block of `axle.c` is a section of its own, so `axle_label` and `axle_check` have range lists in `.debug_rnglists` that name addresses by number too. Clang lists the entry last and does not say so: only the symbols of the functions tell. `gears.c` has macro information, which is not read; both have location lists. |
| `clang-arm.o` | both (A32, DWARF 5, clang) | The same tables with `SHT_REL`, without the range lists. |
| `far-arm.o` | `far.c` (DWARF 4) | `far_second` is at offset 0x10000 of `.text`, and 0x10000 is the address of `near_first` in the layout. |
| `module.ko`, `module.ko.debug` | both (DWARF 5) | A module without debug sections and its debug file, with one build ID. |
| `one-i386.o` | `gears.c` (DWARF 4) | An object zword does not lay out. |

`*.readelf.txt` (`readelf -SW` and `readelf -sW`) list the sections and
symbols the expected addresses come from.

Rebuild with `build.sh` in WSL Ubuntu 24.04 (GCC 13.3.0, Binutils 2.42,
clang 18.1.3). A second build gave the same objects byte for byte.
