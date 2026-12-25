# Wii U executables and libraries

Zword reads the executables (`.rpx`) and libraries (`.rpl`) of the Wii U's operating system, Cafe OS. They are big-endian ELF32 PowerPC files with their own type number (`e_type` 0xFE01, ABI bytes `CA FE`), compressed sections, no program headers, and import and export tables that only the console's loader reads.

Support is new, and was tested with files Zword's own test tools make from linked PowerPC programs. **No file from a game or from the console's own toolchain has been tested.** [What the format facts rest on](#what-the-format-facts-rest-on) says which of them that leaves open.

```sh
zword inspect game.rpx
zword decompile game.rpx 0x02000254
id=$(zword import game.rpx | jq -r .binary_id)
zword sweep-prepare "$id"
zword callers "$id" OSReport
zword symbols "$id" --view imports
```

## What Zword does with the file

`inspect` reads headers and small tables and does not decompress the code. `wiiu_rpx` in its answer gives the module kind (`rpx` or `rpl`, from the FILEINFO flags), the FILEINFO fields, the modules imported from with the entry counts their tables declare, the count of exports, and the tables that could not be read. `image.segments` is empty: the file has no program headers. A file whose section headers cannot be read has `status: "malformed"`.

Every analysis reads a **laid-out image** that Zword derives from the stored file, as it does for a relocatable object:

- Each allocated section with contents is decompressed and mapped at the address its header gives. The console may load the module elsewhere.
- The relocations are applied.
- Each imported function gets a 16-byte stub in `.zword.import_stubs` with the import's name, and calls and pointers to the import go there. **Zword synthesizes these stubs.** They are not in the file; their graphs say so, and they are `partial` because nothing in the file fills the slot they jump through. When some code is out of reach of the stubs, a second set lies below the code, and an import then has two addresses. A question by name (`callers OSReport`) covers both. One by address covers that stub only.
- An imported data symbol keeps its address inside its `.dimport_*` section, which is mapped as zero-fill. What the console binds there is unknown, so a load from it is never folded to a value.
- Exported names that the symbol table lacks are added, and `symbols --view exports` and `--view imports` list both tables.

**The image's bytes are not the file's bytes.** File offsets in answers count in the laid-out image: `file_offset_base` is `wiiu_rpx_layout` in `read-native-bytes`, `instructions-at`, `strings` and `symbols`, `search-*` gives `offsets: "wiiu_rpx_layout"`, and the MCP server's instruction evidence has `observed: false` with `source: "wiiu_rpx_layout"`. Discovery warnings start with the layout's own: what was mapped, decompressed, relocated and synthesized, and what is wrong with the file.

New sweeps are v209, and the architecture is `ppc_espresso`.

## Relocations

Applied, each with its range checked, and in code also that its site is one whole instruction or the immediate of one: `R_PPC_ADDR32`, `ADDR24`, `ADDR16`, `ADDR16_LO`, `ADDR16_HI`, `ADDR16_HA`, `ADDR14` and `REL14` (with their branch-taken forms), `REL24`, `LOCAL24PC`, `UADDR32`, `UADDR16`, `REL32` and `EMB_SDA21` (against the small data bases in FILEINFO). For a branch type and for `EMB_SDA21`, the instruction must be of the kind the type is for. For `ADDR16`, `ADDR16_LO`, `ADDR16_HI` and `ADDR16_HA`, the instruction must not be a branch, and nothing else about it is checked.

A relocation of data or an immediate that names a weak undefined symbol is applied with address 0, as a linker does, and a warning counts and names such symbols. The console's loader may bind them to something. A branch to one is not applied.

Every other type is **not applied and reported**, and so is one of these when its value does not fit, its symbol is undefined, it adds an offset to an import, another relocation covers its site, or its table is damaged or does not name the section that holds the site. That includes thread-local storage (`DTPMOD32`, `DTPREL32`) and types 249 to 253, which the GNU tools and the report that asked for this format number differently. The layout's warnings count them by reason. A branch instruction at such a site, whatever the relocation's type, goes to `__zword_unresolved_relocation` or becomes a trap. A function that holds the site, or that reads it at an address its decompiled values make a constant, is `partial`, with a warning that starts `unapplied relocations:` and names the type and address. A site reached only through a pointer that is passed in, returned or loaded is not followed. Every function is `partial` when a site cannot be told: a table ends in a cut row, a place is in no section, or there are more than 65,536 sites. Relocations of sections that are not part of the program (debug information) are counted and skipped.

## Damaged and hostile files

The file is refused with the reason, and a sweep records the failure, when a section that is needed lies outside the file, does not decompress, decompresses to another size than it declares, declares more than DEFLATE can produce from its bytes, overlaps another section, or leaves the 32-bit address space. Limits: 256 MiB for the file, 256 MiB for one section, 4,000 sections, 4,194,304 symbols, and for all contents together sixteen times the file plus 64 MiB, at most 512 MiB. A file that imports more than 65,536 functions or exports more than 262,144 names is refused, and so is one whose import and export names add up to more than 64 MiB. The layout report lists the first 4,096 imports at most and counts the others.

`budget_ms` does not bound the layout. It is made in full by the first command that analyzes the file, within the limits above, and later commands use the stored one.

These are reported in the warnings (`discovery_warnings` in `sweep-prepare`) and do not stop the layout: a section whose contents do not have the CRC-32 the file records, bytes after the end of a zlib stream, an import or export table that declares more entries than it holds, exports without a name or address, and function symbols outside their section.

## The processor

The Espresso is a 32-bit PowerPC 750 with paired singles. Its paired-single and quantized load and store instructions (`ps_*`, `psq_*`, `dcbz_l`) use opcodes that mean vector and quadword instructions on other PowerPC processors, so Zword decodes them separately for these files only. The 43 encodings in the test are compared with GNU objdump 2.42 (`-M 750cl`).

Integer code is decompiled as for other 32-bit PowerPC files. Not done yet, for any PowerPC file:

- **Floating point.** `lfd`, `stfd` and their update and indexed forms (`lfdu`, `lfdx`, `lfdux`, `stfdu`, `stfdx`, `stfdux`) are the only floating-point instructions that are lifted. Every other one, and every paired-single instruction, is an `__opaque` effect that names it, and makes its function `partial`.
- **Jump tables.** A `switch` compiled to a table ends in `__jump_indirect`, and its cases are not followed.
- **Small data.** An access through `r13` or `r2` prints as an offset from the register, and `xrefs` does not list it.

Thread-local variables have no addresses. Debug sections are not read. Archives of the console (`.wua`, `.wud`, `.wux`) are not opened.

## What the format facts rest on

| Fact | Source |
| --- | --- |
| No program headers, zlib sections, layout of the import and export sections | [WiiUBrew, RPL](https://wiiubrew.org/wiki/RPL) |
| Section types, the compressed-section flag, FILEINFO fields, the ABI bytes, relocation numbers | Structure definitions in the [published source documentation](https://buildbot.libretro.com/doxygen/a07256_source.html) of an open-source `elf2rpl` (facts only; no code was used) |
| Meaning of the relocations | PowerPC processor supplement to the System V ABI, and the embedded ABI for `EMB_SDA21` |
| Paired-single encodings | IBM PowerPC 750CL manual, and GNU objdump |

These are **Zword's reading and are not confirmed by a file from the console's tools**: a compressed section starts with its size as a big-endian word; the CRC section holds one CRC-32 of the uncompressed contents for each section, and 0 where there is none; a relocation's offset is a virtual address; FILEINFO's small data bases are the values of `r13` and `r2`; a symbol's section number names the import section it comes from; the top bit of an export's name offset marks thread-local data; `OSFatal` and `OSPanic` do not return. If one is wrong, a real file gives a refusal, a checksum warning or unapplied relocations in most cases. A wrong section base for relocations would show as sites outside their section.

A second magic number, `7E 45 4C 46`, has been reported for these files. No public source for it was found, and Zword does not accept it.
