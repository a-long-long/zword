# PlayStation Vita modules

Zword reads the executables of the PlayStation Vita: SELF files (`eboot.bin`, `.self`, `.suprx`, `.skprx`) and the SCE ELF files inside them. They are recognized by content; the file name does not matter. Only unencrypted files are analyzed.

| Input | State |
| --- | --- |
| SELF, unencrypted, segments stored or zlib-compressed | analyzed |
| SCE ELF, `ET_SCE_EXEC` (`0xfe00`) and `ET_SCE_RELEXEC` (`0xfe04`) | analyzed |
| SELF with encrypted segments | recognized, `unsupported`; Zword does not decrypt |
| SCE ELF of another type (`ET_SCE_STUBLIB`, `ET_SCE_DYNAMIC`, the PSP2 `PRX` types) | recognized, `unsupported` |
| VPK | a ZIP: list it with `inspect`, extract `eboot.bin` or a module with `materialize` |
| PSARC, game archives | not read |

```sh
zword inspect app.vpk                      # find the index of eboot.bin
zword materialize app.vpk 3                # prints the path and ID of the extracted file
zword decompile PATH module_start
```

A PlayStation 3 SELF starts with the same magic. It stores its header in big-endian order and is not taken for a Vita file.

## What `inspect` reports

The `vita` object has the SELF header and segment information, the ELF header and program headers, and, for a module that loads, `module`: its name, NID and start functions, the relocations by type, the libraries it imports and exports, and a page of `symbols` (`offset`, `limit`, `next_offset`). An imported variable has the address Zword gives it (below), and `use_list`, the address of its list of uses in the module. `left_out` marks a symbol the image does not have there. `float_convention` is `declared`, or `assumed_vfp_registers` when the ELF flags do not say how floating-point values are passed (below). `relocations.sites_already_linked` counts the relocations whose value the file already holds, `contradicted` those refused because it holds another. A symbol has its library, NID, address and, for a function, `mode` (`arm` or `thumb`), from bit 0 of the module's table entry.

`status` is one of:

- `laid_out_on_analysis`: every relocation and table row was read;
- `partial`: the module loads, and `gaps` says what was not read or applied;
- `unsupported`: recognized and not loaded, with the `reason` (an encrypted SELF, a type or a processor Zword does not load);
- `malformed`: the headers or segments contradict the file.

## The derived image

Analysis (`decompile`, sweeps, `find-function`, strings, symbols, cross-references) reads an image Zword derives from the module and keeps in the store, as it does for a relocatable object. Offsets and bytes in answers are offsets and bytes of that image, not of the input: answers that give an offset say `file_offset_base: "vita_module_layout"`. For a segment the SELF stores uncompressed, the layout report gives the input offset of each section.

In the derived image:

- **Segments** are the module's, inflated where needed, at the addresses of the program headers. When those cannot be used (they start at 0, or overlap) a relocatable module is placed from `0x81000000`, and the first warning of the analysis says so. A moved segment keeps the low 16 bits of its address: the addends of `MOVW` and `MOVT` hold only there.
- **Relocations** are applied: both entry forms, and the types the specification lists (`ABS32`, `REL32`, `TARGET1`, `TARGET2`, `PREL31`, A32 and T32 calls, `JUMP24`, `MOVW` and `MOVT`). An entry of another type, with a segment that does not exist, a site outside the file's bytes, a site that holds another instruction, or a value that does not fit is not applied. Files made by VitaSDK keep the linked value at each site, so a site that holds a value other than the relocation gives is not written either. Its site is listed, and a function that holds, loads or addresses it is `partial` and names it. A branch there leads to `__zword_unresolved_relocation` or becomes a trap. When a table cannot be read to its end, not all sites are known, and every function of the module is `partial`.
- **Imported functions** are named `Library_0xNID`, for example `SceLibKernel_0x12345678`. The code of their stubs is synthesized: a jump through an import slot in the stub's own instruction set, where the file holds placeholder code that a loader overwrites.
- **Import tables that cannot be read whole** (a row that is neither 0x34 nor 0x24 bytes long, an array outside the module, more than 4,096 rows or 50,000 symbols) leave import stubs that are not known. The file holds placeholder code there, so every function of the module is then `partial`.
- **Imported variables** have no address before the module is loaded. The module has a list of the places that use each one. Zword gives every variable an address after the segments (section `.zword.imports`, zero-filled), writes it at those places and names it `Library_0xNID`, so a function that reads one shows the name. The address itself is printed as `(uint32_t)&Library_0xNID`, and that of a field as `((uint32_t)&Library_0xNID + 0x8)`: the number is Zword's and means nothing in the module. A word in the module that holds such an address, as code that loads it from a literal does, is named `Library_0xNID_ptr`, or `Library_0xNID_plus_0x8_ptr` for a field. What a variable holds is not known, and `function-at`, `resolve_data` and `read-native-bytes` say so at its address.

  The address is chosen so that no `MOVW` of the variable carries into its `MOVT`. A place is written once, and only where the file has nothing yet. One that overlaps a relocation or another use, holds a value, or fits no address of the variable is not written and makes the functions that use it `partial`. A list that cannot be read, or that two variables share, makes every function `partial`. Zword reads up to 131,072 list entries.
- **Exports** are named the same way, except the module's own `module_start`, `module_stop`, `module_exit`, `module_info` and the like. An export that is not in the module, or not at an address of its instruction set, is left out and is a gap. `symbols --view exports` and `--view imports` list both kinds, functions and variables.
- **The file's own symbols.** An SCE ELF may still have the symbol table of the linked program. Its functions, objects and global labels are kept where the segment they are in is certain. A SELF has none.
- **Floating-point arguments** are read as the ELF flags declare. `vita-make-fself` drops that declaration from every SELF, so for a file without one Zword assumes VFP registers, as in the compiled modules that come with the VitaSDK sources. A function that uses a register such values are passed in (D0 to D7) states this in its `// assumes:` line, and its lowest confidence is at most `medium`. Zword does not test the assumption: moves between core and VFP registers, which code of the other convention has at its entries and calls, are also in ordinary conversions. If a function of such a file moves `r0` to `r3` into VFP registers before it calculates, read its arguments there.
- **Function starts** also come from the targets of relocated calls, and from the module's unwind table. The module gives the offsets of that table and not its segment: Zword takes the one segment where the bytes there are such a table, and reports a gap when there is none or more than one. The table does not give the instruction set: a start is used when a pointer, a call or an export gives it, or when a straight line of code from it reaches a relocated instruction. The others are left out and counted in a warning. A module without relocations (`ET_SCE_EXEC` may have none) gives fewer.

New sweeps are v210. They use the ARM32 analysis of linked ELF files ([pseudocode semantics](pseudocode-semantics.md)): the gaps of that engine, such as most NEON instructions, are gaps here.

## Names from a NID database

A NID is a number, not a name, and Zword ships no table of names. Give it a NID database in the YAML form the VitaSDK tools use, and it names the imports and exports the file lists:

```sh
zword annotations-import eboot.bin db.yml
zword annotations-import eboot.bin db/360      # a folder of .yml files, one a module
```

The names are saved as annotations of that binary, so they are shown as yours and can be listed, changed and removed like any other ([agent workflow](agent-workflow.md)). An address that already has a name keeps it. The answer counts the names saved (`names`), the symbols the database does not have (`not_in_database`) the symbols the image does not have (`not_in_image`) and the names it refused: a C keyword, a name in the form Zword generates (`X_0x12345678`, `sub_...`, or one that starts with `__`). A NID the database gives two names gets neither; `conflicting_names` lists up to 32 of them. MCP `import_annotations` takes the text of such a file as a string in `document`; several files go in one text with a `---` line between them.

The reader takes block mappings only, up to 32 MiB:

```yaml
modules:
  SceLibKernel:
    nid: 0x49C42940
    libraries:
      SceLibKernel:
        nid: 0xCAE9ACE6
        functions:
          sceKernelPuts: 0x023EAA62
```

Lists, anchors, tags, merge keys, flow mappings and numbers with a leading zero are refused with their line number.

## What this rests on

The module format follows the *PS Vita Open SDK Specification* 1.21 (Yifan Lu). What it leaves open was read in the sources of the VitaSDK toolchain (revision `b91658c1`); no code of it is used. `src/vita` cites file and line.

Settled there: how branch and unwind addends count, the lists of uses of imported variables, both import row sizes, `0xFFFFFFFF` for a missing start or stop function, the SELF header and its padding.

Not settled by either source:

- whether the 12-bit addend of a short relocation entry is signed (read as unsigned);
- the unit of the distance to the second relocation of a long entry (applied only where the site confirms it);
- `r_symseg` 15, an absolute value in some system versions (applied only where the file already holds that value);
- where an `ET_SCE_EXEC` module gives its module information: the two sources differ, so both places are tried and the structure must be valid.

The loader is tested with modules built for the purpose with `arm-none-eabi-gcc` and [a converter](../tests/fixtures/vita/mkvita.py) that follows the toolchain's conventions. Built with newlib, one of them has 216 functions; their pseudocode is that of the linked ELF it was made from, apart from names, calls to imports and one call whose arguments are not shown.

By hand, on 2026-12-22, four modules that come with the VitaSDK sources were read (`sample.velf`, `sample_156f66b.velf` and `sample_exidx.velf`, samples made by `vita-elf-create`), and `sample.fself` of its tests, made by `vita-make-fself`. All relocations are applied, each gives the value the file already holds, and no table row is refused. Their functions were compared with the disassembly and agree with it: the start function of `sample` is complete, calls the imported function, and shows the imported variable by name. They are not in this repository.

**No commercial module was tested.** Relocation entry formats neither source describes are known to exist; Zword reports them as gaps.
