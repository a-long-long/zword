# Game Boy Advance ROMs

Zword opens a flat Game Boy Advance cartridge image (`.gba`, up to 32 MiB) like any other executable: no options, no load address. It finds functions in both instruction sets of the ARM7TDMI (ARMv4T), follows `BX` between them, and names the console's I/O registers and BIOS calls in pseudocode.

It was tested on ROMs built for the purpose from the sources in `tests/fixtures/gba`, not on commercial games.

## Use

```sh
zword inspect game.gba                     # header, save type, memory map
zword decompile game.gba 0x80002e4         # one function
zword callers game.gba 0x80002e4
zword sweep-export game.gba --output game.tsv
```

Over MCP, `import_artifact` returns the ROM's `binary_id`; `decompile`, `find_function`, `find_string`, `search_bytes`, `xrefs`, `callers` and the sweep tools take it. A ROM has no symbol table, so `symbols` answers `unsupported`.

When the program copies code to work RAM and runs it there, say so:

```sh
zword firmware select game.gba --map 0x8012340:0x3000000:0x1a0
zword firmware select game.gba --map 0x8012340:0x3000000:0x1a0 --entry 0x3000040 --entry 0x8004001
```

The result's `binary_id` is a view of the ROM that also holds those bytes at their run address. Over MCP: `apple_firmware` with `operation: "select"`, `map` and `entry` lists.

| Option | Meaning |
| --- | --- |
| `--map ROM:RAM:SIZE` | The program copies `SIZE` bytes from `ROM` to `RAM` and runs them there. All three are multiples of 4; `RAM` lies in EWRAM or IWRAM. Repeat for up to 32 ranges, which must not overlap in RAM. The source range becomes data. |
| `--entry ADDRESS` | An address of code the sweep does not find. Bit 0 set means Thumb, as for `BX`; `ADDRESS:thumb` and `ADDRESS:arm` say it in words. Up to 256. The console enters the first word in ARM state, so an entry there cannot be Thumb. |
| `--base 0x2000000` | The image is a multiboot program, which the BIOS receives over the link cable into EWRAM and runs there. See below. |
| `--arch gba` | Open a file whose header is not recognized. Without an ARM branch in the first word an `--entry` is required. |

To find the range to map, decompile the start-up code: it holds a copy loop, a DMA transfer or a `CpuSet` call with the ROM address, the RAM address and the size. The source address also stands in the ROM as a literal. Calls to an unmapped RAM address, directly or through a linker veneer, show as calls to `sub_3000000` and the like.

For one function, `decompile game.gba 0x8004001 --assume-entry` works without a view. The address needs bit 0 for Thumb code: an even address that discovery did not reach is refused, because nothing says which instruction set it is in.

### Multiboot programs

A multiboot program has the header of a cartridge but is linked for 0x02000000. Nothing in the header says so. Zword warns (`load_address_warning`, in `inspect` and in every answer about the image) when an image of at most 256 KiB holds addresses of its own functions at 0x02000000 and no address of anything in it at 0x08000000. Map it where it runs:

```sh
zword firmware select demo.gba --base 0x2000000
```

The entry is then 0x020000c0, the word behind the cartridge header where the BIOS enters a program it received over the link cable, if an ARM branch stands there. The first word, which the BIOS overwrites, is listed as a second entry. A program sent over the GameCube cable (JOYBUS) is entered at 0x020000e0: name it with `--entry 0x20000e0:arm`.

The program may write any of its own memory there. Zword then reads only literal pool words as constants, and only in functions that do not write them.

## What is taken for a ROM

A `.gba` file has no container and no magic number. The file name is never used. In every case the first word must be an unconditional ARM branch to an instruction of the file past the 192-byte header. Beyond that one of these must hold:

- the boot logo is the one the BIOS checks (compared by checksum; Zword does not contain the logo). A wrong header checksum or fixed byte is then accepted;
- the logo is blank or different, as in many homebrew images, and the fixed byte is 0x96, the header checksum is right, the unit code is 0, and the title, game code and maker code are printable ASCII or zero.

`inspect` reports which rule applied (`recognized_by`), each header check, and `boots_on_hardware`. Any other file needs `--arch gba`.

## Observed, defined, inferred

- **Observed:** the header fields, the entry branch, the save library's ID string.
- **Platform definition:** the ROM's address (0x08000000), the memory map, the names `REG_*`, `GBA_IRQ_HANDLER` and `GBA_BIOS_IRQ_FLAGS`, and the BIOS functions behind `SWI` numbers. They describe the console, not the file.
- **Given by you:** `--map` and `--entry`, recorded in the view as `user_supplied`.
- **Inferred:** every function start but the entry, and the save type.

RAM, video memory, I/O registers and save memory have no bytes in the file. A load from them stays a load in pseudocode and never becomes a constant; reading them by address says which region it is. The same holds for the six bytes at 0x080000c4, where cartridges with a clock, a rumble motor or a sensor have a GPIO port (`REG_GPIO_DATA`, `REG_GPIO_DIRECTION`, `REG_GPIO_CONTROL`; `_WS1` and `_WS2` in the mirrors).

I/O registers, save memory, the GPIO port and the interrupt flags of the BIOS are devices: every load and store of them prints once, in program order, also when its result is not used or a later store goes to the same address. A store through a pointer that is not resolved is never left out either. Either kind of store may start a DMA transfer, which writes RAM, or a buffer on the stack once the function has used its address: what was loaded from there before the store is not printed as a load after it.

The ARM7TDMI does not fault on a load that is not aligned: `LDR` and `LDRH` rotate what the aligned address holds, and `LDRSH` at an odd address loads one signed byte. Pseudocode shows such a load as one of the address the code names, and never as a constant, even in the ROM.

A literal pool word in code mapped to RAM is read as a constant only when no store of the function can reach it; a store to an unresolved address counts as one that can, unless it is to the stack. Writes by other functions, by DMA and by interrupt handlers are not seen. The ROM mirrors at 0x0a000000 and 0x0c000000 are not mapped, and the message names the address to read instead.

## Functions

A ROM lists no functions, so a sweep's inventory is always `partial`. Starts come from the entry, direct calls, addresses that a `BX` consumes (bit 0 gives the instruction set), linker veneers, tables of code pointers, and code that begins where another function ends. ARMv4T has no `BLX`; these forms are read for what they do:

- `POP {Rn}` and `BX Rn` is a return;
- `MOV LR, PC` and `BX Rn` is a call, also with one condition on both (`if (callback) callback();`), as is `BL` to a routine that is only `BX Rn`;
- `BX PC` in a linker veneer, followed by an ARM `B` or by `LDR PC, [PC, #-4]` and an address, and `ADR Rn, label + 1` with `BX Rn`, are jumps into the other instruction set;
- where a branch leads to such a `BX` past the instruction before it, none of the above is assumed: the jump is shown as unresolved, the function is `partial`, and a warning of its graph (`read` with the `graph_artifact_id` of the answer) names both instructions;
- the Thumb jump tables of GCC (`MOV PC, Rn` over a table of addresses, and the `__gnu_thumb1_case_*` routines) become `switch` statements;
- `BL` to code 1 KiB away or more that releases a stack frame it never made, or that goes on by such a `BL` itself, is a jump within the function: GCC writes one where `B` may not reach. A frame is released by `POP`, by `ADD SP` with a constant or with a register that holds one, and by `MOV SP, R7` from a frame pointer the code did not set. If the code saves the return address, or returns by it, the `BL` is a call. If it shows neither (it never returns, for example), the call is kept, the function is `partial`, and `decompile` names the `BL` in `undecided_calls`: the first four, and how many more there are.

`SoftReset` (`SWI 0x00`) and `HardReset` (`SWI 0x26`) do not return, so a function ends there. A function that always calls one of them is still taken to return by its callers. Instructions that the ARM7TDMI does not have, such as `CLZ`, `BLX Rn` and `STRD`, are taken for data.

Code that nothing leads to is looked for where a function ends and at instructions that save the return address. A start found this way is after whatever ends the code before it, because compilers move instructions ahead of the save. Where nothing shows what ends that code, no start is listed: a missed function is better than one that begins in its middle.

An odd word in a literal pool counts as a pointer to Thumb code only after everything surer has been read, and not when it names the inside of an instruction or an ARM instruction. Code that depends on flags nothing has set, or that changes a register its caller keeps without saving it, starts no function.

A `POP` of a stack frame that the function never made is the end of other functions, read alone. Pseudocode says so instead of showing stack parameters that do not exist, and the function is `partial`. libgcc's assembly has such ends, which several of its routines share.

Code that a function runs into, or reaches by a branch under a condition, is a part of that function, also when another function jumps to it: both show it as their own code, and it is not listed alone. The exceptions are code that something calls or points to, that opens with a `PUSH` of the return address, or that a jump without a condition alone leads to.

Measured against the ELF symbols of 50 ROMs built for the purpose (GCC 13.2.1; five programs of 20 to 256 functions, in ARM and in Thumb state, each at `-O0`, `-O1`, `-O2`, `-O3` and `-Os`; one of them uses newlib, and three have functions of several KiB): 95% to 100% of the functions were listed, and 97% to 100% of what was listed is a function. The other starts, at most 7 in a ROM, are all pieces of libgcc's assembly, and none of them reads as `complete`. Neither games nor other compilers were measured. [Sources, scripts](../benchmarks/replay/gba-discovery/README.md) and [the result for each ROM](../benchmarks/results/gba-discovery-1/README.md) are in the repository.

Discovery reads at most `max_scan_bytes` while it judges what is code; a ROM that reaches the limit reports `gap_scan_bytes`.

## Pseudocode

An `SWI` prints as the BIOS function it calls, with the function's number and the registers it reads: `__gba_swi_div_0x6__arm_r0(arm_r0=arm_r0, arm_r1=3)`. The suffix names the results used. An unknown number prints as `gba_swi`. Registers print as `REG_DISPCNT`, `REG_KEYINPUT` and so on.

## Save type

`inspect` looks for the ID strings of the known save libraries (`EEPROM_V`, `SRAM_V`, `SRAM_F_V`, `FLASH_V`, `FLASH512_V`, `FLASH1M_V`, each with three digits, word aligned). One type gives `status: "inferred"`, several give `conflicting`, none gives `not_found`. A ROM can carry a library it does not use, or save without one.

## Limits

- Copied code is not detected on its own: map it.
- Overlays that share a RAM address need one view each, because two maps of a view cannot overlap.
- `callers` and `xrefs` list direct calls and jumps, veneers included, calls through a register loaded from the literal pool just before, and the addresses, such as those of strings, that code loads from a literal pool or makes from the program counter (`ADR`). A function pointer kept in a stack slot, across a call or in a table is not followed there, so an empty list is no proof that nothing calls a function. An offset that a further instruction adds to an address is not read: such code is listed at the address before the addition.
- A Thumb `switch` that loads the case again between its check and its jump, as GCC does without optimization, is not followed: the function is `partial`.
- ARM functions that nothing leads to are missed when the code before them does not show where it ends.
- Code after a call that never returns is read as part of the caller, literal pool and all. A function that nothing leads to can be missed there.
- Calls with a 64-bit result (`R0` and `R1`) can lose the high word, as in every ARM32 image.
- ARM-state jump tables (`LDRLS PC, [PC, Rn, LSL #2]`) are followed when functions are discovered, but the function that holds one stays `partial`.
- A function can show more register parameters than its source has. Where nothing says what a callee takes, the arguments of a call are inferred from the registers, and the call says `arguments inferred`. A `PUSH` of `r0` to `r3` that only makes room on the stack is left out where the code proves that nothing reads the pushed values. Elsewhere it reads as a save of parameters, and nothing marks it. Both hold for every ARM32 file.
- Work RAM, palette, video and object memory repeat in the address space. Pseudocode compares two addresses at their first copy where that decides whether a load may move past a store, but it prints the address the code uses, and `xrefs` lists references to that address alone.
- Mode changes with `MSR` print as unsupported effects, and the function is `partial`.
- Hand-written ARM code with shared tails can be split into more functions than its author wrote.
- Whether a multiboot image is one is inferred from the addresses it holds. One that holds none of its own functions' addresses opens at 0x08000000 without a warning.
- Compressed code and `.elf` debug information are outside this format. Open an ELF file directly.
