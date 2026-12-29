# Apple boot-chain, SEP and platform firmware

This page describes what zword reads from iBoot-family images, Secure
Enclave firmware, and the Apple formats around them. It also lists what is
still missing. Every result separates observed bytes and metadata from
inferred values.

## Agent access

The CLI command is `zword firmware <operation> <input> [options]`. The MCP
tool is `apple_firmware`. It takes `operation` and `binary_id`, plus the same
options as the CLI. Results are bounded and paged with `offset` and `limit`.

| operation | input | result |
|---|---|---|
| `inspect` | IM4P/IMG4 or raw image | Encryption state with keybags, payload kind, and the decoding transform. For iBoot-family images: banner, version, architecture, inferred base with its evidence, layout, and symbol counts. For SEP firmware: markers, the legion2 header, the app table, children, and cross-image calls. For DeviceTree and trust caches: a summary |
| `components` | IPSW (ZIP) or firmware directory | BuildManifest identities: chip/board IDs, board config, variant, and every component path and digest. Restore.plist DeviceMap. Filters: `product_type`, `board`, `chip_id`, `board_id`, `variant`, `component`. `verify_digests` checks the digests |
| `sep_apps` | SEP firmware | Children: the kernel region, apps and shared libraries. Each child has its offset, size, VM address, entry, UUID and segments. Direct calls from apps into a shared library are listed |
| `iboot_symbols` | iBoot-family image | `symbol_kind` selects the records: `commands`, `env`, `tasks`, `functions` or `source_paths` |
| `devicetree` | DeviceTree payload | Node paths, or the properties of one node (`node_path`) |
| `trustcache` | trust cache v0/v1/v2 | Entries with CDHash, hash type, flags and constraint category |
| `im4m` | IM4M, IMG4 or SHSH plist | MANP properties and per-component properties. With `against` (CLI) or `against_binary_id` (MCP), each digest is matched to a payload |
| `decrypt` | encrypted IM4P | Decrypts with the user's `iv_key` (IV followed by key, hex). The plaintext is published as a new store object |
| `select` | any of the above, or an [Intel HEX, S-record or UF2 file](#intel-hex-s-record-and-uf2-files) | Returns a raw firmware view `binary_id`. It works with `find-function`, `decompile`, `xrefs`, `callers`, `callees` and `sweep-*`. Optional `base`, `arch`, `code` (ranges `0xSTART:0xEND` of a raw ARM or AArch64 image that hold code), `child` (SEP child index) and `iv_key` |

## Observed and inferred

Observed values:

- Banner strings at 0x200 (family and target), 0x240 (build style) and
  0x280 (build tag).
- IM4P fields and keybags.
- Manifest properties and digests.
- DeviceTree properties.
- Trust cache entries.
- Mach-O load commands of SEP children.
- Strings and pointers that table records reach.

Inferred values, each labelled with its evidence:

- The **load base of raw images**. The state is `inferred`, `user_supplied`
  or `declared` (an embedded Mach-O declares it). Confidence is `high`,
  `medium`, `low` or `none`. The evidence kinds are:
  - `self_relocation_compare`: the reset path compares `ADR _start` with a
    literal that holds the link address.
  - `header_field`: a 64-bit iBoot header word at 0x300 or 0x318.
  - `string_pointer_vote`: page-aligned bases that make aligned words point
    at the starts of C strings.
  - `pointer_density`: the number of aligned words that fall inside the
    image at that base.
- The **code/data split**. Its state is `inferred_layout`. Each 4 KiB page
  is classified by counting words that are not zero, text, or pointers into
  the image. If you state the code ranges with `--code` (MCP: `code`), its state
  is `user_supplied`, and all other bytes are data.
- **Labels**:
  - `cmd_<name>` for console command handlers.
  - `panic`, and callers named from their `__func__` argument.
  - `printf`, `task_create`, and `task_<name>` routines.
  - `strlen`, `memset`, `bzero` and `memcpy`, recognized by shape. These
    have low confidence.

  A label never becomes an observed symbol.

A view's inferred base and layout are attached to its image as open
warnings. Discovery and sweeps therefore report them.

## Raw ARM images

A raw 32-bit ARM image starts in A32 state, and the rest of it can be Thumb
code. A sweep looks for Thumb functions only when it knows of Thumb code:

- a decoded instruction enters it: `BLX` with an address, or `LDR PC`, `BX` or
  `BLX` with a constant that the A32 code loaded just before;
- you defined a function at an odd address; or
- a run of at least four pointers in data names a different Thumb function with
  each of them.

Then three more things name a function: an odd constant that code loads, a
pointer in a run of two or more, and a Thumb prologue in bytes nothing else
explains. Each counts only if the code there reads as a Thumb function to its
end, and not as A32 code or text. All these starts are `inferred`, and their
evidence says which of the three it was.

Limits:

- The inferred layout ends the code at the first page that looks like data. In
  an image with a page of text or zeros between two parts of its code, or of
  code and text in one page, functions behind it are not found. If a call leads
  there, the sweep says so; state the ranges with `--code`.
- An A32 function that no decoded instruction leads to is not found.
- A Thumb function that nothing names, and that does not save the return address
  on the stack at its start, is not found. A pointer in a table to a function
  that saves nothing counts only if a return or a literal pool stands before
  it, because the cases of a `switch` can look the same.
- Cortex-M flash (`--arch cortex-m`) has rules of its own for a sweep.
- `SETEND` ends the path that reaches it.
- `CPS` with a new processor mode and `MSR CPSR_c` are followed to the next
  instruction, but Zword does not model that the mode has a stack pointer of its
  own. A function with one is `partial`.

## Intel HEX, S-record and UF2 files

Tools for microcontrollers write these files. They say at which address every
byte lies, so there is no load base to pass or to infer. Zword recognizes them by
their content; the name of the file does not matter.

| Format | Usual names | What Zword reads |
|---|---|---|
| Intel HEX | `.hex`, `.ihex` | record types 00 to 05 |
| Motorola S-records | `.s19`, `.s28`, `.s37`, `.srec`, `.mot` | S0 to S3 and S5 to S9 |
| UF2 | `.uf2` | blocks for the main flash, with or without a family ID |

**Checks.** Type, length and checksum of every record are checked, and the three
magic numbers, the number and the payload size of every UF2 block. A damaged file
is refused, with the line or block. So is one whose end is missing (unless the count of an S5 or S6
record shows that all data is there), one with data
after its end record, one that lacks a UF2 block, and one that gives two
different values for the same address. UF2 blocks and records can be in any order.

**Gaps.** Only the bytes in the file are mapped. A file with a program at
0x08000000 and settings at 0x1FFF7800 has two ranges, and nothing between them.

**Processor.** It comes from one of these, and `inspect` says which (`basis`):

1. `user_supplied`: you pass `--arch cortex-m`, `arm`, `aarch64`, `m68k` or
   `m68020`.
2. `uf2_family`: the family ID of a UF2 file names the chip.
3. `inferred`: the file begins with an exception vector table. For Cortex-M the
   stack pointer has to point to RAM, the reset vector to Thumb code in the file,
   and the NMI and HardFault vectors as well, or the start record has to name the
   same reset handler. For A32 code, five of the first eight words have to be
   branches or loads of the program counter. The evidence is part of the answer
   and of the view's warnings.

If none applies, Zword does not guess: it says that the processor is not known and
what to pass. If it is known, `decompile`, `find-string`, `sweep-prepare` and the
other commands and MCP tools take the file's path directly. The `binary_id` in the
answer is then that of the view of its ranges; with `--detail full`,
`input.firmware_file` is the ID of the file itself. Given the file's own ID, they say to pass the path or to use
`select`.

A view of such a file is laid out by the rules for a raw image at the same address,
and gives the same functions and pseudocode. For Cortex-M, `--base` can name another
vector table to start from. In a file for an RP2040 the table is expected behind the
256-byte second boot stage, if the checksum of that stage is right.

A range counts as data if it is at most 1 KiB, at least 64 KiB
from every other range, and neither a vector nor the start record points into it.
Option bytes and similar settings are like that. `inspect` lists it with the reason.

Limits:

- A file is at most 64 MiB, and a view holds at most 64 segments, so about 60
  separate ranges.
- Not analyzed: UF2 files for RISC-V, Xtensa, AVR and 8051 chips; the answer
  names the chip. Intel HEX files and S-records do not name their processor, so
  for one of these Zword can only say that it does not know it.
- A UF2 file for several chips needs `--child N` to choose one.
- The type digit of an S-record is not part of its checksum, so a wrong one is not
  always noticed.
- MD5 checksums in UF2 files are reported and not checked. UF2 files that hold
  files instead of memory, and the micro:bit's Universal Hex, are refused.

## Encryption

An IM4P whose payload is followed by a keybag (KBAG) is reported as
`encrypted`. Each keybag is shown with its type (1 production,
2 development), its GID-wrapped IV and key, and the key size.

zword never searches for, guesses, recovers or downloads keys. It decrypts
only with an IV and key the user supplies. Decryption uses AES-128/192/256
in CBC mode, implemented in safe Rust (`src/img4_crypt_aes.rs`) and checked
against the FIPS-197 and SP 800-38A vectors. No AES crate was available
offline.

The plaintext is accepted only if it has a recognized magic: complzss,
LZFSE, Mach-O, an iBoot-family banner, SEP firmware markers, a DeviceTree
root, or a trust cache. A compressed plaintext must also expand with its
own Adler-32 and size checks. Anything else, including a wrong key, is an
explicit `failed` state, and nothing is published.

In CBC mode an IV only affects the first 16 plaintext bytes. Every
recognized kind keeps its magic inside those bytes except iBoot-family
banners and SEP markers. For those two, a wrong IV with the right key would
corrupt the reset vector without detection, so the result carries
`iv_verified: false` and a `first_block_unverified` warning.

## SEP firmware layouts

The following are located and validated from the bytes:

- The `Built by legion2` marker, together with its subversion and header
  offset.
- Embedded Mach-O images at page boundaries. Their segments, UUID, entry,
  `LC_ID_DYLIB` name and symbols come from their own load commands.

The legion2 **application table** is decoded with a field layout that zword
reconstructed from public reverse-engineering notes:

- init name at +0x70
- app count at +0x9c
- 0x78-byte records from +0xa0, holding text and data offsets and sizes,
  VM base, entry, a 16-byte name and a UUID

A table is accepted only if every record passes the bounds, page-alignment,
name and entry checks. Otherwise it is reported as `unrecognized` with the
reason. No decrypted Apple SEP image was available to confirm the field
order.

## BuildManifest digests

Each component digest is compared with the SHA-1 or SHA-384 of the
referenced member, chosen by the digest length. Restore variants (`rdtr`,
`rkrn`, `rlgo`, `rsep`, ...) hash the same IM4P with its type field
replaced. A digest that matches only after the type is replaced is reported
as `matched_retagged` with the fourcc.

## Verification scope

Synthetic IPSW, IM4P and firmware fixtures in `tests/firmware.rs` and the
module tests exercise component listing, digest states, keybag parsing,
wrong-key refusal and supported payload layouts. Private Apple TV and iOS
IPSWs were also used during development, but their acquisition, original
bytes, per-component digest receipts and performance measurements are not
part of this source proposal. This guide makes no per-release completeness
or speed claim. For your own IPSW, inspect each component's `matched`,
`matched_retagged`, `not_checked` or failure state; an encrypted payload
without a usable key remains unsupported. See [evidence status](../benchmarks/evidence-status.md)
and [corpus policy](../benchmarks/corpus-policy.md).

SecureROM and SEP base inference, symbolication and splitting are covered by
synthetic fixtures only; no public real-artifact qualification is claimed.

## Not supported yet

- Device driver tables, Image4 callback tables, and the L4/sepOS syscall
  and IPC tables (reported in `unsupported`).
- Call-site and shape labels for ARM32 and Thumb images.
- IMG3 containers, binary plists, and verification of the IM4M signature
  and certificate chain.
- ARM32 functions other than the entry, unless discovery reaches them with
  a known mode.
