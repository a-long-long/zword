# Coming from Ghidra or IDA

Zword can import names, comments, and function prototypes from a Ghidra XML export, then export saved annotations as a script for a Ghidra project. It reads exchange files as data and does not execute imported code. It can also inspect raw records and bytes in supported IDA databases as described below. This is a workflow guide, not a current peer comparison. [Evidence status](../benchmarks/evidence-status.md)

For a small program you own, compile this source and give the executable the name `preview` (or `preview.exe` on Windows):

```c
int add_one(int value) { return value + 1; }
int main(void) { return add_one(7) == 8 ? 0 : 1; }
```

Use your actual executable path and project name in the commands below.

## 1. Export from Ghidra

In the Ghidra GUI, select **File > Export Program…** and choose **XML**. For a project that already contains the program, the headless route uses [`ZwExportXml.java`](../examples/ghidra/ZwExportXml.java):

```text
analyzeHeadless <project-dir> <project-name> -process preview -noanalysis -readOnly \
  -scriptPath examples/ghidra -postScript ZwExportXml.java preview.xml
```

Run this from a directory that does not itself contain `ZwExportXml.java`: Ghidra resolves a script name against the working directory first. Check the produced XML before importing it.

## 2. Import into zword

```text
zword interop-import ./preview preview.xml --dry-run
zword interop-import ./preview preview.xml
```

The dry run writes nothing. Inspect `verification` for the file digest and image-address match, `addresses` for any image-base move, `types.prototypes` for stated, promoted, and text-only signatures, and `skipped` for reasons. A file that fails identity checks is rejected. An imported statement is an annotation, not an observation of the binary's behavior.

| Exchange content | Stored as | Displayed in |
| --- | --- | --- |
| Function and label names | `function_name`, `global_name` annotations | Answers with `name_source: "imported"` |
| End-of-line, pre, post, plate, repeatable, and function comments | `address_comment`, `function_comment` | Rows and pseudocode with `comment_source: "imported"` |
| A function prototype whose types are known | `type.function_signature` plus the source text | Decompilation header and parameters when applicable |
| Typedefs and named structures needed by a promoted prototype | `type.typedef` | Type names in a rendered signature |
| Other prototypes and type declarations | Text annotations | `annotations` and exports |

A prototype remains text rather than becoming a rendered signature when a type is unknown (`type_unknown`), every type is a placeholder (`type_placeholder`), Zword has no function there (`type_no_function`), an existing declared or debug-info signature takes precedence (`type_kept`), or the declaration cannot be parsed (`type_unparsed`). `--types text` keeps all imported prototypes as text. Generated names and unchanged names may also be skipped; inspect the dry-run counts for your file.

Where Ghidra knows a function Zword's discovery did not find (`type_no_function`, or a name you cannot attach), define the start first, as Ghidra's `createFunction` does: `zword define-function <binary> --address 0x... --name NAME`, or `--from FILE` with up to 4,096 `address name` lines. Each address is checked against the image and refused with a reason when it cannot start a function; the accepted starts seed discovery and are reported with `confidence: "user"`. See [Defining function starts](cli-reference.md#defining-function-starts).

## 3. See it in `decompile`

```text
zword decompile ./preview <function-address>
```

For the authored `add_one` example, set a prototype in Ghidra before exporting, then inspect `types.signature` in the Zword answer. Its `decl` states the imported prototype; `source`, `from`, and `origin` identify the exchange format and file digest. `header_rewritten` is `false` when the displayed header does not use it. If the counts disagree in an unnamed function, the header shows the declared types and names of the parameters both have, keeps the inferred types of parameters only the code has, leaves out parameters only the prototype has, and `header_partial` says which; the answer is then `partial`. A function the binary names keeps its header when the counts disagree, and `header_partial` says so. A prototype that you declare in Zword, or that the debug information of the file states, is shown whole in both cases.

Imported names and comments retain `name_source` or `comment_source: "imported"` with their origin. An annotation typed in Zword is marked separately. Bytes, symbols, and other source metadata remain observed; recovered function boundaries and pseudocode remain inferred. Zword does not establish whether a person typed a Ghidra declaration or its analysis generated it. Use `--no-types` or `--no-annotations` to view text without those overlays.

## 4. Take zword's results back

```text
zword interop-export ./preview --format ghidra_script --out ZwordAnnotations.java
analyzeHeadless <project-dir> <project-name> -process preview -noanalysis \
  -scriptPath <directory-of-ZwordAnnotations.java> -postScript ZwordAnnotations.java
```

The generated script checks the program digest, accounts for an image-base difference, and applies supported names, comments, function starts, and prototypes as user-defined project data. Review its reported applied and failed counts. Annotations originally imported from Ghidra also appear in this export; use the project and file you intend to update. A signature with a calling-convention spelling that Ghidra rejects remains listed as a failure rather than silently disappearing.

## Not carried over

- Interchange does not import directly from Ghidra or IDA project databases; export a supported exchange file first.
- The other decompiler's local and register variable names, bookmarks, equates, and references are not imported.
- Enum and function-pointer declarations can remain text when their types cannot be promoted.
- Structure layouts can be stored as text without applying their fields to pseudocode.
- Annotations do not travel inside `sweep-export` archives; use `annotations-export` and `annotations-import`.
- An exchange file is tied to the exact binary from which it was made.

## IDA

`zword interop-import` reads an IDC dump or MAP export, and `zword interop-export --format idapython` writes a script to review and run in IDA. The IDA route has been checked as text against documented syntax; no licensed IDA execution or current matched peer result is claimed here. Unknown prototype types remain text under the same rule as Ghidra XML.

To inspect a 64-bit IDA database in format version 6 without IDA:

```text
zword i64-inspect ./project.i64
zword i64-inspect ./project.i64 --section records --offset 0 --limit 100
zword i64-inspect ./project.i64 --section flags --offset 0 --limit 100
zword i64-inspect ./project.i64 --section functions
zword i64-inspect ./project.i64 --section names
zword i64-inspect ./project.i64 --section types
```

The MCP tool `i64_inspect` offers the same paged views. It is not in the `core` catalog: a server started with `--tools` offers it only when named, as in `--tools core,i64_inspect`. First import the database with `import_artifact`; then use its `binary_id` or the already-imported path. `functions` lists IDA-stated entry ranges and their names; `names` lists names in stored address ranges; `types` lists local TIL types. Supported primitive, pointer, array, function, structure, union and enum types are rendered as normalized C declarations; fixed-width integer names use `<stdint.h>`, and 128-bit integers use the `__int128` compiler extension. Local ordinal references and aliases are resolved where their target and kind are unambiguous; each alias chain is followed once per database, whatever its length, and a cycle or duplicate leaves its references unresolved. Unsupported or unresolved encodings retain their type and field bytes as base64 with a null declaration and a reason. `ranges` lists address ranges, `records` returns base64-encoded raw ID0 keys and values, and `flags` gives per-address ID1 flags and byte values. Follow `next_offset` for further pages. These are database-derived observations, not verified original executable bytes. This interface does not decompile code.

The path-only CLI reads the database again on each invocation. For reusable pages, run `zword import ./project.i64 --store .zword`, then `zword i64-inspect <binary_id> --store .zword --section records`. The MCP tool uses the same store-backed pages. Zword reads `flags` pages directly from ID1. For each of the other five sections, it caches about 256 KiB of rows per chunk under the verified snapshot ID. New caches allow four times the snapshot size per section, with a minimum budget of 512 KiB and a maximum of 16 MiB of rows. Follow `next_offset` as usual when a section exceeds this budget. Zword reads pages beyond the cached prefix from the snapshot and reports `partial` only if the inventory itself is incomplete. Cache integrity does not authenticate the producer of a received store.

Function boundaries and names are claims recorded in the database, whether produced by IDA analysis or edited by a user; they are not verified facts about the original file. A `partial` result includes `partial_reasons`; totals and pagination then cover only the retained inventory. Oversized inventory rows may be shortened and marked `truncated`. A `$ funcs` row that cannot be decoded (a short value or key, an empty range, a start that differs from its key, a repeated start) is left out of `functions`, which is then `partial` with `malformed_$ funcs_rows_skipped`; a second name for one function start is skipped the same way (`duplicate_function_name_skipped`).

If the number of reachable ID0 entries differs from the count in the database header, the `records`, `names`, and `functions` pages are partial with reason `id0_record_count_mismatch`. Readable rows remain available. Store-backed reads rebuild earlier inventory caches on first use.

The ID0 reader counts expanded keys even when a query filters them out. After 1 GiB of key data the page is partial with `id0_key_walk_bytes_limit`. The type inventory retains up to 64 MiB of declarations. When that budget runs out, the remaining rows carry their encoded bytes and the inventory reports `til_declaration_bytes_limit`.

The format-version check is for the database header, not an IDA product version; no mapping from format 6 to specific IDA releases is established here. The parser tests use synthetic data. Their examples reference [python-idb's kernel32 fixture collection](https://github.com/williballenthin/python-idb/tree/master/tests/data/kernel32) and [idb-rs's gcc.til snapshot](https://github.com/Vector35/idb-rs/blob/1ef0859c7120d0b89f4feb4b197c66d8064a2469/src/snapshots/parse_til%40gcc.til__til.snap). The corresponding public files in that idb-rs revision are [`resources/tils/gcc.til`](https://github.com/Vector35/idb-rs/blob/1ef0859c7120d0b89f4feb4b197c66d8064a2469/resources/tils/gcc.til) and [`resources/idbs/kernel32/kernel32-v7.5.i64`](https://github.com/Vector35/idb-rs/blob/1ef0859c7120d0b89f4feb4b197c66d8064a2469/resources/idbs/kernel32/kernel32-v7.5.i64). These references do not establish end-to-end testing against those databases or the identity of the public TIL mentioned in the original pull request. No claim is made here about tested IDA releases or independently validated real databases.
