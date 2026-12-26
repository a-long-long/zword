# Zword MCP tools by job

The server's own text is authoritative: `discover_tools {"name":"<tool>"}` returns any tool's full description and argument schema. On the compact catalog, tools marked *invoke* are called through `invoke_tool {"name":"<tool>","arguments":{…}}`, or `invoke_read_tool` when discovery reports `readOnlyHint` true.

## Shared arguments

- `binary_id` or `path`: every tool that names a binary takes either. A path is relative to the server's import root. Analysis tools import it on first use; read-only tools need it already in the store.
- `image`: one member of a container (see [containers.md](containers.md)). Read-only tools take no `image`; pass the member's `binary_id`.
- `budget_ms`: how long the call may spend building indexes (default 2000, at most 600000). When it runs out the answer is `status: "preparing"`.
- `detail`: `brief` (default) or `full`, on `find_function`, `function_at`, `decompile`, `xrefs`, `callers`, `callees` and `find_string`. Other tools always answer in full.
- `annotations: false`, `classes: false`, `types: false`: the answer without saved names, C++ class facts or applied types.

## Find code

| Tool | Arguments worth knowing |
| --- | --- |
| `find_function` | `name`; `contains`, `ignore_case`; `limit`, `offset`. Rows in `matches`, each with `kind`, `section`, `decompilable`, `named_by` or `name_inferred_from` |
| `function_at` | `address`. A gap that a data symbol holds returns `data_symbol` (not code) |
| `list_functions` | `named_only`, `from`, `limit` (up to 256), `name_sources`. No sweep needed |
| `find_string` | `text`; `exact`; `ignore_case`; `decompile_rows` (0 to 8) attaches the users' pseudocode. Pass a row's `sites[0]` as `instruction_address` to `decompile` |
| `search_strings` (*invoke*) | `query`, `ignore_case`, `min_length`, `encoding`, `section`, `address`. Builds the string index on first use |
| `search_bytes` (*invoke*) | `pattern`: hex with `??` for any byte and `?` for one nibble (`"48 8b ?? 05 4?"`); `scope` `mapped` (default) or `file`; `section`; `range` `"0xSTART..0xEND"` |
| `search_instructions` | `pattern`: up to eight instructions separated by `;`, with operand constraints (`reg`, `r64`, `imm=5`, `mem:base=rbp:disp=-8`, `->0x1400010a0`, `->CreateFileW`). x86-64, i386 and AArch64; other architectures answer `unsupported`. Start broad, then narrow |
| `search_constants` | `value` (hex or decimal) or `name` of a well-known constant (`crc32`, `sha256_k`, `aes_sbox`, ...); `"list":true` lists the names |
| `metadata` | Objective-C and Swift in Mach-O. `kind`: `classes`, `class` (with `name`), `selectors`, `imp`, `senders`, `swift_types`, `demangle` and more; `"methods":0` for counts only |
| `list_classes` (*invoke*), `read_class` | C++ classes from RTTI; `read_class` takes `class` (a name, a mangled name or a `0x` address of its type descriptor, typeinfo or vtable) |

The three search tools page with `cursor` and `next_cursor`. A hit's `function` comes from a stored function index only; pass `"build_functions":true` to build it in the call. Hits come from a sweep's function graphs when one exists (`reached: "function_graph"`), else from a linear decode (`reached: "linear_scan"`, which can include data decoded as code).

## Read code

| Tool | Arguments worth knowing |
| --- | --- |
| `decompile` | `name`, `address`, `export` (an exact PE export) or `"entry":true`; `assume_entry` for a start you know; `instruction_limit` (1 to 64), `instruction_address`, `instruction_before`, `immediates`; `compact_evidence`; `with_evidence`; `max_bytes`, `offset` |
| `read_decompilation` | `binary_id`, `address`, `artifact_id` (the decompilation pin); `offset`, `limit` (1 to 1024); `control_evidence`, `tokens`, `instruction_limit`. Works without the input file |
| `read_decompilation_diagnostics` (*invoke*) | the same three IDs. Unresolved effects with source addresses |
| `read_pinned_function` (*invoke*) | `binary_id`, `address`, `artifact_id` (the graph pin). Exact instructions in `blocks[].instructions`. Works without the input file |
| `instructions_at` | `binary_id`, `address` at an instruction boundary, `count` (1 to 64), `compact`, `immediates`. Continue at `next_address` |
| `read_native_bytes` (*invoke*) | `binary_id`, `address`, `length` (up to 4096), `allow_short` |
| `read_artifact_bytes` (*invoke*) | `binary_id`, file `offset`, `length` (1 to 4096) |
| `read_semantic_document` (*invoke*) | `binary_id`, `address`, decompilation `artifact_id`, `document` `ir`, `ssa`, `hir` or `macho_cleanup`. Base64 pages of one JSON document: concatenate before parsing |

## References and data flow

| Tool | Arguments worth knowing |
| --- | --- |
| `xrefs` | `name` or exact `address`. Every code and data reference, with kind and containing function. Empty is inconclusive |
| `callers` | `name` or `address`; `decompile_rows`, `with_target`. Each row's `via`: `call`, `tail_jump`, `conditional_branch`, `call_through_slot`, `jump_through_slot` |
| `callees` | `name` or `address`; `decompile_rows`, `with_target` |
| `caller_args` | `name` or `address`, `arg` (1 is the first). A `parameter` source names the caller's own parameter: call `caller_args` on the caller to go one level up |
| `value_origin` (*invoke*) | `at` (an instruction address), `what`: `arg:N`, `target`, `return`, `store`, `store-address` or `reg:NAME` |
| `value_uses` (*invoke*) | `at`, `what`: `param:N` or `result` |
| `resolve_data` (*invoke*) | `name` or `address`. Section, size, declared type, stored bytes, and the `pointee` through loader fixups |

Every source and use is inferred; instruction addresses, string bytes and table names are observed.

## Run code without running the binary

`emulate_function` interprets Zword's lifted IR (x86-64 SysV and Windows x64, AArch64) in emulator memory. `args` are integers or buffers: `"str:TEXT"`, `"wstr:TEXT"`, `"hex:…"`, `"buf:N"` for an output buffer. A call to an import or an unknown target stops with `stop.reason` `stopped_at_call` unless `stubs` answer it; built-in stubs cover `memcpy`, `memmove`, `memset`, `memcmp`, `strlen`, `strcmp`, `strncmp`, `strcpy`, `malloc`, `calloc` and `free`. Read `stop.reason` before using the return value: only a return with no partial reason is `complete`. `emulate_until` (*invoke*) reports registers and memory when execution reaches an address.

Example: `{"path":"app.exe","name":"decode","args":["hex:1f2e3d","3","buf:64"]}`.

## Whole binary, preparation and the store

| Tool | Use |
| --- | --- |
| `start_sweep` (*invoke*) | `path` or `binary_id`; `sweep_id` to resume. Returns at once |
| `sweep_job_status` | `binary_id`, `sweep_id`, `wait_ms` (up to 30000) |
| `cancel_sweep` (*invoke*) | `binary_id`, `sweep_id`. Published results are kept |
| `find_functions` (*invoke*) | search a sweep: `name`, `name_contains`, `address`, `containing`, `status`. Returns graph and decompilation pins |
| `read_sweep_page` (*invoke*) | page every candidate with its pins |
| `prepare_binary` (*invoke*) | build the function, reference and string indexes ahead of many queries; `budget_ms` up to 600000 waits for `ready` |
| `preparation_status` (*invoke*) | a cheap poll that never builds |
| `function_coverage` (*invoke*) | executable bytes inside indexed function extents |
| `list_store` | what the store holds; pass `binary_id` for one binary's sweeps and indexes |
| `import_artifact` | optional; reports kind, architecture, entry and image base |
| `inspect_artifact` | container members, slices, segments and headers; `offset`, `limit`, `name_contains` |

## Compare two builds

`diff_binaries` (*invoke*): `old_path` or `old_binary_id`, `new_path` or `new_binary_id`, and `view` (`changed`, `identical`, `added`, `removed`, `unmatched`, or `pair` with `function`). Both builds must have the same format and architecture (x86-64, i386 or AArch64). On `preparing`, repeat the same call.

Example: `{"old_path":"app-1.0.exe","new_path":"app-1.1.exe","view":"changed"}`.

## PE, ELF and Mach-O tables

`read_pe_imports`, `read_pe_delay_imports`, `read_pe_exports` and `read_pe_resources` (*invoke*) page PE tables with original file offsets. `read_symbols` (*invoke*) pages ELF and thin Mach-O symbol tables with `view` `all`, `static`, `dynamic`, `imports` or `exports`.

## Tools that write to the shared store

Every client of a store sees these. Use them when the user wants the result kept.

- `annotate`: names, comments, notes and tags, up to 4,096 edits applied together. Later answers show them, marked `annotation`. `annotations` lists them.
- `define_function`: function starts known from elsewhere. Later answers report them with `confidence: "user"`.
- `define_types`, `apply_type`, `load_debug_info`, `types`: C declarations, prototypes, DWARF and PDB. A matching embedded DWARF or PDB is loaded on the first `decompile` without a call; `debug_info: false` opts out.
- `apply_signatures`, `signature_matches`: names for statically linked library functions (inferred, `name_inferred_from: "library_signature"`).

## Prefer the canonical tool

Older tools for the same jobs remain and say which tool to prefer at the start of their descriptions:

- `decompile_at`, `decompile_function`, `analyze_function`, `preview_native_function`, `preview_native_functions`: prefer `decompile`.
- `find_string_references`, `build_string_index`: prefer `find_string`, or `search_strings` for a list.
- `preview_function_inventory`, `find_functions`, `read_symbols`: prefer `list_functions` or `find_function` (use `find_functions` once a sweep exists).
- `read_references_to`, `build_reference_index`: prefer `xrefs`.

## Off unless the operator enabled them

The `debug_*` tools (they run, modify and kill live processes) need the server started with `--enable-debugger`, and `patch_write` needs `--patch-output-dir`. An agent cannot turn them on. Do not ask for them to analyse a file you were given.
