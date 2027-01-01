# NE trace / catalog feedback interface (design)

## Goal and boundary

Runtime observations from a 16-bit environment (DOSBox-X + Windows 98 guest,
or a future NE-capable IR emulator) can answer questions static analysis cannot:
which branch an indirect `call far [slot]` actually took, how many bytes a
Pascal callee popped, which `int 0x21`/`0x2f`/`0x31` subfunction ran, and which
ordinal in `MFC200.dll` a call reached. The GUI debugger and GDB RSP channel
are **not** a feedback path: `src/decompile/` has no debugger dependency, and
`src/onecall/debugger.rs::pseudocode_line` consumes decompilation only to map
breakpoints onto lines.

This design defines an **offline, explicit, auditable** feedback path. Trace
data is never connected live to the engine, never silently rewrites semantic
profiles or IR schemas, and never overrides static proof. It produces two
existing artifact types:

1. A `Win16ApiCatalog` JSON document (`ZWORD_WIN16_API`, `src/win16_api.rs`),
   shared across all NE modules in the application set.
2. A `zword-annotations` document (`src/annotations.rs`, `src/annotations/tools.rs`),
   applied per binary with `import_annotations` and revision-checked writes.

## Existing extension points

| Surface | Location | Role in feedback |
| --- | --- | --- |
| `Win16ApiCatalog` | `src/win16_api.rs` | `(module, ordinal|name) -> {name, param_bytes, preserves}`; optional `evidence` field for provenance |
| Neighboring NE exports | `src/win16_api.rs::load_ne_module_exports` | Supplies ordinal names from sibling DLLs; JSON catalog takes precedence |
| `AnnotationSet` / `Edit` | `src/annotations.rs` | `function_definition`, `function_name`, `address_comment`, `function_comment`, `global_name`, `variable_name`, `note`, `tag` |
| `annotate` / `import_annotations` | `src/annotations/tools.rs` | Batched edits (`MAX_BATCH_EDITS = 4096`), `expected_revision` optimistic concurrency, `by`/`author` provenance |
| `define_function` | `src/main.rs:2308` | Validated function starts (trace-discovered code addresses) |

Phase 1 deliberately introduces **no new annotation kinds** and **no semantic
profile / IR schema bump**, so `sweep::tests::every_kind` and the 37-tool core
catalog remain untouched.

## Data contract: `zword-ne-trace` v1

A JSON document (UTF-8, <= 64 MiB, <= 1,000,000 events). All code addresses
are NE linearized addresses `(segment << 16) | offset`, written as `0x...`,
matching `docs/ne-16bit.md`. Raw `CS:IP` pairs may appear in `raw_csip` for
human review and are ignored by the translator.

```json
{
  "format": "zword-ne-trace",
  "version": 1,
  "binary_id": "<64-digit lowercase SHA-256 of the analyzed NE file>",
  "module": "APP.EXE",
  "provenance": {
    "collector": "dosbox-x",
    "guest": "windows-98",
    "session": "run-001",
    "confidence": "observed"
  },
  "coverage": {
    "instructions": 184320,
    "time_us": 9270000,
    "functions_seen": 412,
    "imports_seen": 37,
    "partial": false
  },
  "events": [
    {
      "kind": "call",
      "at": "0x10024",
      "target": { "import": "MFC200.7" },
      "far": true,
      "sp_before": 0x8f00,
      "sp_after": 0x8f00,
      "ax_after": "0x0001"
    },
    {
      "kind": "call",
      "at": "0x10060",
      "target": "0x20010",
      "far": true,
      "indirect": true,
      "sp_before": 0x8ef8,
      "sp_after": 0x8eea
    },
    {
      "kind": "ret",
      "at": "0x2003a",
      "far": true,
      "pops": 6
    },
    {
      "kind": "interrupt",
      "at": "0x10110",
      "vector": "0x21",
      "ah": "0x09",
      "dx": "0x0000"
    },
    {
      "kind": "memory_write",
      "at": "0x10150",
      "address": "0x30220",
      "width": 2,
      "value": 0x0042
    }
  ]
}
```

Event kinds in v1:

| `kind` | Required fields | Optional fields |
| --- | --- | --- |
| `call` | `at`, `target`, `far`, `sp_before`, `sp_after` | `indirect`, `ax_after`, `dx_after`, `raw_csip` |
| `ret` | `at`, `far`, `pops` | `raw_csip` |
| `branch` | `at`, `taken` | `indirect`, `raw_csip` |
| `interrupt` | `at`, `vector` | `ah`, `ax`, `dx`, `raw_csip` |
| `memory_write` | `at`, `address`, `width`, `value` | — |
| `memory_read` | `at`, `address`, `width`, `value` | — |

`target` is either a linearized code address string or an object
`{"import": "MODULE.ordinal"}` / `{"import": "MODULE!name"}`. Every event's
`at` must fall inside a declared NE segment of `binary_id`; the validator
rejects out-of-range addresses and unknown event kinds rather than guessing.

## Rust library API

```rust
// src/ne_trace.rs (new module; no dependency on src/debugger.rs)
pub const TRACE_FORMAT: &str = "zword-ne-trace";
pub const TRACE_VERSION: u32 = 1;
pub const MAX_TRACE_BYTES: u64 = 64 << 20;
pub const MAX_TRACE_EVENTS: usize = 1_000_000;

pub struct TraceDocument { /* validated envelope + events */ }
pub struct Feedback {
    pub catalog: Win16ApiCatalog,
    pub edits: Vec<Edit>,              // annotations::Edit
    pub conflicts: Vec<Conflict>,
    pub coverage: Coverage,
}
pub struct Conflict {
    pub subject: String,               // e.g. "MFC200.7" or "0x10024"
    pub static_fact: String,
    pub trace_fact: String,
    pub resolution: &'static str,      // "kept_static" | "kept_trace_hint"
}

impl TraceDocument {
    pub fn parse(text: &str) -> Result<Self>;
    pub fn validate_binary_id(&self, binary_id: &str) -> Result<()>;
    pub fn validate_against(&self, image: &Image) -> Result<()>;
}

/// Pure translation: no store writes, no image opening, no global state.
pub fn translate(doc: &TraceDocument) -> Result<Feedback>;

/// Serialization into the two existing artifact formats.
pub fn to_catalog_json(feedback: &Feedback) -> String;
pub fn to_annotations_document(feedback: &Feedback, binary_id: &str) -> serde_json::Value;
```

`Win16Api::evidence` is an optional, `#[serde(default)]` field in the catalog
JSON (`{"format": "zword-ne-trace", "binary_id": ..., "site": ..., "guest": ...}`)
so existing catalogs remain valid and `ZWORD_WIN16_API` loading is unaffected.
`src/win16_api.rs::Win16ApiCatalog::from_json` ignores unknown fields today;
adding `evidence` keeps that backward compatibility. A trace-derived ordinal
entry may omit `name` when it carries `evidence` (names are never invented from
trace data); hand-written ordinal entries still require a `name`.
`Win16ApiCatalog::to_json` omits `extends_core`, so loading the emitted catalog
as `ZWORD_WIN16_API` still extends the built-in core table.

## Translation rules and precedence

Precedence, from strongest to weakest:

1. **Static proof** from the analyzed bytes: direct callee `retf N`, observed
   `add sp, N` caller cleanup, call-site `push` run.
2. **Configured catalog** (`ZWORD_WIN16_API` JSON) and neighboring NE export
   name tables.
3. **Trace-derived hints** (this interface), always marked with provenance.

| Trace pattern | Emitted artifact | Exact rule |
| --- | --- | --- |
| `call` to `{"import": "M.N"}` | Catalog `modules[M][N].param_bytes` | `callee_pops = sp_before - sp_after - ret_bytes`, where `ret_bytes = 4` for far calls and `2` for near; keep only when `callee_pops` is even, in `0..=255`, and no caller-cleanup proof disagrees. If `M.N` already has a name from the catalog or sibling exports, keep it. |
| `call` to `{"import": "M!name"}` | Catalog `modules[M]["name"].param_bytes` | Same formula, keyed by symbol name. |
| `ret` with `pops` | `address_comment` at `at` | `/* trace: retf N, callee pops B bytes */`; never changes the IR convention of another binary. |
| `call` with `indirect: true` | `address_comment` at `at` | `/* trace: indirect call to 0x... */`; also `function_definition` if target is a linearized code address not yet in the function index. |
| `branch` with `indirect: true` | `address_comment` at `at` | `/* trace: taken 0x... */` (and the not-taken alternative only if a second observation exists). |
| `interrupt` with `ah`/`ax` | `address_comment` at `at` | `/* trace: int 0x21 ah=0x09 */`; feeds a future `int 0x2f`/`0x31`/`0x21` subfunction table (phase 3). |
| `memory_write` / `memory_read` | `address_comment` at `at` | Only when the same address appears in >= 2 events; names are never invented from trace data. |
| Unresolved conflict | `address_comment` at call site + `Conflict` row in report | Static proof wins; trace value is recorded verbatim as a diagnostic, never applied. |

Absence from a trace is **not** evidence of absence (`coverage.partial` is
propagated into the report and printed in the feedback summary). A trace that
covers one code path cannot prove a callee's pop count for *all* paths; the
catalog entry is therefore advisory and still subject to `model_calls`'s
call-site precedence in `src/x86_16_abi.rs`.

## Command and MCP surface

```bash
# Offline translation (no store mutation; safe to review before applying):
zword ne-trace-translate TRACE.json --binary APP.EXE \
    --emit-catalog win16-catalog.json \
    --emit-annotations annotations.json --report feedback.json

# Optional one-step ingest for the current binary (phase 2, not implemented yet):
zword ne-trace-ingest TRACE.json --store STORE --expected-revision N

# Apply the catalog to any subsequent analysis:
ZWORD_WIN16_API=win16-catalog.json zword decompile --entry APP.EXE
```

`--binary` checks the trace's `binary_id` against the file's SHA-256 and every
event address against the NE segment table; `--binary-id` checks only the
digest. Emitted files must be new paths, matching the `sweep-export` output
policy.

MCP tools live in the `ne` tool group (not `core`, so the 37-tool core catalog
test and `docs/quickstart-agents.md` are unaffected):

- `ne_trace_translate { trace }` → `{ catalog, annotations, conflicts, coverage }`
- `ne_trace_ingest { trace, expected_revision }` → calls
  `annotations::tools::import` with `Writer { by: Agent, author: Some("trace-ingest:<collector>"), expected_revision }`
  and returns the revision plus the generated catalog document for the caller
  to save as `ZWORD_WIN16_API` (the server does not mutate process-global
  catalog state for other sessions).

All generated annotation entries carry `by: "agent"` and an `author` naming
the collector, so `annotations` listings and history distinguish trace
feedback from hand-written annotations. Ingest uses the existing
`expected_revision` guard; a stale revision returns `conflict` instead of
overwriting concurrent edits.

## Automatic sidecar traces

When a trace is saved beside the analyzed image as `*.ne-trace.json`
(`SIDECAR_SUFFIX` in `src/ne_trace.rs`), it is applied without any manual
translate or import step:

- `Image::open` calls `ne_trace::auto_register_opened` for NE images, and
  `onecall::import_mapped` calls `ne_trace::auto_register_imported` when an
  NE file is first imported into a store.
- At most 8 sidecar files (`MAX_SIDECAR_TRACES`) are read per directory, up
  to `MAX_TRACE_BYTES` each and `MAX_SIDECAR_TOTAL_BYTES` in total. A trace
  is applied only if `binary_id` matches the image's SHA-256 and
  `validate_against` accepts every event address against the NE segment
  table; anything else is skipped silently.
- Trace facts enter a process-wide automatic catalog layer
  (`win16_api::register_trace_catalog`), merged field by field below a
  configured `ZWORD_WIN16_API` catalog and neighboring module exports.
- Trace annotations enter a read-only overlay
  (`annotations::register_trace_overlay`) applied when `annotations::load`
  reads a binary: stored entries keep precedence, the overlay never writes
  the store, and the recorded revision stays unchanged.
- Recursion is blocked by a thread-local guard (`AutoGuard`), so the
  snapshot opened for an imported file or a sibling DLL summarized for ABI
  facts does not trigger sidecar loading again.

With no matching sidecar file the analysis is exactly the static one:
imports remain `Assumed` and no annotations appear.

## Security and resource limits

- No network, no process launch, no debugger connection: the trace is a plain
  JSON file admitted through the same path policy as `import_annotations`.
- Bounded parse: <= 64 MiB, <= 1,000,000 events, <= 4096 annotation edits per
  ingest batch (matching `annotations::tools::MAX_BATCH_EDITS`), <= 256 bytes
  per comment.
- Every address is validated against the binary's NE segment table; strings
  are sanitized with the existing `c_identifier` / `validate_name` helpers.
- No `eval`, no code execution, no profile or schema changes in phase 1.

## Phased rollout

1. **Phase 1 — translator only (implemented).** `src/ne_trace.rs`,
   `zword-ne-trace` v1, `zword ne-trace-translate`, catalog + annotation JSON
   emission, conflict report, and `Win16Api::evidence` in `Win16ApiCatalog`.
   Tested with synthetic NE modules and synthetic traces; requires no user
   samples. Automatic `*.ne-trace.json` sidecar loading (catalog layer plus
   read-only annotation overlay) is implemented as well. The MCP
   `ne_trace_translate` tool is not wired yet.
2. **Phase 2 — ingest.** `zword ne-trace-ingest` and MCP `ne_trace_ingest`
   writing through `annotations::tools::import` with revision checks.
3. **Phase 3 — deeper consumers.** New annotation kinds consumed by the
   lifter/decompiler (`indirect_target`, `abi_hint`, `interrupt_subfunction`)
   and a catalog `interrupts` table for `int 0x21`/`0x2f`/`0x31`. This requires
   a profile/schema bump and `every_kind` test alignment.
4. **Phase 4 — collector adapter.** A separate converter from DOSBox-X
   debugger/MCP logs to `zword-ne-trace`, kept outside the core engine so
   trace collection and static analysis stay decoupled.

## Worked example

Given the `call` to `MFC200.7` above with `far: true`, `sp_before: 0x8f00`,
`sp_after: 0x8f00`, the formula yields `0x8f00 - 0x8f00 - 4 = -4`, which is
rejected (not a valid pop count); the translator emits a `Conflict` and a
`/* trace: sp mismatch at 0x10024 */` comment instead of a bogus prototype.
A trace with `sp_before: 0x8ef0`, `sp_after: 0x8eea` yields
`0x8ef0 - 0x8eea - 4 = 2` bytes, emitted as
`"modules": { "MFC200": { "7": { "name": "CWndCreate", "param_bytes": 2, "evidence": {...} } } }`
when the neighboring `MFC200.DLL` names ordinal 7. Decompiling the EXE with
that catalog then shows `CWndCreate(...)` with a 1-slot argument bound and
Win16 Pascal preservation, while `ne_import("MFC200.7")` stays in the
pseudocode provenance.
