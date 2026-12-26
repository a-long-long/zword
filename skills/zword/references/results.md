# Reading Zword results

Every result is one JSON document with a `status`. Read it before the rows.

## Statuses

| `status` | Meaning | What to do |
| --- | --- | --- |
| `complete` | the answer covers everything asked | use it |
| `partial` | rows are valid; coverage is incomplete | use the rows; a missing row is not absence; read `partial` (the incomplete sources: `function_index`, `reference_index`, `string_index`, `decompilation`) and `partial_reasons` |
| `not_found` | no function has that name | look at `similar`, try `"contains":true`, or pass an address |
| `ambiguous` | several functions have that name | pick one from `candidates` and repeat the call with its `address` |
| `unsupported` | the input or feature is not handled (encrypted payload, wrong container, format not covered) | read `message`; it names the call to make instead when there is one |
| `failed` | the call could not be carried out (bad argument, corrupt input) | read `message`; fix the arguments |
| `preparing` | the call's `budget_ms` ran out while building an index | repeat `retry`, or repeat with a larger `budget_ms` (up to 600000) |
| `busy` | the server is at capacity; nothing was started | wait `retry_after_ms`, then repeat |

A call's own time bound is never reported as `partial`; it is `preparing`. `preparation_status {"binary_id":"…"}` is a cheap poll that never builds.

### Special cases

- **`unsupported` with `made_by`.** The sweep (or saved graph) was made by another Zword version. Prepare a new sweep with `prepare_sweep` on the same binary ID and use the new sweep ID; the old one keeps its results for the version that made it.
- **`refinement`** on a `decompile` answer: the budget ended after the first pass. `state: "pending"` lists in `pending` what a repeat adds (the `function` row, the `index` summary, `declaration_types`); repeat `retry`. The pseudocode is the same decompilation either way.
- **`reply_budget_too_small`.** A tool error with `rows_returned: 0`, `retry_offset` and `required_bytes`. It is never an empty last page. Retry at `retry_offset` with `max_reply_bytes` of at least `required_bytes`. When `required_bytes` exceeds `maximum_reply_bytes`, read that record with the CLI.
- **`error: "worker_exited"`** with `status: "failed"`: the analysis worker process for that call died (`reason` such as `out_of_memory`, `deadline`, `stack_overflow`). Only that call failed; the server keeps running.
- **`status: "running"`** from `debug_run` is not a stop (debugger tools only).

## Completeness of an index

Index summaries (`index`, `reference_index`, `function_index`) carry `completeness`, and a brief `partial` answer copies it into `partial_reasons`. `completeness.state`:

| State | Meaning |
| --- | --- |
| `complete` | every file-backed executable byte was decoded, no bound was reached and every name table was read |
| `bounded` | a discovery or scan bound stopped part of the work; `bounded_by` names each bound |
| `incomplete` | no bound was reached; `reasons` lists what is missing, such as `unreached_executable_bytes` with `bytes`. More time does not change it |
| `unsupported` | the instruction set has no decoder; functions come from symbols only |
| `failed` | discovery failed |

## Decompilation fields

- `decompilation.status`: pseudocode coverage. `decompilation.ir_status` and `graph.status`: the lifted instructions and the graph. `analysis_status`: the most severe of them. `"status":"complete"` can coexist with `"analysis_status":"partial"`.
- `decompilation.artifact_id` and `decompilation.graph_artifact_id`: the saved pins. They are the same in brief and full answers.
- `abi_assumed_calls` and `heuristic_arity_calls`: check them before relying on calling conventions or argument counts.
- `__opaque("…")` marks an instruction whose semantics are not modelled; registers it may write are unknown after it (`unknown_x8_<address>`). `decompilation.unmodeled_instructions` lists the first few by address.
- A call printed with `(?)` has unknown arguments; `/* arguments inferred */` marks candidate operands whose provenance needs checking.
- The first line of the pseudocode (`// assumes: ...`) lists what the text rests on. A function whose name is inferred has `// name: <name> (inferred)` above a definition headed `sub_<address>`.
- `read_decompilation_diagnostics` pages the saved reasons for a `partial` function with source addresses.

## Brief and full answers

A brief answer holds the rows (with `total` and `next_offset`), `status`, `partial` and `partial_reasons`, `inferred` (the keys whose content is inferred, such as `references` for `xrefs` or `pseudocode` for `decompile`), `confidence` and `extent` on function rows, `named_by` or `name_inferred_from`, `binary_id` for a call by path, saved pins, and the `note` of an empty answer (what an empty list does not prove). `"detail":"full"` adds index summaries and IDs, coverage counts, extents, sizes and evidence, reference targets and sizes, every call or string site, the input record of a path, and explanatory notes.

## Observed and inferred markers

- `confidence` on a function: `symbol_table`, `runtime_table` (unwind data), `inferred` (decoding) or `user` (a `define_function` start: stated, neither observed nor inferred).
- `extent`: `declared` (the file gives the size) or `next_start` (taken to end at the next known function: inferred).
- `named_by`: the file tables that name a start (`symbol`, `pe_export`, `go_runtime_function`, `objc_metadata`, `swift_metadata`, `import_table`). `name_inferred_from`: how an inferred name was found. `import_thunk: true`: a stub named after the import it jumps through.
- `annotation` and `annotations`: names and comments a user or agent saved. They are statements, never observed or inferred by Zword. `"annotations":false` gives the answer as Zword computed it.

## `find_function` row kinds

| `kind` | What the address is | `decompilable` |
| --- | --- | --- |
| `function` | a function start in the function index | `true` |
| `import_thunk` | a stub or PLT entry that jumps through an import slot | `true` |
| `import` | an import slot the loader fills; not code (`xrefs` and `callers` accept its name) | `false` |
| `data` | a variable, constant, pointer or label; not code. Its `pointee` says what the bytes hold | `false` |

`pointee.kind` is `pointer` (with `raw`, `value`, `via`, and `to` for what it reaches), `c_string`, `number`, `bytes`, `zero_fill` or `unknown` with a `reason`. The stored values are observed; each `kind` is an interpretation with its `basis`.

## Reference rows

Reference rows come from a linear decode of each function. Calls through registers, virtual tables, jump tables and pointer arithmetic are not covered, so an empty `xrefs`, `callers` or `caller_args` list is inconclusive. `subject.fragment_of` on a `callers` answer names the function a split-off block belongs to: ask for that function's callers to go further up.
