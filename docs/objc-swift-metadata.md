# Objective-C and Swift metadata

zword reads the Objective-C runtime metadata and the Swift reflection metadata of 64-bit Mach-O images (arm64, arm64e, x86-64) as observed data, names functions from it, prints Objective-C message sends with their selectors, and answers agents through one bounded query.

## Modules

| Module | Role |
| --- | --- |
| `src/macho_meta.rs` | Load commands, sections, a bounded copy of the metadata sections, and the `PointerSource` trait through which every stored pointer is read |
| `src/objc.rs`, `src/objc_types.rs` | objc4 layouts: `class_t`, `class_ro_t`, metaclasses, `method_list_t` (absolute and relative), `ivar_list_t`, `property_list_t`, `protocol_t`, `category_t`, selector / class / super references, `__objc_imageinfo`, `__objc_stubs`; type encodings decoded to C-like text |
| `src/swift.rs` | `__swift5_types` (class, struct, enum descriptors with fields, superclass, vtable, override table), `__swift5_fieldmd`, `__swift5_protos`, `__swift5_proto`, `__swift5_assocty`, `__swift5_builtin`, `__swift5_capture`, `__swift5_typeref`, `__swift5_reflstr`, `__swift5_mpenum`, `__swift5_acfuncs`, `__swift5_entry` |
| `src/demangle_swift.rs` | Swift symbol and reflection type-name demangler (`$s`, `_$s`, `$S`, `_$S`, `_T0`) |
| `src/macho_meta_query.rs` | Reading an opened image, and the answers of the `metadata` query |

## Observed and inferred

Observed: section contents, names, selectors, type encodings, method / ivar / property / protocol tables, class and super references, ivar offsets, Swift descriptors, field records and mangled names. Inferred: that a method IMP or a Swift access function starts a function (the start is the runtime's contract, the extent comes from discovery), and which code sends a selector (from the reference index).

Every record carries `complete`, `partial`, `failed` or `unsupported` and a bounded list of problems. A whole answer is `partial` when any record is.

## Bounds

Sections copied: at most 32 MiB each and 192 MiB together, and only when the image has an `__objc_*` or `__swift5_*` section. Lists: 65,536 entries per method / ivar / property / field list, 262,144 classes, categories, protocols or Swift records per section, 2,000,000 methods in all. Superclass chains: 64 links with a visited set. Swift parent chains: 32 links. Demangling: 4,096-byte names, 16,384 nodes, print depth 96. Every read is a slice of a copied section, so a hostile offset can only miss. An image of a dyld shared cache also points outside of its sections; those reads go to the files of the view, are bounded in the same way, and miss when no file holds the address ([shared caches](dyld-shared-cache.md)).

## Names

Method IMPs are named `-[Class selector]`, `+[Class selector]` and `-[Class(Category) selector]`; `__objc_stubs` entries are named `objc_msgSend$selector`. A symbol table name at the same address wins. Metadata cannot name a category whose methods the compiler merged into the class's own list. In the function index these names carry the evidence `objc_metadata`. Swift type metadata access functions (`type metadata accessor for Module.Type`) and the `__swift5_entry` function (`main`) are named the same way where no symbol names them, with the evidence `swift_metadata`. A relative method list's name offset is read only when it points into `__objc_selrefs` (objc4 off the shared cache); a list flagged with shared-cache selector offsets (`0x40000000`) is reported as a problem, not read. Swift symbols are demangled wherever symbol names are shown (`symbols::demangle`); a name with a production the demangler does not cover keeps its raw form.

From sweep v136, the discovery of a Mach-O arm64 sweep starts a function at each of these addresses, as the function index does: a method implementation or metadata access function that no decoded call, symbol or `LC_FUNCTION_STARTS` entry reaches is still a sweep candidate, with the evidence `macho_objc_metadata` or `macho_swift_metadata`. Plans made before v136 keep their candidates and sweep ids. The discovery the function index and the code index are built from does not seed these starts (the function index adds them from its own read of the metadata), so those indexes are unchanged.

From sweep v143, that discovery also starts a function at each function-entry row of the compact unwind index (`__TEXT,__unwind_info`), with the evidence `unwind_table`. Each row starts a function, whether or not anything calls it directly, but not every function has a row of its own: ld64 merges neighbouring functions with the same encoding and no LSDA into one row, so a stripped image's rows can start only a part of its functions. The rows are read from the index and its second-level pages; a row whose LSDA descriptor cannot be matched still starts a function. Plans made under v136 keep their candidates and sweep ids.

From sweep v148 (v149 for arm64e.x1 inputs), the index is read as libunwind reads it. A linker writes one row for each symbol of a function, so an alias has a row at the same function offset as the function it names: macOS 27's dyld has nine such runs (`_memcmp`, `_bcmp` and `__platform_memcmp` share 0x4570) and xpcproxy one. Every profile before v148 took a repeated offset for a malformed index and refused the whole index: no function had cleanup metadata, so every function of the image was partial ("invalid compact-unwind function ordering or personality index"), and discovery had neither the index's starts nor the inline-data screen, which needs them. v148 reads a run as its last row, as libunwind's lookup does (`UnwindCursor::getInfoFromCompactEncodingSection` takes the last row whose offset is at most the address), and that row owns the LSDA. Offsets that decrease, rows outside their first-level range, unaligned offsets and personality indexes past the array are still refused, each with its own reason. Plans made under v117 and v147 keep their candidates, graphs and sweep ids. Arm64 and arm64e fileset and non-sparse dyld views keep v117. New arm64e.x1 fileset and dyld views, including sparse x1 views, use v147. Neither profile reads the index.

## Message sends

See "Objective-C message sends" in `docs/pseudocode-semantics.md`.

## The `metadata` query

`zword metadata <path-or-id> --kind K [--name N] [--filter F] [--offset O --limit L] [--methods M]` and the MCP tool `metadata` return one answer per call.

| kind | answer |
| --- | --- |
| `summary` | counts of classes, categories, protocols, selector / class / super references, stubs, Swift records; declared list sizes; image info |
| `classes` | paged rows with class names, addresses, counts and observed method samples, `filter` by substring |
| `categories`, `protocols`, `selectors` | paged rows, `filter` by substring |
| `class` | one class: methods (name, IMP, types, signature; category methods included), ivars with offsets, properties, protocols, superclass chain with a cycle flag |
| `protocol` | one named Objective-C protocol: paged required and optional methods with base types and observed `extended_types`, including block reply argument types when present |
| `imp` | the IMP of `-[Class sel]`, `+[Class sel]` or `-[Class(Category) sel]` |
| `senders` | the selector's selector references and stubs, the classes implementing it, and the references to those slots and stubs from the reference index |
| `swift_types`, `swift_protocols`, `swift_conformances` | paged rows |
| `swift_type` | one Swift type: fields with demangled types, superclass, vtable, overrides, conformances |
| `demangle` | one Swift symbol, `demangled`, `partially_demangled` or `not_swift` |

Class lists show up to three methods per class by default, with instance methods before class methods. Set `methods` to any value from 0 to 32. Zero restores the compact rows with method counts. Larger samples may reduce the number of classes on the page. Each sampled method has a selector and its implementation address when available. A selector longer than 256 bytes is marked `selector_truncated`. For the complete selector or type encoding, request `kind: "class"` by name. When available, `methods_next_offset` continues in that query through the class's remaining methods and category methods.

Lists inside one answer row (ivars, properties, protocols, selectors of a protocol, Swift fields, vtables, overrides) are cut to 256 rows. `truncated` gives each cut list's full length.

For a protocol method with an Objective-C block argument, `types` can contain only `@?`. The `protocol` detail query also reports `extended_types` when `protocol_t::extendedMethodTypes` supplies it. This raw encoding preserves the block signature; it is observed metadata, not a guessed function prototype. Zword reports a partial protocol record if that array is present but cannot be read or aligned with the method lists.

Parsed metadata is kept per process (four images); it is not persisted in the store: reading it takes one pass over the metadata sections.

## Chained fixups

In an image with loader fixups (`LC_DYLD_CHAINED_FIXUPS` or `LC_DYLD_INFO` opcodes), a pointer slot holds a chain entry or a placeholder. `pointer_source` reads such slots through the decoded fixup table of `src/macho_fixups.rs` (`FixupPointers`): a rebase gives its target and, on arm64e, its signing key and discriminator; a bind gives the imported symbol (`_OBJC_CLASS_$_NSObject` becomes the superclass `NSObject`). When the table is partial, a slot it does not list is reported unreadable instead of being taken at its stored value; when it failed or is missing, the answer is `unsupported` with only the observed section facts (declared list sizes, stub addresses).

## Verification

- `tests/objc_metadata.rs`: a synthetic arm64 / x86-64 Mach-O with classes, a metaclass, relative and absolute method lists, an ivar, a property, a protocol, a category, the Swift-class bit, a self-superclass cycle, selector / class / super references and `objc_msgSend$` stubs; hostile counts and pointers.
- `tests/swift_metadata.rs`: a synthetic Mach-O with every `__swift5_*` record kind, symbolic references, a class vtable and override table; hostile counts and parent cycles. Synthetic coverage does not establish real-app completeness; a public real-artifact check needs an independently obtained input and an original-byte-qualified receipt.
- `tests/swift_demangle.rs`: demangler productions with expected text derived from `Mangling.rst`.
- `src/objc_send_tests.rs`: message-send printing in the native pipeline.
- Real artifact: `cargo test --release --lib objc::real_artifact -- --ignored` with `ZWORD_OBJC_REAL=<Mach-O>` dumps the parse for a locally acquired image. Compare its classes, methods, stubs and fixups with the original bytes and an independent reader. Earlier private-artifact results are not a public coverage claim; see [evidence status](../benchmarks/evidence-status.md).
