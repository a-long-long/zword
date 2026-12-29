# Containers, firmware, apps and bytecode

Most container work needs no separate steps: add `image` to an analysis tool (see the table in SKILL.md). This page covers listing members, the Apple table tools, and formats with their own tools. On the compact catalog, every tool named here except `inspect_artifact` and the one-call tools is called through `invoke_tool` or `invoke_read_tool`. A tool whose schema names only `binary_id` also accepts `path` and `image`, resolves them to that ID first, and reports `resolved_input`.

## Unfamiliar files

1. `inspect_artifact {"path":"…","offset":0,"limit":8}` shows the observed `kind` and members, slices, segments or payload ranges. A plain executable needs no inspection: its import already reports `entry` and `image_base`.
2. Follow the reported support status. ZIP, IPSW, IPA and APK files list member indexes (`name_contains` filters); universal Mach-O files list slices; IMG4/IM4P list payload ranges; ISO 9660 and Xbox discs list directory entries.
3. To work on a member step by step instead of with `image`: `materialize_member {"binary_id":"…","index":N}`, then inspect the returned child `binary_id`. Others: `materialize_slice`, `select_macho_slice`, `select_fileset_image`, `materialize_img4_payload`, `decode_img4_payload`, `materialize_dmg_volume`.
4. Keep the `origin_id` a materialization returns: `read_child_origin` reopens the child's original coordinates later.

An archive given by path with `image` is read in place: only the selected member is copied into the store.

## Kernelcaches

- One call per question: `decompile {"path":"kernelcache.release.v53","image":"com.apple.kernel","name":"_read","budget_ms":60000}`. The same `image` works inside an IPSW: `"image":"kernelcache.release!com.apple.kernel"`.
- Tables: `kernelcache {"path":"…","view":"syscalls"}`. `view` is `summary` (default), `kexts`, `syscalls`, `mach_traps`, `mig`, `classes`, `names`, `find`, `pointer` or `callers`; filter with `kext` and `query`; page with `offset` and `limit`.
- `kernelcache_select_kext {"path":"…","kext":"com.apple.iokit.IOSurface"}` returns a `binary_id` for the one-call and sweep tools.
- Names from `sysent`, Mach traps, MIG and IOKit tables are inferred: check `name_inferred_from` and `name_confidence`. Pseudocode keeps the `sub_<address>` heading for an inferred name. Use `find_function` with `"contains":true` to list candidates.
- Large kernels need `"budget_ms":60000` the first time, or a repeat on `preparing`.

## dyld shared caches

- One call per question with the cache path and `image` (an install name or its last component). Subcaches beside the cache are read with it. This opens a sparse view that keeps only verified ranges; `image_selection.store_copy` reports the bytes kept. A query can be `partial` when it needs ranges outside the view.
- Tables: `dyld_cache {"path":"…","action":"…"}` with `action` `info`, `images`, `image`, `symbols`, `exports`, `resolve`, `pointers`, `callers`, `callees`, `strings`, `stubs`, `objc` or `select`, plus `image`, `query`, `address`, `function`, `exact`, `cross_image`, `cursor`, `offset`, `limit`.
- Objective-C classes of a cache image: `dyld_cache {"path":"dsc/dyld_shared_cache_arm64e","action":"objc","image":"CoreLocation","limit":256}`. `metadata` on a cache image does not yet read class names (its rows have `name: null`).
- `action: "select"` defaults to importing whole backing files; set `"sparse":true` (and `max_cache_bytes`) to keep verified ranges only, then pass the returned `binary_id` to the one-call tools.

## Universal Mach-O and filesets

- `image` takes a slice index or `x86_64`, `arm64`, `arm64e`. Without it, a universal file is analysed through a default slice, and `image_selection` says which.
- Fileset (kernel collection) members: page `observed.macho_fileset.entries` from `inspect_artifact`, then `select_fileset_image` with the entry's `ordinal` for a member `binary_id`.

## Apple firmware and platform containers

- `apple_firmware` takes `operation` and `binary_id`: `inspect`, `components`, `sep_apps`, `iboot_symbols`, `devicetree`, `trustcache`, `im4m`, `decrypt` or `select`. `select` returns a `binary_id` that works with `find_function`, `decompile`, `xrefs`, `callers`, `callees` and the sweep tools. The load base of a raw image, its code/data layout and its labels are inferred and carry their evidence.
- `apple_platform` takes `operation` and `binary_id` for IPSW and OTA components, AEA, pbzx, Apple Archive, UDIF, RTKit firmware and APFS volumes, snapshots and files.
- Decryption uses only keys the user supplies (`iv_key` for `decrypt`; `aea_key` or `aea_private_key` for AEA). Zword never fetches keys. Do not guess or search for keys yourself: ask the user.

## Android, Java, .NET and WebAssembly

Start the server with `--tools core,bytecode` for direct schemas, or use `invoke_tool` from the compact catalog.

- **Android method by name:** `find_dex_methods {"path":"app.apk","name":"onReceive"}` (add an exact `class_descriptor` such as `"Lcom/example/Receiver;"` to narrow it). Pass the row's `binary_id`, `class_index` and `method_index` to `decompile_dex_method`, then read the saved lines with `read_dex_decompilation` and its `artifact_id`. Follow `next_offset`, then `next_member_offset` as `member_offset` for more DEX members.
- **Whole DEX:** `prepare_dex_sweep`, then `run_dex_sweep_slice` with both IDs and `"all":true`; poll `dex_sweep_progress`.
- **Native code in an APK:** entries under `lib/` are ELF files: materialize the member and use the native tools. `android_jni_binding` matches a DEX native method declaration to an exact named ARM64 or x86-64 ELF export; runtime resolution stays unknown.
- **APK resources:** materialize `resources.arsc` and pass its `binary_id` to `android_resources`.
- **Java:** materialize a class member, page its methods with `inspect_artifact`, then `decompile_jvm_method` with `binary_id` and `method_index`, and `read_jvm_decompilation`.
- **.NET:** `inspect_artifact` lists MethodDef tokens under `observed.clr`; `decompile_cil_method` takes `binary_id` and a hexadecimal `token`; `read_cil_decompilation` pages the result.
- **WebAssembly:** `decompile_wasm_function` takes `binary_id` and a module function `index`; `read_wasm_decompilation` pages the result.

Each format has its own sweep tools (`prepare_*_sweep`, `run_*_sweep_slice`, `*_sweep_progress`, `read_*_sweep`).

## Discs and console executables

- ISO 9660: page `observed.iso9660.entries`; original Xbox discs: `observed.xdvdfs.entries`. Pass a member index to `materialize_member` and inspect the child.
- A PlayStation 1 disc names its executable in `SYSTEM.CNF`: materialize it and read it with `read_artifact_bytes`.
- A Wii U `.rpx` or `.rpl` needs no materializing: import it and sweep or `decompile` it. File offsets in answers count in the image zword lays out (`file_offset_base: "wiiu_rpx_layout"`), and imported functions are stubs zword synthesizes.
- An Xbox XBE child reports `observed.xbe.entry`: pass it to `decompile` with `"assume_entry":true`, or sweep the child.
- A PlayStation Vita VPK is a ZIP: materialize `eboot.bin` or a `.suprx` module and use the child like any executable. `observed.vita` lists its imports and exports by library and NID; an encrypted SELF is `unsupported`. Pass the text of a user's VitaSDK NID database (YAML) to `import_annotations` as `document` to name them.
- `--tools core,console` (or `core,materialize_member,read_artifact_bytes,read_child_origin`) exposes these tools directly.

## Raw firmware without headers

From the CLI, a Cortex-M flash dump with its vector table at offset zero:

```sh
zword firmware inspect flash.bin --arch cortex-m --base 0x08000000
zword firmware select flash.bin --arch cortex-m --base 0x08000000
```

`select` prints a view whose `binary_id` and `view.entry` go to `zword analyze-id` and `zword read`. For raw Motorola 68000-family images use `--arch m68k` (or `m68020`) with `--entry` or `--vectors`; a Sega Mega Drive ROM needs no options.

A Game Boy Advance ROM (`.gba`) needs no selection: import it and use `decompile`, `find_function` and the sweep tools on it. When its pseudocode calls RAM addresses such as `sub_3000000`, find the copy in the start-up code (a loop, DMA or `CpuSet` with a ROM address, a RAM address and a size) and select a view that maps it: `apple_firmware` with `{"binary_id":"…","operation":"select","map":["0x8012340:0x3000000:0x1a0"]}`, or `zword firmware select game.gba --map …`. `"arch":"gba"` opens a ROM whose header is not recognized. An answer with `load_address_warning` is about a multiboot program mapped at the wrong address: select it with `"base":"0x2000000"`.

A plain DOS `.EXE` needs no selection either. A DOS `.COM` file has no header: only when you know it is one, declare it with `apple_firmware` `operation: "select"`, `arch: "com"`, and use the returned `binary_id`. Addresses are `(segment << 16) | offset`, with segment 0 of the file at 0x1000. A function that calls something is always `partial`.
