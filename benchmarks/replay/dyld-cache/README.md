# Check an arm64e.x1 dyld shared cache receipt

Use Python 3.8 or newer with its standard library. Set `ZWORD` to a trusted
Zword CLI executable and `SHA256` to its independently trusted lowercase
SHA-256. Set `MAIN` to the main x1 file in a private local directory containing
its companion files. The expected signature is `dyld_v1arm64ex1` followed
by a NUL byte. Keep the executable and the directory unchanged. Keep firmware
private.

```sh
python3 test_dyld_receipt.py
python3 dyld_receipt.py --zword "$ZWORD" --zword-sha256 "$SHA256" "$MAIN" > receipt.json
python3 dyld_receipt.py --zword "$ZWORD" --zword-sha256 "$SHA256" --check receipt.json "$MAIN"
```

The script verifies the CLI digest before launching it. It uses a fresh
temporary store and runs only `--version`, `dyld-cache … info` and unfiltered
`dyld-cache … images`. It caps each reply at 16 MiB while reading it and
allows 300 seconds per call. It never imports a family or selects an image.

Each run hashes the main file, subcaches named by its table and a separate
`.symbols` file when its UUID is declared. Other neighbors such as `.atlas`
and `.map` are outside the receipt. The script checks source identity, size
and timestamps for changes during the run. Use stable regular files without
symlinks or reparse points. These checks provide no isolation from writers.
The first receipt records the supplied inputs. `--check` requires the entire
receipt to match, including the CLI version and all input hashes. A different
executable, changed family, inconsistent reply or invalid receipt fails the
check. A digest match alone does not establish firmware provenance.

## Reading the receipt

A successful command can record a partial or unsuccessful CLI result.
Read each status separately.

- `info_status` is the CLI summary status. A CLI `failed`, `error` or
  `unsupported` summary has null `structure` and unknown admission.
  In `sources`, a missing declared file has null size and digest. An existing
  file that the CLI rejected has a digest and `admitted: false`.
- For admitted files the script checks roles, indices, paths, UUIDs,
  lengths and x1 headers. It compares ordinary and slide mapping tables
  with CLI metadata. Unknown slide mapping flags require a partial summary.
  `slide_v5` counts matching version 5 table headers. `local_symbols`
  describes table availability. Its image count uses the distinct 64-bit
  VM offsets in the local symbol entries. Repeated offsets count once.
- `tpro` separates the number of declared and reported ranges from the
  number and bytes with matching backing. The script checks each reported
  range against the main table and each resolved backing against the admitted
  mapping, including its flags, protections, source and file offset. A TPRO
  table in a companion file requires a partial summary.
- `inventory` checks each image index, address and install name against the
  main table, 512 rows at a time, up to one million rows and 64 MiB of
  UTF-8 names. It checks the
  continuation on every page, then asks for an empty page at the declared
  count. `pages` counts data pages. `terminal_checked` records that extra
  check. `cpu_pairs_checked` counts embedded Mach-O headers checked against
  the x1 CPU type and subtype at mapped image addresses. A missing or
  rejected data subcache can leave a complete inventory with fewer mapped
  headers than rows. A missing `.symbols` file alone cannot explain a gap.
- A declared count of zero or over one million yields a partial inventory
  when both CLI replies report the corresponding limit. A failed page keeps
  the CLI failure status and the counts from already checked pages. Neither
  case sets `terminal_checked`, even if only the empty page failed.

The receipt excludes file paths, UUIDs, install names, addresses, diagnostic
text and firmware bytes. These checks cover on-disk structures and the
reported inventory. They do not verify signatures, runtime protections,
decoded pointers, Objective-C metadata, recovered functions, symbol names or
whole-cache decompilation.
