# Check a kernelcache receipt

Use Python 3.8 or later with its standard library. Set `ZWORD` to a trusted
Zword CLI executable and `CACHE` to a local kernelcache or kernel collection.
Keep both files unchanged. Run from this directory and keep firmware and
temporary files private.

```sh
python3 test_kernel_receipt.py
python3 kernel_receipt.py --zword "$ZWORD" "$CACHE" > receipt.json
python3 kernel_receipt.py --zword "$ZWORD" --check receipt.json "$CACHE"
```

Each run hashes the input and CLI, records the CLI version and uses a fresh
temporary store. The script checks every unfiltered `kernel --view kexts`
page against the summary, then reopens the summary in a new process and
requires the same result with reused analysis. `--check` compares the entire
receipt, including the executable digest. A mismatch or invalid reply exits
with an error. The script limits the size of each reply while reading it.
Leave space for the temporary store.

Read `summary_status` even after a successful run. An initial `unsupported`,
`failed` or `error` reply without a result yields a null `structure`. Otherwise
`structure` reports the layout, architecture, CLI-reported IM4P decoded
identity when present, analysis status, member counts and fixups.

- Member counts cover reported rows. The image count includes the kernel
  when present. In filesets, the exact identifier `com.apple.kernel` marks
  kernel rows. A fileset can have none. `by_evidence` distinguishes load
  commands and plist metadata from header scans and naming by convention.
  Merged prelink records use plist identities with inferred code ownership.
- Fixup counts describe decoded slots. A missing count is unknown. For
  threaded rebases, `warning_count` counts reported warning entries when the
  CLI supplies the list. Duplicate starts can leave warnings with zero cut
  chains. The receipt omits warning text, paths and member names.

The script checks the reported IM4P snapshot path against the store and
decoded digest without opening that path. The expansion limit applies only
to wrapped images. This check cannot independently verify decoded bytes,
omitted members, pointer targets, signatures or whole-cache decompilation
coverage.
