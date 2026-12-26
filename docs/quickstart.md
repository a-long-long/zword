# Zword quickstart

Try the [desktop preview](#desktop-preview) or choose the [engine archive for your operating system and CPU architecture](install.md#prebuilt-binaries) for the terminal and MCP walkthrough.

The walkthrough uses an existing, small native executable you are authorized to analyze. A linked x86-64 or AArch64 ELF, PE32+, or Mach-O is a suitable first sample. Zword inspects and analyzes the file on disk without executing it. A partial result can still contain useful evidence. Check unexplored ranges and the saved instruction graph before drawing conclusions about missing code.

## Desktop preview

`zword-gui` starts the matching `zword-mcp` 0.2.5 server for you. You can skip the manual server setup below.

- **Windows.** Get the separate desktop preview from the 0.2.5 release. Keep `zword-gui.exe` and `zword-mcp.exe` together and open `zword-gui.exe`. The preview is unsigned, so SmartScreen will warn you. If you trust the download, choose **More info** → **Run anyway**.
- **macOS and Linux.** [Build the GUI and server from source](install.md#desktop-preview) in the same directory, then run `./gui/target/release/zword-gui` from the source root.

1. Choose **Open a binary…** or drag your sample onto the window. Zword stages a private copy of the file for analysis.
2. Select a function and click a pseudocode line to highlight the instructions it cites. Compare the inferred code with the original bytes and check the function's status.
3. Open **References** to follow a call, or choose **Analyze** to sweep the whole binary in the background.

See the [desktop walkthrough](../gui/README.md) for navigation, annotations and shared sessions.

## Verify and extract the archive

Put the archive and its checksum file in the same directory. GitHub Releases supplies an external `SHA256SUMS` covering the release archives. A GitHub Actions build artifact supplies an external `<archive>.sha256` for that archive. Run the example from the download directory with the archive filename you received. Each archive extracts into a new directory named after the archive without its extension. On a digest mismatch, get a fresh copy from the release provider before extracting it.

For public releases, the signed build attestation also binds the archive to the release tag and source commit. [Check public provenance before extraction](install.md#checking-a-public-archives-provenance)

### Windows PowerShell

```powershell
$archive = 'zword-v0.2.5-x86_64-pc-windows-msvc.zip'
$checksums = 'SHA256SUMS' # For a GitHub Actions artifact, use "$archive.sha256".
$expected = @(Get-Content -LiteralPath $checksums -ErrorAction Stop | ForEach-Object {
    $digest, $file = $_ -split '  ', 2
    if ($file -ceq $archive) { $digest }
})
$actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256 -ErrorAction Stop).Hash
if ($expected.Count -ne 1 -or $expected[0] -notmatch '^[0-9a-f]{64}$' -or $actual -ne $expected[0]) {
    throw 'Archive SHA-256 verification failed'
}
$root = [IO.Path]::GetFileNameWithoutExtension($archive)
if (Test-Path -LiteralPath $root) {
    throw "Extract from a directory without an existing $root"
}
Expand-Archive -LiteralPath $archive -DestinationPath . -ErrorAction Stop
Set-Location -LiteralPath $root -ErrorAction Stop
.\zword.exe --version
.\zword-mcp.exe --version
```

### Linux or macOS shell

```sh
archive='zword-v0.2.5-x86_64-unknown-linux-gnu.tar.gz'
checksums='SHA256SUMS' # For a GitHub Actions artifact, use "$archive.sha256".
expected=$(awk -v name="$archive" '$2 == name { print tolower($1) }' "$checksums") || exit 1
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$archive") || exit 1
else
    actual=$(shasum -a 256 "$archive") || exit 1
fi
if ! printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || [ "${actual%% *}" != "$expected" ]; then
    printf '%s\n' 'Archive SHA-256 verification failed' >&2
    exit 1
fi
root=${archive%.tar.gz}
if [ -e "$root" ] || [ -L "$root" ]; then
    printf '%s\n' "Extract from a directory without an existing $root" >&2
    exit 1
fi
tar -xzf "$archive" && cd "$root" || exit 1
./zword --version
./zword-mcp --version
```

### Earlier local beta archives

Local archives named `zword-0.1.0-beta.N-<os>-x86_64.zip` use a different layout. Verify the ZIP against its external `.sha256`, then extract it into a new directory with `Expand-Archive` or `unzip`. The executables, `release.json`, and an internal `SHA256SUMS` are at the extraction root. That internal manifest covers files inside the ZIP. It is separate from the GitHub Releases checksum file for downloads.

New local archives built with `zword-release` also include the root `LICENSE` and `THIRD-PARTY-NOTICES.txt`. Both files are recorded in `release.json` and `SHA256SUMS`.

## Start a local MCP server

From the extracted directory, create `samples` and copy your executable into it. Use its actual filename in the import step. Keep `samples` scoped to files all clients of this server may read. The commands below share one writable `zword-store` with the CLI. On Windows, extract under a trusted owner-controlled directory and use a new empty store root there, or substitute a private path under `%LOCALAPPDATA%` for every `--store` argument. Zword checks the store ACL before using it and can refuse a location it cannot make private safely.

Windows PowerShell

```powershell
New-Item -ItemType Directory -Path samples -Force | Out-Null
# Copy your authorized sample into samples before importing it.
.\zword-mcp.exe --listen 127.0.0.1:8765 --jobs 4 --sweep-jobs 3 --store zword-store --import-root samples
```

Linux or macOS shell

```sh
mkdir -p samples
# Copy your authorized sample into samples before importing it.
./zword-mcp --listen 127.0.0.1:8765 --jobs 4 --sweep-jobs 3 --store zword-store --import-root samples
```

In your MCP client, choose **Streamable HTTP** and connect to `http://127.0.0.1:8765/mcp` with the header `Authorization: Bearer TOKEN`, where `TOKEN` is the bearer token the server prints on standard error at start-up. You can set `ZWORD_MCP_HTTP_TOKEN` to keep a token across restarts. On Unix, `--http-token-file FILE` also accepts a regular file with no group or other access (for example, `chmod 600 FILE`); Windows token files are currently refused because their ACLs are not verified. Point additional local clients at the same URL to share the store and worker pool. If the port is in use, choose an unused loopback port and change the URL to match.

For stdio, configure your client to launch the absolute path to `zword-mcp.exe` or `zword-mcp`. Supply `--store` and `--import-root` with the absolute paths to `zword-store` and `samples`, and omit `--listen`. The client manages that process. Use the shared HTTP server for a single worker pool across several clients.

## Ask one question in one call

Each command takes the sample's path relative to the shell's working directory. Run these from the extracted directory. The examples use the same `zword-store` directory as the MCP server above. The first command imports the file and returns its binary ID. Use function names and addresses from your own result for the follow-up commands.

```sh
./zword find-function samples/app.elf main --store zword-store
./zword function-at samples/app.elf 0x401136 --store zword-store
./zword decompile samples/app.elf main --text --store zword-store
./zword callers samples/app.elf main --store zword-store
./zword callees samples/app.elf main --store zword-store
./zword xrefs samples/app.elf 0x401136 --store zword-store
./zword find-string samples/app.elf "usage:" --store zword-store
```

By default the commands return a JSON document with a `status` and the sample's `binary_id`. The `decompile --text` example prints just the pseudocode. Pass the ID instead of the path in later commands. On `status: "preparing"`, run the same command again or wait for the index with `zword prepare samples/app.elf --store zword-store --wait`. The same seven questions are the MCP tools `find_function`, `function_at`, `decompile`, `callers`, `callees`, `xrefs`, and `find_string`.

For [C export](cli-reference.md#export-one-native-function-as-c), replace `--text` with `--emit-c` in the CLI example. Treat the result as untrusted text for inspection. Check the opening comment for partial analysis.

## Import, sweep, and read a saved function

In the client's MCP tool interface, send the arguments shown below as JSON objects. Replace `BINARY`, `SWEEP`, `ADDRESS`, `GRAPH`, and `PSEUDOCODE` with the exact values returned in earlier steps.

| Tool | Arguments and result |
| --- | --- |
| `import_artifact` | `{"path":"sample.exe"}` using the real filename relative to `samples`. Save the returned `binary_id` as `BINARY`. |
| `inspect_artifact` | `{"binary_id":"BINARY","offset":0,"limit":8}` to check the artifact type and architecture. |
| `prepare_sweep` | `{"binary_id":"BINARY"}` to discover native function candidates. Save the returned `sweep_id` as `SWEEP`. |
| `run_sweep_slice` | `{"binary_id":"BINARY","sweep_id":"SWEEP","max_candidates":8}`. Repeat until `pending` is zero. |
| `read_sweep_page` | `{"binary_id":"BINARY","sweep_id":"SWEEP","offset":0,"limit":8}`. Find a row with both pins in its `result`. Save `result.address` as `ADDRESS`, `result.graph_artifact_id` as `GRAPH`, and `result.decompilation_artifact_id` as `PSEUDOCODE`. |
| `read_function` | `{"binary_id":"BINARY","address":"ADDRESS","artifact_id":"GRAPH","offset":0,"limit":4}` to read instruction bytes and graph blocks. |
| `read_decompilation` | `{"binary_id":"BINARY","address":"ADDRESS","artifact_id":"PSEUDOCODE","offset":0,"limit":16}` to read pseudocode lines and their provenance. |

Use the hexadecimal virtual address as returned by MCP, including its `0x` prefix. Each page view has its own `next_offset`. Pass that value in the next call to the same tool until it is `null`. Keep using the same artifact ID throughout each read. For a different file type, see the analysis commands in the [README](../README.md).

## Start with an unfamiliar file

Use `import_artifact` and `inspect_artifact` before choosing an analysis tool. Follow the observed `kind` and any reported support status. For an ISO 9660 or original Xbox disc, page `observed.iso9660.entries` or `observed.xdvdfs.entries` and pass a returned index to `materialize_member`. Re-inspect the returned child for the executable format and mapped entry before analyzing it. [Agent workflow](agent-workflow.md)

On a PlayStation 1 disc, materialize the catalog's `SYSTEM.CNF` member first. Read the saved child with `read_artifact_bytes` using its `binary_id`. Decode the base64 reply and follow `next_offset` to read more bytes if needed. The original `BOOT` line names the executable to select from the catalog. Inspect that executable, use its observed entry with `analyze_function` and `decompile_function`, or prepare a whole sweep with its child ID. Keep the `origin_id` to reopen the original directory record and sector coordinates later.

For a disc member with an `xa_stream` record, materialize the encoded child, list its available audio channels with `inspect_xa_audio`, and use `decode_xa_audio` to get a PCM WAV child. The corresponding CLI commands are `inspect-xa-audio` and `decode-xa-audio`. [Agent workflow](agent-workflow.md)

For a PlayStation 2 R5900 ELF, `inspect_artifact` exposes the original ELF flags and mapped instruction ranges in `observed.r5900_elf`. Use the original mapped entry for targeted analysis or pass the ELF's ID to `start_sweep`. Check the saved coverage before treating pseudocode as complete. [Agent workflow](agent-workflow.md)

For a PlayStation 3 Cell ELF, use `preview_native_entry` for the mapped entry. If you use a reduced tool list, include `--tools core,console,preview_native_entry`. The PPU `image.entry` identifies a descriptor, and `ps3_ppu_elf.entry_descriptor.code_address` identifies its code. SPU executable addresses are relative to its local store. [Agent workflow](agent-workflow.md)

On an original Xbox disc, select an XBE member such as `/default.xbe`. Start from the inspected child's `observed.xbe.entry` or sweep the child ID. Its origin records the exact byte range in the disc. Its inspection pages show section mappings, kernel ordinal slots and supported named exports. Pass an observed export name to `find_function` or `decompile`.

If you run the server with a reduced tool list, add `materialize_member`, `read_artifact_bytes`, `read_child_origin`, and the analysis or paging tools you use. [Client setup and tool groups](quickstart-agents.md)

## Read the pins offline

Stop the MCP server and open a shell in the extracted directory. The CLI can read the same saved pages from `zword-store` without an MCP client or access to the original sample path. Substitute the saved values on each line. On Windows, use `.\zword.exe` in place of `./zword`.

```sh
./zword read BINARY ADDRESS --artifact-id GRAPH --store zword-store --limit 4
./zword read-decompilation BINARY ADDRESS PSEUDOCODE --store zword-store --limit 16
```

Both commands return JSON. Pass `--offset` with the corresponding view's `next_offset` to continue. Keep the store and saved IDs together when transferring results. A pin identifies a saved artifact within the store.

## Upgrade a beta store

This procedure describes migration from an earlier local beta archive to beta.2.

Stop all writers to the old store and wait for their processes to exit. Record the binary and sweep IDs and the pinned addresses and artifact IDs you use. Extract the new archive into its own directory. Copy the entire old store to a new path for the upgraded build. Keep the stopped original store available for the older executable.

Windows PowerShell, from the new installation directory

```powershell
Copy-Item -LiteralPath 'C:\path\to\old-store' -Destination 'zword-store-beta2' -Recurse -ErrorAction Stop
.\zword.exe sweep-progress BINARY SWEEP --store zword-store-beta2
.\zword.exe read-decompilation BINARY ADDRESS PSEUDOCODE --store zword-store-beta2 --limit 16
```

Linux shell, from the new installation directory

```sh
cp -a -- /path/to/old-store zword-store-beta2
./zword sweep-progress BINARY SWEEP --store zword-store-beta2
./zword read-decompilation BINARY ADDRESS PSEUDOCODE --store zword-store-beta2 --limit 16
```

Choose a destination that does not yet exist. On Windows, place the copied store under a trusted owner-controlled parent and verify that the destination ACL is private before opening it with Zword. Start the new MCP process with `--store zword-store-beta2`. For a beta.1 sweep with pending work, continue using its original binary and sweep IDs. The old plan keeps its analysis profile and pins. To use beta.2's current native profile, prepare a new sweep for the same binary and keep its new ID alongside the old one. See the [MCP agent workflow](agent-workflow.md) for saved result integrity checks and data navigation.

## Share work and recover

- Prepare one plan and share the same `binary_id` and `sweep_id`. Each client can submit its own `run_sweep_slice` calls. Start with about as many active slice clients as sweep workers.
- If a call reports `busy`, or returns `processed_this_call: 0` with `pending` above zero, pause briefly before retrying. Other clients may hold the remaining claims. Use `sweep_progress` with both IDs to see durable counts.
- After an interruption, restart against the same store path and continue with the original sweep ID. Work already running can finish after a client disconnects. Read progress before resubmitting work. Completed pages and pins can be reopened by ID.
- Review `partial`, `unsupported`, or `failed` entries and their diagnostics or error details. A sweep with zero pending candidates has handled its planned work. Check `read_sweep_ranges` with the same IDs to see unexplored executable ranges. Candidate starts and pseudocode can include inferred information. Use pinned instruction bytes to check important claims.
