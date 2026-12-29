# Desktop development

## Build and run

Start at the repository root. On Windows, put the MinGW-w64 bin directory on PATH.

```powershell
$env:PATH = "C:\path\to\mingw64\bin;" + $env:PATH
cd gui
cargo +stable-x86_64-pc-windows-gnu build --locked --release --bin zword-mcp --manifest-path ../Cargo.toml --target-dir target
cargo +stable-x86_64-pc-windows-gnu build --locked --release --target-dir target
target\release\zword-gui.exe C:\Windows\System32\notepad.exe
```

macOS (Apple silicon or Intel) and Linux:

```sh
cd gui
cargo build --locked --release --bin zword-mcp --manifest-path ../Cargo.toml --target-dir target
cargo build --locked --release --target-dir target
target/release/zword-gui /path/to/a/copy/of/a/binary
```

On Linux the build needs only a C linker (`build-essential` on Ubuntu,
`gcc` on Fedora): Wayland, X11, EGL/GL and xkbcommon are loaded at run time,
and the file dialogs go through the desktop portal (no GTK). A desktop
install normally has the run-time libraries already; on a minimal one:

```sh
# Ubuntu / Debian
sudo apt install build-essential libxkbcommon-x11-0 libx11-xcb1 libxcursor1 libxrandr2 libxi6 libegl1 libgl1 libwayland-egl1 xdg-desktop-portal-gtk fontconfig
# Fedora
sudo dnf install gcc libxkbcommon-x11 libXcursor libXrandr libXi mesa-libEGL mesa-libGL libwayland-egl xdg-desktop-portal-gtk fontconfig
```

Run `zword-gui [FILE... | --attach SESSION] [--select ADDRESS] [--line N] [--filter TEXT] [--panel PANEL] [--string-query TEXT] [--server PATH] [--store DIR] [--profile DIR] [--screenshot OUT.png]`.
Use `--panel callers|callees|strings|hex|annotations` to capture a specific
panel. `--screenshot` waits for the initial selection and requested panel,
saves a PNG, and exits. `--server` and `--store` apply only to that launch. `--profile DIR` (or
`ZWORD_GUI_PROFILE_DIR`) keeps the saved settings, workspace and import
staging in one absolute directory instead of the user's profile, for tests
and QA runs.

Scripted desktop QA (`ZWORD_GUI_QA_SCRIPT=FILE`: keys, clicks, menu
commands and window screenshots fed through egui's input path) is only in
builds with the `qa` feature: `cargo build --release --features qa`, and
`cargo test --features qa` for its tests. A default build ignores the
variable and says so in the log.

The engine answers with `refinement` only while a binary has no function
index, and the desktop lists functions before it decompiles one, so a
scripted session cannot get that state from a real server. In a `qa` build
`ZWORD_GUI_QA_FIRST_PASS=FILE` shows the first `decompile` of one function
as the recorded first-pass reply in FILE (same binary ID and address; see
`tests/fixtures/states/refine-pending.json`) and repeats its `retry`
against the real server. With `ZWORD_GUI_QA_FIRST_PASS_KEEP=1` the repeats
are shown as the recorded reply too, so the session ends in the "not
refined" state.

### Where zword-mcp comes from

Settings (File > Settings) holds an explicit path. When it is empty the GUI
looks, in order, next to `zword-gui` itself, then in absolute `PATH` entries. Only
debug builds also search the build checkout (`../target/{release,debug}`,
`gui/target/{release,debug}`).

### Per-user folders

| | Settings and workspace | Import staging | Engine sessions (`ZWORD_STATE_DIR`) |
| --- | --- | --- | --- |
| Windows | `%APPDATA%\zword-gui\data` | `%LOCALAPPDATA%\zword-gui\imports` | `%LOCALAPPDATA%\zword\sessions` |
| macOS | `~/Library/Application Support/zword-gui` | `.../zword-gui/imports` | `~/Library/Application Support/zword/sessions` |
| Linux | `$XDG_DATA_HOME/zword-gui` | `$XDG_STATE_HOME/zword-gui/imports` | `$XDG_STATE_HOME/zword/sessions` |

Staging folders are created owner-only (0700 on Unix) and removed on close. A later launch can reclaim a copy left by a crash when the ownership record, file identity and lock all agree. Legacy copies without this record are left untouched. On macOS and Linux a session socket path is limited to 103 and
107 bytes; with a deeper `ZWORD_STATE_DIR` the engine runs without a local
session and the start screen says why.

### Store and import root

- Store: default `%LOCALAPPDATA%\zword\store` on Windows (the location the
  zword docs recommend; it passes the store's access-list checks) and
  `~/zword/store` elsewhere (the store `zword-mcp setup` creates). Changeable
  in Settings.
- Import root: `zword-mcp` only reads files under its `--import-root`. Each
  open copies only the chosen file into a fresh private staging folder and
  starts the server with that folder as its import root, so the server never
  sees the file's neighbours.

Opened binaries are analyzed, never executed.

## Using it

Shortcuts below use Ctrl; on macOS use Cmd instead, and Back/Forward are
Cmd+[ and Cmd+] (Option+Left/Right also work while no text field has focus,
since in a text field they move by word).

- Open a binary: File > Open (Ctrl+O), drop a file on the window, or pass it on
  the command line.
- The function list fills page by page through `list_functions`. The desktop only renders visible rows. Filter with Ctrl+F
  by name or address (space-separated terms must all match; `0x` optional).
  Up/Down move the selection.
- Selecting a function shows pseudocode (left) and disassembly (right).
  Clicking a pseudocode line highlights the instructions it cites (its source,
  call and branch instructions) and scrolls to the call or branch; the strip
  at the bottom shows their addresses and original bytes. Clicking an
  instruction highlights the pseudocode lines that cite it.
- Use Back and Forward (Alt+Left and Alt+Right, or the mouse's side buttons)
  to revisit addresses in the open binary. Ctrl+G opens a hexadecimal
  address. Ctrl+F focuses the search field, and Enter opens the first matching
  function or submits the string query.
- File > Open Firmware Image… opens a raw image as a view with an
  architecture and a load base. The dialog runs an engine of its own, hidden
  from agents, until it closes. It shows what `inspect` inferred, marked as
  inferred, and tries `select` before a tab opens, so a refusal is shown in
  the engine's words in the dialog. Typed addresses are hexadecimal, with or
  without `0x`. "Code range (optional)" appears only if the schema of
  `apple_firmware` has the argument `code`. The tab keeps the choice across
  restarts of the engine and of the app and in Reopen Closed Tab. The view
  has its own binary ID, not the SHA-256 of the file.
- File > Save Pseudocode… writes the open function whole, also the pages not
  loaded yet, as Copy Function gives it: with its names and comments. Save
  All Pseudocode… does so for every function of the last finished analysis
  and needs one (Analysis > Analyze). It reads one function after another,
  so a large binary takes minutes; the status bar counts them, and File >
  Cancel Saving stops it. A file is written beside its destination and then
  renamed, so an error or a cancelled save leaves the old file or none.
- Overview shows the open binary's format, entry point (click to open it),
  segments (click to see their first bytes), and its imports and exports
  with their libraries. Export rows with a virtual address open it. PE
  exports show their RVA; tables the engine does not read are listed.
- Search (Ctrl+Shift+F) finds byte patterns (`48 8b ?? 24`), constants (a
  number or a well-known name such as `crc32`) and instruction patterns
  (`bl ->malloc`). Click a hit to open it in its function. An empty or
  partial answer says that it is not evidence of absence.
- Bookmarks (Ctrl+D) keeps labelled addresses with an optional note. They
  are annotations in the store (a `note` keyed `bookmark.0x<address>` and an
  `address_comment`), so they survive restarts and agents attached to the
  session see the same list. Saves carry the annotation revision; a
  concurrent change reloads the list instead of overwriting it.
- References pages the current function's callers and callees. Select an
  address to navigate to it. Strings searches the open binary and can open
  mapped strings in Hex. Hex shows the original bytes at the selected address
  or range.
- Choose Annotate to add or update a function rename and comment. If the
  revision changes before saving, reload the current annotations and review
  them before trying again.
- The function header shows coverage and errors. Details opens the individual
  analysis states, source citations, assumptions and warnings. The function
  rail shows index coverage separately. Observed bytes and addresses retain
  a separate color from inferred pseudocode and generated names.
- The status bar shows the server, the open binary, progress and the last
  error (click it for the log).
- Workspaces: on start the desktop reopens the last binary at the same
  function, panel, history, filters, zoom and graph view, after checking the
  file's SHA-256 (a changed file is not opened; you are asked first). It also
  keeps one workspace per file content for the last 24 binaries, so opening
  any of them again, from any path or under another name, returns to where
  you left it. A file whose bytes changed starts fresh.

## Architecture

```
src/
  main.rs          command line, window
  app.rs           eframe App: applies worker events, lays out panes, scripted screenshot
  model.rs         AppState: settings, server state, function list, selection, panes, log
  worker.rs        background threads: every MCP call runs here; events back over a channel
  screenshot.rs    PNG writer for --screenshot
  mcp/
    framing.rs     JSON-RPC 2.0 messages, newline framing, decoding (no I/O)
    client.rs      McpClient: spawn zword-mcp, handshake, concurrent calls by id, cancel, stderr log
    tools.rs       typed requests and tolerant reply parsing for the tools used
    locate.rs      finding zword-mcp, default store
  views/
    function_list.rs  virtualized table + filter
    pseudocode.rs     trust header, highlighted clickable lines
    disassembly.rs    graph instructions, cited-bytes strip
    inspection.rs     references, strings, hex, and annotation editor
    status_bar.rs     status bar, log window
    settings.rs       settings window
    style.rs          observed/inferred palette, badges, legend
```

Rules the code follows:

- The UI thread never blocks on the server. `Worker` methods start a thread per
  task against one shared `McpClient` (the server runs requests
  concurrently), and send `Event`s back; the UI drains them each frame.
- Every open and selection has a generation number; events for an older one
  are dropped, so fast clicking never shows stale results.
- `preparing` answers are retried with progress shown, `busy` answers wait
  `retry_after_ms`, and a `reply_budget_too_small` error retries the same row
  once at `retry_offset` with `required_bytes`. The GUI displays errors from
  the affected view.
- A `decompile` answer with `refinement` is a first pass: it is shown at
  once as "First-pass answer, refining…", and the worker repeats
  `refinement.retry` (the engine's documented procedure) after 0.25, 1, 2
  and 4 seconds, at most four times. The better answer replaces the first
  pass; if none arrives the header says so and Details gives the reason.
  The repeats stop when another function is selected.
- Engine states are read from structured fields, each optional: the index
  summary's `status`, `completeness.reasons` and `name_details`,
  `graph.unapplied_relocations`, `decoded_names`, `coverage.limit_hit` and a
  symbol's `demangle_scheme` (`mcp/states.rs`). Details lists every index
  warning whole; the badge's tooltip stays short.
- A symbol shows under the engine's `demangled` name in every pane, the raw
  symbol in the tooltip and in Details. A filter text that names no listed
  row is looked up with `find_function`, so a name copied from pseudocode
  (mangled, decoded as `foo_int::bar`, or cut with an eight-digit tag) finds
  its row.
- Views read `AppState` and return actions; only `app.rs` turns actions into
  worker calls.

### Selected MCP tools

| Tool | For |
| --- | --- |
| `initialize`, `notifications/initialized`, `tools/list` | handshake, server version |
| `list_functions` | the function list, paged by `offset`/`next_offset`, first call by `path`, later by `binary_id` |
| `decompile` (`compact_evidence: true`, `detail: full`) | pseudocode lines with their source instruction address, size and bytes, call sites, statuses, pins; continued by `offset` when `next_offset` is set |
| `import_artifact`, `apple_firmware` (`inspect`, `select`) | Open Firmware Image: what the engine inferred of a raw image, then the view of it that the tab lists |
| `list_store`, `read_sweep_page`, `decompile`, `read_decompilation_diagnostics` | Save All Pseudocode: the functions and statuses of the last finished analysis, then each text as the pane shows it, with the reasons of a partial one |
| `read_pinned_function` | the instructions and bytes of the graph saved with the decompilation, paged by block |
| `instructions_at` | exact citations missing from the loaded graph and linear disassembly |
| `find_function` | the function filter: the rows a name names exactly or as pseudocode prints it |
| `callers`, `callees` | paged direct transfers, with import slots kept separate from code addresses |
| `search_strings`, `read_native_bytes` | paged string results and mapped byte ranges |
| `annotations`, `annotate` | load and save function annotations with the current revision |
| `inspect_artifact` | Overview: format, entry point and the segment or section table |
| `read_symbols`, `read_pe_imports`, `read_pe_exports` | Overview: imports and exports (ELF/Mach-O symbol tables, PE tables) |
| `search_bytes`, `search_constants`, `search_instructions` | Search pane, paged with `next_cursor` |
| `annotations`, `annotate` (`note`, `address_comment`) | Bookmarks pane: `bookmark.0x<address>` notes and address comments |

An attached session advertises its own tools. Use `session_info` to check the current connection and `show_in_gui` to navigate. The focus resource is `zword://session/focus`.

### MCP coverage limits

- References cover inferred direct transfers. Unresolved register or vtable
  calls remain outside the results.
- Strings without a mapped address show their file offset. The Hex panel
  reads mapped virtual addresses.
- Compact pseudocode supplies selected source citations. The client requests missing instructions by exact address. A nearby instruction cannot stand in for a missing one.
- An owned server uses one import root. Session notifications carry annotation and analysis progress updates. A client can read the current state after a missed notification.

See the [live test guide](scripts/README.md) for the two-format fixtures and [Windows notices](NOTICES.md) for packaging.
