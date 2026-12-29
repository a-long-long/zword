# Zword desktop 0.2.7 preview

Zword's desktop preview is an optional egui client for static analysis.
On Windows, download the unsigned desktop preview and the matching
0.2.7 engine from the release. Keep `zword-gui.exe`, `zword-mcp.exe` and
their notices together. Double-click `zword-gui.exe` to start. SmartScreen
will warn you. If you trust the download, select **More info** and then
**Run anyway**.

For an isolated workspace, run this command from the unpacked folder.

```powershell
$trial = Join-Path $env:LOCALAPPDATA 'ZwordTrial'
.\zword-gui.exe --profile "$trial\profile" --store "$trial\store"
```

The engine is the **zword-mcp** executable from the Zword engine release
or its source build. Use the matching 0.2.7 release. Versions before 0.2.2 lack
the required session support. The desktop starts it over stdio or attaches
to an existing session under the same user account. Choose an absolute path
in **File → Settings** to override discovery. Otherwise the desktop looks
beside itself, then in absolute directories on `PATH`.

## Walkthrough

1. Choose **Open a binary**, press **Ctrl+O**, or drop a file on the window. Try `C:\Windows\System32\where.exe`. The desktop stages a copy of the selected file for static analysis. Its parent folder stays outside the import root.
2. Pick a function. **Ctrl+P** searches by name or address, **Ctrl+G** jumps to an address and **Ctrl+F** filters the current list. Press Escape to leave a field. **Alt+Left** and **Alt+Right** revisit earlier selections.
3. Click a pseudocode line to inspect its cited instructions. The bytes are observed. Function boundaries, names and pseudocode can be inferred. Check the index and function status separately. An incomplete search can miss results.
4. Use **References**, **Strings**, **Hex** and **Graph** to follow evidence. The IR, SSA and HIR views report which documents the engine can supply. **Analyze** starts a background sweep. A running sweep can be cancelled.
5. Choose **Annotate** to rename or comment. If another client edits the same revision, reload and check its change before saving. Close and reopen the app to restore the workspace. A changed file needs confirmation.
6. Choose **File → Save Pseudocode…** to write the open function to a `.c` file, or **Save All Pseudocode…** for every function of the last finished analysis. The file begins with the name and SHA-256 of the binary and the Zword version. Each function has its address and status above it; one that is partial, failed or was not analyzed says so. **Cancel Saving** stops a long save and leaves no file.
7. Choose **File → Open Firmware Image…** for a raw image, such as the contents of a flash chip, which names neither its processor nor its address. The dialog shows what Zword inferred, with its confidence and evidence. Choose the architecture, type the load base and press **Open**. A file that fails to open because its format is unknown offers the same dialog.

## Share a session

When a local session is available, select it on the start screen or use `--attach SESSION`. **Ask Agent** copies a prompt to the clipboard. It sends no message. A connected agent can follow the selection and request navigation. Agent edits are marked. Closing an attached window leaves the owning server running.

Without a store override, Windows uses `%LOCALAPPDATA%\zword\store`. Other clients using that folder share stored analysis and annotations. Choose a different folder under **File → Settings** to separate them. The session visibility setting controls discovery of the live connection. It leaves the store unchanged.

## Build from source

Run these commands from the root of the 0.2.7 source tree. The engine
and GUI use separate Cargo workspaces and lock files. Both commands put
their executables in `gui/target/release` so the GUI can find the server.

### Windows

Install the Windows GNU Rust toolchain and put the MinGW-w64 bin directory
on PATH. In PowerShell, run

```powershell
cargo +stable-x86_64-pc-windows-gnu build --locked --release --bin zword-mcp --target-dir gui/target
cargo +stable-x86_64-pc-windows-gnu build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
.\gui\target\release\zword-gui.exe
```

### macOS and Linux

These are source builds only. This preview has been tested on Windows.
On macOS install the Xcode command line tools. On Linux install a C linker
and the [desktop runtime libraries and file portal](DEVELOPMENT.md).

```sh
cargo build --locked --release --bin zword-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
./gui/target/release/zword-gui
```

See [development and platform setup](DEVELOPMENT.md), [live checks](scripts/README.md)
and [Windows notices](NOTICES.md). From `gui/`, run `cargo fmt --all --check` and
`cargo test --locked --release`. Repeat the tests with `--features qa` and
run the ignored live checks separately. Distribute only the default build.
