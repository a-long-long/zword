# Live desktop tests

Run from `gui/` in a full checkout. A normal `cargo test` lists the live
checks as ignored. The explicit run needs a built `zword-mcp` and the
active Rust toolchain's `llvm-tools-preview` component. Install the
component with `rustup component add llvm-tools-preview` if needed.

On Windows, use the same toolchain and linker environment as the GUI
build. The commands below assume the engine is beside the GUI.

```powershell
rustc --edition=2024 scripts/live.rs -o target/live.exe
target\live.exe target\release\zword-mcp.exe --release
target\live.exe target\release\zword-mcp.exe --release --features qa
```

On Linux or macOS, set `MCP` to the engine path.

```sh
mkdir -p target
rustc --edition=2024 scripts/live.rs -o target/live
target/live "$MCP" --release
target/live "$MCP" --release --features qa
```

The runner builds two ARM64 versions of [the test program](../tests/fixtures/live/arm64.s)
for each of PE and ELF. It uses the [C++ hierarchy](../../tests/fixtures/classes/README.md)
to check class details and virtual methods. None of these samples run.
Each format gets its own store, session registry and import directory.
The runner sets the test environment and runs 16 live checks per format.
Missing fixtures or an unavailable engine fail the run.

The inspection test prints each document's actual status. Set
`ZWORD_GUI_TEST_HIR=1` to require an archived HIR document. Otherwise
an explicit unsupported reply with a reason is accepted and reported.

The original arm64e macOS `ls` checks remain available individually.
Leave `ZWORD_GUI_FIXTURE` unset and supply `ZWORD_GUI_MCP`,
`ZWORD_GUI_SAMPLE` and a private `ZWORD_GUI_STORE` directory. For
example, run `cargo test --test live_types -- --ignored --nocapture`.
The global test is selected with
`cargo test --test live_classes -- --ignored a_global_shows`.
The separate class test needs `ZWORD_GUI_CLASS_SAMPLE` from the hierarchy
fixtures. The two-build comparison requires `ZWORD_GUI_DIFF_OLD` and
`ZWORD_GUI_DIFF_NEW`.
