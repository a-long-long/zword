# Zword GUI notices

Keep the executable and all files in this directory together. These notices cover the Windows desktop preview. The matching zword-mcp engine has its own notices.

## Contents

- `LICENSE` contains the Apache License 2.0 for Zword GUI.
- `DEPENDENCIES.tsv` lists every third-party package reported for this Windows GNU release build, including build scripts and procedural macros. A crate’s presence in the build graph does not imply that all of its code was linked into the executable.
- `THIRD-PARTY-NOTICES.txt` identifies the executable by SHA-256, records the Rust version, lists Cargo authors and collected source credits, and groups shared license texts by package. The inventory preserves the original Cargo license expressions.
- `COPYRIGHT-library.html` is the matching Rust toolchain’s standard-library notice.
- `fonts/inventory.tsv` records the SHA-256 of each reviewed font and whether its complete bytes occur in this executable. The font notices ship even when an optional emoji font is disabled.

## Fonts

Inter 4.1 Regular and SemiBold and JetBrains Mono 2.304 NL Regular and Bold are bundled unmodified. See `fonts/README`, `fonts/Inter-OFL.txt` and `fonts/JetBrainsMono-OFL.txt`. Both families use the SIL Open Font License 1.1.

The egui fallback faces come from epaint_default_fonts 0.38.0. Hack uses the credits and terms in `fonts/Hack-Regular.txt`. Ubuntu Light uses `fonts/UFL.txt`. The egui icon subset inherits the emoji icon font’s MIT terms in `fonts/emoji-icon-font-mit-license.txt`. See `fonts/egui-icons.txt` for the source subset. The optional Noto Emoji text is in `fonts/OFL.txt`.

## Generating the Windows preview

Run from `gui` on Windows with the Windows GNU Rust toolchain, its rust-docs component, the GNU linker on PATH and the locked dependencies already in the Cargo cache. The output must be a new absolute directory under an existing owner-controlled directory.

```powershell
$output = Join-Path $env:LOCALAPPDATA 'Zword-Windows-Preview-0.2.5'
cargo +stable-x86_64-pc-windows-gnu run -j 4 --release --locked --offline --example notices -- $output
```

The packaging example builds the GUI release binary offline and reads Cargo’s compiler-artifact messages. It looks up those exact package IDs in locked metadata filtered to x86_64-pc-windows-gnu. It refuses the QA feature and checks the compiled executable for the scripted input hook. Unselected platform and renderer packages are excluded. It does not start the GUI or engine. It verifies the four application fonts against their recorded hashes and checks for the expected fallback face bytes. Changes to the reviewed supplement set require another source check.

## Supplemental texts and scope

Nineteen selected crate archives omit a root license document. The inventory marks these rows with the supplemental license identifier.

- AccessKit, egui, enum-map, gl_generator, khronos_api and profiling packages declare Apache-2.0 as an option or requirement. The generator includes the full Apache text from the project license. Other applicable terms, including the egui font licenses, remain in the package. The EGL and WGL registry notices are taken directly from the packaged Khronos XML headers.
- clipboard-win 5.5.0 declares BSL-1.0. The Boost Software License text from error-code 3.4.0 matches the [clipboard-win license at its packaged commit](https://github.com/DoumanAsh/clipboard-win/blob/a71229f8eab05000491982a0e6b4b3e66b3e0c6c/LICENSE) after whitespace normalization.
- AccessKit source files reference a Chromium notice absent from their crate archives. The generator uses `gui/licenses/AccessKit-LICENSE.chromium`, verified against [accesskit 0.25.2](https://github.com/AccessKit/accesskit/blob/f3026222559c7f5f46d8f25cb7404de68eb149f0/LICENSE.chromium) and [the adapter revision](https://github.com/AccessKit/accesskit/blob/6d0a5fef47a2b4a4395b8689eb6db9d35874f7f8/LICENSE.chromium). Both have Git blob ID `a32e00ce6be3620adca152e53734f7de8fda38cf`.

The archive scan includes named license, notice, copyright, attribution and related files and copyright comments in the first 32 lines of Rust sources. It cannot establish that every upstream source-only credit has been included. The package adds no toolchain DLLs or third-party system libraries. Review any additional native runtime files, toolchain components or other platforms separately before distribution.
