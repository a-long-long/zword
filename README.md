<p align="center">
  <img src="docs/assets/zword-banner.png" alt="Zword" width="560">
</p>

<p align="center">
  <strong>The reverse engineering engine built for AI agents.</strong><br>
  Decompile whole binaries in seconds. Every answer is backed by the original bytes.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-orange">
  <img alt="MCP server" src="https://img.shields.io/badge/MCP-native-black">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#desktop-preview">Desktop preview</a> ·
  <a href="#use-it-from-your-agent">Agents</a> ·
  <a href="#use-it-from-the-terminal">Terminal</a> ·
  <a href="#what-it-reads">Formats</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#documentation">Docs</a>
</p>

---

Zword reads executables, libraries, firmware and app packages. It finds their functions, follows every reference and decompiles machine code to clean, typed C. Point your agent at a binary and ask what it does. You get the function, its callers, its pseudocode and the evidence behind each answer, all in one call.

The engine ships with `zword` for the terminal and scripts, and `zword-mcp`, an MCP server that many agents can share at once. The optional [desktop preview](#desktop-preview) uses the same server.

## Why Zword

**⚡ Whole-binary speed.** Zword decompiles every function in a 13,000-function binary in under 8 seconds. Across five real-world binaries it turned 34,063 functions into pseudocode in 23 seconds, and not one failed.

**🧠 Built for agents from day one.** MCP is native here, not bolted on. Agents get one-call tools for find, decompile, callers, strings and diffs. Answers are compact and come back in pages, so even huge functions fit a model's context. Many agents can share one server, and an interrupted sweep picks up where it stopped.

**🔍 Answers you can trust.** Every answer says what was read directly from the file and what was inferred. Each function carries an explicit `complete` or `partial` status, and pseudocode cites the original instructions. On every gate run, more than 300 decompiled functions are recompiled and executed against the original binaries.

**📖 Pseudocode people actually read.** Measured function by function against Ghidra 12.2, Zword's output wins **63 to 17**, with 24 ties. It has 15% fewer `goto`s, 84% fewer unknown values and no `DAT_` placeholder names. It names imports, strings and globals, prints recovered struct definitions, and infers `void` returns.

**📦 Goes where the code lives.** Zword works inside IPSWs, kernelcaches, dyld shared caches, APKs, IPAs, disk images and console packages. It keeps each piece's original coordinates, so every answer points back to the exact bytes.

**🦀 Self-contained Rust.** No JVM, no Python and no project setup. Run it on Linux, macOS or Windows, on a laptop, in CI or in a container.

## Benchmarks

### Accuracy: highest DecBench Union score among traditional decompilers

<p align="center">
  <img src="docs/assets/zword-decbench.png" alt="DecBench Union scores with Zword 0.2.5 scored from C alone. Sample set — Zword 38.4%, Kuna 35.2%, angr 32.0%, IDA Pro 30.8%, Binary Ninja 28.0%, Ghidra 26.4%. Unoptimized — Zword 60.4%, Kuna 51.4%, IDA Pro 49.1%, angr 47.5%, Binary Ninja 37.9%, Ghidra 37.5%. Optimized — Zword 41.4%, Kuna 37.3%, IDA Pro 37.0%, angr 36.9%, Ghidra 31.5%, Binary Ninja 30.7%." width="900">
</p>

[DecBench](https://decbench.com) compares decompiled functions with their known source. It checks control flow, variable types against debug information, and whether the C recompiles to the same bytes. A function counts toward the **Union** score if it matches perfectly on at least one of those checks.

Zword 0.2.5 has the highest Union score on all three sets among the six traditional decompilers compared. That puts it ahead of IDA Pro, Binary Ninja, Ghidra, angr and Kuna. On unoptimized code, Zword scored **60.4%** against IDA Pro's 49.1% and Ghidra's 37.5%. Other entries, AI agents among them, score higher where DecBench ran them: up to 62.4% on the sample set and 72.1% on optimized code.

We compared Zword 0.2.4 and 0.2.5 using only their stored C output. Union scores rose from 60.0% to **60.4%** on 34,260 eligible unoptimized functions and from 41.1% to **41.4%** on 35,173 eligible optimized functions, and stayed at **38.4%** on the 250-function sample. Exact type matches fell slightly, from 3,981 to 3,974 on unoptimized code and from 2,116 to 2,112 on optimized code; the results page says why.

These are the scores of 0.2.5. The C that 0.2.6 writes is [byte-identical](benchmarks/results/whole-binary-0.2.6/README.md#the-text-is-the-same). For 0.2.7 it is in 681 of 736 files, and under DecBench's current rules 0.2.7 has [the same Union scores](benchmarks/results/decbench-0.2.7/README.md) on all three sets.

This is a local run, not an official leaderboard entry. It uses DecBench's scorer at the revision that gives the other tools' published results. Among the six tools, Zword leads on Union and GED in all three sets, on Type for the sample set and on Byte for optimized code, and shares the Byte lead on the sample set with angr. angr leads on Type and Byte for unoptimized code, and Binary Ninja on Type for optimized code. See the [full tables and method](benchmarks/results/decbench-0.2.5/README.md).

*Corrected 14 December 2026: the 0.2.2 scores first published here were up to 3.6 points too high (40.8%, 60.9% and 41.8%). The other tools' published scores were made with DecBench's September and October 2026 scoring rules; Zword had been scored with newer ones, which count `while (true)` as `for (;;)` and leave inlined callees' variables out of the type check. All tools are now compared under the same rules; no ranking among the six changed.*

### Speed: decompiling every function

<p align="center">
  <img src="docs/assets/zword-vs-ghidra.png" alt="Zword 0.2.5 vs Kuna 1.1017, Borer 0.3 and Ghidra 12.2, decompiling every function in eight binaries: Zword is 39 times faster than Ghidra and 5.2 times faster than Borer, with 42 times less CPU time and 36 times less memory than Ghidra and 3.9 times less memory than Borer; 1,229 of 1,600 of Zword's decompiled functions run correctly, against 988 for Ghidra, 922 for Borer and 779 for Kuna" width="900">
</p>

The task was to analyse each binary and decompile every function in it. Across eight real binaries, Zword 0.2.5 finished all of them in **60 seconds**. Ghidra 12.2, in its fastest headless configuration, took **39 minutes**, Kuna 1.1017 **62 minutes** and Borer 0.3 **5.2 minutes**. That makes Zword **39 times faster than Ghidra**, with 42 times less CPU time and 36 times less memory. Zword never needed more than 83 MiB of memory; Ghidra peaked at 5.0 GiB. Every tool ran on the same machine, sandboxed and pinned to one CPU core. Zword and Borer were measured on 26 December 2026 with the [profile-guided 0.2.5 build `674ace3f9`](benchmarks/results/whole-binary-0.2.5/README.md). Ghidra was measured with the same harness on 9 December and Kuna on 10 December, when the machine was busier; neither was rerun ([their tables](benchmarks/results/kuna-compare-0.2.1/README.md)).

When decompiled functions are recompiled and run against the original machine code, **1,229 of 1,600** of Zword's agree on every input, against Ghidra's 988, Borer's 922 and Kuna's 779. On each binary but python3.12, Kuna took 7.7 to 30 times as long as Zword; on python3.12 Kuna also decompiles code inside unwind ranges as functions, and stopped 233 of them at its 10-second limit. The machine was busier on the day Kuna was measured, so part of the gap to Kuna comes from the day.

**0.2.6 is as fast as 0.2.5.** Run in turn on the same machine, the two took 57.2 and 56.9 seconds, and 0.2.6 writes the same text for these binaries ([check](benchmarks/results/whole-binary-0.2.6/README.md)). So the figures above, measured with 0.2.5, hold for it.

**0.2.7 is about as fast as 0.2.6.** In one session it took 60.8 seconds and 0.2.6 took 59.8; alternated run by run, the two differ by 0.3%. It passes the same 1,229 replay samples ([check](benchmarks/results/whole-binary-0.2.7/README.md)).

0.2.5 is slower than 0.2.4, which took **54.9 seconds** in the same session: it reads the body of each called function to show the right arguments and results. That costs 10% more time and 28% more memory. The results of earlier releases are in their own folders ([0.2.4](benchmarks/results/whole-binary-0.2.4/README.md), [0.2.3](benchmarks/results/whole-binary-0.2.3/README.md), [0.2.2](benchmarks/results/whole-binary-0.2.2/README.md)).

The other open-source decompilers are slower still. Decompiling every function took radare2 and rizin between 34 seconds and 15 minutes of CPU time per binary; Zword 0.1.0 took 0.4 to 20 seconds on the same binaries, measured on 26 November 2026 ([full comparison](benchmarks/results/mainstream-compare-3/summary.md)).

### What this changes in a real engagement

- **Triage a whole target before your coffee cools.** shell32.dll has 34,000 functions. Zword decompiles all of them in 20 seconds; Ghidra takes 11 minutes. Your first look at a new firmware image, app or malware family starts with every function already readable.
- **Answers while you're still thinking.** Zword answers its first question on a fresh binary in about a tenth of a second, with no project to create and no auto-analysis to wait for. An agent can ask hundreds of questions in the time a GUI tool spends loading.
- **Run it anywhere, many at once.** At 30 to 85 MB a binary, a laptop runs dozens of analyses side by side, and a standard CI runner can check every build. Ghidra needs gigabytes for each one: it peaked at 5.0 GiB in our eight-binary run.
- **Diff every release, not just the big ones.** Re-decompiling a new version takes seconds, so patch diffing and regression hunting can cover every build.
- **Lower bills at scale.** 42 times less CPU time means 42 times fewer machine-hours when you sweep thousands of samples in the cloud.

**Pseudocode readability against Ghidra 12.2.** The test set is 105 functions from five real binaries: GNU tar, Python 3.12, notepad.exe, ntdll.dll and an Apple arm64 Mach-O. Each function is scored on lines, `goto`s, casts, untyped declarations, raw addresses and unknown values.

| | Zword | Ghidra 12.2 |
| --- | ---: | ---: |
| **Functions won** | **63** | 17 |
| Ties | 24 | 24 |
| `goto` statements | **121** | 142 |
| Labels | **42** | 100 |
| Unknown values | **16** | 102 |
| `DAT_` placeholder names | **0** | 248 |
| Total nesting depth | **170** | 244 |
| Median function length (lines) | **15** | 21.5 |

**Whole-binary decompilation.** Every function of the same five binaries, timed end to end on one CPU core:

| Binary | Functions | Time | Failed |
| --- | ---: | ---: | ---: |
| GNU tar (ELF x64) | 1,038 | 1.18 s | 0 |
| notepad.exe (PE x64) | 522 | 0.48 s | 0 |
| ntdll.dll (PE x64) | 6,351 | 6.48 s | 0 |
| Python 3.12 (ELF x64, stripped) | 12,247 | 13.59 s | 0 |
| Apple Mach-O (arm64) | 13,905 | 11.93 s | 0 |

**Checked by execution.** On every gate run, decompiled functions from tar and notepad are recompiled and run against the original binaries: 338 of them pass.

The readability numbers and the 338 executed functions come from the 0.2.5 release build (commit `674ace3f9`, profile-guided; zword-mcp SHA-256 `af1eaf8dadebceaa`), measured on 25 December 2026 and recorded in [baseline-674ace3f9-m4.json](benchmarks/scorecard/baseline-674ace3f9-m4.json). That run was on Linux with 32 CPUs. The whole-binary times are the medians of the [same build's speed measurement](benchmarks/results/whole-binary-0.2.5/README.md) on 26 December 2026. Method, metric definitions and the reproduction command are in [benchmarks/scorecard](benchmarks/scorecard/README.md). The evidence and corpus policy for published comparisons is in [Benchmarks](benchmarks/README.md).

## Quick start

**Download a prebuilt engine package.** There is one archive each for Linux and Windows on x86-64 and ARM64, and for macOS on Apple silicon, with `zword`, `zword-mcp` and the guides inside. On an Intel Mac, [build from source](docs/install.md#macos). [Pick your archive and verify it](docs/install.md#prebuilt-binaries), extract it, and put the folder on your `PATH`.

```sh
zword-mcp setup          # adds Zword to Claude Code, Claude Desktop, Cursor, Pi, OpenCode and Antigravity
```

**Or install with Scoop on Windows.** The `zword` package in Scoop's `main` bucket installs `zword` and `zword-mcp` from the Windows release archives. The community maintains it, so it can lag behind the latest release. [Scoop package](docs/install.md#scoop-on-windows)

```powershell
scoop install zword
zword-mcp setup
```

**Or build from source.** This needs Rust 1.98 or newer. On Windows, use the Visual Studio C++ Build Tools or MinGW-w64. Every platform is covered in [docs/install.md](docs/install.md).

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
zword-mcp setup
```

Then ask your agent: *"What does the function that calls `CreateFileW` in app.exe do?"*

**Updating.** `zword --version` shows the version you have. For a prebuilt package, replace the folder with the new archive. With Scoop, run `scoop update zword`. For a source build, run `git pull` and the same `cargo install` command. Keep your store and imports. You must [prepare sweeps from 0.2.5 or earlier again](docs/release-0.2.7.md#upgrading-a-store) to use them with 0.2.7.

Not sure what a file is? [Start with an unfamiliar file](docs/quickstart.md#start-with-an-unfamiliar-file) shows how to inspect it before choosing an analysis tool.

## Desktop preview

`zword-gui` is an optional desktop client for `zword-mcp` 0.2.7. [Open a binary](docs/quickstart.md#desktop-preview), select a function and click a line of pseudocode to see the instructions and bytes behind it.

**Windows.** Download the desktop preview and matching engine archive from the 0.2.7 release. Keep `zword-gui.exe` beside `zword-mcp.exe`. The preview is unsigned, so SmartScreen will warn you. If you trust the download, choose **More info** → **Run anyway**.

**macOS and Linux.** Install the [build prerequisites](docs/install.md#desktop-preview), then build both executables from the source root.

```sh
cargo build --locked --release --bin zword-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
./gui/target/release/zword-gui
```

**Use it with your agent.** The desktop and your agent can share one live session, so you can point and the agent can look, or the agent can open things for you.

| Prompt your agent | What happens |
| --- | --- |
| *"Open `main` of app.exe in the Zword desktop."* | The agent calls `show_in_gui`. With the desktop attached, it jumps to the function. With no desktop running, Zword hands the agent the command `zword-gui --attach <session>` and the agent asks you before it starts it. |
| *"Look at the function I have selected in the Zword desktop and explain it."* | The agent reads your selection with `session_info`, then decompiles that function. |
| *"Walk me through the callers of `CreateFileW` in the desktop, one at a time."* | The agent moves the desktop to each caller in turn, with a short note for each. |
| *"Rename what I'm looking at to `parse_header`."* | The name appears in the desktop, marked as an agent edit. |

You can also start the desktop yourself. Drop a file on the window, then choose **File → Attach to Agent Session** (or pick the session on the start screen) and tell your agent to look at what you have open. **Ask Agent** copies a prompt for the current location to the clipboard; it sends nothing by itself.

The engine archives do not include the desktop. For an agent to start it, `zword-gui` has to be installed where the agent can run it: from the Windows preview download, or from a source build. On macOS and Linux the desktop is available from a source build only. [Shared sessions](docs/agent-workflow.md#attaching-to-a-local-session)

## Use it from your agent

`zword-mcp setup` finds the MCP clients installed on your machine (Claude Code, Claude Desktop, Cursor, Pi, OpenCode and Antigravity). It creates a store (`~/zword/store`) and a samples folder (`~/zword/samples`), then registers Zword with each client. It never overwrites an existing entry without `--force`, it backs up any file it changes, and it never touches the network. `--print` previews the changes without writing anything.

To register Zword with Claude Code by hand:

```sh
claude mcp add zword -- /abs/path/zword-mcp --store /abs/path/zword-store --import-root /abs/path/samples
```

**What your agent can ask**

| Question | Tool call |
| --- | --- |
| Where is a function, and is it exported? | `find_function {"path":"app.exe","name":"CreateFileW"}` |
| Which function contains this address? | `function_at {"path":"app.exe","address":"0x14000ca5c"}` |
| Decompile it | `decompile {"path":"app.exe","name":"main"}` |
| Who calls it, and what does each caller do? | `callers {"path":"app.exe","name":"CreateFileW","decompile_rows":2}` |
| What does each caller pass in? | `caller_args {"path":"app.exe","name":"CreateFileW","arg":1}` |
| Which code uses this string? | `find_string {"path":"app.exe","text":"usage:","decompile_rows":1}` |
| Objective-C or Swift classes | `metadata {"path":"App","kind":"classes"}` |
| C++ classes, vtables and virtual calls | `list_classes {"path":"app.exe"}`, then `read_class {"path":"app.exe","class":"CShellView"}` |
| A function inside an IPSW, kernelcache or dyld cache | `decompile {"path":"iPhone.ipsw","image":"kernelcache.release.v53!com.apple.kernel","name":"_read"}` |
| What changed between two versions? | `diff_binaries {"old_path":"app-1.0.exe","new_path":"app-1.1.exe","view":"changed"}` |
| Search bytes, instructions or constants | `search_bytes`, `search_instructions {"pattern":"call ->CreateFileW"}`, `search_constants {"name":"crc32"}` |
| Run a decoder on these bytes | `emulate_function {"path":"app.exe","name":"decode","args":["hex:1f2e3d","3","buf:64"]}` |
| Use my PDB, DWARF or struct definitions (embedded DWARF and a matching PDB load on first decompile; `debug_info: false` opts out) | `load_debug_info`, `define_types`, `apply_type` |
| Name library functions in a stripped static binary | `apply_signatures {"path":"server"}`, then `signature_matches` |
| Rename things and keep the names | `annotate {"path":"app.exe","edits":[{"kind":"function_name","address":"0x140001000","value":"parse_header"}]}` |
| Break on a function in the running program | `debug_open`, `debug_breakpoint {"function":"parse"}`, `debug_run` |

Answers are brief by default: the answer, its `status`, and what was `inferred`. Every name says where it came from: an export, a symbol table, a Go runtime table, a library signature or your own annotation. Add `"detail":"full"` for complete provenance, including evidence, artifact IDs, extents and every call site. Large answers stay within the size an MCP client accepts, and each one includes `next_call`, the exact call that fetches the next page.

**Share one server between many agents.** Run it over HTTP on loopback:

```sh
zword-mcp --listen 127.0.0.1:8765 --store /abs/path/zword-store --import-root /abs/path/samples
claude mcp add --transport http zword http://127.0.0.1:8765/mcp
```

A browser-based agent can use the same server once you name its origin with `--cors-origin` ([browser clients](docs/cli-reference.md#browser-clients-cors)).

The setup command exposes a compact core catalog and lets agents discover specialist tools on demand. Use `--tools all`, or combine groups such as `--tools core,apple`.

**Agent skill.** [`skills/zword`](skills/zword/SKILL.md) tells an agent which tool answers each question, what to do with each status and how to cite the original bytes, over MCP or the command line. Copy the `skills/zword` folder into your client's skills folder: for Claude Code, `~/.claude/skills/` for every project or `.claude/skills/` in one project.

[Agent quickstart](docs/quickstart-agents.md) · [Agent workflow guide](docs/agent-workflow.md)

## Use it from the terminal

Zword keeps its analysis in `./.zword` (or `--store DIR`) and reuses it in later commands. This folder also holds a copy of each file you analyze. To delete all of it, delete the folder while no `zword` or `zword-mcp` is running. The `binary_id` in every answer is the SHA-256 of the analyzed file, so it shows which exact bytes the answer is about. For one image of a dyld shared cache or one part of a container, it is the SHA-256 of a record that names the hashes of the files it comes from.

```sh
zword find-function ./app parse_header        # where is it?
zword callers ./app parse_header              # who calls it?
zword decompile ./app parse_header --text     # what does it do?
zword decompile ./app parse_header --emit-c   # the same as a C file
zword find-string ./app 'usage:'              # who uses this string?
zword sweep-export ./app --output app.tsv     # decompile everything
```

**Bring your Ghidra and IDA work with you.** `zword interop-import` reads names, comments and prototypes from a Ghidra XML export, an IDA `.idc` or `.map` file, `nm` output or CSV. `zword interop-export` writes them back out as an IDAPython or Ghidra script. [Coming from Ghidra or IDA](docs/coming-from-ghidra.md)

**Name stripped library code.** `zword libsig-build --system` builds signature sets from the static libraries on your machine, and `zword libsig-apply` names the matching functions. [Library signatures](docs/library-signatures.md)

`zword --help` lists every command, and the [command reference](docs/cli-reference.md) explains each one.

## What it reads

| Area | Supported |
| --- | --- |
| **Executables and libraries** | ELF and `.so`; PE/PE32+ `.exe`, `.dll`, `.sys`, `.efi` and friends; 16-bit NE (Windows 3.x and OS/2 1.x); plain DOS `.exe` and, if you declare them, `.com` programs ([first version](docs/dos.md)); Mach-O thin, universal and fileset |
| **Instruction sets** | x86-64, i386, 16-bit x86, AArch64 (including arm64e), ARM32 and Thumb, RISC-V, PowerPC (including the Wii U's Espresso), MIPS32/64, R5900, Cell PPU and SPU, SPARC, AVR, Xtensa, Motorola 68000 ([first milestone](docs/m68k.md)) |
| **Apple** | IPSW, kernelcaches, dyld shared caches with subcaches, chained fixups, Objective-C and Swift metadata, IMG4/IM4P, iBoot, SEP, RTKit, DeviceTree, APFS, OTA and cryptex archives |
| **Managed and bytecode** | .NET CIL, Android DEX, Java class, JAR and JMOD, WebAssembly |
| **Containers** | ZIP, IPA, APK, UDIF disk images, HFS+, APFS, static archives (`.a`, `.lib`) and objects |
| **Firmware** | Intel HEX, Motorola S-record and UF2 files of Cortex-M, 32-bit ARM, AArch64 and 68000 programs ([limits](docs/apple-firmware.md#intel-hex-s-record-and-uf2-files)); raw images of the same processors |
| **Consoles** | PS1, PS2 and PS3 executables, Wii U RPX and RPL ([limits](docs/wiiu.md)), [PlayStation Vita](docs/playstation-vita.md) modules (unencrypted SELF and SCE ELF), original Xbox XBE, PlayStation 1–5 disc and package formats, and [Game Boy Advance ROMs](docs/gba.md) |
| **Analysis** | Whole-binary function discovery; typed C pseudocode with recovered structs, arrays, switches and loops; cross-references; callers and callees; strings and their users; imports and exports; C++ classes and vtables; Go runtime tables; MSVC, Itanium, Rust and Swift demangling |

[Apple platform](docs/apple-platform.md) · [Kernelcache](docs/kernelcache.md) · [dyld shared cache](docs/dyld-shared-cache.md) · [Objective-C and Swift](docs/objc-swift-metadata.md)

## Documentation

[Install](docs/install.md) · [Quickstart](docs/quickstart.md) · [Agent quickstart](docs/quickstart-agents.md) · [Agent workflow](docs/agent-workflow.md) · [Command reference](docs/cli-reference.md) · [Pseudocode semantics](docs/pseudocode-semantics.md) · [Coming from Ghidra or IDA](docs/coming-from-ghidra.md) · [Apple firmware](docs/apple-firmware.md) · [16-bit NE](docs/ne-16bit.md) · [DOS programs](docs/dos.md) · [Game Boy Advance](docs/gba.md) · [Wii U](docs/wiiu.md) · [PlayStation Vita](docs/playstation-vita.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

## License

Zword is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components keep their own licenses and notices. Release archives include `THIRD-PARTY-NOTICES.txt`.
