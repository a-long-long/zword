# Installing zword

**Quick install** (any platform with Rust 1.98+ and a C linker):

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
```

```sh
zword --version
```

Then connect your agent: see [the agent quickstart](quickstart-agents.md). The rest of this page covers prebuilt archives, each platform's linker, smaller builds and tests.

Keep your store when upgrading from 0.2.6. You must [prepare sweeps again](release-0.2.7.md#upgrading-a-store) to use them with 0.2.7.

The engine includes two executables. The optional [desktop preview](#desktop-preview) is a separate download on Windows and builds from source on macOS and Linux.

- `zword`, the command-line tool. Commands print one JSON document on stdout by default. `decompile --text` prints the pseudocode alone, and with `decompile --emit-c` stdout carries only C.
- `zword-mcp`, the MCP server for agents (stdio or Streamable HTTP on loopback).

The executables run locally and share an on-disk store (`.zword` in the current directory unless `--store` says otherwise). On Windows, use a new empty store root under a trusted owner-controlled parent, such as your `%LOCALAPPDATA%` tree, or an existing store with a verified private ACL. Zword checks the store before use and can refuse a path it cannot make private safely. A short path at a drive root may inherit read access for other users. A preexisting nonempty custom store or state directory with a public ACL is not repaired in place: use a fresh private store and reimport, or have the owner migrate and verify the ACLs of the full tree.

## Prebuilt binaries

The release workflow builds the five engine archives below. Use the checksum, provenance, and native qualification receipt for the exact archive you install. Historical package tests do not qualify a later source or downloadable build. [Evidence status](../benchmarks/evidence-status.md)

| Target | Archive |
| --- | --- |
| Linux x86-64 (glibc 2.34 or newer) | `zword-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` |
| Linux AArch64 (glibc 2.34 or newer) | `zword-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` |
| Windows x86-64 | `zword-vX.Y.Z-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `zword-vX.Y.Z-aarch64-pc-windows-msvc.zip` |
| macOS Apple silicon | `zword-vX.Y.Z-aarch64-apple-darwin.tar.gz` |

There is no archive for Intel Macs from 0.2.5 on: [build from source](#macos).

For the tagged Linux packages, run `getconf GNU_LIBC_VERSION` to check the local
glibc version and `uname -m` to check the architecture. The producer and
qualifier receipts record the ELF interpreter and highest required glibc
symbol version for both packaged executables. The `linux-runtime-<target>.json`
receipt records qualification of the CLI and MCP in the pinned AlmaLinux
glibc 2.34 userspace on a matching native Linux runner. It binds the clean
qualification and any store-upgrade receipt to the exact release archive.

On Windows, the MSVC builds use the Microsoft Visual C++ v14 runtime. If it is missing, install Microsoft's redistributable for the archive architecture before running either executable. [Microsoft Visual C++ Redistributable downloads](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/)

Each archive holds both executables and the guides. Check the exact archive name and digest against the external `SHA256SUMS` from the same release, or the matching `<archive>.sha256` for a build-only archive. A `SHA256SUMS` inside the extracted archive checks the individual files. [Commands for verifying and extracting a download](quickstart.md#verify-and-extract-the-archive)

Then put the directory on your `PATH`, or call the executables by absolute path. On macOS, verify the public archive attestation below or the digest from your trusted private Actions run before clearing quarantine with `xattr -d com.apple.quarantine zword zword-mcp`.

Earlier local beta archives (`zword-0.1.0-beta.N-<os>-x86_64.zip`, made by the `zword-release` packer) follow the [local beta archive instructions](quickstart.md#earlier-local-beta-archives).

### Scoop on Windows

[Scoop](https://scoop.sh/) has a `zword` package in its `main` bucket for Windows x86-64 and ARM64. It downloads the Windows archive of a release from the Zword release page, checks it against the SHA-256 recorded in the package, and puts `zword` and `zword-mcp` on your `PATH`.

The community maintains this package, not the Zword project. It can lag behind the latest release: `scoop info zword` shows the version it installs. For a newer release, use the archive above.

```powershell
scoop install zword
zword --version
```

```powershell
scoop update zword       # update
scoop uninstall zword    # remove; stores stay
```

The package suggests `extras/vcredist2022` for the Microsoft Visual C++ runtime the MSVC builds need. It does not include the desktop preview.

### Verifying a release candidate

In the source repository, open **Actions → Release → Run workflow**. Select
the workflow branch and select `build_only`.

- For an existing version tag, enter it as `tag` and leave `source_commit` blank.
- For an exact commit, enter its full lowercase 40-character SHA as
  `source_commit`. Enter a package label matching its version as `tag`, for
  example `v0.2.1-private.3b5857d`. This mode needs no Git tag.

Both modes use all five native runners. Each `zword-<target>` run artifact
includes the archive, its `.sha256` file, and the `verification-<target>.json`
receipt for that digest. Select `qualify` to test the downloads again on
separate native runners and assemble the `release-candidate` artifact. The
qualifiers regenerate third-party notices with the same pinned Rust version
as the builds and compare the file with the archive. Current Linux
qualification adds both `linux-runtime-<target>.json` receipts to the staged
checksums. To check store upgrades, supply `baseline_run_id` from a successful
Release workflow run with GitHub-reported artifact digests. Qualification pins
each target's artifact ID and verifies the downloaded ZIP's SHA-256 before
extracting the package. The staged `baseline-provenance.json` binds the
approved run and observed attempt to the artifact IDs, ZIP digests and
upgrade receipts for all five targets.

The workflow must already be registered on the remote default branch. Pushing
a tag starts no run. To build, qualify and stage a release and attach it to a
draft, dispatch the workflow manually with an existing version tag,
`build_only` cleared, and a successful `baseline_run_id`. Use the same tag
for the workflow ref and the `tag` input. The workflow requires the exact tag
ref and the commit that triggered the run. The signed public provenance
identifies both.

```sh
gh workflow run release.yml --ref "$TAG" -f tag="$TAG" \
  -f baseline_run_id="$BASELINE_RUN_ID"
```

Review the draft and verify the public attestation for every staged file before
publishing it. The public workflow binds those attestations to the release
workflow, source ref, and source revision. For a draft staged in the private
repository, stage the archives with the public workflow after the source
snapshot has been approved for publication.

### Checking a public archive's provenance

From the download directory, replace `ARCHIVE` with the downloaded filename,
`TAG` with the release tag and `SOURCE_SHA` with the full commit SHA the tag
points to on GitHub. Use GitHub CLI 2.106.0 or newer to verify the archive
digest, the signing workflow, the source commit and the exact tag ref. Run it
before extracting the archive. [GitHub CLI verification reference](https://cli.github.com/manual/gh_attestation_verify)

```text
gh attestation verify "ARCHIVE" --repo sai2fast/zword --signer-workflow sai2fast/zword/.github/workflows/release.yml --source-ref refs/tags/TAG --source-digest SOURCE_SHA --deny-self-hosted-runners
```

The same command can verify the signed external `SHA256SUMS` and release
receipts by using each filename in place of `ARCHIVE`. The per-file checksum
and extraction commands work for both public and private builds.
[Verify and extract the archive](quickstart.md#verify-and-extract-the-archive)

## Desktop preview

`zword-gui` is an optional egui client for static analysis. It starts `zword-mcp` locally or attaches to a session under your account. Use version 0.2.7 of both executables. The GUI has its own Cargo workspace and lock file under `gui/`, so building the engine alone skips the GUI dependencies.

**Windows.** Download the separate desktop preview from the 0.2.7 release. Keep `zword-gui.exe` and its notices together. Place the matching `zword-mcp.exe` beside it or set the server's absolute path under **File → Settings**. Double-click `zword-gui.exe`. The Windows preview is unsigned and SmartScreen will warn you. If you trust the download, choose **More info** → **Run anyway**.

**macOS and Linux.** Build from source with Rust 1.98 or newer. On macOS, install the Xcode command line tools (`xcode-select --install`). On Linux, install a C linker and check the [desktop libraries and file portal](../gui/DEVELOPMENT.md#build-and-run). From the source root, build both programs into the same directory so the GUI can find the server.

```sh
cargo build --locked --release --bin zword-mcp --target-dir gui/target
cargo build --locked --release --manifest-path gui/Cargo.toml --target-dir gui/target
./gui/target/release/zword-gui
```

The GUI defaults to `%LOCALAPPDATA%\zword\store` on Windows and `~/zword/store` on macOS and Linux. To share saved analysis and annotations, use the same store in other clients. [Open a file in the desktop preview](quickstart.md#desktop-preview).

## Build from source

Requirements on every platform:

- Rust 1.98 or newer (`rust-version` in `Cargo.toml`), installed with [rustup](https://rustup.rs). Check with `rustc --version`.
- A C linker for the host (see the platform notes below). zword has no C dependencies of its own; the linker is only for the final link.
- About 2 GiB of free disk for the build directory.

Install both executables into `~/.cargo/bin` (on your `PATH` after a rustup install):

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
```

Without the `--bin` options, `cargo install` also installs four developer tools (`zword-bench`, `zword-capsule`, `zword-protogen`, `zword-release`) that users do not need. `cargo install` uses the `release` profile. The release workflow uses the `dist` profile, which enables fat LTO, one codegen unit and stripping. In an earlier Linux x86-64 trial this reduced the two executable sizes by 30% and 39% and increased one-CPU build time from 12.5 to 17 minutes. For your build, keep the toolchain and options fixed, time clean builds of each profile and compare the size of each corresponding executable.

```sh
cargo build --locked --profile dist --bin zword --bin zword-mcp
# binaries: target/dist/zword and target/dist/zword-mcp (.exe on Windows)
```

A plain `cargo build --release` puts them in `target/release/`.

The tagged release workflow uses profile-guided optimization (PGO). `scripts/pgo-build.sh` builds `zword` instrumented, trains it with whole-binary sweeps, merges the profile with the toolchain's `llvm-profdata` (`rustup component add llvm-tools`), and builds `zword` and `zword-mcp` with it into `target/<triple>/dist/`. The training set comes from the checkout alone: the instrumented `zword` executable itself (ELF, PE or Mach-O, whichever the platform builds, with its sweep bounded to 4,000 candidates) and the committed objects under `tests/fixtures/relocatable` and `tests/fixtures/macho_fixups`. The script writes the training inputs and their SHA-256 digests to `target/pgo/training.txt`. The archives carry it as `docs/pgo-training.txt`. The script checks that the PGO build's sweep rows on the fixtures equal a plain build's. It costs two more builds. Set `PGO_PROFILE=release` for a PGO build of the `release` profile. To measure the effect, run the two builds over the same inputs with the same worker count and record timings along with sweep coverage. [Benchmark methods](benchmark-results.md)

```sh
scripts/pgo-build.sh
# binaries: target/<host triple>/dist/zword and zword-mcp
```

`--features mimalloc` (`PGO_FEATURES=mimalloc` for the script) makes mimalloc 2.3.2 the global allocator. It is off by default. Measure both CPU and peak memory on the exact workload before choosing it for a release build. The C source is vendored in the `libmimalloc-sys` crate and compiled by the `cc` crate; nothing is downloaded at build time.

Use the exact build configuration recorded for each benchmark. For a PGO run, the build script can write the executables and `build-info.json` into a directory. The harnesses record the profile, PGO setting, features, commit, and training digest. A public comparison must pin the resulting executable and archive hashes and qualify equal deliverables. [Benchmark method](benchmark-results.md) · [Evidence status](../benchmarks/evidence-status.md)

```sh
PGO_INSTALL_DIR=~/zword-builds/$(git rev-parse --short HEAD)-dist-pgo scripts/pgo-build.sh
```

Record `build-info.json` and the hashes of both executables before a comparison. If comparing with a non-PGO build, use `cargo build --profile dist` for that arm and qualify its output separately.

Check the build:

```sh
zword --version       # zword 0.2.7 (commit <12 hex digits>, <target triple>)
zword-mcp --version
```

The commit comes, in this order, from the `ZWORD_BUILD_COMMIT` environment variable if it holds a hexadecimal commit ID, from `git rev-parse HEAD` when the source directory is the top of a git checkout, or from `build-commit.txt`, which `git archive` fills in. It reads `unknown` otherwise. Uncommitted edits are not marked: the commit names the checked-out `HEAD`.

### Linux

Install a C toolchain if you do not have one (`sudo apt install build-essential` on Debian and Ubuntu, `sudo dnf install gcc` on Fedora). The release binaries link dynamically against glibc; build on the oldest distribution you need to support.

For a distribution whose glibc is older than the one you build on (CentOS 7 has glibc 2.17), build static musl executables instead. They need no C library on the target system. Rust links them with its own copy of musl, and with no C code in the default build, no musl C compiler is needed:

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --locked --target x86_64-unknown-linux-musl --bin zword --bin zword-mcp
```

For AArch64 use `aarch64-unknown-linux-musl` and `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld`. The executables are in `target/<target>/release/`. `rust-lld` comes with the Rust toolchain. These are not release packages: no release qualification covers them, and musl's allocator has not been measured against the glibc builds for speed or memory use. CI builds both targets this way on native Linux runners, runs the test suite on them and checks that the executables are static (no program interpreter, no shared libraries).

With Rust 1.98.1 the x86-64 executables are static position-independent executables (static-pie) with full RELRO, and pass the release mitigation check (`scripts/release_hardening.py`). The AArch64 ones are static but not position-independent (`ET_EXEC`), so their own code loads at a fixed address without ASLR and without full RELRO: Rust's `aarch64-unknown-linux-musl` target does not yet enable static-pie. CI reports that check on AArch64 without failing the build until a Rust release enables it.

### macOS

Install the Xcode command line tools: `xcode-select --install`. Both Apple silicon and Intel hosts are supported. On an Intel Mac this is the way to install Zword: there is no prebuilt archive, and CI checks only that the code compiles for it. To build the other architecture, `rustup target add x86_64-apple-darwin` (or `aarch64-apple-darwin`) and pass `--target`.

### Windows

Two toolchains work:

- **MSVC (the rustup default).** Install the Visual Studio Build Tools with the "Desktop development with C++" workload, which provides `link.exe`. Then `cargo install --locked --path . --bin zword --bin zword-mcp` works from any shell.
- **GNU (MinGW-w64).** Use this when the MSVC linker is not installed. Install a MinGW-w64 toolchain (for example a WinLibs or MSYS2 `mingw-w64-x86_64-gcc` build), put its `bin` directory first on `PATH`, and select the GNU Rust toolchain explicitly:

  ```powershell
  rustup toolchain install stable-x86_64-pc-windows-gnu
  $env:PATH = "C:\path\to\mingw64\bin;$env:PATH"
  cargo +stable-x86_64-pc-windows-gnu install --locked --path . --bin zword --bin zword-mcp
  ```

  Without `mingw64\bin` first on `PATH`, the GNU toolchain can pick up an incompatible `gcc` or fail to find `dlltool`.

The build script reserves an 8 MiB main-thread stack for `zword.exe` with either linker.

It also gives `zword.exe` and `zword-mcp.exe` the project icon (`assets/zword.ico`) and a version resource. It compiles them with the toolchain's resource compiler: `rc.exe` from the Windows SDK for MSVC, or `windres` from MinGW-w64 for GNU. Set `RC` or `WINDRES` to choose another one. If none is found, the build prints a warning and the executables are built without the icon. `python assets/make-icon.py` regenerates the icon from `docs/assets/zword-logo.png`.

`scripts/pgo-build.sh` runs under Git Bash. It keeps its training stores in a new folder under `%LOCALAPPDATA%` and removes the folder when it ends, because Zword refuses a store in a folder that other accounts can write to. Set `PGO_STORE_DIR` to use another owner-only folder.

### Nix

The flake builds `zword` and `zword-mcp` with the Rust compiler from nixpkgs, not the version pinned in `rust-toolchain.toml`.

```sh
nix run github:sai2fast/zword -- --version
nix profile install github:sai2fast/zword
```

On NixOS or nix-darwin, add the flake as an input and install `inputs.zword.packages.${system}.default`, or apply `inputs.zword.overlays.default` and use `pkgs.zword`.

`nix develop` opens a shell with cargo, rustc, clippy, rustfmt, rust-analyzer and Python for the scripts.

## Running the tests

```sh
cargo test --release
```

The release profile matters: several tests decompile real-size inputs and are slow in a debug build. The hostile-input harness can be scaled up with `ZWORD_HOSTILE_SCALE=<n>` (see `tests/hostile_inputs.rs`).

The Linux benchmark harness tests require GNU time at `/usr/bin/time`. On a minimal Debian or Ubuntu installation, install the `time` package before running the full suite.

## Reporting a preview problem

Include the output of `zword --version` or `zword-mcp --version`, the archive checksum, the command or MCP request, and the status and message it returned. For a wrong or missing result, include the input SHA-256, requested address or member, and the expected bytes or behavior if known. Keep any returned binary, sweep, graph, and decompilation IDs so the same result can be reopened. A minimized shareable input can help reproduce the problem. For a suspected vulnerability, follow the private reporting instructions. [Security policy](../SECURITY.md)

## Windows: when Zword refuses a folder

**Most folders just work.** Zword creates its store (`.zword` in the current folder unless you pass `--store`) with an access list of you, SYSTEM and Administrators only, which inherits nothing from the folder above. That is true on a second drive too, where Windows by default gives `Authenticated Users` modify rights on the drive root and on everything below it. When a folder above the store or above an output can be changed by another account, Zword prints one note on standard error and goes on:

```
zword: "D:\" can be changed by other accounts (S-1-5-11 (account NT AUTHORITY\Authenticated Users)), so they could rename or replace folders below it. Zword continues: the store folder and the files it creates are private to your account, and a store folder that is later swapped for another is refused. To refuse such locations instead, use --strict-path-trust or ZWORD_STRICT_PATH_TRUST=1.
```

Nothing needs to be changed. On a PC that only you log on to there is no other account to do that.

**What Zword still refuses in every mode:**

- a store folder that already holds files and whose own access list lets another principal read or change it, and any store folder with an untrusted owner (a store folder that Zword creates is private from the start; an empty one of yours is made private);
- a junction, symbolic link or other reparse point anywhere in a store or output path;
- a store or output on a removable or network drive, or on a volume without access lists (FAT, exFAT);
- a store folder that is not the one Zword recorded for that path. For a store with a parent that others can change, Zword records the folder's volume serial number and file ID in its state folder (`%LOCALAPPDATA%\zword`, or `ZWORD_STATE_DIR`) when it creates the store, and checks them on every run. The message is `... this is not the folder Zword recorded as its store at this path ...`. If you moved, restored or re-created the folder yourself, delete the record file the message names and run again;
- a program for the debugger (`zword-mcp --enable-debugger`) with a parent folder that another principal can change;
- a state folder (`%LOCALAPPDATA%\zword`, or `ZWORD_STATE_DIR`) that already holds files and whose access list lets another principal read it, for example through a read grant inherited from `%LOCALAPPDATA%` for a local group. Zword keeps its installation key there, and a key others can read authenticates nothing, so it goes on without one: stores still work, but none can be recognised as this installation's, including one it just wrote. Replies then carry `store_provenance` with `reason: "no_installation_key"`, and `zword-mcp` prints the refusal on standard error at start-up. Remove the entry from the folder and every file in it, or point `ZWORD_STATE_DIR` at a new, empty folder, which Zword makes private (a store recorded under the old key is not recognised under a new one).

While `zword` or `zword-mcp` runs with such a store, it keeps the store folder open so that Windows refuses to rename or delete it, or a folder above it. Close Zword first if you want to move the store.

**Strict mode, for a computer that other people log on to.** `--strict-path-trust` (for `zword`, `zword-mcp` and `zword-mcp setup`, which writes it into the client entry) or the environment variable `ZWORD_STRICT_PATH_TRUST=1` makes Zword read the owner and the access list of the store or output folder and of every parent up to the drive root, and stop if any principal other than you, SYSTEM, Administrators and TrustedInstaller may replace, delete or create items in one of them. This was the only behaviour before 0.2.0. Without it, another account with rights on a parent can still rename the store away between two runs (Zword then refuses, or starts an empty store), or put another private folder of yours in its place before the store is first used; [SECURITY.md](../SECURITY.md#trust-model-of-the-mcp-server) lists exactly what remains. The setting is read once at start-up; no MCP request can change it. The rest of this section describes refusals in strict mode and refusals of Zword's own folders.

**Stale entries are ignored automatically.** A profile copied from another Windows installation often carries an access list entry for an account of the old installation, shown by `icacls` as a bare SID such as `S-1-5-21-1000000001-1000000002-1000000003-1001`. Zword ignores such an entry and says so once on standard error (`... ignored: no account on this computer has this SID ...`) when all of this holds:

- the SID has the account form `S-1-5-21-<domain>-<id>`;
- Windows answers that no account has it;
- the computer is in no Active Directory domain and is neither joined to nor registered with Microsoft Entra ID;
- the SID's domain part is not this computer's own account domain.

No logon on such a computer can hold that SID, so the entry grants nothing to anyone. Everything else counts as another principal (refused on Zword's own folders, and on parents in strict mode): a SID that resolves to an account or group; logon-session, service, app-container and capability SIDs (`S-1-5-5-*`, `S-1-5-80-*`, `S-1-15-2-*`, `S-1-15-3-*`), which a process can hold without any account; any unresolved SID on a domain- or Entra-joined computer, where it may be a directory account whose controller cannot be reached; and an untrusted owner.

**The refusal names what to do.** It gives the exact folder, the SID with its account name (or "no account on this computer has this SID"), the rights it holds, and three ways forward:

1. Remove the entry, if it is stale or unwanted. For a SID that has an account name: `icacls "<folder>" /remove "*<SID>"`. For a SID with no account, `icacls` reports success and removes nothing (seen on Windows 11 build 26300), so the message gives this line for Windows PowerShell (`powershell.exe`) instead; it changes only the access list:

   ```
   $f = Get-Item -LiteralPath '<folder>'; $a = $f.GetAccessControl('Access'); $a.PurgeAccessRules([System.Security.Principal.SecurityIdentifier]'<SID>'); $f.SetAccessControl($a)
   ```
2. Use a location that passes in strict mode. Create an owner-only folder and keep the store, and Zword's own state, in it:

   ```
   mkdir "C:\zword-data"
   icacls "C:\zword-data" /inheritance:r /grant:r "*<your SID>:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

   Then pass `--store "C:\zword-data\store"` to `zword`, `zword-mcp` and `zword-mcp setup`, and set the environment variable `ZWORD_STATE_DIR=C:\zword-data\state`. Zword keeps a small per-user state folder, by default `%LOCALAPPDATA%\zword`, which is checked the same way as the store. The message fills in your SID; `whoami /user` prints it.
3. Accept the SID explicitly: `zword-mcp --trust-windows-sid <SID>` (repeatable; `zword-mcp setup --trust-windows-sid <SID>` writes it into the client entry), or the environment variable `ZWORD_TRUST_WINDOWS_SIDS=<SID>[,<SID>...]` for `zword` and `zword-mcp`.

**What the override does.** Each named SID is treated like the four trusted principals, for the owner and for access list entries, in every folder and file Zword checks. Whoever holds that SID can then read, replace or swap the store and output files, so name only a SID you know: a sandbox account you run yourself, or a stale directory account your administrator confirmed. Broad groups (Everyone, Authenticated Users, Users, Guests, Domain Users, all application packages and the like) are refused, because naming one would turn the check off. The value is read once at start-up from the command line and the environment; no MCP request, tool argument or stored record can set or widen it. Zword prints a note on standard error while it is in effect.

`zword-mcp` checks its store location at start-up and prints the note or the full refusal on standard error; `zword-mcp setup` checks it before it configures any client. An MCP client is told only that the check failed and that the operator must fix it.

## Upgrading from an earlier release

A newer build reads a store an earlier release wrote: its imports carry over, but the build rebuilds its cached analyses, because the package version is part of every cached artifact's name. For the same reason it does not resume or read a sweep an earlier release made. `sweep_progress`, `run_sweep_slice`, `read_sweep_page` and the `sweep-*` commands on such a sweep answer `unsupported`, name the version that made it, and say to prepare a new sweep of the binary (`prepare_sweep`, `zword sweep-prepare`). The new sweep gets its own sweep ID; the old one is left as it is. A graph an earlier release pinned is answered the same way (`unsupported`, with `made_by`; analyze the function again for a graph of this version), and pseudocode an earlier release pinned is served as stored, with that release as its `analyzer_version`. A 0.2.0 build answered `failed` with `invalid sweep manifest` for a sweep of 0.1.0, and called a 0.1.0 graph's batch container damaged.

## Uninstall

Run `cargo uninstall zword`, run `scoop uninstall zword` for a Scoop install, or delete the two engine executables. If you installed the desktop preview, remove `zword-gui` separately. Saved analysis and annotations remain in your stores. See [the agent quickstart](quickstart-agents.md#the-store) for what is in a store and [desktop folders](../gui/DEVELOPMENT.md#per-user-folders) for the GUI settings and workspace.
