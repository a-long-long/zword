# Fixtures for calls that do not return (issue #24)

Small files for analysis only: ELF, and five Mach-O. The ELF files import their C library names from a
stub (`libc_stub.c`) and are never run; no C library or start-up code is
linked into them.

| File | Source | Built with |
| --- | --- | --- |
| `chain-gcc-O2.x64` | `noreturn_chain.c` | GCC 13.3.0 `-O2 -fno-reorder-functions`, GNU ld 2.42 |
| `chain-gcc-O2-stripped.x64` | the same, `-s` | the same |
| `chain-clang-O2.x64` | `noreturn_chain.c` | Clang 18.1.3 `-O2`, GNU ld 2.42 |
| `chain-clang-O2.a64` | `noreturn_chain.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2`, LLD 18.1.3 |
| `unproven-gcc-O2.x64` | `unproven.c` | GCC 13.3.0 `-O2 -fno-reorder-functions`, GNU ld 2.42 |
| `unproven-gcc-O2-stripped.x64` | the same, `-s` | the same |
| `unproven-clang-O2.a64` | `unproven.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2`, LLD 18.1.3 |
| `cycles-gcc-O1.x64` | `cycles.cpp` | GCC 13.3.0 `-O1 -fno-reorder-functions -fcf-protection=none`, GNU ld 2.42 |
| `cycles-clang-O1.a64` | `cycles.cpp` | Clang 18.1.3 `--target=aarch64-linux-gnu -O1 -fno-optimize-sibling-calls`, LLD 18.1.3 |
| `arm32-thumb.so`, `arm32-arm.so` | `arm32.cpp`, stripped | Clang 18.1.3 `--target=armv7-linux-gnueabihf -O2 -fPIC -mno-movt`, with `-mthumb` and `-marm`, LLD 18.1.3 |
| `arm32-thumb-names.so` | the first with its symbols | the same |
| `arm32-words.so` | `arm32-words.s`, stripped | GCC 13.3.0 `arm-linux-gnueabihf-gcc`, GNU ld 2.42 |
| `handlers-clang-O1.macho` | `handlers.cpp`, twice | Clang 18.1.3 `-target arm64-apple-macos13 -O1`, LLD 18.1.3 (`ld64.lld`) |
| `mac-x64-clang-O1.macho` | `mac-x64.cpp`, twice | Clang 18.1.3 `-target x86_64-apple-macos13 -O1`, LLD 18.1.3 (`ld64.lld`) |
| `mac-x64-rust-O2.dylib` | `mac-x64.rs` | Rust 1.98.1 `--target x86_64-apple-darwin -C opt-level=2`, LLD 18.1.3 (`ld64.lld`) |
| `mac-a64-clang-O1.macho` | `mac-x64.cpp`, twice | Clang 18.1.3 `-target arm64-apple-macos13 -O1`, LLD 18.1.3 (`ld64.lld`) |
| `mac-x64-traps-O1.macho` | `mac-traps.cpp`, twice | Clang 18.1.3 `-target x86_64-apple-macos13 -O1`, LLD 18.1.3 (`ld64.lld`) |
| `mac-a64-traps-O1.macho` | `mac-traps.cpp`, twice | Clang 18.1.3 `-target arm64-apple-macos13 -O1`, LLD 18.1.3 (`ld64.lld`) |
| `mac-a64-rust-O2.dylib` | `mac-x64.rs` | Rust 1.98.1 `--target aarch64-apple-darwin -C opt-level=2`, LLD 18.1.3 (`ld64.lld`) |

`noreturn_chain.c` is the reproduction of the issue with its two C library
headers replaced by the declarations it uses: `xmalloc_like` ends in a call
to `die_oom`, which reaches `exit` three calls further on. `unproven.c` has
the same shape with a callee that ends in a call through a pointer, which
nothing in the image proves not to return. `cycles.cpp` has two pairs of
functions that call each other: `leave_type` and `leave_error` reach `exit` on
every path, `throw_type` and `throw_error` may also throw. Each pair has a
caller that catches and returns, and one without a handler. The two shared
objects leave the C++ runtime undefined. `handlers.cpp` is for Mach-O:
`dies` ends in `abort` on every path, `dies_too` in `dies`, and their callers
were compiled without knowing it. `catches` ends in `abort` too, but its
handler returns. The linker lists all of them in `LC_FUNCTION_STARTS`; in the
compact-unwind index `dies` has a row of its own, `dies_too` shares one with
its neighbours, and only the row of `catches` names an exception table.
`libc++.tbd` gives the linker the imported names. `mac-x64.cpp` is the same for
Intel, with a chain of four calls, a function that its frame description alone
describes (`dies_framed`), and landing pads of each kind: those of
`dies_guarded`, `dies_in_handler`, `throws_again` and `dies_noexcept` do not
return, those of `catches` and `catches_guarded` do. `ring` and `ring_again`
call each other and never return, `open_ring` and `open_ring_again` can.
`mac-x64.rs` has the panics of Rust code: `calls_guarded` ends in the call of a
function that panics, and its text used to run on into `catches_panic`, which
returns from its landing pad. The Rust libraries are not linked in. Both
sources are built for AArch64, too. In both Rust files the compact index leaves
the three functions with a landing pad to their frame descriptions, and lists
their exception tables without the flag that says so in the row.
`mac-traps.cpp` has traps in functions that otherwise end in `abort`:
`dies_or_traps` and `dies_by_switch` branch to theirs, the one of
`traps_after_call` stands right behind a call that returns, and those of
`breaks` and `breaks_and_dies` are for a debugger (`__builtin_debugtrap`), which
goes on behind them.
`arm32.cpp` is for 32-bit
ARM, where the constants of a function stand behind its last call. `dies` and
`dies_deeper` never return and can be proven not to; `other_dies` (in the other
instruction set), `weak_dies` and `leaves` (through a pointer) cannot; `catches`
returns through its handler, and `exit` is the library's own and returns. The
relocations of a table of pointers say in which instruction set the callers in
a stripped file are. `arm32-words.s` has a word behind a call that does not
return; read as code, it loads what stands behind the next call, which does.

Rebuild with `sh build.sh <output directory>` on Ubuntu 24.04 (GCC, Clang and
LLD, and Rust with the targets `x86_64-apple-darwin` and
`aarch64-apple-darwin`; no AArch64 GCC or sysroot is needed). `tests/noreturn_closure.rs` reads
the files.
