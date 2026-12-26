# Fixtures for calls that do not return (issue #24)

Small files for analysis only: ELF, and one Mach-O. The ELF files import their C library names from a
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
`libc++.tbd` gives the linker the imported names. `arm32.cpp` is for 32-bit
ARM, where the constants of a function stand behind its last call. `dies` and
`dies_deeper` never return and can be proven not to; `other_dies` (in the other
instruction set), `weak_dies` and `leaves` (through a pointer) cannot; `catches`
returns through its handler, and `exit` is the library's own and returns. The
relocations of a table of pointers say in which instruction set the callers in
a stripped file are. `arm32-words.s` has a word behind a call that does not
return; read as code, it loads what stands behind the next call, which does.

Rebuild with `sh build.sh <output directory>` on Ubuntu 24.04 (GCC, Clang and
LLD; no AArch64 GCC or sysroot is needed). `tests/noreturn_closure.rs` reads
the files.
