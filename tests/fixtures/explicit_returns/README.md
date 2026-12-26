# Fixtures for explicit returns (semantic profile bit 99)

Small ELF files for analysis only. Those of `returns.c` import `note`, `free`, `strlen` and `strchr` from a
stub (`libc_stub.c`); `ignored.c` imports nothing. None is ever run; no C library or start-up code is
linked into them.

| File | Source | Built with |
| --- | --- | --- |
| `returns-gcc-O2.x64` | `returns.c` | GCC 13.3.0 `-O2 -fno-reorder-functions`, GNU ld 2.42 |
| `returns-clang-O2.a64` | `returns.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2`, LLD 18.1.3 |
| `returns-clang-O2.a64be` | `returns.c` | Clang 18.1.3 `--target=aarch64_be-linux-gnu -O2`, LLD 18.1.3 |
| `ignored-clang-O2.a64` | `ignored.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2`, LLD 18.1.3 |

`*.objdump.txt` are the reference disassemblies.

`returns.c` holds functions whose returns leave the integer return register
in more than one way:

| Function | x86-64 (GCC) | AArch64 (Clang) |
| --- | --- | --- |
| `sum_list` | every return sets RAX | every return sets X0 |
| `scale_or_keep` | `mov rax, rdi` on the path that returns the first argument: a value of the function's | two `ret`: one behind `add x0, x8, x8, lsl #1`, one that leaves X0, the first argument, as it came |
| `report` | two `ret`: one before anything wrote RAX, one behind `call note` | one `ret` |
| `report_twice` | three `ret`: two with RAX as it came, one behind `call note` | one `ret` |
| `release` | both returns behind a write of RAX | one `ret` |
| `pick` | two `ret` that set RAX and a tail jump to `note` | one `ret` that sets X0 and a tail jump to `note` |
| `bump` | one `ret`; RAX is scratch | two `ret`, neither behind a write of X0 |
| `hand_back` | `mov rax, rdi` on the path that returns the argument | two `ret`: one that leaves X0, which nothing else reads, as it came; one behind `bl note; add x0, x0, #1` |
| `hand_join` | two `ret` that set RAX | two `ret`: one behind `mov w0, #5`; one where `mov x0, x20` (the saved argument, behind `bl free`) meets `add x0, x0, #1` (behind `bl note`) |
| `settle_slot` | two `ret`: one behind `call free; mov [rbx], rbx`, one behind `call note; mov [rbx+8], rbx`; nothing writes RAX after either call | one `ret` |
| `skip` | `mov rax, rdi` on the path that returns the first argument; `call strchr` on the other | two `ret`: one behind `bl strchr`, one that leaves X0, the first argument, as it came |
| `feature_bits` (x86-64 only) | two `ret`: one behind `mov eax, 3`, one behind `xgetbv`, which zword does not model | not built |

`report`, `report_twice` and `settle_slot` have no caller in the image: a
result that every caller ignores is dropped by the return-types layer before
this one. `scale_or_keep`, `hand_back`, `hand_join` and `skip` on AArch64
are the functions the layer changes.

No x86-64 graph takes the layer's bit, and the x86-64 file is here to show
that: every function of it keeps its profile and its text. The System V and
Microsoft conventions return in RAX, which is no argument register, so a
path that leaves it alone (`report`, `report_twice`) returns nothing a
caller set and stays `return;`; a call leaves RAX as the call's result or,
for a callee declared without one (`free` in `settle_slot`, read with the
image's own callee source, which knows the prototype), as a leftover that
stays `return;` too. What remains is a register left unknown by an
instruction zword does not model (`feature_bits`); such a function is
partial and keeps its `return;` as well. On AArch64 Clang gives
`settle_slot` one `ret`; the test of a return behind a void callee under
the layer builds the two returns itself and calls this file's PLT entries.

The big-endian file has the code of the little-endian one. A sweep of a
big-endian AArch64 image plans a key without the layer's bit, so a
one-function request for it leaves the layer out too (the analysis marks the
graph), and both print the text of the profile before.

`ignored.c` holds `ignored`, with two `ret` (one behind `add x0, x8, x8, lsl #1`,
one that leaves X0, the first argument, as it came), and a `main` that calls
it twice and reads neither result. No index of callers is built for an
AArch64 image, so the function is declared with a result under the layer
and without it.

Rebuild with `sh build.sh <output directory>` on Ubuntu 24.04 (GCC, Clang and
LLD; no AArch64 GCC or sysroot is needed).
`src/decompile/explicit_returns_tests.rs` reads the files.
