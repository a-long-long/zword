# Calls that pass the address of a large result

`calls.a64` is a small AArch64 Linux library made from `calls.S`, which was
written for these tests. AAPCS64 passes the address a function writes a large
result to in x8, a register that is no argument register and that compiled code
also uses for other values.

- `by_*`: what a call can reach. Functions that read x8, that only hand it on,
  that write it first, and that cannot be followed to an end.
- `gets_*`: functions that store through the x8 they receive, themselves or in
  a function they hand the address to; `loads_only`, `compares_only` and
  `OUTLINED_FUNCTION_0` read x8 and get no address of a result.
- `_$s4main4bothyyF`, `_T04main3oldyyF`: functions with a name of Swift, the
  second as Swift 4.0 made them, that do the same as `gets_in_c` and
  `T0_gets_in_c`: all four leave in x0 the word they store.
- `moved_*`: fragments as LLVM's outliner moves them out of functions, without
  the name that says so.
- `reads_*`, `hands_result_on`, `passes_result_on`, `jumps_on`: callers that use
  what such a function left in x0, or hand it on. `ignores_*` do neither.
- `over_*`: callers that store an object in their frame, pass its address in x8
  and read the object again.
- `behind_*`: calls to an import, each with one way to read the object behind
  the call, or none.
- `dumps_*`, `stores_two`, `saves_and_loads`: functions that store x8 itself,
  as one of all registers or for a use of it.
- `left_*`: calls to an import where the address in x8 was put there for
  something else.
- `sets_*`: calls into the unknown with something else in x8 than an address of
  the own stack.

`stubs.a64`, made from `stubs.S`, calls its own functions through PLT stubs,
as a library does that is not linked with `-Bsymbolic`: two global ones, a weak
one, an IFUNC, one that does not read x8, one that reads x8 and has the name of
a function of the C library, and a protected one, which needs no stub. Two
functions jump to a stub, and a caller of the second hands x0 on.

`build.sh` builds the libraries with the assembler and the linker of a Rust
toolchain, for which `assemble.rs` is an empty crate around the source. It needs
no cross compiler and no installed target, and writes the same bytes each time:

    RUSTUP_TOOLCHAIN=stable sh build.sh

The files here were built that way with rustc 1.100.0 (0ef1bc386 2026-11-09),
whose assembler is LLVM 23.1.5, and its LLD 23.1.5. An earlier build with
`aarch64-linux-gnu-gcc` had the same instructions in every function that both
have and whose source is the same. No test runs the script.
