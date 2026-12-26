# Floating-point arguments on ARM

`calls.c` calls functions with `float` and `double` parameters: alone, mixed
with integers, nine of them (the last on the stack), in a structure, through an
import, through `printf`, through a pointer, as a tail call and recursively,
and two functions that take none or do not read one. `build.sh` compiles it
for AArch64, hard-float ARM32 (A32 and Thumb-2) and soft-float ARM32 with GCC
13.3 at `-O0` and `-O2`, and at `-O2` for Apple's AArch64 convention with
Clang 18.1 and ld64.lld 20, and for Microsoft's with Clang and lld-link 20 (a
DLL that exports the functions; its imports are named after `msvcrt.dll`).
`tests/arm_float_arguments.rs` reads the text of the callers.

`formats.c` (AArch64, GCC, `-O2`: `a64-formats.elf`) calls `printf` with
numbers the caller only received: no instruction names their registers, and
the format string alone says that they are arguments. In two functions
another call comes before, and in one the format is a parameter.

`library.c` (AArch64, A32 and Thumb-2, GCC, `-O2`: `*-library.elf`) calls functions
that hand what they got to `exp`, `pow` and `ldexp`.

`own_plt.c` (AArch64, A32 and Thumb-2, GCC, `-O2`: `*-plt.elf`) calls functions of
the file itself through their import stubs, as a shared library does. The callers
only jump on, or set the numbers and hand a pointer on; no instruction names the
integer registers. Two callers take no integer argument along. Two callees only
hand the pointer on to another function; one of them is called without a stub.

`chain.c` (A32 and Thumb-2, GCC, `-O2`: `*-chain.elf`) calls functions that hand
an integer on by a call without a stub, one of them to a function with variable
arguments. One function jumps to another, and both save LR; in Thumb-2 code the
other one adds R3 to that push to make room. One caller leaves a word of its own
in R3 behind three arguments, and one in the R1 that 8 bytes in R2 and R3 leave
empty. One callee hands its last argument on to a handler and does not read it.

`pairs.c` (A32 and Thumb-2, and Thumb-2 with the soft-float convention, GCC,
`-O2`: `*-pairs.elf`) passes 8 bytes behind one word, in R2 and R3, after a call
that leaves nothing known in R1. One callee only hands them on, one takes 8 bytes
more on the stack, one takes the first word alone, and two are not known.

`offsets.c` (A32 and Thumb-2, GCC, `-O2`: `*-offsets.elf`) exports functions with
names of zlib, whose declarations are known: an offset of 8 bytes is in two
registers, behind an empty one or behind two words.
