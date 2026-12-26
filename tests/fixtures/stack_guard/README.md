# Calls behind a stack protector

`guard.c` calls functions with one, three, four and no integer parameters and
one with a `double`, from functions that GCC gives a stack protector. The
instructions that set the guard leave zero in one register and the guard's
address in another, and both can be argument registers of the next call.
`copied` also passes a zero of its own and copies a value from the address it
passes. `build.sh` compiles it with GCC 13.3 at `-O0` and `-O2` as shared
libraries for AArch64 and for ARM32 (A32 and Thumb-2), and as a program for
32-bit PowerPC. `tests/stack_guard.rs` reads the text of the callers.

GCC 15 also uses the zero of the stack protector as an argument: its AArch64
code for `f(state, 1, 0)` clears X2 once, with the guard. `reused-*.s` are
functions of that kind for AArch64, A32 and x86-64, written by hand after
functions of a liblua built with it, with callees that are defined in the same
library, imported, or take variable arguments. `build-reused.sh` assembles
them. `tests/stack_guard.rs` compares the arguments of each call with the line
in front of the function.
