# Results that are read at 64 bits

`wide_results.c` holds functions that go on with a 32-bit quotient, remainder or
half of a product in 64-bit arithmetic, functions that need no more than its
number, and functions that give a 64-bit variable either a signed or an unsigned
narrower value. `other_cpus.c` holds three functions of the last kind for other
processors.

`build.sh` builds `gcc.x64` with GCC 13.3 and `clang.x64` with Clang 18.1.3 and
LLD, both for x86-64 Linux, and six images of `other_cpus.c` with Clang and LLD:
for MIPS64 (N64 and N32), PowerPC 64, RISC-V 64, SPARC64 and, as a Mach-O
library, the Apple Watch (AArch64 with 32-bit pointers). `src/decompile/wide_results_tests.rs`
compiles the printed texts beside this source and compares their answers; the
images are never run.
