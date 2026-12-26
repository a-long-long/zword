# Functions that set RAX and XMM0

`float_results.c` holds functions that return a `double` or a
`double complex` with another value left in RAX, one that returns an integer
beside a computation in XMM0, and their callers. In the `guarded` functions the
check of the stack protector leaves the value in RAX, as in Lua's
`luaL_checknumber`. `calls.S` adds callers that a
compiler does not produce reliably: one that reads both registers, two that name
XMM0 without using its value (`sqrtsd`, `cvtsi2sd`, `xorps`), one that goes on
into a switch, one that tests the x87 status word in AX, and one that reads XMM0 after a call of a function that writes it
on one path only.

The later part of `float_results.c` holds structures of a `double` and a `long`,
each with a caller that uses the one, the other or both; callers that hand the
result straight to the next call; and functions that end in a jump, or in a call
with the return behind it. `calls.S`
adds a function with 70 calls, and a chain of callers with two ways up at each
level.

`widths.S` has functions that return a value in XMM0 as another one left it: the last write
there moves the whole register, and the callers use it as a `double`, as a `float` or not at
all; or the function put an argument in XMM0 before the call. `widths.x64` is built from it.

`build.sh` builds `float_results.x64` and `float_results_plt.x64` with GCC 13.3
for x86-64 Linux. In the second one, calls of the library's own exported
functions go through its procedure linkage table. `float_results_pe.x64` is a DLL
for x64 Windows, built by GCC of MinGW-w64 from `float_results_pe.c`; the library
its imports name does not exist. `handed_on.a64`
is `handed_on.c` for AArch64 Linux, by GCC 13.3: functions that end in a jump or
in a call with the return behind it.

`pointers.x64` and `pointers.a64` are `pointers.c` for the same two systems:
functions that return what a call through a pointer returned. Their callers
compute with the result, hand it to a function that takes one, only store it
(two of them built without optimization), or return it. Some functions have
callers that do not agree, or that say nothing. Three callers are written in
assembly: one stores the whole vector register, one two registers in a row, and
one goes on through a pointer in the middle of its code. `*.a32` and `*.t32` are the same two sources in both instruction sets of
ARM32 hard-float Linux; only imports are called through a stub there. `nested.a32`
and `nested.t32` are `nested.c` for the same system: a number goes in D0 from a
function of the file to an import, and from there to another function.

`conditions.a32` is `conditions.S`: A32 code whose instructions run under a
condition in front of the last call or the return, as GCC writes it at `-O2`.

`handed_down.*` are `handed_down.c` for CPUs whose floating-point result
register the pseudocode does not show: MIPS32, MIPS64, PowerPC in 32 and 64
bits, and SPARC V9, by Clang 20 and LLD 20. Each function ends in a jump or a
call; some of the callees return a `double` or a `float`, others an integer.

`beside.a32` is `beside.c` by Clang and LLD for ARM32 hard-float Linux. Its functions return a
`double` and count something behind the call that made it: the address of the counter, or the
new sum, is left in R0.

`over_a_call.*` are `over_a_call.c` for x86-64, AArch64 and hard-float ARM32 Linux, by
GCC 13.3: a `double` stays in a register over the call of a function that is seen not to
touch it (`-fipa-ra`).

Nothing runs any of the files.
