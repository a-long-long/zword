# Results in two registers of 32 bits

`halves.*` are built from `halves.c` by `build.sh` with Clang 20 and LLD 20, static and
without a C library, for the conventions that return 64 bits in two registers: i386
(EAX, EDX), MIPS O32 in both byte orders (V0, V1), 32-bit PowerPC (R3, R4), and ARM in both
instruction sets and with either way to pass floating-point values (R0, R1).

- `open_*`: exported, called from nowhere in the file. The value in the second register is
  named as a reason, and the function is `partial`.
- `wide_join`: the same, with the two arguments as the halves, the second one low.
- `read_*`: `reads` uses both registers behind each call, so the result is shown as
  `(uint64_t)high << 32 | (uint32_t)low`. The high half of `read_small` is 0, and only the
  low one is shown, as `(uint32_t)low`. The arguments of `read_join` arrive on PowerPC
  where its result goes: a function without a result is the same code, so the text says
  that the result is open.
- `reads`: returns nothing, but what its last call returned is still in both registers,
  so the second is named as for `hands_back`.
- `hands_on`, `hands_back`: hand on what `read_loaded` returned in both registers; the
  text shows the first, so the function is `partial`. `hands_one` hands on one register.
- `one_*`, `none`: one register or nothing is returned. A division or a product of i386 or
  ARM leaves something in the other register, which must not be taken for a half.

`behind.a32` and `behind.t32` are assembled from `behind.S`. Its functions each call `leaf`
and return its byte, and the code behind a call of them names R1:

- `guarded`, `joined`: where it was written under the same condition, or on one of the paths.
- `sometimes`: behind a call made under a condition, on the path without the call.
- `last`: in the next function, behind a call that does not come back.
- `other`: behind words that are a call only in the other instruction set.
- `taken`: as a value the call returned. Only this one says that there is a second half.

Used by `tests/second_half.rs`.
