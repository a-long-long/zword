# Floating-point arguments and results of Microsoft x64 calls

`calls-O2.dll` and `calls-Os.dll` are `calls.c` compiled with
x86_64-w64-mingw32-gcc 13 (MinGW-w64) by `build.sh`. They import their
callees from `msvcrt.dll` by name, through `call [slot]`, `jmp [slot]` and a
register loaded from a slot, and hold no library code. `-O2` duplicates the
code after a join into both paths; `-Os` keeps the joins.

`tests/win64_floats.rs` reads them.
