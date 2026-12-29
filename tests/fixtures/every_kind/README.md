# One program for every kind of file

`mix.c` is sixteen small functions of ours, most of them with floating-point
values. `build.sh` builds it with public compilers and linkers for each kind of
file Zword sweeps. `pack.py` puts the code into containers no linker here
writes, and has the few instructions of `ne.exe`, `spu.elf` and `xtensa.elf` in
itself. `mx64.macho` is a Mac program with a stack protector, which it takes from a
library named in `build.sh`.

`src/sweep/tests/every_kind.rs` decompiles every function of each file in a
sweep and alone, and compares the two. Files that hold several images
(universal files, kernel collections, dyld caches) are made in the test.
`plans-026.txt` holds, for each file, a digest of the plan that 0.2.6 made of it,
and of the names of its graphs and texts; a second one is that of the plan with
the request the kind had before it shared the rules of one-function commands.

Nothing here comes from a system library, a console or its development kit, and
no test runs any of it. There is no start-up code and no debug data. Only the
names of our own functions are kept where a file can hold them, because without
them some kinds show a single function; `m7.elf` has none.

These files show that Zword reads the same code the same way by both routes.
They do not show that it reads a real system file of that kind right.

`build.sh` needs Ubuntu 24.04 with clang, lld and llvm 18, and the GCC and
binutils cross packages it names.
