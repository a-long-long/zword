# Results of small functions on every CPU

`table.c` holds twenty functions that return a `double`, a `float`, an integer,
nothing or a small structure: loaded, constant, computed, handed on from an
argument or from a call. `build.sh` compiles it with clang 20 for each CPU and
calling convention that the pseudocode knows, as static ELF files and as DLLs
(`x86_64win`, `i386win`, `aarch64win`). The names that end in `sf` are built for
soft float and leave out the functions that would need a runtime library.

`tests/result_table.rs` holds one letter per function and file. Nothing runs any
of the files.
