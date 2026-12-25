# Import stubs of ARM32 ELF images

Shared objects whose functions call and jump to imported functions through
the import stubs (PLT entries) of GNU ld and LLD (`src/arm32_plt.rs`,
`tests/arm32_plt.rs`). `plt.c`, `guard.c`, `floats.c`, `words.c` and `cond.S` are our own; `build.sh` rebuilds
the images and, before it strips them, the `objdump` and `readelf` listings
the tests take their expected names from.

- `arm-ld.so`, `arm-ld-long.so`, `arm-lld.so`: A32 code, stubs of three
  instructions, of four (`--long-plt`) and LLD's.
- `arm-lld-rela.so`: the same with `RELA` relocations (`-z rela`).
- `thumb-ld.so`: Thumb-2 code that calls A32 stubs with `BLX`; `puts` is
  reached by `B.W` and has a Thumb entry (`bx pc; b .-2`).
- `m4-ld.so`: Armv7E-M, whose stubs are Thumb-2 code.
- `guard-ld.so`: Thumb-2 code with a stack protector, from `guard.c`.
- `floats-soft.so`, `floats-hard.so`: A32 code of the base and of the
  hard-float variant that uses the results of `atof` and `strtod`, from
  `floats.c`. `_store` and `_both`, a setter and a function that also
  returns what it stores, are the same instructions.
- `words-softfp.so`, `words-hard.so`: A32 code of both variants with
  floating-point instructions, from `words.c`. Results of `sin`, `sinf`, of a
  variadic function and of the helper `__aeabi_l2d`: all in R0 and R1 under the
  base variant, the last two under the hard-float one as well.
