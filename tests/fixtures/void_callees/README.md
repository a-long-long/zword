# Calls of functions without a result

Small Linux libraries and a static program for MIPS, each made from the source
of the same name, which was written for these tests. A function that is declared
without a result leaves something in the register that would hold one, and so
does each function that calls it last.

In every library:

- `frees_field` calls `free` last, and `calls_it` calls `frees_field` last.
- `jumps_there` jumps to `free`. `powerpc.so` has none: there the stub of an
  import counts from r30, which a function gives back before it leaves.
- `picks` returns 7, or what `free` left.

In every file but `i686.so`:

- `counts_then_sets` returns the number that `counted` gave it. It stays in the
  register over the call of `sets_shared`, which does not touch it.
  `sets_if_none` makes that call on one path only. Compilers write such code
  where they know both functions (`-fipa-ra` of GCC).
- `only_sets` calls `sets_shared` last and has no value.

In `mips.elf`, `sets_then_five` sets the number in the delay slot of the call. In
`x86_64.so`, `sets_or_counts` jumps to `counted` on its other path.

In every library but the two for x86, where the register of a result passes no
argument:

- `clears_second` does not touch the register, in which it receives its first
  argument. Behind a call of it `number_behind` returns the 5 it put there, and
  `stores_own` stores its own argument.

In `aarch64.so`:

- `link_0` to `link_70`: each jumps to the next one, and the last to `free`.
- `ping`, `pong`: each calls the other last, and nothing else says what they
  return.
- `calls_filler`, `calls_mover`: callers of a function that returns the x0 it
  got, as `memset` does, and of one that writes x0 for its own call of `free`.
- `takes_number`: one return with a value and one without.
- `stores_it`, `stores_what_is_there`: store what is in x0 behind such a call.
- `then_*`: another call behind it, with x0 as it is. `then_passes_second` sets
  x1 for that call.
- `may_pass*`: the same, but another path sets x0.
- `passes_it_on`: calls a function that does not touch x0, which is still the
  argument for the next call.
- `polar`: returns two numbers in d0 and d1 behind a call of `sincos`.
- `deletes`: calls a C++ `operator delete` last.
- `jumps_to_it`, `stores_behind_jump`: a function that jumps to
  `clears_second`, and one that stores what is in x0 behind it.
- `puts_back`, `takes_back`: the first writes x0 and restores the argument there.
- `stops_or_keeps`, `stores_behind_stop`: the first writes x0 on a path that
  never returns, and leaves it alone on the other one.
- `frees_if`, `calls_frees_if`: a function that frees its argument or, on another
  path, does nothing.
- `counts_down`: calls itself last, or leaves x0 alone.

In `arm.so`, `_ZN1AD1Ev` is a destructor, which returns `this` on ARM32, and
`_ZN1AD0Ev` one that also frees the object and returns nothing. In `i686.so`,
`loads_number` returns a number on the x87 stack. In `x86_64.so`, `says_yes`
writes the low byte of rax alone.

In `half_aarch64.so`, `half_arm.so` and `half_powerpc.so`:

- `sets_second` is `long long f(int low, int *high)` with `*high` for the upper
  half (on PowerPC the first register has that one): it sets the second register of
  the result alone. `passes_five` calls it last with 5, and `jumps_to_it` jumps to it.
- `sync` is a function of the file with the name of one in the C library that
  returns nothing. It does not touch the register, and neither does `sets_shared`:
  behind `counted`, `counts_then_sync` and `counts_then_sets` are the same code.

`powerpc.so` has the dynamic symbols alone. The linker used here gives each stub
of an import a name of its own in the other table, which GNU ld does not.

`build.sh` builds the libraries with the assembler and the linker of a Rust
toolchain, for which `assemble.rs` is an empty crate around the source. It needs
no cross compiler and no installed target, and writes the same bytes each time:

    RUSTUP_TOOLCHAIN=stable sh build.sh

No test runs the script.
