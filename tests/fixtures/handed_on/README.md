# Results that callers hand on

`handed_on.c` holds functions whose result only a caller further up reads, and
that caller reaches the chain through a jump. `handed_on.x64` is built from it
by `build.sh` with GCC 13.3 for x86-64 Linux (`-O2 -nostdlib -static`); nothing
runs it.

`count1` to `count5` return a number through one to five callers. The last of
each chain is called by a function that overwrites the result, and entered by
a jump at the end of another function, whose caller uses the result. `alone`
has such a chain without the jump, so nobody reads its result; the instructions
that make it for the return alone still show that it has one. `pair` does the
same with the second half of a pair in RDX, `same` with an argument it returns
in XMM0, and `relay` with a `double` a call left there.
