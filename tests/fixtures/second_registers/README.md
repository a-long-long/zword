# The second result register after a call

`second.c` holds functions that GCC compiles to a read of r1 after a call: of a
callee that never writes r1, where the caller's own value is still there
(`-fipa-ra`, on at `-O2`), and of one that returns 64 bits in r0 and r1.
`calls.S` adds the callees a compiler does not produce reliably: writes of r1 by
`ldrd`, `ldm` and `pop`, on one path only, a system call, a call through a
pointer, a call cycle, tail jumps, one of them to an import, a body longer than
one question reads, an import with a declaration (`strlen`) and one without. In
`by_the_next` and `by_the_next_of_two` nothing reads r1 after the call that keeps
it; only the next call could take it, and does so in the second. In `by_two_*`
r1 is read behind two calls of which the second keeps it, in `by_if_*` behind a
call under a condition, and in `by_loop` behind a loop with the call in it.
`into_it` (T32 only) is for the count of instructions an analysis has used.

`modes.S` holds A32 and Thumb functions that call each other. In the names the
caller's set comes first and the callee's second (`a`, `t`): calls with and
without a change of the set, a second call behind the first, and jumps into the
other set, for which GNU ld puts a stub between. `a_by_named_thumb` calls A32
code with `bl` where the file's mapping symbol says Thumb. `modes.stripped` is
the same file without symbols.

`gaps.S` holds calls that pass 8 bytes in r2 and r3 behind one word in r0, with
nothing in r1. In `kept_*` r1 holds the caller's own entry value or a constant it
compared before, as in `luaH_getn` of Lua 5.4 where it calls `luaH_getint`; in
`wide_*` it holds the parameter that is also the low half of the 8 bytes, and in
`used_*` nothing touches r1 and the 8 bytes are stored before the call. The
callees write r1 before they read it, never name it, read it, or may.

`floats.S` holds functions of doubles that call another with a double in d0. In
`loop_*` r0 holds what the caller had there or what the last call left. The callee
does not read r0 (`halve`), may (`unheard_of`, an import nobody declares) or does
(`add_count`). `saved_unheard_of` and `given_or_made` read r0 themselves, and
`one_or_received` sets it on one of two paths. In `two_unheard_of` r1 is set
behind it. `ninth_unheard_of` takes its last double from the stack.

`build.sh` builds `second.arm` (A32), `second.thumb` (T32), `gaps.arm`,
`gaps.thumb`, `floats.arm`, `floats.thumb` and the two files of `modes.S` with GCC
13.3 for arm-linux-gnueabihf. Nothing runs them.
