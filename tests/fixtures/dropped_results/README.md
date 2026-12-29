# A result that only one path sets

`one_path.c` holds functions that set their result on one path and leave it open on
the other. Clang leaves the register alone there, so what the function returns is
not in it on every path. Beside them stand functions without a result that leave a
value in the same register: a copy that was stored, a device register that was read
for its effect, the old value of an exchange. `reads_a_device` has the code of
`loaded`.

`shapes.s` holds shapes a compiler makes in longer functions. `call_in_a_loop`
loads the address of the function it calls for the next round of a loop and has it
in RAX at the end, if there was a round; `fills` saves RAX and puts it back;
`last_of_list` returns the last entry of a list, and what the caller had in RAX if
there is none; `end_of_chain` gets the first entry of a list in RAX, and returns
the last; `doubles` and `adds_and_drops` leave a value that was needed for
something else; `area_if_even` makes its result in two steps; `loads_or_frees`,
`loads_frees_or_leaves` and `loads_or_jumps` load a result on one path and end in
`free` on another; `kept_or_called` hands back what came in RAX, which it kept in
RBX over a call, or the result of `moves`; `pair_or_none` returns two registers
and leaves RAX alone where the other one says that there is no result.

`build.sh` builds `one_path.x64` with Clang 18 for x86-64 Linux, and `shapes.x64`
with GNU as. Nothing runs them.
