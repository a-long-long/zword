# Values that stay in a register over calls

Most functions in `kept.c` put a value into RAX, call a function of the file, and
read RAX behind the call. The functions called are `static` and not inlined,
so GCC sees at `-O2` which registers each one changes (`-fipa-ra`), through all
that it calls, and leaves the value where it is. In `shapes.s` each `over_NAME`
puts its second argument into RAX and calls `NAME`. Some of those leave RAX alone;
the others write AL, or RAX on one of their paths, call themselves, or end in a
function of another file, and there no compiler counts on RAX. `over_forty` calls
forty functions, more than Zword takes the text of for the calls of one function.

In `constructed`, `both_behind` and `formatted` of `kept.c`, and in each
`behind_NAME` of `shapes.s`, the value stays in the register of an argument and is
read there behind the call. The functions called go down five or six levels. The
last one leaves the register alone, or it writes RCX, calls itself, or ends in a
pointer or in a function of another file.

In each `two_ways_NAME` one path has RSI from in front of a call that leaves it
alone, and the other sets it. The function stores it and calls another one, which
reads RSI, does not read it, or is of another file.

Each `fifth_NAME` calls down five levels and uses R8 behind that: it stores it,
or reads through it, returns it, compares it, adds to it, or passes it on.
`fifth_first` stores it in front of the call. In `padding` R8 is set on one path
only and its lowest byte is stored on both, and `aligned` pushes R9 in the same
way in front of a call that takes a word on the stack. `calls_with_five` and
`calls_with_one` call `fifth_stored`.

`build.sh` builds both with GCC 13.3 for x86-64 Linux into `kept.x64`. The function
`outside` stays undefined.
