# Jumps that keep the result register

`shapes.s` has functions for x86-64 Linux that end in a jump to a function which
returns nothing, and `shapes_pe.s` has three for Windows. Where the function behind
the jump leaves RAX alone, what stood there in front of the jump can be the result:
`mov eax, 7; jmp clears`. In others that function goes on to `free` or has a result
of its own, two registers or XMM0 hold the result, or no way out returns a value and
RAX was only used for a copy.

`build.sh` builds them with GCC 13 into `jumps.x64` and `jumps.pe`. Zword only reads
the files; the tests never run them.
