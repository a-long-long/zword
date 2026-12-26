# Pushes that only make room

`room.S` has ARM32 functions that push `r3` beside `lr` to keep the stack
pointer a multiple of eight, and functions that push a register because they
need it. `room.arm` is A32 code, `room.thumb` Thumb code, both under the
hard-float convention; `room.soft` is the Thumb code under the convention
without floating-point registers.

Rebuild with `build.sh` (GNU cross tools for `arm-linux-gnueabihf`).
