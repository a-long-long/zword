# A32 predicated effects, register branches and pair stores

`forms.S` is hand-written A32 code for the forms of issue #107
(`src/arm32_predicated_ir.rs`, semantic profile bit 60): loads, stores and
calls under a condition, `VLDR` and `VSTR` under a condition, `BX` through a
register and `STRD`. The functions named `n_*` are the negative controls:
a call made by hand (`mov lr, pc; bx r3`), a return through IP, an
UNPREDICTABLE `STRD` with write-back to a register it stores, and a Thumb
`IT` block. `forms.elf` is the linked image the tests read
(`src/decompile/arm32_predicated_tests.rs`); `build.sh` rebuilds it.

`ways.S` holds the same forms right in front of a branch on their condition or
its inverse (`strgt r3, [r0]; ble 1f`), which each side of them has answered,
and near misses in which the branch asks something else. `ways.elf` is its
image.

The programs here are our own and are the only thing executed:

1. `python pseudocode.py <zword> <store> <dir>` writes what Zword prints for
   each function to `<dir>/decompiled.c`;
2. `sh execute.sh <dir>` compiles that text with
   `arm-linux-gnueabihf-gcc` and runs it against the original instructions
   under `qemu-arm` (20,000 random states a function). It prints each
   function's differences in memory and in the returned value.
