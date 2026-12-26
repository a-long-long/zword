# Results that share a register with the first argument

`shared.c` is our own: functions that return their first argument on one path
and a new value on another, or put it back behind a call; functions without a
result that use the register; and signed narrow loads. It is the check of
`src/decompile/shared_results.rs` and `src/arm32_a32_extra.rs` against
execution, on A32, Thumb-2 and AArch64 at `-O0`, `-O1`, `-O2` and `-Os`:

1. `sh build.sh DIR` compiles it;
2. `python pseudocode.py ZWORD STORE DIR NAME` writes what Zword prints for
   `DIR/NAME.elf`, and says where a result is lost or made up;
3. `sh execute.sh DIR` compiles that text and compares it with the source under
   qemu, 20,000 random states a function.
