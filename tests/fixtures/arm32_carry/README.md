# Carries, flag-setting logic and shifts by a register in ARM32 code

`forms.S` is hand-written A32 and Thumb-2 code for `src/arm32_carry_ir.rs`:
additions and subtractions of two and three words, comparisons of two words,
`ANDS`, `ORRS`, `BICS`, `EORS` and `ORNS` whose flags are read, the last bit a
shift puts out, and shifts whose count is in a register. The functions named
`n_*` stay partial: a flag-setting `ADC` under a condition and an UNPREDICTABLE
word. `forms.elf` is the linked image the tests read
(`src/decompile/arm32_carry_text_tests.rs`); `build.sh` rebuilds it.

The programs here are our own and are the only thing executed, with the scripts
of `../arm32_predicated`:

1. `python ../arm32_predicated/pseudocode.py <zword> <store> <dir> .` writes
   what Zword prints for each function to `<dir>/decompiled.c`;
2. `sh ../arm32_predicated/execute.sh <dir> "$PWD"` compiles that text with
   `arm-linux-gnueabihf-gcc` and runs it against the original instructions
   under `qemu-arm` (20,000 random states a function).
