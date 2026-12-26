# Floating-point arguments at calls

Counts, for each call whose callee has DWARF parameters (or is a known libm
function), whether the text shows the floating-point arguments, loses some or
adds some. Integer arguments have their own columns.

1. Build a program with `-g`, keep the unstripped file for DWARF and strip a
   copy with `strip -g`: `NAME-CPU-LEVEL.elf`, CPU one of `a64 a32 t32 s32 x64`, and `w64` for
   AArch64 code for Windows (there `objdump --dwarf=info -W`).
2. `readelf --debug-dump=info -W UNSTRIPPED > info.txt`, then
   `python3 dwarf_params.py info.txt TRUTH/NAME-CPU-LEVEL.json`.
3. `zword sweep-export NAME-CPU-LEVEL.elf --output ARM/NAME-CPU-LEVEL.tsv` with
   a fresh `--store`, one `ARM` folder for each engine build.
4. `python3 count_calls.py TRUTH ARM...`

Compare two builds with `--same`: a text may print a shared end of a function
twice or once, so the number of printed calls differs a little between builds.
`--same` leaves out the functions in which it does.

`misplaced` counts calls whose own labels show an argument in the wrong place,
`invented_marked` and `extra_marked` the surplus arguments printed as `/*?*/`.
Otherwise the count does not say that a shown value is the right one. Calls through a
pointer have no DWARF callee and are not counted. Under `s32` (soft-float) all
arguments are in core registers: those rows are a control.

`python3 -m unittest test_count_calls` tests the counter.
