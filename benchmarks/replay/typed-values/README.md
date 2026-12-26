# Does the C with declared types give the program's values?

A declared type can change the value of a C expression. The machine code shifts an `int` without its sign, compares it as an unsigned number or adds 8 bytes to an `int *`. C does something else with the same words: `n >> 4` keeps the sign, and `p + 8` goes 32 bytes further. This check finds such a difference by running the printed text.

`functions.txt` has 74 small C functions written for this check: members, parameters, array elements, steps of pointers and one global variable. `check.py` compiles them, lets Zword decompile each with its declared types, compiles the printed text beside the source and calls both with 144 sets of numbers. The source beside it has the flags of the file that Zword read, since C leaves open which of two NaNs a sum has. Among these are negative numbers, the smallest and largest `int`, and the bits of a NaN. The results and the memory behind the pointers have to be equal.

Only these functions are compiled and run. Do not point the script at the text of another program.

## Needed

Python 3 and GCC for x86-64: winlibs or another MinGW-w64 on Windows, any GCC on Linux. No test of the repository runs it, because it needs a C compiler.

```sh
python benchmarks/replay/typed-values/check.py target/release/zword            # -O2
python benchmarks/replay/typed-values/check.py target/release/zword -O0        # other flags for GCC
python benchmarks/replay/typed-values/check.py zword.exe --gcc C:/mingw64/bin/gcc.exe --work NEW_FOLDER
```

On Windows the functions are in a DLL without debug information, and the types are declared with `types-define` and `types-apply`. On Linux they come from the DWARF of the program. Each line has the outcome, the function, the status of the answer and the text. The exit code is 0 if all are `same`.

| Outcome | Meaning |
|---|---|
| `same` | the printed text gives the values of the source |
| `another value` | it compiles and gives another result, or writes something else |
| `not C` | it does not compile |
| `no text` | Zword gave no text |

## Results

Windows x86-64, GCC 16.2 `-O2`, types declared. A `complete` function with another value is a wrong answer that does not say so.

| Version | same | another value | of these `complete` |
|---|---:|---:|---:|
| 0.2.4 (released) | 27 | 47 | 46 |
| 0.2.5 | 74 | 0 | 0 |

Linux x86-64, GCC 13.3, types from the DWARF, development build of 0.2.5: 74 of 74 `same` with each of `-O0`, `-O1` and `-O2`. There the text names the global by its symbol without declaring it, and the check adds `extern int gn;`.

The check covers what its functions do, not every C expression. It has no functions with bit fields, unions or structures passed by value, and it does not check the text without types; for that see `../native-replay/`.
