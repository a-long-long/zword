# Floating-point calls and frame saves

Fixtures of the floats-and-saves layer (`src/decompile/float_calls.rs`), read by `tests/float_calls.rs`. They are analysed only, never run.

Built with clang 20 and lld 20 on Ubuntu 24.04:

```sh
clang-20 --target=x86_64-linux-gnu -O2 -fno-math-errno -shared -fPIC -nostdlib \
  --ld-path=/usr/bin/ld.lld-20 -o floats.so floats.c
clang-20 --target=x86_64-w64-windows-gnu -O2 -shared -nostdlib \
  --ld-path=/usr/bin/ld.lld-20 -Wl,--entry=entry -Wl,--export-all-symbols \
  -o saves_win.dll saves_win.c
```

and with gcc 13.3 on the same system, for `level` in `O0` and `O2`:

```sh
gcc -$level -shared -nostdlib -fPIC -s -fno-stack-protector \
  -Wl,--build-id=none -Wl,-Bsymbolic -Wl,-z,max-page-size=4096 \
  -Wl,-z,noseparate-code handed.c -o handed-$level.so
gcc -O2 -shared -nostdlib -fPIC -s -fno-stack-protector \
  -Wl,--build-id=none -Wl,-Bsymbolic -Wl,-z,max-page-size=4096 \
  -Wl,-z,noseparate-code forwards.c -o forwards.x64
# forwards.a64: the same with aarch64-linux-gnu-gcc
gcc -shared -nostdlib -s -Wl,--build-id=none -Wl,-Bsymbolic \
  -Wl,-z,max-page-size=4096 -Wl,-z,noseparate-code results.s -o results.so
# cycle.so: the same with cycle.s
```

- `floats.so`: `call_blend`, `use_hyp` and `call_third` pass `double` and `float` arguments in XMM registers by value class; `call_ints` and `keep` realign the stack with `push rax`, which `call_blend` and `use_hyp` drop again with `pop rax` before returning a `double` in XMM0.
- `saves_win.dll`: `keep6` and `keep67` save XMM6 to XMM8 in the prologue (`movaps [rsp + n], xmm6`, named by `UWOP_SAVE_XMM128` codes) and hand the address of a frame array to `take`.
- `handed-O0.so`, `handed-O2.so`: floating-point arguments the caller never writes itself: its own parameters, handed on to a function, to one that hands them on again, or to an import; and what the call before left, one `double` and a structure of two. Optimized, no instruction of these callers names the XMM registers before the call.
- `forwards.x64`, `forwards.a64`: floating-point arguments the callee hands on without touching them, to one function of ten or of forty behind a `switch`, or to a call through a pointer. The caller of the last one stores the argument as well.
- `results.so`: functions, in assembly as compilers write it, that return a `double` in XMM0 alone, beside an integer in RAX (`struct { double x; long n; }`, `Option<f64>`), or two `float` in the 64 bits of a `double`; and other reasons for a value in RAX at the return: a stack canary, a loop counter, an aligning `push`.
- `cycle.so`: three functions in a call cycle, in assembly: `pick` hands its floating-point argument on to `store`, which takes it, and to `many`, which goes on in one of 30 others or calls `behind`; `behind` hands its own on to `pick`. Two more functions call `pick`.
