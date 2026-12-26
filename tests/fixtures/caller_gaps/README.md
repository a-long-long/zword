# Results every caller ignores

`caller_gaps.S` holds functions whose callers all overwrite RAX right after
the call. `caller_gaps.x64` is built from it by `build.sh` with GCC 13.3 for
x86-64 Linux (`-nostdlib -static`); nothing runs it.

- `inside`: its `mov [rbp-10h], rsi` holds the bytes `75 F0`, which read as a
  jump to its own entry.
- `inside_unknown`: the same with an indexed jump through memory that
  nothing resolves.
- `entered`: `enters` jumps to it with the same two bytes.
- `counted`, `scaled`, `halves`: the caller goes on to a jump table after it
  has overwritten RAX. The code there uses nothing of `counted`, the `double`
  of `scaled`, and the RDX of `halves`.
