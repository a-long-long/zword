# A buffer cleared through the register of a floating-point result

`cleared.c` has two functions that return nothing and clear a buffer with
`movi v0.2d, #0` (AArch64) or `xorps xmm0, xmm0` (x86-64). On the path that
calls nothing the register still holds that zero at the return, where a
`double` would be returned. A third function does return one. `build.sh`
compiles it with Clang 18 at `-O2` and `-Os`. `tests/cleared_buffer.rs` reads
the texts. The case is from issue #69; the code is our own.
