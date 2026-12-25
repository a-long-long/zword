# Callee logs of a released version

`0.2.4.txt` holds a few of the logs that the released Zword 0.2.4 for Windows
wrote into its store when it swept files of `tests/fixtures`:
`arm32_gcc/m4-hard-O0.elf`, `arm32_kmod/kmod-arm.ko`, `classes/hier-gcc-O2`,
`classes/hier-macho-O2.dylib`, `classes/hier-mingw-O2.exe`,
`classes/hier-mingw-i686-O2.exe`, `classes/hier-msvc-i686-O2-fixed.exe`,
`elf_exceptions/gcc-pad.elf`, `elf_plt/libplt-clang-O2.a64.so`,
`elf_relr/aarch64-lld-android-older.so`,
`elf_relr/aarch64-lld-android-packed.so`,
`elf_relr/aarch64-lld-imports-packed.so`,
`fuzz/mingw-pseudo-reloc-base-overflow.bin`, `handed_on/handed_on.x64`,
`itanium_names/names-gcc-O2.so`, `macho_catch/lld-arm64-catch`,
`macho_scalar/stack.macho`, `noreturn/chain-clang-O2.a64`,
`noreturn/chain-clang-O2.x64`, `second_registers/modes`,
`second_registers/modes.stripped`, `win64_floats/calls-O2.dll`. Each line is
the semantic profile, the architecture, the format, the entry of the function
in hex, and the log in hex. A log is the last blob of a function's record in a
batch container (`src/batch_pack.rs`).

A store of a user holds such logs. The test
`logs_of_the_released_0_2_4_keep_their_bytes` in `src/decomp_store.rs` reads
each one and writes it again.
