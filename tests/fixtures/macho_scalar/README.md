# Mach-O x86-64 scalar return and stack failure fixture

`stack.macho` is a synthetic x86-64 executable for static analysis. The
assembly defines a conditional call to the stack failure stub, a scalar
double return, and an unrelated integer return. The handwritten text stub
`System.tbd` names the library and symbols for the linker. No SDK is needed.

Build in this directory on Ubuntu 24.04 with Clang and LLD 18.1.3.

```sh
clang-18 -target x86_64-apple-darwin -c stack.s -o stack.o
ld64.lld-18 -arch x86_64 -platform_version macos 13 13 -fixup_chains stack.o System.tbd -o stack.macho
sha256sum stack.macho
```

The resulting 8,568 bytes have SHA-256
`a29afc74b4a95db4347971732c05dd5caf5b470ea1d656b28e634a3a38758aad`.

The on-disk fixture selects the ordinary thin sweep. LLD writes a single
plain bind to `___stack_chk_fail` at file offset 4096 using chained pointer
format 2. The test changes the format field at offset 8254 to 6 in memory.
Both formats represent this bind identically. The second variant exercises
the stricter loader proof required for the v88 sweep. In both versions
`_squares` starts at 0x1000003b3.
