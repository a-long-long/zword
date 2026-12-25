# An executable whose data segment is only `.bss`

`bss_only_a64.elf` is for analysis only and is never run. Its second `LOAD`
segment has no bytes in the file (file size 0, memory size 0x38), and GNU ld
gave it the offset 0xfff0 in a file of 1,008 bytes, as `readelf -lW` shows:

```text
LOAD  0x000000 0x0000000000400000 0x0000000000400000 0x0001c0 0x0001c0 R E 0x10000
LOAD  0x00fff0 0x000000000041fff0 0x000000000041fff0 0x000000 0x000038 RW  0x10000
```

Built from `bss_only.c` with GCC 13.3.0 and GNU ld 2.42 on Ubuntu 24.04:

```sh
aarch64-linux-gnu-gcc -O2 -nostdlib -static -fno-pic -no-pie \
  -fno-asynchronous-unwind-tables -Wl,-s -o bss_only_a64.elf bss_only.c
```

`tests/sectionless_elf.rs` reads the file.
