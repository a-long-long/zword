# Wii U fixtures

Written for zword's tests. Nothing here comes from a game, from the console or
from its development kit, and no test runs any of it.

| File | What it is |
| --- | --- |
| `demo.c`, `imports.s`, `link.ld` | A freestanding PowerPC 750 program with stand-ins for its import sections. |
| `demo-gnu.elf`, `demo-llvm.elf` | The program linked by GNU and by LLVM tools with its relocations kept. The GNU one uses small data (`R_PPC_EMB_SDA21`) and a relative jump table (`R_PPC_REL32`). |
| `make_rpx.py` | Turns such an ELF into an RPX or RPL: compressed sections, import and export tables, checksums, FILEINFO. It overwrites every relocated field, so the linked words come back only by applying the relocations. |
| `demo-gnu.rpx`, `demo-llvm.rpl` | Its output. In the first, only the export table names `checksum`. |
| `demo-partial.rpx` | The LLVM program with two relocations zword does not apply: type 251 on the first instruction of `countdown`, and `R_PPC_DTPMOD32` on `small_counter`, which `item_add` reads. |
| `build.sh` | Rebuilds the files (Ubuntu 24.04). |

The script and zword's loader were written from the same public descriptions
of the format. That they agree does not show that a file made by the console's
own tools is read correctly. See `docs/wiiu.md`.
