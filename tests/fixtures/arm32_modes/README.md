# Stripped ARM32 ELF mode fixtures

Real linker output, stripped of every symbol, for the ARM32 code-mode
evidence of `AnalysisProfile::Current` and sweep profile v134
(`Image::arm32_elf_core_mode`, `analysis::observed_arm_mode_with`, the
function index's inferred modes).

| File | Built from | What it exercises |
| --- | --- | --- |
| `cortex-m.elf` | `cortex_m.c`, `cortex_m.ld` | Cortex-M3 (`Tag_CPU_arch_profile` 'M', `Tag_ARM_ISA_use` 0, `Tag_THUMB_ISA_use` 2), entry `0x08000011`, vector table at `0x08000000` with reset handler `0x08000011`. `scale` (`0x08000038`) and `distance` (`0x08000040`) are called by the entry; `uncalled` (`0x08000048`) is reached by nothing. |
| `cortex-a-pie.elf` | `cortex_a_pie.c` | ARMv7-A position-independent (`ET_DYN`) image: `via_pointer` (`0x16c`, T32) and `arm_pointed` (`0x174`, A32) are reached only through a table of two `R_ARM_RELATIVE` words, `0x16d` and `0x174`. |
| `cortex-a-vectors.elf` | `cortex_a_vectors.S`, `cortex_a_vectors.c` | ARMv7-A image in the style of u-boot: position-dependent A32 code (`-fno-pic -mword-relocations`) linked `-pie`, so every absolute word has an `R_ARM_RELATIVE` relocation. The entry `_start` (`0x1bc`) is an exception vector table: `b reset`, then `ldr pc` vectors. The undefined-instruction handler (`0x1f4`) calls `do_undefined` (`0x23c`); `reset` (`0x208`) reads and writes CP15 (`mrc`/`mcr p15`), calls `board_init` (`0x270`) and leaves by `ldr pc, =finish` (`0x2c0`). `board_init` calls `low_byte` (`0x254`, `uxtb`) and `read_sctlr` (`0x260`, `mrc`), calls `via_table` (`0x234`) through a relocated pointer in `.data`, and tail-calls `write_vbar` (`0x268`, `mcr`) after `pop {r4, r5, r6, lr}`. |
| `cortex-a-branches.elf` | `cortex_a_branches.S` | ARMv7-A, A32 and T32, entry `_start` (`0x10054`, A32), which calls `arm_caller` (`0x10098`, A32, `bl`), `thumb_caller` (`0x100b4`, T32, `blx`), `next_caller` (`0x100bc`), `framed_caller` (`0x100cc`) and `unpopped_caller` (`0x100e0`, all A32, `bl`). Four functions are reached only by a direct branch from another function, with no pop of LR right before it: `arm_tail` (`0x10074`, A32) by `b` and `arm_cond_tail` (`0x1007c`, A32) by `bne` in the leaf `arm_caller`, `popped_tail` (`0x10084`, A32) by `b` two instructions after `pop {r4, lr}` in `framed_caller`, and `thumb_tail` (`0x10094`, T32) by `b.w` in `thumb_caller`. `arm_caller` also branches back to its own loop head (`0x1009c`); `next_caller` branches to `next_tail` (`0x100c4`), the function right after it, inside its own extent; `unpopped_caller` branches to `unpopped_target` (`0x1008c`, A32) after a call, with LR not restored. |
| `cortex-a.elf` | `cortex_a.c` | ARMv7-A Linux EABI (`Tag_CPU_arch_profile` 'A', A32 and T32 allowed), A32 entry `_start` (`0x100a8`). `add_bias` (`0x10094`, A32) is reached by `bl`; `thumb_mix` (`0x100a0`, T32) by `blx`. Nothing else in the stripped file names a mode. |
| `cortex-a-uniform.elf` | `cortex_a_uniform.c` | ARMv7-A, all A32 code (`Tag_ARM_ISA_use` and `Tag_THUMB_ISA_use` both allowed), static and position-dependent. The entry `_start` (`0x101bc`) calls `leaf0` to `leaf19` (`0x100a4` to `0x101ac`) by `bl`. `pointed` (`0x10094`, A32: `eor r0, r0, #0x5a0`, `eor r0, r0, #5`, `add r0, r0, #0x77`) is reached only through a variable that `_start` stores its address in, read from a literal pool: no call, symbol or relocation names it or its mode. |

`*.readelf.txt` and `*.objdump.txt` are the reference dumps of the
symbolized links, written before stripping.

Rebuild with `build.sh` in WSL Ubuntu 24.04:

- Ubuntu clang 18.1.3 and LLD 18.1.3:
  `clang --target=thumbv7m-none-eabi -mcpu=cortex-m3 -O1 -ffreestanding -nostdlib -fuse-ld=lld -Wl,-T,cortex_m.ld -Wl,--build-id=none -Wl,-z,max-page-size=0x100`
- `arm-linux-gnueabihf-gcc` 13.3.0 (Ubuntu 13.3.0-6ubuntu2~24.04.1), Binutils 2.42:
  `arm-linux-gnueabihf-gcc -march=armv7-a+fp -O1 -ffreestanding -nostdlib -static -fno-asynchronous-unwind-tables -Wl,--build-id=none`;
  for `cortex-a-pie.elf`, `-fPIE -pie -Wl,-z,norelro -Wl,--hash-style=gnu` instead of `-static`;
  for `cortex-a-vectors.elf`, `-march=armv7-a+fp -marm -O2 -fno-pic -mword-relocations -pie -Wl,-z,norelro -Wl,--hash-style=gnu -Wl,-e,_start` with the assembly file;
  for `cortex-a-branches.elf`, `-march=armv7-a+fp -nostdlib -static -Wl,--build-id=none -Wl,-e,_start` (assembly only);
  for `cortex-a-uniform.elf`, `-march=armv7-a+fp -marm -O1 -ffreestanding -nostdlib -static -fno-pic -mword-relocations -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,_start`
- `llvm-strip --strip-all` (LLVM 18.1.3) on every output.

The tests patch copies of these files in memory to build the conflict cases
(an 'A' profile byte, an even entry point, an even reset vector); the
checked-in files are never modified.
