# ARM32 kernel-module-shaped relocatable fixtures

Four relocatable ELF32 ARM objects (`ET_REL`) with the sections, symbols and
relocations of an out-of-tree 32-bit ARM Linux kernel module, for the ARM
object layout of `src/elf_rel_arm.rs`: one source built four ways. `kmod.c`
is the module's code and `kmod.mod.c` what `modpost` generates beside it;
`ld -r` joins the two objects as kbuild does.

Everything here was written for zword's tests. Nothing is derived from an
existing module or from kernel source: the two C files use no kernel header
and declare the few kernel functions they call themselves. Nothing here is
ever run by the tests: zword only reads the bytes.

| File | Built with | What it exercises |
| --- | --- | --- |
| `kmod-arm.ko` | `-marm -mapcs-frame -fno-omit-frame-pointer -pg -O2` (`CONFIG_FRAME_POINTER`, `CONFIG_FUNCTION_TRACER`) | `R_ARM_CALL` to undefined kernel symbols (`printk`, `__kmalloc`, `kfree`, `__register_chrdev`, `__unregister_chrdev`) and to `__gnu_mcount_nc`; `R_ARM_JUMP24` tail calls to `kfree` and `printk`; `R_ARM_MOVW_ABS_NC`/`R_ARM_MOVT_ABS` pairs with addends stored in the instructions (`.LC1` at `.rodata.str1.4 + 0x14`) and against the undefined object `jiffies`; `R_ARM_ABS32` words in `.rodata` (`zw_fops`), `___ksymtab+zw_sum` and `.gnu.linkonce.this_module`; APCS frames. |
| `kmod-thumb.ko` | `-mthumb -funwind-tables -pg -O2` (`CONFIG_THUMB2_KERNEL`, `CONFIG_ARM_UNWIND`) | `R_ARM_THM_CALL`, `R_ARM_THM_JUMP24` (the tail calls), `R_ARM_THM_MOVW_ABS_NC`/`R_ARM_THM_MOVT_ABS`; function symbols with the Thumb bit and `$t` mapping symbols; `R_ARM_ABS32` words that name Thumb functions; `.ARM.exidx` sections with `R_ARM_PREL31` and `R_ARM_NONE`. |
| `kmod-longcalls.ko` | `-marm -mlong-calls -O2` (ARMv7; kernels without `CONFIG_ARM_MODULE_PLTS`) | No branch relocation to an undefined symbol: each kernel function's address is loaded with `R_ARM_MOVW_ABS_NC`/`R_ARM_MOVT_ABS` and called with `blx`/`bx` through the register. The layout infers from that use that the symbol is code and gives it a stub; `jiffies`, loaded the same way and then read, stays data. |
| `kmod-longcalls-v5.ko` | the same with `-march=armv5te` | The addresses are `R_ARM_ABS32` words in literal pools that a PC-relative `ldr` reads before the `blx`/`bx`. |

Sections of a module: `.text`, `.init.text` (`init_module`, an alias of the
static `zw_init`), `.exit.text` (`cleanup_module`), `.modinfo` (`license=`,
`description=`, `vermagic=`, `name=`, `depends=`), `___ksymtab+zw_sum` and
`__ksymtab_strings` (`EXPORT_SYMBOL(zw_sum)`), `__versions` and
`.gnu.linkonce.this_module` (`__this_module`, whose `init` and `exit` fields
at 0xec and 0x1f0 are relocated to `init_module` and `cleanup_module`).

`*.objdump.txt` (`objdump -dr`) and `*.readelf.txt` (`readelf -SsrW`) are
the reference dumps the tests take their expected values from.

Rebuild with `build.sh` in WSL Ubuntu 24.04 (`arm-linux-gnueabihf-gcc`
13.3.0, Ubuntu 13.3.0-6ubuntu2~24.04.2; Binutils 2.42).

## `store-before-layout`

What a store kept for `kmod-arm.ko` before ARM32 objects were laid out, for
the test that such a store is not served stale: the sealed sweep plan
(`manifest.json` and its empty inventory; sweep
`417ecdd5c096411bb9c57ba2a1ddedc6fd60757e5dba425be5f4bad6fed6c239`, default
profile, discovery `unsupported`, no candidates) and the function index
(`function-index-v6.zwi`: status `unsupported`, no functions). They were
written by a build of this tree with the ARM layout switched off (`zword
import`, `sweep-prepare`, `find-function`), so the first warning in both
already has the current wording; the plan's key and both files' layout are
those of the earlier state. The files are checksummed and must stay
byte-identical (`-text` in `.gitattributes`).
