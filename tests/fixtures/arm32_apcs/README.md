# ARM32 APCS frame fixtures

GCC output in the frame style of ARM Linux kernels built with
`CONFIG_FRAME_POINTER` (`-mapcs-frame -fno-omit-frame-pointer -marm`), and
with the profiling call of `CONFIG_FUNCTION_TRACER` (`-pg`), for the APCS
analyzer of `AnalysisProfile::Current` and semantic profile bit 97
(`arm32_apcs_ir`, `analysis::PROFILING_CALL_WARNING_PREFIX`).

| File | Built from | What it exercises |
| --- | --- | --- |
| `apcs-O0.elf`, `apcs-O2.elf` | `apcs.c`, `stubs.S` | `mov ip, sp; push {..., fp, ip, lr, pc}; sub fp, ip, #4` prologues; `sub sp, fp, #12; ldm sp, {..., fp, sp, pc}` returns, with a condition at `-O2` (`ldmle`, `ldmeq`); the frame restore `ldm sp, {fp, sp, lr}` before a tail call (`early_out`, `classify` at `-O2`); arguments and locals addressed from FP at `-O0`; `movw`/`movt` address pairs; the `nop` hint (`fill` at `-O0`). |
| `pg-O0.elf`, `pg-O2.elf` | the same, with `-pg` | `push {lr}; bl __gnu_mcount_nc` after each prologue. |
| `idiom.elf` | `idiom.c`, `idiom.S`, without `-pg` | Calls and frame loads that only look like the compiler's: see below. |
| `*.o` | `apcs.c` | The relocatable objects of the links (`R_ARM_CALL` to `__gnu_mcount_nc` and `ext_sink`): laid out by `src/elf_rel_arm.rs` and analyzed like the links, with `ext_sink` a named external call. |

`stubs.S` defines the routines `apcs.c` calls (`ext_sink`,
`__gnu_mcount_nc`, `mcount`) and two functions in the style of GCC before
4.4, which current GCC does not emit: `old_frame` returns by `ldmdb fp,
{r4, fp, sp, pc}`; `old_profiled` calls `mcount` after `mov ip, lr` and
returns by `ldmdbne fp, {fp, sp, pc}`.

`classify` holds a switch that GCC compiles to `ldrls pc, [pc, r0, lsl
#2]` and a table of addresses.

`idiom.c` defines a function of its own named `mcount` (`int
mcount(struct list *)`), which `counts` calls after `ext_sink`: an ordinary
call with an argument. `idiom.S` adds `blne mcount` and `push {lr}; blne
__gnu_mcount_nc` (`cond_plain`, `cond_nc`), `bl __gnu_mcount_nc` without the
push (`bare_nc`) and with it (`with_nc`), a load of the word the frame push
stored for the PC (`reads_pc_word`), stores of IP and LR after a profiling
call (`reads_ip`, `reads_lr`), and `ldm sp, {fp, sp, pc}` and `ldm sp, {fp,
sp, lr}` in functions that pushed no frame (`bare_return`, `bare_restore`).
A call to a function named `mcount` that is the first call of the entry
block, as in `reads_lr`, stands where the profiling call of GCC before 4.4
does and is read as one.

The images keep their symbols: the profiling entries are recognized by
name. `*.objdump.txt` are the reference disassemblies. Nothing here is
executed.

Rebuild with `build.sh` in WSL Ubuntu 24.04 (`arm-linux-gnueabihf-gcc`
13.3.0, Ubuntu 13.3.0-6ubuntu2~24.04.2; Binutils 2.42).
