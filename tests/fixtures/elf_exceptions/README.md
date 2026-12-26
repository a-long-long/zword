# Exception and split-function fixtures

The shared objects were built from the adjacent sources for static
inspection by [the integration tests](../../elf_exceptions.rs). None of
them links the C++ runtime or includes its startup code. The imported
functions remain unresolved. Do not load or run them.

Rebuild with `sh build.sh <output-directory>` on Ubuntu 24.04 using
GCC 13.3, GNU binutils 2.42 and Clang/LLD 18.1.3. All use
`-O2 -fPIC -fexceptions`. The recipe omits build IDs, retains symbols
and checks that Clang emitted both cold fragments. No profile collection
or execution is needed.

| File | Bytes | SHA-256 |
|---|---:|---|
| `gcc-pad.elf` | 14,496 | `a4e5621194c43472d419cedf102dc3d3eb70e3e5764b5148c8f88b8d7a40d616` |
| `clang-split.elf` | 3,872 | `4355f8f10ead0108dda27f3ffea93df4a705438962aca3fbba7642603165d7b7` |
| `pads-aarch64.elf` | 4,800 | `cab2f82f4d83053e4b948de3b0ff9bc62640c08de49e6cdf20105181fcac5d94` |
| `pads-riscv64.elf` | 5,792 | `8c6b60e7880aa1f79eb7dfc4fa95f65edb928c9294534ed06515dd2e1a1babb0` |
| `pads-x86_64-noindex.elf` | 4,320 | `22eb47776ecb42ba52091b4f5e72df38905416bcc8c0cadd553dee4d2000b9fc` |
| `pads-i386.elf` | 3,316 | `6ea39baba12b8ff4b9306fc5e1c7631000cae6c3281e1a9b32045c08977d9c4e` |
| `pads-arm.elf` | 3,520 | `fe5c68782e5a340ec9acc4e31e49f51ceafba23dfffe1662b120bfb35b191810` |
| `pads-mips.elf` | 2,596 | `fa1fd5a3bc6c5368b367a620634ad48be844a06000d5b5b41a882e36fb37721d` |
| `pads-sparcv9.elf` | 2,176 | `a574ff346db958d91b9f84923352f77fa6c46e58f04749cdbf6a5822c5ca5472` |
| `pads-compact.dylib` | 17,232 | `423a839de03033929c3fea5d7f06c6f93e46973e97956ff56dd84e5631a95caf` |
| `pads-framed.dylib` | 17,232 | `8cf3db3238ac1a109f7b92c8606a27eaa69f7027530497eef2e894dd2031bab8` |

## GCC cleanups

`gcc-pad.cpp` disarms its guard on ordinary return. The destructor runs
its probe only on the exception path. GCC keeps each cleanup in the
same function with `-fno-reorder-blocks-and-partition`. The first two
destructors deliberately store specific registers using inline assembly.

| Export | Entry | LSDA | Landing pad | Evidence in the cleanup |
|---|---:|---:|---:|---|
| `defined_pad` | `0x1050` | `0x2114` | `0x1062` | Store RAX, the exception object |
| `undefined_pad` | `0x1080` | `0x2120` | `0x1092` | Store RCX before any instruction sets it |
| `float_pad` | `0x10b0` | `0x212c` | `0x10c2` | MOVSD, ADDSD and MOVSD using the floating-point controls |

The RCX read should make the enclosing function partial. The other two
cleanups should have no undefined live-in. Two negative cases modify
private copies of the first LSDA. They move its first call-site range
outside the FDE or its second range before the end of the first. The
reader must report the stop at that row and retain any pad already seen.

## Clang split functions

The two functions in `clang-split.elf` come from the same source. The
first build uses `-fsplit-machine-functions -mllvm -mfs-split-ehcode=true`
to move the exception path into its own fragment. The second uses
Clang's basic-block section list to move only the retry path. Its landing
pad stays in the hot fragment.

| Export | Entry | Cold entry | LSDA headers | LPStart | Pad |
|---|---:|---:|---|---:|---:|
| `split_sample` | `0x14e0` | `0x14f5` | `0x3c0`, `0x3d0` | `0x14f5` | `0x14f6` |
| `hot_pad_sample` | `0x1510` | `0x1534` | `0x3e0`, `0x3f4` | `0x1510` | `0x1522` |

Both pairs of headers describe one action-table start per function.
The declared call-site spans of the first headers include the second
headers. That layout should leave both exports complete. The first
cold part is associated with its parent by the landing pad, the second
by the jump from `0x153b` to `0x1520`. Both are partial when inspected
alone. The addresses above can be checked with `nm -an`, `objdump -d`,
`readelf -wf` and `readelf -x .gcc_except_table`.

## Handlers on each CPU and in Mach-O images

`pads.cpp` is compiled by Clang for each target with `-std=c++14`, which
still has dynamic exception specifications, and linked by LLD. The source
is ours. How each file names the exception tables:

| File | Tables are named by |
|---|---|
| `pads-aarch64.elf`, `pads-riscv64.elf` | `.eh_frame_hdr`, the index of the frame descriptions |
| `pads-x86_64-noindex.elf`, `pads-i386.elf` | `.eh_frame` alone, 64-bit and 32-bit |
| `pads-mips.elf`, `pads-sparcv9.elf` | `.eh_frame` alone, big-endian, 32-bit and 64-bit |
| `pads-arm.elf` | `.ARM.exidx` and `.ARM.extab` |
| `pads-compact.dylib` | The descriptors of `__TEXT,__unwind_info` |
| `pads-framed.dylib` | `__TEXT,__eh_frame` and the descriptors, whose rows leave the function to its frame description |

The MIPS and SPARC files are executables without a startup file, since
their code has absolute addresses in `.eh_frame`. The source built with
`-DFRAMED` has one directive in each function that compact unwind cannot
say.

| Export | Handler |
|---|---|
| `caught` | A `catch (int)` and the cleanup that ends the catch |
| `cleaned` | The destructor of a local object, then `_Unwind_Resume` |
| `limited` | The exception specification `throw(int)` |
| `plain` | None |
