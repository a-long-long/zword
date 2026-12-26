# Packed relative relocation fixtures

`build.sh OUTPUT_DIRECTORY` builds `shapes.cpp` as freestanding shared objects
with Clang 18, GNU ld 2.42 and LLD on Ubuntu 24.04. The checked files are one
source linked several ways: `plain` has its relative relocations in `DT_RELA`,
`relr` in `DT_RELR`, `android` in `DT_ANDROID_RELR`, `android-older` has all in
Android's older packing (`DT_ANDROID_RELA`), and `android-packed` has a
`DT_ANDROID_RELR` table beside that packing. They are for analysis
only and need no C++ library.

`slot.c` is linked as `slot-plain`, `slot-relr` and `slot-older`: a function
whose address is only in a slot that a scan of the aligned words does not see.

`imports.c` is linked as `imports-*` (calls through a PLT) and `noplt-*` (calls
through the GOT): functions of other libraries, called and in tables of
pointers. The `arm` files have the 32-bit packing without addends.

`*.readelf` holds the slots `readelf -rW` lists for the `.relr.dyn` section of
the file of the same name.

`*.aps2.readelf` holds the offset, `r_info` and addend of each relocation
`llvm-readelf -rW` (LLVM 20) lists for the `.rela.dyn` section, in its order.
