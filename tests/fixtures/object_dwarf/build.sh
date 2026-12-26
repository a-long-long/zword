#!/bin/sh
# Build the objects of this directory. Run it from here on Ubuntu 24.04 with
# gcc, gcc-aarch64-linux-gnu, gcc-arm-linux-gnueabihf, binutils and clang 18.
set -eu
common="-O2 -fno-toplevel-reorder -fno-asynchronous-unwind-tables -ffile-prefix-map=$PWD=."
pair() { # prefix, name, the flags of gears.c, those of axle.c
    "$1gcc" $common $3 -c gears.c -o gears.tmp.o
    "$1gcc" $common $4 -c axle.c -o axle.tmp.o
    "$1ld" -r gears.tmp.o axle.tmp.o -o "$2"
}
x=x86_64-linux-gnu-
a=aarch64-linux-gnu-
r=arm-linux-gnueabihf-

"${x}gcc" $common -gdwarf-5 -c gears.c -o one-x86_64.o
pair $x pair-x86_64.o "-gdwarf-5" "-gdwarf-4"
# Two functions at offset 0 of different sections, and common symbols.
pair $x sections-x86_64.o "-gdwarf-5 -ffunction-sections" "-gdwarf-4 -ffunction-sections -fcommon"
pair $x compressed-x86_64.o "-gdwarf-5" "-gdwarf-4"
objcopy --compress-debug-sections=zlib compressed-x86_64.o
pair $a pair-aarch64.o "-gdwarf-4" "-gdwarf-5"
pair $r pair-arm.o "-marm -gdwarf-5" "-mthumb -gdwarf-4"
"${r}gcc" $common -marm -gdwarf-4 -c far.c -o far-arm.o
# Clang names strings and addresses by their number in .debug_str_offsets and
# .debug_addr. Each block of axle.c is a section, so its functions have range
# lists; the macros and location lists are not read.
split() { # linker prefix, target, name, the flags of both, more for axle.c
    clang-18 --target="$2" -O2 -gdwarf-5 -fdebug-macro -ffile-prefix-map="$PWD=." $4 \
        -c gears.c -o gears.tmp.o
    clang-18 --target="$2" -O2 -gdwarf-5 -ffile-prefix-map="$PWD=." $4 $5 \
        -c axle.c -o axle.tmp.o
    "$1ld" -r gears.tmp.o axle.tmp.o -o "$3"
}
split $x x86_64-linux-gnu clang-x86_64.o "" "-fbasic-block-sections=all"
split $r arm-linux-gnueabihf clang-arm.o "-marm" ""
# Not laid out, so its debug information is not read.
"${x}gcc" $common -m32 -fno-pic -gdwarf-4 -c gears.c -o one-i386.o

# A module as distributions ship it: the file and its debug file.
pair $x module.ko "-gdwarf-5" "-gdwarf-5"
"${x}ld" -r --build-id=0x0102030405060708090a0b0c0d0e0f1011121314 module.ko -o module.tmp.o
objcopy --only-keep-debug module.tmp.o module.ko.debug
strip -g module.tmp.o -o module.ko
rm -f ./*.tmp.o

for file in *.o module.ko module.ko.debug; do
    readelf -SW "$file" > "$file.readelf.txt"
    readelf -sW "$file" >> "$file.readelf.txt"
done
