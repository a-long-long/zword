# PDB reader fixtures

Small PE + PDB pairs for `src/types/pdb.rs`, built from the freestanding
sources here (no headers, no C runtime) with LLVM 18 on Ubuntu 24.04
(`Ubuntu clang version 18.1.3 (1ubuntu1)`, `lld-link` and `llvm-pdbutil`
from the same release), and one with rustc 1.100.0 and the same linker.

| files | source | target |
|---|---|---|
| `t64.exe`, `t64.pdb` | `t.c` | x86_64-pc-windows-msvc |
| `t32.exe`, `t32.pdb` | `t.c` | i686-pc-windows-msvc |
| `ta64.exe`, `ta64.pdb` | `t.c` | aarch64-pc-windows-msvc |
| `c64.exe`, `c64.pdb` | `c.cpp` | x86_64-pc-windows-msvc (C++) |
| `m64.exe`, `m64.pdb` | `m.cpp` | x86_64-pc-windows-msvc (C++, `-O2`) |
| `m0.exe`, `m0.pdb` | `m.cpp` | x86_64-pc-windows-msvc (C++, `-O0`) |
| `m32.exe`, `m32.pdb` | `m.cpp` | i686-pc-windows-msvc (C++, `-O2`) |
| `ma64.exe`, `ma64.pdb` | `m.cpp` | aarch64-pc-windows-msvc (C++, `-O2`) |
| `r64.exe`, `r64.pdb` | `r.rs` | x86_64-pc-windows-msvc (Rust, `opt-level=3`) |
| `r0.exe`, `r0.pdb` | `r.rs` | x86_64-pc-windows-msvc (Rust, `opt-level=0`) |

## Build

Run these commands from the repository root on Ubuntu 24.04 with `clang-18`,
`lld-18`, and `llvm-18` at `1:18.1.3-1ubuntu1`. Use the specified build
directory so object paths in the PDB are reproducible and have no workstation
account names. Use the LF bytes from the Git source blobs for `t.c`, `c.cpp` and
`m.cpp`. On a Windows checkout that converts line endings, obtain these files
with `git show HEAD:tests/fixtures/types/pdb/t.c` (and `c.cpp`, `m.cpp`) before
running the commands.

```sh
set -eu
export LC_ALL=C
mkdir -m 700 /tmp/zword-pdb-fixtures
cp tests/fixtures/types/pdb/*.c tests/fixtures/types/pdb/*.cpp /tmp/zword-pdb-fixtures/
cd /tmp/zword-pdb-fixtures

build_pair() {
    stem=$1
    target=$2
    machine=$3
    source=$4
    shift 4

    clang-18 --target="$target" -c -g -gcodeview -O0 \
        -fdebug-compilation-dir=/zword/fixtures/pdb "$@" "$source" -o "$stem.obj"
    lld-link-18 /machine:"$machine" /entry:main /nodefaultlib /subsystem:console /debug \
        /timestamp:0 /pdb:"$stem.pdb" /pdbaltpath:"$stem.pdb" \
        /pdbsourcepath:/zword/fixtures/pdb /out:"$stem.exe" "$stem.obj"
}

build_pair t64 x86_64-pc-windows-msvc x64 t.c
build_pair t32 i686-pc-windows-msvc x86 t.c
build_pair ta64 aarch64-pc-windows-msvc arm64 t.c
build_pair c64 x86_64-pc-windows-msvc x64 c.cpp -fno-exceptions -fno-rtti
build_pair m64 x86_64-pc-windows-msvc x64 m.cpp -O2 -fno-exceptions -fno-rtti
build_pair m0 x86_64-pc-windows-msvc x64 m.cpp -fno-exceptions -fno-rtti
build_pair m32 i686-pc-windows-msvc x86 m.cpp -O2 -fno-exceptions -fno-rtti
build_pair ma64 aarch64-pc-windows-msvc arm64 m.cpp -O2 -fno-exceptions -fno-rtti
```

The Rust pair needs `rustup target add x86_64-pc-windows-msvc` for rustc
1.100.0 (`0ef1bc386`), and the toolchain in `/tmp/rust`, since the PDB has the
path of the compiler. In the same directory, with the LF bytes of `r.rs`:

```sh
build_rust() {
    stem=$1
    level=$2

    /tmp/rust/bin/rustc --edition 2024 --crate-name r --crate-type bin --emit obj \
        --target x86_64-pc-windows-msvc -C opt-level="$level" -C debuginfo=2 \
        -C panic=abort -C overflow-checks=off -C codegen-units=1 -C metadata=zword \
        --remap-path-prefix "$PWD"=/zword/fixtures/pdb r.rs -o "$stem.obj"
    lld-link-18 /machine:x64 /entry:main /nodefaultlib /subsystem:console /debug \
        /timestamp:0 /pdb:"$stem.pdb" /pdbaltpath:"$stem.pdb" \
        /pdbsourcepath:/zword/fixtures/pdb /out:"$stem.exe" "$stem.obj"
}

build_rust r64 3
build_rust r0 0
```

The two programs hold a few small functions of Rust's `core` library, such as
`str::len`, and no other code than `r.rs`. `core` is part of
<https://github.com/rust-lang/rust> (commit `0ef1bc386059596dada8fb65b50425aab2ea637a`)
and is licensed under MIT or Apache-2.0, at the user's choice.

PDBs generated this way use neutral source and object paths. The PE CodeView
(RSDS) record embeds its sibling PDB basename. Keep each executable and PDB
together and verify the GUID and age match when replacing fixtures. Older
copies may carry the original build paths. The Rust tests read the matching
GUID and age from the executable and the PDB.

The documented LLVM 18 recipe reproduces all sixteen checked-in binaries from
LF source bytes. The ARM64 PE's final 16 bytes of `.text` raw alignment padding
are zero. They are outside its `0x1f0` virtual section and do not encode code.
An older fixture carried `0xcc` in those bytes, which made the PE differ from
the documented recipe while leaving its PDB identity and analysis unchanged.

## Checking facts

The expected values in the tests come from

```sh
llvm-pdbutil-18 dump -summary -types -symbols -modules -globals -publics -section-headers t64.pdb
```

(the same for the others). What the fixtures exercise:

- `t.c`: an enum with a negative enumerator (stored as `LF_ULONG`), bitfields
  (`LF_BITFIELD`), a union, a struct with a nested anonymous struct
  (`Node::<unnamed-tag>`) and an anonymous union (flattened by clang),
  arrays (also two-dimensional), a function pointer, `const` and `volatile`
  (`LF_MODIFIER`), forward references (`fwdref`) with and without a
  definition (`struct Opaque`), typedefs (`S_UDT`) of base types and of a
  struct, globals (`S_GDATA32`, `S_LDATA32`), functions with parameters and
  locals (`S_LOCAL` + `S_DEFRANGE_FRAMEPOINTER_REL` on x64 and x86,
  `S_DEFRANGE_REGISTER_REL` on `ARM64_SP` and on the x86 `VFRAME`) and a
  nested `S_BLOCK32` scope, a static function (`S_LPROC32`).
- `c.cpp`: classes with single and multiple inheritance (`LF_BCLASS`), a
  vtable (`LF_VFUNCTAB`), static members (`LF_STMEMBER`), methods
  (`LF_ONEMETHOD`, `LF_MFUNCTION`), nested types (`LF_NESTTYPE`), a scoped
  enum with an `unsigned char` base, references (lvalue `&`, rvalue `&&`,
  reference to pointer), a namespace, unique (decorated) names, and public
  symbols (`S_PUB32`) that give the mangled linkage names.
- `m.cpp`: the arguments a caller passes and no declaration states. `this` of
  member functions (`LF_MFUNCTION`), with none for static ones and an adjusted
  one for a virtual function of a second base class (`thisadjust`); results
  that MSVC returns through memory, whose address comes before the parameters
  and in a member function after `this`; the register of each parameter at the
  entry (`S_DEFRANGE_REGISTER`), also of one that is not used; and a parameter
  the compiler left out of the records (`Box::lost`). The registers were
  checked against the disassembly (`llvm-objdump-18 -d`).
- `r.rs`: Rust's own convention. A slice or a pair takes two registers, a
  result of 16 bytes comes back in two (`Meter::span`) or, with `extern "C"`,
  through memory (`plain_pair`), and one of 12 through memory (`Meter::odd`).
  Optimized, `Meter::area` gets the field in place of `self`. A `&self` method
  is an `LF_MFUNCTION` whose `self` also has a parameter record; a `&str` has
  a record that does not say it is a parameter.
