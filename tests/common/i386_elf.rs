//! Linked i386 ELF images with import stubs, written by hand: the program
//! headers, the dynamic table and the stubs as GNU ld and LLD lay them out.
//! Which slot a stub jumps through is in its bytes, and whose the slot is
//! only in its relocation.

#![allow(dead_code)]

/// How the code of an image names its slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// Linked for one address: `jmp dword ptr [slot]`.
    Fixed,
    /// Position-independent: `jmp dword ptr [ebx + n]`.
    Independent,
}

/// The imports, by the row of their relocation and the number of their stub.
/// An image with a function of one of these names defines that symbol itself,
/// and its stub is the one of an own export. Those of the C library have a
/// version of it.
pub const IMPORTS: [&str; 6] = [
    "puts",
    "abort",
    "__stack_chk_fail",
    "private_import",
    "error",
    "own_export",
];
/// The row that puts an address into the slot of a call: `R_386_JMP_SLOT`.
pub const JUMP_SLOT: u8 = 7;
/// `R_386_RELATIVE`, which binds no symbol.
pub const RELATIVE: u8 = 8;

/// File offsets, which are the addresses of an image linked for address 0.
const DYNSYM: usize = 0x100;
const DYNSTR: usize = 0x260;
pub const REL_PLT: usize = 0x340;
const PLT: usize = 0x400;
pub const TEXT: usize = 0x480;
const TEXT_END: usize = 0x780;
const EH_FRAME: usize = 0x780;
const EH_FRAME_HDR: usize = 0xc00;
const DYNAMIC: usize = 0x1000;
pub const GOT: usize = 0x1100;
/// The number of the version of each symbol, and the versions.
const VERSYM: usize = 0x1140;
const VERNEED: usize = 0x1180;
const SECTIONS: usize = 0x1200;
/// Bytes of one stub and the table's first entry.
const STUB: usize = 16;
/// Functions start at multiples of this, as compilers align them.
const ALIGNMENT: usize = 16;

/// What says where the functions start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Starts {
    /// The dynamic symbol table alone.
    Symbols,
    /// The unwind table alone, as in a stripped program.
    Unwind,
    Both,
}

/// A function: its name and its code, which [`Code`] writes. The code has the
/// same length wherever it stands.
pub type Function<'a> = (&'a str, &'a dyn Fn(&mut Code));

/// The code of one function, written from its start.
pub struct Code {
    linkage: Linkage,
    /// The starts of all functions, and the number of this one.
    starts: Vec<usize>,
    number: usize,
    bytes: Vec<u8>,
}

impl Code {
    pub fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    fn relative(&mut self, opcode: u8, target: usize) -> &mut Self {
        let next = self.starts[self.number] + self.bytes.len() + 5;
        self.put(&[opcode]);
        self.put(&(target.wrapping_sub(next) as u32).to_le_bytes())
    }

    /// `call` of the stub of an import.
    pub fn call_import(&mut self, name: &str) -> &mut Self {
        self.relative(0xe8, stub(name))
    }

    /// `jmp` to the stub of an import.
    pub fn jump_to_import(&mut self, name: &str) -> &mut Self {
        self.relative(0xe9, stub(name))
    }

    /// `call` of the function with this number.
    pub fn call(&mut self, function: usize) -> &mut Self {
        self.relative(0xe8, self.starts[function])
    }

    /// `jmp` to the function with this number.
    pub fn jump(&mut self, function: usize) -> &mut Self {
        self.relative(0xe9, self.starts[function])
    }

    /// `ebx` as position-independent code sets it before it calls a stub:
    /// `call` of the function `thunk` (`mov ebx, [esp]; ret`), then
    /// `add ebx, _GLOBAL_OFFSET_TABLE_`. Nothing in an image linked for one
    /// address.
    pub fn table(&mut self, thunk: usize) -> &mut Self {
        if self.linkage == Linkage::Fixed {
            return self;
        }
        self.call(thunk);
        let here = self.starts[self.number] + self.bytes.len();
        self.put(&[0x81, 0xc3])
            .put(&((GOT - here) as u32).to_le_bytes())
    }
}

impl Code {
    /// `ebx` as Clang sets it, in an image of either kind: `call +0;
    /// pop ebx`, then `add ebx, _GLOBAL_OFFSET_TABLE_` less that address.
    pub fn own_table(&mut self) -> &mut Self {
        self.put(&[0xe8, 0, 0, 0, 0]);
        let here = self.starts[self.number] + self.bytes.len();
        self.put(&[0x5b, 0x81, 0xc3])
            .put(&((GOT - here) as u32).to_le_bytes())
    }

    /// The bytes that `write` writes at the start of a function.
    pub fn length(linkage: Linkage, write: &dyn Fn(&mut Code)) -> usize {
        let mut code = Code {
            linkage,
            starts: vec![0; 16],
            number: 0,
            bytes: Vec::new(),
        };
        write(&mut code);
        code.bytes.len()
    }
}

/// The code of the functions, and where each starts.
fn lay_out(linkage: Linkage, functions: &[Function]) -> (Vec<usize>, Vec<Vec<u8>>) {
    let write = |starts: &[usize]| -> Vec<Vec<u8>> {
        let codes = functions.iter().enumerate().map(|(number, (_, write))| {
            let mut code = Code {
                linkage,
                starts: starts.to_vec(),
                number,
                bytes: Vec::new(),
            };
            write(&mut code);
            code.bytes
        });
        codes.collect()
    };
    let mut starts = Vec::new();
    let mut next = TEXT;
    for code in write(&vec![TEXT; functions.len()]) {
        starts.push(next);
        next = (next + code.len()).next_multiple_of(ALIGNMENT);
    }
    let code = write(&starts);
    (starts, code)
}

fn stub(name: &str) -> usize {
    let index = IMPORTS.iter().position(|&import| import == name).unwrap();
    PLT + STUB * (1 + index)
}

/// The address of a file offset below [`SECTIONS`].
pub fn address(linkage: Linkage, offset: usize) -> u32 {
    let base = match linkage {
        Linkage::Fixed => 0x0804_8000,
        Linkage::Independent => 0,
    };
    base + offset as u32
}

/// `image` with an import of this `name` that has no version.
pub fn without_version(mut image: Vec<u8>, name: &str) -> Vec<u8> {
    let index = IMPORTS.iter().position(|&import| import == name).unwrap();
    put(&mut image, VERSYM + 2 * (index + 1), &[0; 2]);
    image
}

/// The addresses of the functions.
pub fn addresses(linkage: Linkage, functions: &[Function]) -> Vec<u32> {
    let starts = lay_out(linkage, functions).0.into_iter();
    starts.map(|start| address(linkage, start)).collect()
}

pub fn stub_address(linkage: Linkage, name: &str) -> u32 {
    address(linkage, stub(name))
}

fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
    image[at..at + bytes.len()].copy_from_slice(bytes);
}

fn words(image: &mut [u8], at: usize, words: &[u32]) {
    for (index, word) in words.iter().enumerate() {
        put(image, at + index * 4, &word.to_le_bytes());
    }
}

/// An image with `functions`. The space behind one is filled with `lea esi,
/// [esi]` in seven bytes and in three, as an assembler fills it for a
/// processor that may lack the long NOPs. With `tracked`, `endbr32` stands
/// before each stub's jump.
pub fn image(linkage: Linkage, tracked: bool, says: Starts, functions: &[Function]) -> Vec<u8> {
    let (starts, codes) = lay_out(linkage, functions);
    let mut image = vec![0; SECTIONS];
    let at = |offset: usize| address(linkage, offset);
    // ET_EXEC with an entry point, and ET_DYN without one.
    let (kind, entry) = match linkage {
        Linkage::Fixed => (2, at(TEXT)),
        Linkage::Independent => (3, 0),
    };
    put(&mut image, 0, b"\x7fELF\x01\x01\x01");
    put(&mut image, 16, &[kind, 0, 3, 0]);
    words(&mut image, 20, &[1, entry, 52, SECTIONS as u32]);
    let sizes = [52_u8, 0, 32, 0, 4, 0, 40, 0, 11, 0, 10, 0];
    put(&mut image, 40, &sizes);

    let mut strings = vec![0_u8];
    let mut symbols = vec![[0_u32; 4]];
    let mut symbol = |name: &str, value: u32, size: u32, section: u32| {
        // STB_GLOBAL, STT_FUNC.
        symbols.push([strings.len() as u32, value, size, 0x12 | section << 16]);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    };
    for name in IMPORTS {
        let own = functions.iter().position(|(own, _)| *own == name);
        match own.filter(|_| says != Starts::Unwind) {
            Some(own) => symbol(name, at(starts[own]), codes[own].len() as u32, 5),
            None => symbol(name, 0, 0, 0),
        }
    }

    let filler = [0x8d, 0xb4, 0x26, 0, 0, 0, 0, 0x8d, 0x76, 0];
    let mut unwind = vec![
        // CIE: version 1, "zR", code align 1, data align -4, return address
        // in column 8, pcrel sdata4; def_cfa esp + 4, eip at cfa - 4.
        20, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 8, 1, 0x1b, 0x0c, 4, 4, 0x88, 1, 0, 0,
    ];
    // The index over the unwind table: pcrel sdata4, udata4, datarel sdata4.
    let mut index = vec![0x3b03_1b01, 0, functions.len() as u32];
    index[1] = (EH_FRAME as u32).wrapping_sub(EH_FRAME_HDR as u32 + 4);
    let mut text_end = TEXT;
    for ((name, _), (start, mut code)) in functions.iter().zip(starts.into_iter().zip(codes)) {
        let size = code.len();
        // Whole instructions from the end of the code to the next function.
        let mut space = size.next_multiple_of(ALIGNMENT) - size;
        while space != 0 {
            let part: &[u8] = match space {
                7.. if space != 8 => &filler[..7],
                3.. => &filler[7..],
                2 => &[0x66, 0x90],
                _ => &[0x90],
            };
            code.extend_from_slice(part);
            space -= part.len();
        }
        text_end = start + code.len();
        assert!(text_end <= TEXT_END);
        put(&mut image, start, &code);
        if says != Starts::Unwind && !IMPORTS.contains(name) {
            symbol(name, at(start), size as u32, 5);
        }
        let row = EH_FRAME + unwind.len();
        for place in [start, row] {
            index.push((place as u32).wrapping_sub(EH_FRAME_HDR as u32));
        }
        for word in [
            16,
            unwind.len() as u32 + 4,
            (start as u32).wrapping_sub(row as u32 + 8),
            size as u32,
            0,
        ] {
            unwind.extend_from_slice(&word.to_le_bytes());
        }
    }
    unwind.extend_from_slice(&[0; 4]);
    let versions = [strings.len() as u32, strings.len() as u32 + 10];
    strings.extend_from_slice(b"libc.so.6\0GLIBC_2.0\0");
    // One library with one version, of the number 2: vn_version and vn_cnt,
    // vn_file, vn_aux, vn_next; vna_hash, vna_flags and vna_other, vna_name,
    // vna_next.
    let needed = [0x1_0001, versions[0], 16, 0, 0, 0x2_0000, versions[1], 0];
    words(&mut image, VERNEED, &needed);
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        let other = index == 4 || index == 6 || index > IMPORTS.len();
        let version = 1 + u8::from(!other && symbol[3] >> 16 == 0);
        put(&mut image, VERSYM + index * 2, &[version, 0]);
    }
    assert!(VERSYM + symbols.len() * 2 <= VERNEED);
    assert!(symbols.len() * 16 <= DYNSTR - DYNSYM && strings.len() <= REL_PLT - DYNSTR);
    assert!(EH_FRAME + unwind.len() <= EH_FRAME_HDR);
    assert!(EH_FRAME_HDR + index.len() * 4 <= DYNAMIC);
    for (index, row) in symbols.iter().enumerate() {
        words(&mut image, DYNSYM + index * 16, row);
    }
    put(&mut image, DYNSTR, &strings);
    if says == Starts::Symbols {
        // No row, and no index over them.
        unwind = vec![0; 4];
        index = vec![0; 1];
    }
    put(&mut image, EH_FRAME, &unwind);
    words(&mut image, EH_FRAME_HDR, &index);

    // push [got + 4]; jmp [got + 8], then the stubs, each `jmp slot;
    // push row; jmp` to the first entry.
    let slots = GOT + 12;
    let jump = |slot: usize| {
        let (mode, operand) = match linkage {
            Linkage::Fixed => (0x25, at(slot)),
            Linkage::Independent => (0xa3, (slot - GOT) as u32),
        };
        [&[0xff, mode][..], &operand.to_le_bytes()].concat()
    };
    let mut first = jump(GOT + 4);
    first[1] += 0x10;
    first.extend(jump(GOT + 8));
    put(&mut image, PLT, &first);
    for index in 0..IMPORTS.len() {
        let start = PLT + STUB * (1 + index);
        let mut stub = Vec::new();
        if tracked {
            stub.extend([0xf3, 0x0f, 0x1e, 0xfb]);
        }
        stub.extend(jump(slots + index * 4));
        if !tracked {
            stub.push(0x68);
            stub.extend((index as u32 * 8).to_le_bytes());
            stub.push(0xe9);
            stub.extend((PLT.wrapping_sub(start + STUB) as u32).to_le_bytes());
        }
        put(&mut image, start, &stub);
        let info = (index as u32 + 1) << 8 | u32::from(JUMP_SLOT);
        words(
            &mut image,
            REL_PLT + index * 8,
            &[at(slots + index * 4), info],
        );
        // Before the loader binds it, a slot leads back into its stub.
        words(&mut image, slots + index * 4, &[at(start + 6)]);
    }
    words(&mut image, GOT, &[at(DYNAMIC)]);

    let rows = IMPORTS.len() as u32 * 8;
    let text = (text_end - TEXT) as u32;
    // DT_STRTAB, SYMTAB, STRSZ, SYMENT, PLTGOT, PLTRELSZ, PLTREL, JMPREL,
    // VERSYM, VERNEED, VERNEEDNUM.
    let dynamic = [
        (5, at(DYNSTR)),
        (6, at(DYNSYM)),
        (10, strings.len() as u32),
        (11, 16),
        (3, at(GOT)),
        (2, rows),
        (20, 17),
        (23, at(REL_PLT)),
        (0x6fff_fff0, at(VERSYM)),
        (0x6fff_fffe, at(VERNEED)),
        (0x6fff_ffff, 1),
        (0, 0),
    ];
    for (index, (tag, value)) in dynamic.into_iter().enumerate() {
        words(&mut image, DYNAMIC + index * 8, &[tag, value]);
    }
    let dynamic_size = dynamic.len() as u32 * 8;
    let end = (SECTIONS - DYNAMIC) as u32;
    let load = [1, 0, at(0), at(0), DYNAMIC as u32, DYNAMIC as u32, 5];
    let data = DYNAMIC as u32;
    let (header, header_size) = (EH_FRAME_HDR as u32, index.len() as u32 * 4);
    for (index, header) in [
        load,
        [1, data, at(DYNAMIC), at(DYNAMIC), end, end, 6],
        [
            2,
            data,
            at(DYNAMIC),
            at(DYNAMIC),
            dynamic_size,
            dynamic_size,
            6,
        ],
        [
            // PT_GNU_EH_FRAME, or PT_NULL where there is no index.
            if says == Starts::Symbols {
                0
            } else {
                0x6474_e550
            },
            header,
            at(EH_FRAME_HDR),
            at(EH_FRAME_HDR),
            header_size,
            header_size,
            4,
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let align = if header[0] == 1 { 0x1000 } else { 4 };
        words(&mut image, 52 + index * 32, &header);
        words(&mut image, 52 + index * 32 + 28, &[align]);
    }

    // name, type, flags, address offset, size, link, info, align, entry size
    let sections: [(&str, [u32; 8]); 10] = [
        (
            ".dynsym",
            [11, 2, DYNSYM as u32, symbols.len() as u32 * 16, 2, 1, 4, 16],
        ),
        (
            ".dynstr",
            [3, 2, DYNSTR as u32, strings.len() as u32, 0, 0, 1, 0],
        ),
        (".rel.plt", [9, 0x42, REL_PLT as u32, rows, 1, 9, 4, 8]),
        (
            ".plt",
            [
                1,
                6,
                PLT as u32,
                ((1 + IMPORTS.len()) * STUB) as u32,
                0,
                0,
                16,
                4,
            ],
        ),
        (".text", [1, 6, TEXT as u32, text, 0, 0, 16, 0]),
        (
            ".eh_frame",
            [1, 2, EH_FRAME as u32, unwind.len() as u32, 0, 0, 4, 0],
        ),
        (".eh_frame_hdr", [1, 2, header, header_size, 0, 0, 4, 0]),
        (".dynamic", [6, 3, DYNAMIC as u32, dynamic_size, 2, 0, 4, 8]),
        (
            ".got.plt",
            [1, 3, GOT as u32, 12 + IMPORTS.len() as u32 * 4, 0, 0, 4, 4],
        ),
        (".shstrtab", [3, 0, 0, 0, 0, 0, 1, 0]),
    ];
    let names_at = SECTIONS + (sections.len() + 1) * 40;
    let mut names = vec![0_u8];
    image.resize(names_at, 0);
    for (index, (name, row)) in sections.into_iter().enumerate() {
        let name_at = names.len() as u32;
        names.extend_from_slice(name.as_bytes());
        names.push(0);
        let [kind, flags, offset, size, link, info, align, entry] = row;
        let header = if name == ".shstrtab" {
            [
                name_at,
                kind,
                0,
                0,
                names_at as u32,
                names.len() as u32,
                0,
                0,
                1,
                0,
            ]
        } else {
            let place = at(offset as usize);
            [
                name_at, kind, flags, place, offset, size, link, info, align, entry,
            ]
        };
        words(&mut image, SECTIONS + (index + 1) * 40, &header);
    }
    image.extend_from_slice(&names);
    image
}
