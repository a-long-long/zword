//! Linked ELF images with import stubs for RISC-V and PowerPC, written
//! by hand: the program headers, the dynamic table, the stubs and the unwind
//! index as GNU ld lays them out. They are position-independent and linked for
//! address 0, so a file offset is an address.

#![allow(dead_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    Riscv64,
    Riscv32,
    /// Big-endian, whose function symbols name descriptors (ELFv1).
    Ppc64,
    /// Big-endian ELFv2: the code of [`Self::Ppc64Le`].
    Ppc64V2,
    /// Little-endian (ELFv2).
    Ppc64Le,
    /// 32-bit big-endian, whose stubs name a slot by its distance from the
    /// table their callers have in `r30`.
    Ppc32,
}

pub const MACHINES: [Machine; 5] = [
    Machine::Riscv64,
    Machine::Riscv32,
    Machine::Ppc64,
    Machine::Ppc64Le,
    Machine::Ppc32,
];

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

const DYNSYM: usize = 0x200;
const DYNSTR: usize = 0x500;
pub const RELA_PLT: usize = 0x700;
const STUBS: usize = 0x800;
pub const TEXT: usize = 0x900;
const TEXT_END: usize = 0x1000;
const EH_FRAME: usize = 0x1000;
const EH_FRAME_HDR: usize = 0x1800;
const DYNAMIC: usize = 0x2000;
const GOT: usize = 0x2100;
const OPD: usize = 0x2200;
/// The slots, which 16 bits reach from the TOC pointer.
pub const SLOTS: usize = 0x2600;
/// The number of the version of each symbol, and the versions.
const VERSYM: usize = 0x2700;
const VERNEED: usize = 0x2740;
const SECTIONS: usize = 0x2800;
/// Bytes of one stub, with the space behind it.
const STUB: usize = 32;
/// What a function's TOC pointer is.
const TOC: usize = GOT + 0x8000;
/// The tables of 32-bit PowerPC functions: one for those of even number, as
/// if they were of another object file than the others.
const TABLES: [usize; 2] = [GOT + 0x8000, GOT + 0x8040];

/// What says where the functions start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Starts {
    /// The dynamic symbol table alone.
    Symbols,
    /// The unwind table alone, as in a stripped program.
    Unwind,
    Both,
    Neither,
}

/// One instruction, or what a compiler writes for one step.
#[derive(Clone, Copy, Debug)]
pub enum Op {
    Word(u32),
    /// What an ELFv2 function that has a local entry point starts with;
    /// nothing elsewhere.
    Toc,
    /// How a 32-bit PowerPC function that calls stubs starts: it makes a frame
    /// and puts the address of its table into `r30`. Nothing elsewhere.
    Table,
    /// The same as Clang writes it: the distance to the table is a word in
    /// front of the function, here behind a jump over it.
    LoadedTable,
    /// A call of an import's stub, by its name.
    Import(&'static str),
    /// A call of the function with this number, at its local entry point.
    Call(usize),
    /// A jump there.
    Jump(usize),
    /// A jump to an import's stub.
    JumpToImport(&'static str),
    /// The function makes a frame and saves its return address in it.
    Enter,
    /// It gives the frame back.
    Leave,
    /// What stands behind a call that may leave the image: on PowerPC the
    /// caller loads its TOC pointer again.
    Back,
    /// A call of the next instruction, by which code reads its own address.
    Here,
    /// The first return register takes this value.
    Give(u16),
    /// The next instruction runs only where the argument is not zero.
    IfArgument,
    Return,
    /// `nop`.
    Space,
    /// The word of zeros that ends the code of a 64-bit PowerPC function,
    /// before the rest of its traceback table; nothing elsewhere.
    Traceback,
}

/// A function: its name and its code.
pub type Function<'a> = (&'a str, &'a [Op]);

impl Machine {
    pub fn is_riscv(self) -> bool {
        matches!(self, Self::Riscv64 | Self::Riscv32)
    }

    fn power(self) -> bool {
        !self.is_riscv()
    }

    pub fn big_endian(self) -> bool {
        matches!(self, Self::Ppc64 | Self::Ppc64V2 | Self::Ppc32)
    }

    fn elfv2(self) -> bool {
        matches!(self, Self::Ppc64Le | Self::Ppc64V2)
    }

    pub fn wide(self) -> bool {
        !matches!(self, Self::Ppc32 | Self::Riscv32)
    }

    /// `[of 64 bits, of 32 bits]`.
    fn size(self, sizes: [usize; 2]) -> usize {
        sizes[usize::from(!self.wide())]
    }

    fn relocation(self) -> usize {
        self.size([24, 12])
    }

    /// A number of the size of an address.
    fn long(self, value: usize) -> Vec<u8> {
        if self.wide() {
            self.u64(value as u64).to_vec()
        } else {
            self.u32(value as u32).to_vec()
        }
    }

    fn u16(self, value: u16) -> [u8; 2] {
        if self.big_endian() {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    fn u32(self, value: u32) -> [u8; 4] {
        if self.big_endian() {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    fn u64(self, value: u64) -> [u8; 8] {
        if self.big_endian() {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    }

    /// `jal` with the link register, or `b` with or without the link.
    fn transfer(self, from: usize, to: usize, link: bool) -> u32 {
        let distance = (to as i64 - from as i64) as u32;
        if self.power() {
            return 0x4800_0000 | distance & 0x03ff_fffc | u32::from(link);
        }
        (distance >> 20 & 1) << 31
            | (distance >> 1 & 0x3ff) << 21
            | (distance >> 11 & 1) << 20
            | (distance >> 12 & 0xff) << 12
            | u32::from(link) << 7
            | 0x6f
    }

    /// The code of `op` at `at`, in the function of this `number`.
    fn words(self, op: Op, at: usize, number: usize, local: &dyn Fn(usize) -> usize) -> Vec<u32> {
        let power = self.power();
        vec![match op {
            Op::Word(word) => word,
            Op::Toc if self.elfv2() => {
                let distance = TOC - at;
                // addis r2,r12,high; addi r2,r2,low
                let high = (distance + 0x8000) >> 16;
                return vec![
                    0x3c4c_0000 | high as u32,
                    0x3842_0000 | distance as u32 & 0xffff,
                ];
            }
            Op::Toc => return Vec::new(),
            Op::Table if self == Self::Ppc32 => {
                // The bcl leaves the address of the third word.
                let distance = TABLES[number % 2] - (at + 8);
                let high = (distance + 0x8000) >> 16;
                return vec![
                    0x9421_fff0,
                    0x429f_0005,
                    0x7fc8_02a6,
                    0x3fde_0000 | high as u32,
                    0x3bde_0000 | distance as u32 & 0xffff,
                ];
            }
            // b .+8; .long distance; stwu r1,-16(r1); bl .+4; mflr r30;
            // lwz r0,-12(r30); add r30,r0,r30
            Op::LoadedTable if self == Self::Ppc32 => {
                return vec![
                    0x4800_0008,
                    (TABLES[number % 2] - (at + 16)) as u32,
                    0x9421_fff0,
                    0x4800_0005,
                    0x7fc8_02a6,
                    0x801e_fff4,
                    0x7fc0_f214,
                ];
            }
            Op::Table | Op::LoadedTable => return Vec::new(),
            Op::Import(name) => self.transfer(at, self.stub_at(name, number), true),
            Op::Call(function) => self.transfer(at, local(function), true),
            Op::Jump(function) => self.transfer(at, local(function), false),
            Op::JumpToImport(name) => self.transfer(at, self.stub_at(name, number), false),
            // mflr r0; stw r0,4(r1); stwu r1,-32(r1), or std r0,16(r1);
            // stdu r1,-32(r1)
            Op::Enter if self == Self::Ppc32 => {
                return vec![0x7c08_02a6, 0x9001_0004, 0x9421_ffe0];
            }
            Op::Enter if power => return vec![0x7c08_02a6, 0xf801_0010, 0xf821_ffe1],
            // addi sp,sp,-32; sw ra,28(sp) or sd ra,24(sp)
            Op::Enter if self == Self::Riscv32 => return vec![0xfe01_0113, 0x0011_2e23],
            Op::Enter => return vec![0xfe01_0113, 0x0011_3c23],
            // addi r1,r1,32; lwz r0,4(r1) or ld r0,16(r1); mtlr r0
            Op::Leave if power => {
                let load = if self.wide() {
                    0xe801_0010
                } else {
                    0x8001_0004
                };
                return vec![0x3821_0020, load, 0x7c08_03a6];
            }
            // lw ra,28(sp) or ld ra,24(sp); addi sp,sp,32
            Op::Leave if self == Self::Riscv32 => return vec![0x01c1_2083, 0x0201_0113],
            Op::Leave => return vec![0x0181_3083, 0x0201_0113],
            // ld r2,24(r1) or ld r2,40(r1)
            Op::Back if self.elfv2() => 0xe841_0018,
            Op::Back if self == Self::Ppc64 => 0xe841_0028,
            Op::Back => return Vec::new(),
            // bcl 20,31,$+4
            Op::Here if power => 0x429f_0005,
            Op::Here => self.transfer(at, at + 4, true),
            // li r3,value, or lui a0,1; addi a0,a0,value - 0x1000
            Op::Give(value) if power => 0x3860_0000 | u32::from(value),
            Op::Give(value) => {
                let value = u32::from(value);
                let high = (value + 0x800) >> 12;
                return vec![0x537 | high << 12, 0x0005_0513 | (value & 0xfff) << 20];
            }
            // cmpdi or cmpwi r3,0; beq .+8, or beqz a0,.+8
            Op::IfArgument if power => {
                let compare = 0x2c03_0000 | u32::from(self.wide()) << 21;
                return vec![compare, 0x4182_0008];
            }
            Op::IfArgument => 0x0005_0463,
            Op::Return if power => 0x4e80_0020,
            Op::Return => 0x0000_8067,
            Op::Space if power => 0x6000_0000,
            Op::Space => 0x0000_0013,
            // Version 0, language C, no registers saved; no parameters.
            Op::Traceback if power && self.wide() => return vec![0, 0x0000_2040, 0x0000_0000],
            Op::Traceback => return Vec::new(),
        }]
    }

    /// The stub for an import that a function of this `number` calls.
    fn stub_at(self, name: &str, number: usize) -> usize {
        let index = IMPORTS.iter().position(|&import| import == name).unwrap();
        if self == Self::Ppc32 {
            STUBS + STUB / 2 * (index + IMPORTS.len() * (number % 2))
        } else {
            STUBS + STUB * index
        }
    }

    fn stub(self, index: usize) -> Vec<u32> {
        let (at, slot) = (STUBS + STUB * index, self.slot(index));
        if self == Self::Ppc32 {
            let count = IMPORTS.len();
            // lwz r11,n(r30); mtctr r11; bctr; nop: two in the space of one.
            return (2 * index..2 * index + 2)
                .flat_map(|stub| {
                    let slot = self.slot(stub % count) as i64;
                    let distance = (slot - TABLES[stub / count] as i64) as u32;
                    let load = 0x817e_0000 | distance & 0xffff;
                    [load, 0x7d69_03a6, 0x4e80_0420, 0x6000_0000]
                })
                .collect();
        }
        if !self.power() {
            // auipc t3,high; ld or lw t3,low(t3); jalr t1,t3; nop. A linker puts
            // the next stub right behind it. Here `nop` fills the space up to
            // it: a graph from before 0.2.5 takes the jump for a call and
            // runs through the stubs.
            let distance = (slot - at) as u32;
            let load = self.size([0x000e_3e03, 0x000e_2e03]) as u32;
            return vec![
                0xe17 | distance.wrapping_add(0x800) & 0xffff_f000,
                load | (distance & 0xfff) << 20,
                0x000e_0367,
                0x0000_0013,
                0x0000_0013,
                0x0000_0013,
                0x0000_0013,
                0x0000_0013,
            ];
        }
        let distance = (slot as i64 - TOC as i64) as u32;
        let (high, low) = (distance.wrapping_add(0x8000) >> 16, distance & 0xffff);
        if self.elfv2() {
            return vec![
                0xf841_0018,
                0x3d82_0000 | high,
                0xe98c_0000 | low,
                0x7d89_03a6,
                0x4e80_0420,
            ];
        }
        vec![
            0xf841_0028,
            0x3d62_0000 | high,
            0xe98b_0000 | low,
            0x7d89_03a6,
            0xe84b_0000 | (low + 8),
            0x4e80_0420,
        ]
    }

    /// The address of the slot of an import: a word, or a descriptor.
    fn slot(self, index: usize) -> usize {
        let size = match self {
            Self::Ppc64 => 24,
            Self::Ppc32 | Self::Riscv32 => 4,
            _ => 8,
        };
        SLOTS + index * size
    }
}

/// The stub that the function of this `number` calls for an import: on 32-bit
/// PowerPC those of even and of odd numbers have different ones.
pub fn stub_address(machine: Machine, name: &str, number: usize) -> u64 {
    machine.stub_at(name, number) as u64
}

/// The start of each function and its size, without a traceback table.
fn lay_out(machine: Machine, functions: &[Function]) -> Vec<(usize, usize)> {
    let mut next = TEXT;
    let mut found = Vec::new();
    for (_, code) in functions {
        let count = |ops: &[Op]| -> usize {
            ops.iter()
                .map(|&op| machine.words(op, TEXT, 0, &|_| TEXT).len() * 4)
                .sum()
        };
        let end = code
            .iter()
            .position(|op| matches!(op, Op::Traceback))
            .unwrap_or(code.len());
        found.push((next, count(&code[..end])));
        next += count(code);
    }
    found
}

/// `image` with an import of this `name` that has no version.
pub fn without_version(mut image: Vec<u8>, name: &str) -> Vec<u8> {
    let index = IMPORTS.iter().position(|&import| import == name).unwrap();
    put(&mut image, VERSYM + 2 * (index + 1), &[0; 2]);
    image
}

/// `image` with a second row for its symbol table in the dynamic table, which
/// names another place.
pub fn with_two_symbol_tables(machine: Machine, mut image: Vec<u8>) -> Vec<u8> {
    replace_a_tag(machine, &mut image, 6, DYNSYM + 24);
    image
}

/// Another row of the dynamic table in place of `DT_VERNEEDNUM`.
pub fn replace_a_tag(machine: Machine, image: &mut [u8], tag: usize, value: usize) {
    let row = DYNAMIC + 10 * machine.size([16, 8]);
    put(
        image,
        row,
        &[machine.long(tag), machine.long(value)].concat(),
    );
}

/// The addresses of the functions' code.
pub fn addresses(machine: Machine, functions: &[Function]) -> Vec<u64> {
    let laid = lay_out(machine, functions).into_iter();
    laid.map(|(start, _)| start as u64).collect()
}

fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
    image[at..at + bytes.len()].copy_from_slice(bytes);
}

/// An image with `functions`, one directly behind the other.
pub fn image(machine: Machine, says: Starts, functions: &[Function]) -> Vec<u8> {
    let places = lay_out(machine, functions);
    let symbols_say = matches!(says, Starts::Symbols | Starts::Both);
    let unwind_says = matches!(says, Starts::Unwind | Starts::Both);
    let mut image = vec![0; SECTIONS];
    let half = |value: usize| machine.u16(value as u16);
    let word = |value: usize| machine.u32(value as u32);
    let long = |value: usize| machine.long(value);
    let is_v2 = usize::from(machine.elfv2());
    let (number, flags) = match machine {
        // The double-float ABI.
        Machine::Riscv64 | Machine::Riscv32 => (243, 4),
        Machine::Ppc64 | Machine::Ppc64V2 | Machine::Ppc64Le => (21, 1 + is_v2),
        Machine::Ppc32 => (20, 0),
    };
    let ident = [
        2 - u8::from(!machine.wide()),
        1 + u8::from(machine.big_endian()),
        1,
    ];
    let sizes = if machine.wide() {
        [64, 56, 4, 64, 12, 11]
    } else {
        [52, 32, 4, 40, 12, 11]
    };
    let header = [
        &b"\x7fELF"[..],
        &ident,
        &[0; 9],
        &half(3),
        &half(number),
        &word(1),
        &long(0),
        &long(sizes[0]),
        &long(SECTIONS),
        &word(flags),
        &sizes.map(half).concat(),
    ];
    put(&mut image, 0, &header.concat());

    // Whether the function starts with instructions its callers skip.
    let local = |function: usize| {
        let skipped = machine.elfv2() && matches!(functions[function].1.first(), Some(Op::Toc));
        places[function].0 + if skipped { 8 } else { 0 }
    };
    let mut strings = vec![0_u8];
    let mut symbols = vec![vec![0_u8; machine.size([24, 16])]];
    let mut symbol = |name: &str, value: usize, size: usize, section: usize, other: u8| {
        // STB_GLOBAL, STT_FUNC.
        let mut row = word(strings.len()).to_vec();
        let kind = [&[0x12, other][..], &half(section)].concat();
        let place = [long(value), long(size)].concat();
        if machine.wide() {
            row.extend([kind, place].concat());
        } else {
            row.extend([place, kind].concat());
        }
        symbols.push(row);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    };
    let defined = |number: usize| {
        let (start, size) = places[number];
        // STO_PPC64_LOCAL: the local entry point is 8 bytes on.
        let other = if local(number) == start { 0 } else { 3 << 5 };
        if machine == Machine::Ppc64 {
            (OPD + number * 24, size, 9, other)
        } else {
            (start, size, 5, other)
        }
    };
    for name in IMPORTS {
        let own = functions.iter().position(|(own, _)| *own == name);
        let (value, size, section, other) =
            own.filter(|_| symbols_say).map_or((0, 0, 0, 0), &defined);
        symbol(name, value, size, section, other);
    }

    // CIE: version 1, "zR", code align 4 or 1, data align -8 or -4, the return
    // address in column 65 or 1, pcrel sdata4; def_cfa sp + 0.
    let data_align = if machine.wide() { 0x78 } else { 0x7c };
    let (code_align, column, stack) = if machine.power() {
        (4, 65, 1)
    } else {
        (1, 1, 2)
    };
    let body = [
        1, b'z', b'R', 0, code_align, data_align, column, 1, 0x1b, 0x0c, stack, 0,
    ];
    let mut unwind = [&word(16)[..], &word(0), &body].concat();
    let mut index = Vec::new();
    for (number, (name, code)) in functions.iter().enumerate() {
        let (start, size) = places[number];
        let mut at = start;
        for &op in *code {
            for word in machine.words(op, at, number, &local) {
                put(&mut image, at, &machine.u32(word));
                at += 4;
            }
        }
        assert!(at <= TEXT_END);
        let (value, _, section, other) = defined(number);
        if machine == Machine::Ppc64 {
            put(&mut image, value, &[long(start), long(TOC)].concat());
        }
        if symbols_say && !IMPORTS.contains(name) {
            symbol(name, value, size, section, other);
        }
        let row = EH_FRAME + unwind.len();
        index.push((start, row));
        unwind.extend(
            [
                word(16),
                word(unwind.len() + 4),
                word(start.wrapping_sub(row + 8)),
                word(size),
                word(0),
            ]
            .concat(),
        );
    }
    assert!(OPD + functions.len() * 24 <= SLOTS);
    assert!(DYNSYM + symbols.concat().len() <= DYNSTR && DYNSTR + strings.len() <= RELA_PLT);
    assert!(EH_FRAME + unwind.len() + 4 <= EH_FRAME_HDR);
    unwind.extend(word(0));
    // The index: pcrel sdata4, udata4, datarel sdata4.
    let mut table = vec![1, 0x1b, 3, 0x3b];
    table.extend(word(EH_FRAME.wrapping_sub(EH_FRAME_HDR + 4)));
    table.extend(word(index.len()));
    for (start, row) in index {
        table.extend(word(start.wrapping_sub(EH_FRAME_HDR)));
        table.extend(word(row.wrapping_sub(EH_FRAME_HDR)));
    }
    assert!(EH_FRAME_HDR + table.len() <= DYNAMIC);
    let versions = [strings.len(), strings.len() + 10];
    strings.extend_from_slice(b"libc.so.6\0GLIBC_2.4\0");
    // One library with one version, of the number 2: vn_version, vn_cnt,
    // vn_file, vn_aux, vn_next; vna_hash, vna_flags, vna_other, vna_name,
    // vna_next.
    let needed = [
        &[half(1), half(1)].concat()[..],
        &[word(versions[0]), word(16), word(0), word(0)].concat(),
        &[half(0), half(2)].concat(),
        &[word(versions[1]), word(0)].concat(),
    ];
    put(&mut image, VERNEED, &needed.concat());
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        let section = if machine.wide() { 6 } else { 14 };
        let other = index == 4 || index == 6 || index > IMPORTS.len();
        let version = 1 + usize::from(!other && symbol[section..section + 2] == [0; 2]);
        put(&mut image, VERSYM + index * 2, &half(version));
    }
    assert!(VERSYM + symbols.len() * 2 <= VERNEED);
    put(&mut image, DYNSYM, &symbols.concat());
    put(&mut image, DYNSTR, &strings);
    if unwind_says {
        put(&mut image, EH_FRAME, &unwind);
        put(&mut image, EH_FRAME_HDR, &table);
    }
    for index in 0..IMPORTS.len() {
        let code: Vec<u8> = machine
            .stub(index)
            .into_iter()
            .flat_map(|word| machine.u32(word))
            .collect();
        put(&mut image, STUBS + STUB * index, &code);
        // R_RISCV_JUMP_SLOT, R_PPC64_JMP_SLOT or R_PPC_JMP_SLOT.
        let kind = if machine.power() { 21 } else { 5 };
        let row = [
            long(machine.slot(index)),
            long((index + 1) << machine.size([32, 8]) | kind),
            long(0),
        ];
        put(
            &mut image,
            RELA_PLT + machine.relocation() * index,
            &row.concat(),
        );
    }
    // Code follows the stubs, not space that is none: a graph from before
    // 0.2.5 runs through the stubs of RISC-V.
    let behind = machine.words(Op::Return, STUBS + STUB * IMPORTS.len(), 0, &local);
    put(
        &mut image,
        STUBS + STUB * IMPORTS.len(),
        &machine.u32(behind[0]),
    );
    put(
        &mut image,
        GOT,
        &long(if machine.power() { TOC } else { DYNAMIC }),
    );

    let rows = IMPORTS.len() * machine.relocation();
    // DT_STRTAB, SYMTAB, STRSZ, SYMENT, PLTGOT, PLTRELSZ, PLTREL, JMPREL,
    // VERSYM, VERNEED, VERNEEDNUM.
    let dynamic = [
        (5, DYNSTR),
        (6, DYNSYM),
        (10, strings.len()),
        (11, symbols[0].len()),
        (3, GOT),
        (2, rows),
        (20, 7),
        (23, RELA_PLT),
        (0x6fff_fff0, VERSYM),
        (0x6fff_fffe, VERNEED),
        (0x6fff_ffff, 1),
        (0, 0),
    ];
    for (index, (tag, value)) in dynamic.into_iter().enumerate() {
        put(
            &mut image,
            DYNAMIC + index * machine.size([16, 8]),
            &[long(tag), long(value)].concat(),
        );
    }
    let unwind_type = if unwind_says { 0x6474_e550 } else { 0 };
    let data = SECTIONS - DYNAMIC;
    for (index, (kind, flags, at, size, align)) in [
        (1, 5, 0, DYNAMIC, 0x1000),
        (1, 6, DYNAMIC, data, 0x1000),
        (2, 6, DYNAMIC, dynamic.len() * machine.size([16, 8]), 8),
        (unwind_type, 4, EH_FRAME_HDR, table.len(), 4),
    ]
    .into_iter()
    .enumerate()
    {
        let places = vec![long(at); 3].concat();
        let sizes = vec![long(size); 2].concat();
        let (row, at) = if machine.wide() {
            let start = [word(kind), word(flags)].concat();
            ([start, places, sizes, long(align)], 64 + index * 56)
        } else {
            let end = [word(flags), word(align)].concat();
            ([long(kind), places, sizes, end], 52 + index * 32)
        };
        put(&mut image, at, &row.concat());
    }

    let code_end = places.last().map_or(TEXT, |(start, size)| start + size);
    // name, type, flags, address, size, link, info, align, entry size
    let sections: [(&str, [usize; 8]); 11] = [
        (
            ".dynsym",
            [
                11,
                2,
                DYNSYM,
                symbols.concat().len(),
                2,
                1,
                8,
                symbols[0].len(),
            ],
        ),
        (".dynstr", [3, 2, DYNSTR, strings.len(), 0, 0, 1, 0]),
        (
            ".rela.plt",
            [4, 0x42, RELA_PLT, rows, 1, 0, 8, machine.relocation()],
        ),
        (".plt", [1, 6, STUBS, STUB * IMPORTS.len(), 0, 0, 16, 0]),
        (".text", [1, 6, TEXT, code_end - TEXT, 0, 0, 16, 0]),
        (".eh_frame", [1, 2, EH_FRAME, unwind.len(), 0, 0, 8, 0]),
        (
            ".eh_frame_hdr",
            [1, 2, EH_FRAME_HDR, table.len(), 0, 0, 4, 0],
        ),
        (".got", [1, 3, GOT, OPD - GOT, 0, 0, 8, 8]),
        (".opd", [1, 3, OPD, functions.len() * 24, 0, 0, 8, 0]),
        (
            ".dynamic",
            [
                6,
                3,
                DYNAMIC,
                dynamic.len() * machine.size([16, 8]),
                2,
                0,
                8,
                machine.size([16, 8]),
            ],
        ),
        (".shstrtab", [3, 0, 0, 0, 0, 0, 1, 0]),
    ];
    let section_size = machine.size([64, 40]);
    let names_at = SECTIONS + (sections.len() + 1) * section_size;
    let mut names = vec![0_u8];
    image.resize(names_at, 0);
    for (index, (name, row)) in sections.into_iter().enumerate() {
        let name_at = names.len();
        names.extend_from_slice(name.as_bytes());
        names.push(0);
        let [mut kind, flags, at, mut size, link, info, align, entry] = row;
        let mut offset = at;
        if name == ".shstrtab" {
            (offset, size) = (names_at, names.len());
        } else if name.starts_with(".eh") && !unwind_says
            || name == ".opd" && machine != Machine::Ppc64
        {
            kind = 0;
        }
        let row = [
            &[word(name_at), word(kind)].concat()[..],
            &[long(flags), long(at), long(offset), long(size)].concat(),
            &[word(link), word(info)].concat(),
            &[long(align), long(entry)].concat(),
        ];
        put(
            &mut image,
            SECTIONS + (index + 1) * section_size,
            &row.concat(),
        );
    }
    image.extend(names);
    image
}
