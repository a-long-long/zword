//! Generated PE images with as many import slots as a test asks for, and a
//! few functions that call through chosen ones.
#![allow(dead_code)]

#[derive(Clone)]
pub enum Import {
    Name(String),
    Ordinal(u16),
}

#[derive(Clone)]
pub struct Library {
    pub name: String,
    pub delay: bool,
    pub imports: Vec<Import>,
}

/// What a function does with the slot it is given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// Pass 1 and return what the import returns.
    Call,
    /// Pass 1; nothing follows the call but `int3`.
    CallLast,
}

pub struct Image {
    pub bytes: Vec<u8>,
    pub base: u64,
    /// Virtual addresses of the slots, in the order of the imports.
    pub slots: Vec<u64>,
    /// Virtual addresses of the functions, in the order asked for.
    pub functions: Vec<u64>,
    pub entry: u64,
    /// File offset of the section that holds the import tables, and its RVA.
    pub tables: (usize, u32),
    /// File offsets of the ordinary and the delay descriptors.
    pub descriptors: [usize; 2],
    /// File offset of the ordinary import directory entry of the header.
    pub directory: usize,
}

const TEXT: u32 = 0x1000;
const HEADERS: usize = 0x400;

/// `count` imports over `libraries` libraries, by name or every one by
/// ordinal.
pub fn libraries(count: usize, libraries: usize, delay: bool, ordinal: bool) -> Vec<Library> {
    let mut made = Vec::new();
    for library in 0..libraries {
        let from = count * library / libraries;
        let to = count * (library + 1) / libraries;
        made.push(Library {
            name: format!("{}{library}.dll", if delay { "late" } else { "early" }),
            delay,
            imports: (from..to)
                .map(|import| match ordinal {
                    true => Import::Ordinal((import - from) as u16),
                    false => Import::Name(format!("Import{import:06}")),
                })
                .collect(),
        });
    }
    made
}

/// `kernel32.dll` with `Sleep` and `ExitProcess`, to be listed last.
pub fn kernel32() -> Library {
    Library {
        name: "KERNEL32.dll".to_owned(),
        delay: false,
        imports: ["Sleep", "ExitProcess"]
            .map(|name| Import::Name(name.to_owned()))
            .to_vec(),
    }
}

fn align(value: usize, to: usize) -> usize {
    value.div_ceil(to) * to
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

/// A PE32+ x86-64 (`wide`) or PE32 i386 image. Each function is a body and
/// the ordinal of the import it calls.
pub fn image(wide: bool, libraries: &[Library], functions: &[(Body, usize)]) -> Image {
    let width = if wide { 8 } else { 4 };
    let base: u64 = if wide { 0x1_4000_0000 } else { 0x40_0000 };
    // The entry function calls every other one, then returns.
    let entry_bytes = align(functions.len() * 5 + 16, 32);
    let text_bytes = entry_bytes + functions.len() * 32;
    let tables = TEXT as usize + align(text_bytes, 0x1000);

    // Descriptors, then slots, lookup tables, library names and hint-names.
    let kinds = [false, true].map(|delay| {
        libraries
            .iter()
            .filter(|library| library.delay == delay)
            .count()
    });
    let delay_descriptors = (kinds[0] + 1) * 20;
    let mut data = vec![0; align(delay_descriptors + (kinds[1] + 1) * 32, 16)];
    let rva = |at: usize| (tables + at) as u32;
    let mut slots = Vec::new();
    let mut written = [0, 0];
    for library in libraries {
        let count = library.imports.len();
        let iat = data.len();
        let lookup = iat + (count + 1) * width;
        data.resize(lookup + (count + 1) * width, 0);
        let name = data.len();
        data.extend_from_slice(library.name.as_bytes());
        data.push(0);
        let module = align(data.len(), 8);
        data.resize(module + 8, 0);
        for (index, import) in library.imports.iter().enumerate() {
            let value = match import {
                Import::Ordinal(ordinal) => 1_u64 << (width * 8 - 1) | u64::from(*ordinal),
                Import::Name(name) => {
                    data.resize(align(data.len(), 2), 0);
                    let at = rva(data.len());
                    data.extend_from_slice(&[0, 0]);
                    data.extend_from_slice(name.as_bytes());
                    data.push(0);
                    u64::from(at)
                }
            };
            put(
                &mut data,
                lookup + index * width,
                &value.to_le_bytes()[..width],
            );
            // A delay slot holds the address of its load thunk until then.
            let slot = match library.delay {
                true => base + u64::from(TEXT),
                false => value,
            };
            put(&mut data, iat + index * width, &slot.to_le_bytes()[..width]);
            slots.push(base + u64::from(rva(iat + index * width)));
        }
        data.resize(align(data.len(), 8), 0);
        let ordinal = &mut written[usize::from(library.delay)];
        if library.delay {
            let at = delay_descriptors + *ordinal * 32;
            for (field, value) in [
                (0, 1),
                (4, rva(name)),
                (8, rva(module)),
                (12, rva(iat)),
                (16, rva(lookup)),
            ] {
                put32(&mut data, at + field, value);
            }
        } else {
            let at = *ordinal * 20;
            for (field, value) in [(0, rva(lookup)), (12, rva(name)), (16, rva(iat))] {
                put32(&mut data, at + field, value);
            }
        }
        *ordinal += 1;
    }

    let mut text = vec![0xcc; text_bytes];
    let start = |index: usize| entry_bytes + index * 32;
    let mut code = Vec::new();
    if wide {
        code.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]);
    }
    for index in 0..functions.len() {
        let next = code.len() as i64 + 5;
        code.push(0xe8);
        code.extend_from_slice(&((start(index) as i64 - next) as i32).to_le_bytes());
    }
    if wide {
        code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28]);
    }
    code.push(0xc3);
    put(&mut text, 0, &code);
    let mut ends = vec![code.len()];
    for (index, &(body, import)) in functions.iter().enumerate() {
        let slot = slots[import];
        let mut code: Vec<u8> = if wide {
            vec![0x48, 0x83, 0xec, 0x28, 0xb9, 1, 0, 0, 0, 0xff, 0x15]
        } else {
            vec![0x6a, 1, 0xff, 0x15]
        };
        let operand = if wide {
            let next = base + u64::from(TEXT) + (start(index) + code.len() + 4) as u64;
            slot.wrapping_sub(next) as u32
        } else {
            slot as u32
        };
        code.extend_from_slice(&operand.to_le_bytes());
        match body {
            Body::Call if wide => code.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]),
            Body::Call => code.push(0xc3),
            Body::CallLast => code.push(0xcc),
        }
        put(&mut text, start(index), &code);
        ends.push(start(index) + code.len());
    }

    // The exception directory names every function of an x86-64 image.
    let unwind = data.len();
    data.extend_from_slice(&[1, 4, 1, 0, 4, 0x42, 0, 0]);
    let directory = data.len();
    if wide {
        for (index, end) in ends.iter().enumerate() {
            let begin = if index == 0 { 0 } else { start(index - 1) };
            for value in [TEXT + begin as u32, TEXT + *end as u32, rva(unwind)] {
                data.extend_from_slice(&value.to_le_bytes());
            }
        }
    }
    let directory_bytes = data.len() - directory;

    let text_raw = align(text_bytes, 0x200);
    let data_raw = align(data.len(), 0x200);
    let table_offset = HEADERS + text_raw;
    let mut bytes = vec![0; table_offset + data_raw];
    put(&mut bytes, 0, b"MZ");
    put32(&mut bytes, 0x3c, 0x80);
    put(&mut bytes, 0x80, b"PE\0\0");
    let machine: u16 = if wide { 0x8664 } else { 0x14c };
    put(&mut bytes, 0x84, &machine.to_le_bytes());
    bytes[0x86] = 2;
    let directories = if wide { 112 } else { 96 };
    let optional_bytes = directories + 16 * 8;
    put(&mut bytes, 0x94, &(optional_bytes as u16).to_le_bytes());
    let characteristics: u16 = if wide { 0x22 } else { 0x102 };
    put(&mut bytes, 0x96, &characteristics.to_le_bytes());
    let optional = 0x98;
    let magic: u16 = if wide { 0x20b } else { 0x10b };
    put(&mut bytes, optional, &magic.to_le_bytes());
    put32(&mut bytes, optional + 4, text_raw as u32);
    put32(&mut bytes, optional + 16, TEXT);
    put32(&mut bytes, optional + 20, TEXT);
    if wide {
        put(&mut bytes, optional + 24, &base.to_le_bytes());
    } else {
        put32(&mut bytes, optional + 28, base as u32);
    }
    put32(&mut bytes, optional + 32, 0x1000);
    put32(&mut bytes, optional + 36, 0x200);
    bytes[optional + 40] = 6;
    bytes[optional + 48] = 6;
    let size = tables + align(data.len(), 0x1000);
    put32(&mut bytes, optional + 56, size as u32);
    put32(&mut bytes, optional + 60, HEADERS as u32);
    bytes[optional + 68] = 3;
    put32(&mut bytes, optional + directories - 4, 16);
    let mut entry = |index: usize, at: usize, size: usize| {
        if size != 0 {
            put32(&mut bytes, optional + directories + index * 8, rva(at));
            put32(
                &mut bytes,
                optional + directories + index * 8 + 4,
                size as u32,
            );
        }
    };
    if kinds[0] != 0 {
        entry(1, 0, (kinds[0] + 1) * 20);
    }
    if kinds[1] != 0 {
        entry(13, delay_descriptors, (kinds[1] + 1) * 32);
    }
    entry(3, directory, directory_bytes);
    for (index, (name, fields)) in [
        (
            b".text\0\0\0",
            [text_bytes, TEXT as usize, text_raw, HEADERS],
        ),
        (b".rdata\0\0", [data.len(), tables, data_raw, table_offset]),
    ]
    .into_iter()
    .enumerate()
    {
        let at = optional + optional_bytes + index * 40;
        put(&mut bytes, at, name);
        for (field, value) in fields.into_iter().enumerate() {
            put32(&mut bytes, at + 8 + field * 4, value as u32);
        }
        let flags = [0x6000_0020, 0x4000_0040][index];
        put32(&mut bytes, at + 36, flags);
    }
    put(&mut bytes, HEADERS, &text);
    put(&mut bytes, table_offset, &data);
    Image {
        bytes,
        base,
        slots,
        functions: (0..functions.len())
            .map(|index| base + u64::from(TEXT) + start(index) as u64)
            .collect(),
        entry: base + u64::from(TEXT),
        tables: (table_offset, tables as u32),
        descriptors: [table_offset, table_offset + delay_descriptors],
        directory: optional + directories + 8,
    }
}
