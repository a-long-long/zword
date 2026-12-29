//! A PE32+ library with an export table, for tests of the export readers.

#![allow(dead_code)]

/// Where one export leads.
#[derive(Clone, Copy)]
pub enum Leads {
    /// To a function of its own.
    Code,
    /// To an address inside the export directory: a forwarder, with this
    /// text at it.
    On(&'static str),
}

pub const BASE: u64 = 0x1_8000_0000;
/// The first function; the others follow at [`STEP`].
pub const CODE: u32 = 0x1000;
pub const STEP: u32 = 16;
const TABLES: u32 = 0x2000;
const HEADERS: usize = 0x400;
const CODE_BYTES: usize = 0x1000;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

/// The library `exports.dll`: number `n` of the table exports `exports[n]`
/// as ordinal `n + 1`. Function `n` returns `n`.
pub fn library(exports: &[(&str, Leads)]) -> Vec<u8> {
    let count = exports.len();
    let mut table = vec![0; 40 + count * 10];
    let rva = |at: usize| TABLES + at as u32;
    let (addresses, names, ordinals) = (40, 40 + count * 4, 40 + count * 8);
    put32(&mut table, 16, 1);
    put32(&mut table, 20, count as u32);
    put32(&mut table, 24, count as u32);
    for (field, at) in [(28, addresses), (32, names), (36, ordinals)] {
        put32(&mut table, field, rva(at));
    }
    let text = |table: &mut Vec<u8>, text: &str| {
        let at = rva(table.len());
        table.extend_from_slice(text.as_bytes());
        table.push(0);
        at
    };
    let at = text(&mut table, "exports.dll");
    put32(&mut table, 12, at);
    let mut code = vec![0xcc; CODE_BYTES];
    for (index, (name, leads)) in exports.iter().enumerate() {
        let target = match leads {
            Leads::Code => {
                // mov eax, index; ret
                let at = index * STEP as usize;
                code[at] = 0xb8;
                put32(&mut code, at + 1, index as u32);
                code[at + 5] = 0xc3;
                CODE + at as u32
            }
            Leads::On(forwarder) => text(&mut table, forwarder),
        };
        put32(&mut table, addresses + index * 4, target);
        let name = text(&mut table, name);
        put32(&mut table, names + index * 4, name);
        put(
            &mut table,
            ordinals + index * 2,
            &(index as u16).to_le_bytes(),
        );
    }
    let directory = table.len();
    table.resize(directory.next_multiple_of(0x200), 0);

    let mut bytes = vec![0; HEADERS];
    put(&mut bytes, 0, b"MZ");
    put32(&mut bytes, 0x3c, 0x80);
    put(&mut bytes, 0x80, b"PE\0\0");
    put(&mut bytes, 0x84, &0x8664_u16.to_le_bytes());
    bytes[0x86] = 2;
    put(&mut bytes, 0x94, &240_u16.to_le_bytes());
    put(&mut bytes, 0x96, &0x2022_u16.to_le_bytes());
    let optional = 0x98;
    put(&mut bytes, optional, &0x20b_u16.to_le_bytes());
    put32(&mut bytes, optional + 4, CODE_BYTES as u32);
    put32(&mut bytes, optional + 20, CODE);
    put(&mut bytes, optional + 24, &BASE.to_le_bytes());
    put32(&mut bytes, optional + 32, 0x1000);
    put32(&mut bytes, optional + 36, 0x200);
    bytes[optional + 40] = 6;
    bytes[optional + 48] = 6;
    let size = TABLES as usize + table.len().next_multiple_of(0x1000);
    put32(&mut bytes, optional + 56, size as u32);
    put32(&mut bytes, optional + 60, HEADERS as u32);
    bytes[optional + 68] = 3;
    put32(&mut bytes, optional + 108, 16);
    put32(&mut bytes, optional + 112, TABLES);
    put32(&mut bytes, optional + 116, directory as u32);
    for (index, (name, start, length, file, flags)) in [
        (b".text\0\0\0", CODE, CODE_BYTES, HEADERS, 0x6000_0020_u32),
        (
            b".rdata\0\0",
            TABLES,
            table.len(),
            HEADERS + CODE_BYTES,
            0x4000_0040,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let section = optional + 240 + index * 40;
        put(&mut bytes, section, name);
        for (field, value) in [
            (8, length as u32),
            (12, start),
            (16, length as u32),
            (20, file as u32),
            (36, flags),
        ] {
            put32(&mut bytes, section + field, value);
        }
    }
    bytes.extend_from_slice(&code);
    bytes.extend_from_slice(&table);
    bytes
}
