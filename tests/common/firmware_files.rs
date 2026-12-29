//! Writes memory as Intel HEX, S-records and UF2, after the formats' own
//! descriptions. This file is included with `#[path]` by unit and integration
//! tests.
#![allow(dead_code)]

/// Bytes at an address.
pub type Part<'a> = (u32, &'a [u8]);

pub fn hex_record(kind: u8, offset: u16, data: &[u8]) -> String {
    let mut record = vec![data.len() as u8];
    record.extend(offset.to_be_bytes());
    record.push(kind);
    record.extend(data);
    let sum = record
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    record.push(sum.wrapping_neg());
    let digits: String = record.iter().map(|byte| format!("{byte:02X}")).collect();
    format!(":{digits}\n")
}

pub fn intel_hex(parts: &[Part<'_>], start: Option<u32>) -> String {
    let mut text = String::new();
    let mut upper = None;
    for (address, bytes) in parts {
        let mut at = *address;
        let mut bytes = *bytes;
        while !bytes.is_empty() {
            if upper != Some(at >> 16) {
                upper = Some(at >> 16);
                text += &hex_record(4, 0, &((at >> 16) as u16).to_be_bytes());
            }
            // A record does not cross 64 KiB.
            let room = 0x1_0000 - (at as usize & 0xffff);
            let (now, rest) = bytes.split_at(bytes.len().min(16).min(room));
            text += &hex_record(0, at as u16, now);
            at = at.wrapping_add(now.len() as u32);
            bytes = rest;
        }
    }
    if let Some(start) = start {
        text += &hex_record(5, 0, &start.to_be_bytes());
    }
    text + ":00000001FF\n"
}

pub fn s_record(kind: u8, address: u32, data: &[u8]) -> String {
    let width = match kind {
        0 | 1 | 5 | 9 => 2,
        2 | 6 | 8 => 3,
        _ => 4,
    };
    let mut record = vec![(width + data.len() + 1) as u8];
    record.extend(&address.to_be_bytes()[4 - width..]);
    record.extend(data);
    record.push(
        !record
            .iter()
            .fold(0_u8, |sum, byte| sum.wrapping_add(*byte)),
    );
    let digits: String = record.iter().map(|byte| format!("{byte:02X}")).collect();
    format!("S{kind}{digits}\n")
}

/// With data records of `kind`, 1 to 3.
pub fn s_records(kind: u8, parts: &[Part<'_>], start: u32) -> String {
    let mut text = s_record(0, 0, b"zword");
    let mut count = 0;
    for (address, bytes) in parts {
        for (index, chunk) in bytes.chunks(32).enumerate() {
            text += &s_record(kind, address + index as u32 * 32, chunk);
            count += 1;
        }
    }
    text += &s_record(5, count, &[]);
    text + &s_record(10 - kind, start, &[])
}

#[derive(Clone, Copy)]
pub struct Block<'a> {
    pub flags: u32,
    pub address: u32,
    pub number: u32,
    pub total: u32,
    pub family: u32,
    pub data: &'a [u8],
}

pub fn uf2_block(block: Block<'_>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(512);
    for word in [
        0x0a32_4655,
        0x9e5d_5157,
        block.flags,
        block.address,
        block.data.len() as u32,
        block.number,
        block.total,
        block.family,
    ] {
        bytes.extend(u32::to_le_bytes(word));
    }
    bytes.extend(block.data);
    bytes.resize(508, 0);
    bytes.extend(0x0ab1_6f30_u32.to_le_bytes());
    bytes
}

/// Blocks of 256 bytes, the last of each part as long as it is.
pub fn uf2(parts: &[Part<'_>], family: Option<u32>) -> Vec<u8> {
    let chunks: Vec<Part<'_>> = parts
        .iter()
        .flat_map(|(address, bytes)| {
            let chunks = bytes.chunks(256).enumerate();
            chunks.map(move |(index, chunk)| (address + index as u32 * 256, chunk))
        })
        .collect();
    let total = chunks.len() as u32;
    let block = |(number, &(address, data)): (usize, &Part<'_>)| {
        uf2_block(Block {
            flags: if family.is_some() { 0x2000 } else { 0 },
            address,
            number: number as u32,
            total,
            family: family.unwrap_or(0),
            data,
        })
    };
    chunks.iter().enumerate().flat_map(block).collect()
}
