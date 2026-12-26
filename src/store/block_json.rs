//! Canonical block JSON for the graph pack. Every instruction repeats the
//! same keys. Append their literal bytes, leaving all values (including
//! escaping) to serde_json. The field order is part of the artifact pin.

use crate::analysis::{Block, InstructionRecord};
use serde_json::to_writer;

pub(super) fn append(out: &mut Vec<u8>, block: &Block) -> serde_json::Result<()> {
    // Name every field so a schema addition requires a decision here.
    let Block {
        start,
        instructions,
        successors,
    } = block;
    out.push(b'{');
    out.extend_from_slice(b"\"start\":");
    to_writer(&mut *out, start)?;
    out.extend_from_slice(b",\"instructions\":");
    out.push(b'[');
    for (index, record) in instructions.iter().enumerate() {
        if index != 0 {
            out.push(b',');
        }
        let InstructionRecord {
            address,
            size,
            bytes,
            text,
            flow,
            successors,
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        } = record
        else {
            // Let the derived serializer handle optional evidence in full.
            to_writer(&mut *out, record)?;
            continue;
        };
        out.extend_from_slice(b"{\"address\":");
        to_writer(&mut *out, address)?;
        out.extend_from_slice(b",\"size\":");
        to_writer(&mut *out, size)?;
        out.extend_from_slice(b",\"bytes\":");
        to_writer(&mut *out, bytes)?;
        out.extend_from_slice(b",\"text\":");
        to_writer(&mut *out, text)?;
        out.extend_from_slice(b",\"flow\":");
        to_writer(&mut *out, flow)?;
        out.extend_from_slice(b",\"successors\":");
        to_writer(&mut *out, successors)?;
        out.push(b'}');
    }
    out.extend_from_slice(b"],\"successors\":");
    to_writer(&mut *out, successors)?;
    out.push(b'}');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fixed_fields_match_derived_json_across_buffer_reuse() {
        let mut out = Vec::new();
        let mut block = Block {
            start: 0,
            instructions: Vec::new(),
            successors: smallvec::smallvec![],
        };
        let controls: String = ('\0'..='\\').collect();
        for n in [0, 1, 2, 3, 16, 17, 256, 1, 0] {
            block.start = u64::MAX - n;
            block.successors = (0..n).rev().collect();
            block.instructions.clear();
            for i in 0..n {
                block.instructions.push(InstructionRecord {
                    address: if i % 2 == 0 { u64::MAX - i } else { i },
                    size: if i % 2 == 0 { u32::MAX } else { 0 },
                    bytes: crate::analysis::RecordBytes::new(&vec![i as u8; i as usize]),
                    text: if i % 2 == 0 {
                        format!("{controls}\u{2028}\u{1f642}")
                    } else {
                        String::new()
                    },
                    flow: format!("odd\\flow\"\n{i}").into(),
                    successors: (0..i % 4).map(|k| u64::MAX - k).collect(),
                    thumb_it: None,
                    jump_table: None,
                    go_call: None,
                    pe_import: None,
                    xbe_kernel_import: None,
                });
            }
            out.clear();
            append(&mut out, &block).unwrap();
            assert_eq!(out, serde_json::to_vec(&block).unwrap());
        }
    }

    #[test]
    fn fixed_keys_do_not_grow_the_block_buffer_past_the_derived_writer() {
        // After a seven-digit start, 16 bytes have been written. Appending
        // the next key and its '[' together would grow a fresh Vec to 33
        // rather than 32 and affect every subsequent doubling.
        let record: InstructionRecord = serde_json::from_value(json!({
            "address": 0x401000, "size": 1, "bytes": "90", "text": "nop",
            "flow": "next", "successors": [0x401001]
        }))
        .unwrap();
        for start in [
            0,
            9,
            10,
            0xffff,
            999_999,
            1_000_000,
            0x401000,
            9_999_999,
            10_000_000,
            0x18000_0000,
            u64::MAX,
        ] {
            let mut block = Block {
                start,
                instructions: Vec::new(),
                successors: smallvec::smallvec![],
            };
            for count in [0, 1, 2, 3, 8, 31] {
                block.instructions.resize(count, record.clone());
                let mut expected = Vec::new();
                let mut out = Vec::new();
                to_writer(&mut expected, &block).unwrap();
                append(&mut out, &block).unwrap();
                assert_eq!(out, expected);
                assert!(
                    out.capacity() <= expected.capacity(),
                    "{start:#x} with {count} records"
                );
            }
        }
    }

    #[test]
    fn evidence_and_plain_records_in_one_block_match_derived_json() {
        let plain = json!({
            "address": 0, "size": 1, "bytes": "90", "text": "nop",
            "flow": "next", "successors": [1]
        });
        let evidence = json!({
            "thumb_it": {"origin": 100, "condition": 3, "last": false},
            "jump_table": {
                "encoding": "offset", "selector": "r0", "guard_address": 10,
                "table_address": 11, "table_file_offset": 12, "entries": [],
                "assumptions": ["a\nb"]
            },
            "go_call": {
                "layout": "go120", "caller_entry": 20, "caller_table_entry_file_offset": 21
            },
            "pe_import": {
                "use_site": {"slot_address": 30, "load_address": 31},
                "target": {
                    "slot_address": 30, "iat_file_offset": 32, "descriptor_file_offset": 33,
                    "lookup_file_offset": 34, "library": {"text": "a\"b", "file_offset": 35},
                    "ordinal": 1, "table": "ordinary"
                }
            },
            "xbe_kernel_import": {"address": 40, "file_offset": 41, "raw": 42, "ordinal": 43}
        });
        let mut records = vec![plain.clone()];
        let mut all = plain.clone();
        for (name, value) in evidence.as_object().unwrap() {
            let mut one = plain.clone();
            one[name] = value.clone();
            all[name] = value.clone();
            records.extend([one, plain.clone()]);
        }
        records.push(all);
        let block = Block {
            start: 0,
            instructions: serde_json::from_value(json!(records)).unwrap(),
            successors: smallvec::smallvec![1, 0, 1],
        };
        let mut out = Vec::new();
        append(&mut out, &block).unwrap();
        assert_eq!(out, serde_json::to_vec(&block).unwrap());
    }
}
