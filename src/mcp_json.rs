//! JSON shaping shared by the MCP server and the CLI, so both print the same
//! answer for the same question: hexadecimal address strings, paged image
//! segments, and compact archive member rows.

use serde_json::{Value, json};

/// Replace the address fields of a JSON answer (by key) with hexadecimal
/// strings. Integers JSON clients read as doubles lose precision above
/// 2^53, and reversing tools print addresses in hexadecimal.
pub fn encode_addresses(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            if fields.get("kind").and_then(Value::as_str) == Some("elf_lifecycle")
                && let Some(slot) = fields.get_mut("slot")
            {
                encode_address(slot);
            }
            for (key, field) in fields {
                match key.as_str() {
                    "entry" | "source" if field.is_object() => encode_addresses(field),
                    "tokens" => crate::decompile::tokens::encode_wide_token_addresses(field),
                    "address"
                    | "patch_address"
                    | "entry"
                    | "start"
                    | "end"
                    | "source"
                    | "thunk"
                    | "guard_address"
                    | "alternate_guard_address"
                    | "compare_address"
                    | "bridge_start"
                    | "reentry_address"
                    | "code_end"
                    | "lsda_address"
                    | "protected_start"
                    | "protected_end"
                    | "landing_pad"
                    | "default_address"
                    | "table_address"
                    | "data_address"
                    | "witness_address"
                    | "language_handler_address"
                    | "language_data_address"
                    | "function_info_address"
                    | "catch_function_address"
                    | "continuation_address"
                    | "body_end"
                    | "handler_slot_address"
                    | "callback_address"
                    | "target_base"
                    | "entry_address"
                    | "requested_address"
                    | "caller_entry"
                    | "slot_address"
                    | "resolver_address"
                    | "load_address"
                    | "setup_address"
                    | "target_address"
                    | "vmaddr"
                    | "lookup_value"
                    | "iat_value"
                    | "thunk_value"
                    | "shared_region_start"
                    | "cache_vm_offset" => encode_address(field),
                    "successors"
                    | "call_targets"
                    | "definition_addresses"
                    | "calculation_addresses" => {
                        if let Value::Array(addresses) = field {
                            addresses.iter_mut().for_each(encode_address);
                        }
                    }
                    _ => encode_addresses(field),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(encode_addresses),
        _ => {}
    }
}

/// One integer as a `0x` hexadecimal string; other values are kept.
pub fn encode_address(value: &mut Value) {
    if let Some(address) = value.as_u64() {
        *value = Value::String(format!("0x{address:x}"));
    }
}

/// Page the image segments of an inspected artifact (`image.segments`) in
/// place and return the page record, or `None` when there is no image.
pub fn page_segments(metadata: &mut Value, offset: usize, limit: usize) -> Option<Value> {
    let segments = metadata
        .get_mut("image")?
        .get_mut("segments")?
        .as_array_mut()?;
    let count = segments.len();
    let end = offset.saturating_add(limit).min(count);
    let page: Vec<Value> = if offset < end {
        segments.drain(offset..end).collect()
    } else {
        Vec::new()
    };
    *segments = page;
    Some(json!({
        "offset": offset,
        "total": count,
        "next_offset": (end < count).then_some(end),
    }))
}

/// Drop the ZIP header details of archive member rows unless asked for:
/// a member row is then its index, name, sizes and directory flag.
pub fn compact_archive_members(metadata: &mut Value, with_headers: bool) {
    if with_headers {
        return;
    }
    if let Some(entries) = metadata
        .get_mut("archive")
        .and_then(|archive| archive.get_mut("entries"))
        .and_then(Value::as_array_mut)
    {
        for entry in entries {
            if let Some(entry) = entry.as_object_mut() {
                entry.remove("headers");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_become_hexadecimal_strings_by_key() {
        // 0x140001000 = 5368713216; 2^64 - 1 keeps every digit.
        let mut value = json!({
            "entry": 5_368_713_216_u64,
            "segments": [{"vmaddr": 4096, "size": 4096, "name": "__TEXT"}],
            "end": u64::MAX,
            "count": 7,
            "lines": [
                {"source": {"address": 0xfffffe000c4539c0_u64, "bytes": "20008052"},
                 "tokens": [
                     [5, 20, 4, 0, 1, 2, 2, 0xfffffe000c4539c0_u64],
                     [5, 4, 4, 0, 1, 2, 2, 4096],
                     [0, 4, 4, 0, 1],
                 ]},
                {"source": null},
            ],
            "reference": {"source": 4096},
        });
        encode_addresses(&mut value);
        assert_eq!(value["entry"], "0x140001000");
        assert_eq!(value["segments"][0]["vmaddr"], "0x1000");
        assert_eq!(value["segments"][0]["size"], 4096);
        assert_eq!(value["end"], "0xffffffffffffffff");
        assert_eq!(value["count"], 7);
        assert_eq!(value["lines"][0]["source"]["address"], "0xfffffe000c4539c0");
        assert_eq!(value["lines"][0]["source"]["bytes"], "20008052");
        assert_eq!(value["lines"][0]["tokens"][0][7], "0xfffffe000c4539c0");
        assert_eq!(value["lines"][0]["tokens"][1][7], 4096);
        assert_eq!(value["lines"][0]["tokens"][2], json!([0, 4, 4, 0, 1]));
        assert!(value["lines"][1]["source"].is_null());
        assert_eq!(value["reference"]["source"], "0x1000");
    }

    #[test]
    fn segments_are_paged_and_archive_rows_lose_headers() {
        let mut value = json!({
            "image": {"segments": [1, 2, 3, 4, 5, 6, 7, 8]},
            "archive": {"entries": [{"index": 0, "name": "a", "headers": {"flags": 0}}]},
        });
        let page = page_segments(&mut value, 2, 3).unwrap();
        assert_eq!(value["image"]["segments"], json!([3, 4, 5]));
        assert_eq!(page, json!({"offset": 2, "total": 8, "next_offset": 5}));
        let last = page_segments(&mut json!({"image": {"segments": [1, 2]}}), 0, 3).unwrap();
        assert_eq!(last["next_offset"], Value::Null);
        compact_archive_members(&mut value, false);
        assert_eq!(
            value["archive"]["entries"][0],
            json!({"index": 0, "name": "a"})
        );
        assert!(page_segments(&mut json!({"kind": "zip"}), 0, 3).is_none());
    }
}
