use std::io::{self, Write};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};

const FOLLOW_NEXT: &str = "Follow next_call to read the remaining lines.";

/// What a reply lists about its text. The text has the first claim on the
/// room and these get what it leaves, in this order: why something in the
/// text is not certain, then what each name stands for.
const LISTS: [&str; 10] = [
    "/types/names_shared",
    "/types/pointer_steps/unresolved",
    "/types/variables_unresolved",
    "/types/fields_unresolved/uses",
    "/annotations/substitutions",
    "/types/substitutions",
    "/library_signatures/substitutions",
    "/types/types_used",
    "/types/variables_used",
    "/types/globals_used",
];

type List = (&'static str, Vec<Value>);

#[derive(Default)]
struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_bytes(value: &(impl Serialize + ?Sized)) -> Result<usize> {
    let mut size = ByteCount::default();
    serde_json::to_writer(&mut size, value)?;
    Ok(size.0)
}

fn ordinal(value: &Value) -> Option<usize> {
    value
        .as_u64()
        .and_then(|offset| usize::try_from(offset).ok())
}

fn cursor(call: &mut Value, from: usize, to: usize, budget: usize) -> Result<()> {
    let arguments = call
        .get_mut("arguments")
        .and_then(Value::as_object_mut)
        .context("decompile continuation must have arguments")?;
    if to > from {
        for name in [
            "instruction_limit",
            "instruction_address",
            "instruction_before",
            "immediates",
        ] {
            arguments.remove(name);
        }
    }
    arguments.insert("offset".into(), json!(to));
    arguments.insert("max_reply_bytes".into(), json!(budget));
    Ok(())
}

fn set_clipped(value: &mut Value, offset: usize, kept: usize, budget: usize) -> Result<()> {
    let next = offset
        .checked_add(kept)
        .context("decompile offset overflow")?;
    value["next_offset"] = json!(next);
    cursor(&mut value["next_call"], offset, next, budget)?;
    value["complete_text"] = json!(false);
    if value.get("lines_returned").is_some() {
        value["lines_returned"] = json!(kept);
    }
    if value.get("next").is_some() {
        value["next"] = json!(FOLLOW_NEXT);
    }
    Ok(())
}

fn retry_reply(
    value: &Value,
    mut continuation: Value,
    offset: usize,
    budget: usize,
    bytes_needed: Option<usize>,
) -> Result<Value> {
    cursor(&mut continuation, offset, offset, budget)?;
    // A refusal, not a page (see page_budget::BUDGET_TOO_SMALL): no lines,
    // no next_offset, and a status of its own. It is sent as a tool error.
    let mut retry = json!({
        "status": super::page_budget::BUDGET_TOO_SMALL,
        "error": super::page_budget::BUDGET_TOO_SMALL,
        "rows_returned": 0,
        "offset": offset,
        "retry_offset": offset,
        "complete_text": false,
        "max_reply_bytes": budget,
        "retry": continuation,
    });
    for name in ["binary_id", "address"] {
        if let Some(field) = value
            .get(name)
            .or_else(|| retry["retry"]["arguments"].get(name))
        {
            retry[name] = field.clone();
        }
    }
    if let Some(pin) = value["decompilation"].get("artifact_id") {
        retry["decompilation"]["artifact_id"] = pin.clone();
    }
    if let Some(pin) = value["decompilation"].get("graph_artifact_id") {
        retry["decompilation"]["graph_artifact_id"] = pin.clone();
    }
    if let Some(pin) = value["graph"].get("artifact_id") {
        retry["graph"]["artifact_id"] = pin.clone();
    }
    if let Some(required) = bytes_needed {
        retry["required_bytes"] = json!(required);
        retry["message"] = json!(if required <= super::page_budget::MAX_REPLY_BYTES {
            "No lines were returned and this is not the last page: raise max_reply_bytes to at least required_bytes and retry this offset."
        } else {
            "No lines were returned and this is not the last page: this record exceeds the MCP reply limit. Read the same pinned artifact and offset with the Zword CLI."
        });
    } else {
        retry["retry"]["arguments"]["compact_evidence"] = json!(true);
        retry["message"] = json!(
            "No lines were returned and this is not the last page: retry with compact_evidence true to preserve multiline record boundaries."
        );
    }
    if json_bytes(&retry)? > budget {
        retry
            .as_object_mut()
            .context("expected retry object")?
            .remove("retry");
    }
    Ok(retry)
}

/// Say of each list how many of its rows the reply has; nothing when none
/// was cut.
fn say_cut(value: &mut Value, cut: &[(&str, usize, usize)]) {
    let Some(reply) = value.as_object_mut() else {
        return;
    };
    if cut.is_empty() {
        reply.remove("lists_cut");
        reply.remove("lists_next");
        return;
    }
    let shown: serde_json::Map<String, Value> = cut
        .iter()
        .map(|(at, shown, of)| {
            let list = at.trim_start_matches('/').replace('/', ".");
            (list, json!(format!("{shown} of {of}")))
        })
        .collect();
    reply.insert("lists_cut".into(), Value::Object(shown));
}

/// The call that shows the rows that were cut: fewer lines leave them more
/// room.
fn lists_next(offset: usize, max_bytes: usize) -> Value {
    json!({"offset": offset, "max_bytes": max_bytes})
}

/// Take the rows of the [`LISTS`] out of a reply that is too long, and say
/// that they are missing. None are taken when that is no shorter.
fn take_lists(value: &mut Value, offset: usize, budget: usize) -> Result<Vec<List>> {
    let before = json_bytes(value)?;
    let mut lists: Vec<List> = Vec::new();
    for at in LISTS {
        let rows = value.pointer_mut(at).and_then(Value::as_array_mut);
        if let Some(rows) = rows.filter(|rows| !rows.is_empty()) {
            lists.push((at, std::mem::take(rows)));
        }
    }
    let none: Vec<_> = lists
        .iter()
        .map(|(at, rows)| (*at, 0, rows.len()))
        .collect();
    say_cut(value, &none);
    if !lists.is_empty() {
        value["lists_next"] = lists_next(offset, budget);
    }
    if json_bytes(value)? < before {
        return Ok(lists);
    }
    *value = give_back(value.take(), lists, offset, usize::MAX)?;
    Ok(Vec::new())
}

/// Give the lists the room that is left, each its first rows.
fn give_back(mut value: Value, lists: Vec<List>, offset: usize, budget: usize) -> Result<Value> {
    if lists.is_empty() {
        return Ok(value);
    }
    let mut room = budget.saturating_sub(json_bytes(&value)?);
    let mut cut = Vec::new();
    for (at, mut rows) in lists {
        let of = rows.len();
        let mut shown = 0;
        for row in &rows {
            // With its comma, and the digit the count of rows can gain.
            let bytes =
                json_bytes(row)? + usize::from(shown != 0) + digits(shown + 1) - digits(shown);
            let Some(left) = room.checked_sub(bytes) else {
                break;
            };
            room = left;
            shown += 1;
        }
        rows.truncate(shown);
        if shown < of {
            cut.push((at, shown, of));
        }
        if let Some(list) = value.pointer_mut(at) {
            *list = Value::Array(rows);
        }
    }
    if value.get("lists_next").is_some() {
        // Fewer lines leave the lists more room. A quarter of the text is
        // never the same page again.
        let text = ["lines", "pseudocode"]
            .iter()
            .find_map(|key| value.get(key));
        let text = text.map_or(Ok(0), json_bytes)?;
        value["lists_next"] = lists_next(offset, (text / 4).max(256).min(budget));
    }
    say_cut(&mut value, &cut);
    debug_assert!(json_bytes(&value).is_ok_and(|bytes| bytes <= budget));
    Ok(value)
}

fn digits(value: usize) -> usize {
    (1 + value.checked_ilog10().unwrap_or(0)) as usize
}

fn required_for_retry(bytes: usize, budget: usize, budget_in_reply: bool) -> usize {
    if !budget_in_reply {
        return bytes;
    }
    let fixed_bytes = bytes - digits(budget);
    let mut minimum = bytes;
    loop {
        let adjusted = fixed_bytes + digits(minimum);
        if adjusted == minimum {
            return minimum;
        }
        minimum = adjusted;
    }
}

struct Prefix {
    count: usize,
    text_end: usize,
    first_required: usize,
}

fn fitting_prefix(
    costs: impl Iterator<Item = Result<(usize, usize)>>,
    offset: usize,
    empty_size: usize,
    has_lines_returned: bool,
    budget: usize,
) -> Result<Prefix> {
    let first = offset.checked_add(1).context("decompile offset overflow")?;
    let mut prefix = Prefix {
        count: 0,
        text_end: 0,
        first_required: 0,
    };
    let mut cumulative = 0;
    for (index, cost) in costs.enumerate() {
        let (encoded, end) = cost?;
        cumulative += encoded;
        let count = index + 1;
        let next = offset
            .checked_add(count)
            .context("decompile offset overflow")?;
        let cursor_extra = 2 * (digits(next) - digits(first));
        let count_extra = usize::from(has_lines_returned) * (digits(count) - 1);
        let required = empty_size + cumulative + cursor_extra + count_extra;
        if count == 1 {
            prefix.first_required = required;
        }
        if required > budget {
            break;
        }
        prefix.count = count;
        prefix.text_end = end;
    }
    Ok(prefix)
}

pub(super) fn fit_decompile_reply(
    mut value: Value,
    offset: usize,
    budget: usize,
    continuation: Value,
) -> Result<Value> {
    let next_offset = ordinal(&value["next_offset"]);
    if let Some(next) = next_offset {
        ensure!(
            next > offset,
            "decompile continuation does not advance at offset {offset}"
        );
        value["next_call"] = continuation.clone();
        cursor(&mut value["next_call"], offset, next, budget)?;
    }

    let mut original_bytes = json_bytes(&value)?;
    if original_bytes <= budget {
        return Ok(value);
    }
    // The counts in `confidence` say what this note says.
    if let Some(decompilation) = value
        .get_mut("decompilation")
        .and_then(Value::as_object_mut)
        && decompilation.remove("note").is_some()
    {
        original_bytes = json_bytes(&value)?;
        if original_bytes <= budget {
            return Ok(value);
        }
    }
    let lists = take_lists(&mut value, offset, budget)?;
    if !lists.is_empty() {
        original_bytes = json_bytes(&value)?;
        if original_bytes <= budget {
            return give_back(value, lists, offset, budget);
        }
        // A text that is whole without the words on how to read the other
        // rows is shown whole.
        let next = value["lists_next"].take();
        if let Some(reply) = value.as_object_mut() {
            reply.remove("lists_next");
        }
        if json_bytes(&value)? <= budget {
            return give_back(value, lists, offset, budget);
        }
        value["lists_next"] = next;
    }

    let original_required = required_for_retry(original_bytes, budget, next_offset.is_some());
    let key = if value["lines"].is_array() {
        "lines"
    } else if value["pseudocode"].is_string() {
        "pseudocode"
    } else {
        return retry_reply(
            &value,
            continuation,
            offset,
            budget,
            Some(original_required),
        );
    };
    let body = value[key].take();
    let row_count = if let Some(rows) = body.as_array() {
        rows.len()
    } else {
        let text = body.as_str().context("decompile pseudocode must be text")?;
        let displayed = text.bytes().filter(|&byte| byte == b'\n').count();
        let expected = ordinal(&value["lines_returned"])
            .or_else(|| ordinal(&value["next_offset"]).and_then(|end| end.checked_sub(offset)))
            .or_else(|| {
                ordinal(&value["decompilation"]["line_count"])
                    .and_then(|end| end.checked_sub(offset))
            });
        if (!text.is_empty() && !text.ends_with('\n'))
            || expected.is_some_and(|count| count != displayed)
        {
            return retry_reply(&value, continuation, offset, budget, None);
        }
        displayed
    };
    if row_count <= 1 {
        return retry_reply(
            &value,
            continuation,
            offset,
            budget,
            Some(original_required),
        );
    }

    value[key] = if key == "lines" { json!([]) } else { json!("") };
    value["next_call"] = continuation.clone();
    set_clipped(&mut value, offset, 1, budget)?;
    let empty_size = json_bytes(&value)?;
    let has_lines_returned = value.get("lines_returned").is_some();

    let (prefix, body) = match body {
        Value::Array(mut rows) => {
            let costs = rows
                .iter()
                .take(row_count - 1)
                .enumerate()
                .map(|(index, row)| Ok((json_bytes(row)? + usize::from(index != 0), 0)));
            let prefix = fitting_prefix(costs, offset, empty_size, has_lines_returned, budget)?;
            rows.truncate(prefix.count);
            (prefix, Value::Array(rows))
        }
        Value::String(mut text) => {
            let costs = text
                .split_inclusive('\n')
                .take(row_count - 1)
                .scan(0, |end, line| {
                    *end += line.len();
                    Some(json_bytes(line).map(|size| (size - 2, *end)))
                });
            let prefix = fitting_prefix(costs, offset, empty_size, has_lines_returned, budget)?;
            text.truncate(prefix.text_end);
            (prefix, Value::String(text))
        }
        _ => unreachable!("decompile page must have evidence lines or text"),
    };
    if prefix.count == 0 {
        let required =
            original_required.min(required_for_retry(prefix.first_required, budget, true));
        return retry_reply(&value, continuation, offset, budget, Some(required));
    }

    value[key] = body;
    set_clipped(&mut value, offset, prefix.count, budget)?;
    debug_assert!(json_bytes(&value).is_ok_and(|bytes| bytes <= budget));
    give_back(value, lists, offset, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn continuation() -> Value {
        json!({
            "tool": "decompile",
            "arguments": {
                "binary_id": "d".repeat(64),
                "address": "0x1000",
                "detail": "full",
                "types": false,
                "annotations": false,
                "classes": false,
                "with_evidence": true,
                "max_bytes": 32768,
                "instruction_limit": 32,
                "instruction_address": "0x1010",
                "instruction_before": 8,
                "immediates": true,
            },
        })
    }

    #[test]
    fn fits_exact_json_text_and_advances_over_whole_lines() -> Result<()> {
        let first = format!("{}\n", "α \\\"\t".repeat(120));
        let text = format!("{first}{}\n{}\n", "b".repeat(1300), "c".repeat(1200));
        let value = json!({
            "status": "complete",
            "offset": 9,
            "complete_text": true,
            "lines_returned": 3,
            "next_offset": null,
            "next": "This is the whole function.",
            "pseudocode": text,
            "decompilation": {"line_count": 12, "artifact_id": "f".repeat(64)},
        });
        let mut expected = value.clone();
        expected["pseudocode"] = json!(first);
        expected["next_call"] = continuation();
        set_clipped(&mut expected, 9, 1, 2000)?;
        let first_budget = json_bytes(&expected)?;
        let mut exact_budget = first_budget;
        set_clipped(&mut expected, 9, 1, exact_budget)?;
        exact_budget = json_bytes(&expected)?;
        set_clipped(&mut expected, 9, 1, exact_budget)?;
        let fitted = fit_decompile_reply(value.clone(), 9, exact_budget, continuation())?;
        assert_eq!(fitted, expected);
        assert_eq!(json_bytes(&fitted)?, exact_budget);
        assert_eq!(fitted["next_offset"], 10);
        assert_eq!(
            fitted["next_call"]["arguments"]["max_reply_bytes"],
            exact_budget
        );
        assert_eq!(fitted["decompilation"]["artifact_id"], "f".repeat(64));
        let retry = fit_decompile_reply(value, 9, exact_budget - 1, continuation())?;
        assert_eq!(retry["retry"]["arguments"]["offset"], 9);
        assert_eq!(retry["required_bytes"], exact_budget);
        assert!(retry.get("next_offset").is_none());
        Ok(())
    }

    /// A reply with `lines` lines of text and the lists of its types.
    fn listed(lines: usize, uses: usize, substitutions: usize) -> Value {
        let text: String = (0..lines)
            .map(|line| format!("    v{line} = ((uint64_t *)s)[v{}];\n", line + 1))
            .collect();
        let reason = "a use of it depends on its element type (a dynamic index)".repeat(3);
        let uses: Vec<_> = (0..uses)
            .map(|use_| json!({"shown": "(uint64_t *)s", "was": format!("x0[v{use_}]"), "reason": reason}))
            .collect();
        let rows: Vec<_> = (0..substitutions)
            .map(|row| json!({"shown": format!("s->m{row}"), "was": format!("x0[{row}]"), "kind": "type.field"}))
            .collect();
        json!({
            "status": "partial",
            "offset": 0,
            "lines_returned": lines,
            "next_offset": null,
            "pseudocode": text,
            "types": {
                "fields_unresolved": {"count": uses.len(), "uses": uses},
                "substitutions": rows,
                "substitution_count": substitutions,
            },
        })
    }

    #[test]
    fn the_text_of_a_long_reply_comes_before_its_lists() -> Result<()> {
        let reply = fit_decompile_reply(listed(900, 64, 64), 0, 16384, continuation())?;
        let bare = fit_decompile_reply(listed(900, 0, 0), 0, 16384, continuation())?;
        let lines = |reply: &Value| reply["lines_returned"].as_u64().unwrap_or(0);
        // What is said of the lists, about 170 bytes, is six of these lines.
        assert!(
            lines(&reply) + 7 > lines(&bare),
            "{} {}",
            lines(&reply),
            lines(&bare)
        );
        assert!(json_bytes(&reply)? <= 16384);
        assert_eq!(
            reply["lists_cut"]["types.fields_unresolved.uses"],
            "0 of 64"
        );
        let next = &reply["lists_next"];
        assert_eq!(next["offset"], 0);
        assert_eq!(reply["types"]["fields_unresolved"]["count"], 64);
        assert_eq!(reply["next_offset"], reply["lines_returned"]);
        // Fewer lines, as it says, are another page.
        let max_bytes = ordinal(&next["max_bytes"]).context("max_bytes")?;
        assert!((3000..4200).contains(&max_bytes), "{max_bytes}");
        Ok(())
    }

    /// A text that is longer than the reply by itself: no page has fewer lines
    /// than when the lists were filled first.
    #[test]
    fn a_page_of_a_long_text_loses_no_line_to_what_is_said_of_the_lists() -> Result<()> {
        for (uses, substitutions) in [(0, 0), (0, 1), (0, 4), (1, 0), (1, 5), (3, 0), (64, 64)] {
            let reply = listed(300, uses, substitutions);
            // The same bytes under names that are no list of [`LISTS`].
            let mut first = reply.clone();
            let types = first["types"].as_object_mut().context("types")?;
            let mut fields = types.remove("fields_unresolved").context("fields")?;
            fields["used"] = fields["uses"].take();
            fields.as_object_mut().context("fields")?.remove("uses");
            types.insert("fields_unresolved".into(), fields);
            let rows = types.remove("substitutions").context("rows")?;
            types.insert("substitutionz".into(), rows);
            assert_eq!(json_bytes(&first)?, json_bytes(&reply)?);
            for budget in (1500..10_000).step_by(211) {
                let lines = |reply: Value| -> Result<u64> {
                    let page = fit_decompile_reply(reply, 0, budget, continuation())?;
                    assert!(json_bytes(&page)? <= budget);
                    Ok(page["lines_returned"].as_u64().unwrap_or(0))
                };
                let (now, before) = (lines(reply.clone())?, lines(first.clone())?);
                assert!(
                    now >= before,
                    "{uses} {substitutions} {budget}: {now} after {before}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn the_lists_of_a_reply_get_what_its_text_leaves() -> Result<()> {
        let whole = listed(40, 64, 64);
        let reply = fit_decompile_reply(whole.clone(), 0, 8192, continuation())?;
        assert_eq!(reply["pseudocode"], whole["pseudocode"]);
        assert_eq!(reply["next_offset"], Value::Null);
        assert!(reply.get("next_call").is_none());
        let uses = reply["types"]["fields_unresolved"]["uses"].as_array();
        let uses = uses.context("uses")?;
        assert!((10..64).contains(&uses.len()), "{}", uses.len());
        assert_eq!(
            uses[..],
            whole["types"]["fields_unresolved"]["uses"]
                .as_array()
                .context("uses")?[..uses.len()]
        );
        assert_eq!(
            reply["lists_cut"]["types.fields_unresolved.uses"],
            format!("{} of 64", uses.len())
        );
        // The next row did not fit.
        assert!(json_bytes(&reply)? <= 8192);
        assert!(json_bytes(&reply)? + json_bytes(&uses[0])? + 8 > 8192);
        // With room for all of them nothing is said.
        let bytes = json_bytes(&whole)?;
        assert_eq!(
            fit_decompile_reply(whole.clone(), 0, bytes, continuation())?,
            whole
        );
        // One short row is no longer than the words on it.
        let mut one = listed(900, 0, 0);
        one["types"]["types_used"] = json!([{"name": "s"}]);
        let one = fit_decompile_reply(one, 0, 4096, continuation())?;
        assert_eq!(one["types"]["types_used"], json!([{"name": "s"}]));
        assert!(one.get("lists_cut").is_none() && one.get("lists_next").is_none());
        Ok(())
    }

    #[test]
    fn the_words_on_the_counts_give_way_to_the_text() -> Result<()> {
        let mut noted = listed(900, 0, 0);
        noted["decompilation"] = json!({"confidence": {"abi_assumed_calls": 3}});
        let bare = noted.clone();
        noted["decompilation"]["note"] = json!("Some calls use an inferred calling convention.");
        let reply = fit_decompile_reply(noted.clone(), 0, 4096, continuation())?;
        assert_eq!(reply, fit_decompile_reply(bare, 0, 4096, continuation())?);
        assert_eq!(reply["decompilation"]["confidence"]["abi_assumed_calls"], 3);
        let room = json_bytes(&noted)?;
        let whole = fit_decompile_reply(noted.clone(), 0, room, continuation())?;
        assert_eq!(whole, noted);
        Ok(())
    }

    /// Two functions of bzip2 1.0.8 as `decompile` answers them with room for
    /// everything: 0x50c0 of an AArch64 build and 0xde40 of an x86-64 one,
    /// both by GCC at -O2. The types of the first take 16 KB, and its text
    /// leaves no room for the words on how to read them.
    #[test]
    fn two_functions_of_bzip2_keep_all_their_lines() -> Result<()> {
        let aarch64 =
            include_bytes!("../../../tests/fixtures/decompile_reply/bzip2-aarch64-O2-50c0.json.gz");
        let x86_64 =
            include_bytes!("../../../tests/fixtures/decompile_reply/bzip2-x86_64-O2-de40.json.gz");
        for (packed, address, lines, uses) in [
            (&aarch64[..], "0x50c0", 290, 55),
            (&x86_64[..], "0xde40", 279, 29),
        ] {
            let whole: Value = serde_json::from_reader(flate2::read::GzDecoder::new(packed))?;
            assert_eq!(whole["address"], address);
            let budget = super::super::page_budget::DEFAULT_REPLY_BYTES;
            assert!(json_bytes(&whole)? > budget);
            let reply = fit_decompile_reply(whole.clone(), 0, budget, continuation())?;
            assert!(json_bytes(&reply)? <= budget);
            let text = reply["pseudocode"].as_str().context("text")?;
            assert_eq!(text.lines().count(), lines, "{address}");
            assert_eq!(reply["pseudocode"], whole["pseudocode"]);
            let shown = reply["types"]["fields_unresolved"]["uses"].as_array();
            let shown = shown.context("uses")?.len();
            assert_eq!(
                reply["lists_cut"]["types.fields_unresolved.uses"],
                format!("{shown} of {uses}")
            );
            assert_eq!(reply["types"]["fields_unresolved"]["count"], uses);
        }
        Ok(())
    }

    #[test]
    fn a_reply_with_lists_fits_every_budget() -> Result<()> {
        let mut before = 0;
        for budget in (1024..30000).step_by(151) {
            let reply = fit_decompile_reply(listed(300, 64, 30), 0, budget, continuation())?;
            assert!(json_bytes(&reply)? <= budget, "{budget}");
            let lines = ordinal(&reply["lines_returned"]).unwrap_or(0);
            assert!(lines >= before, "{budget}: {lines} after {before}");
            before = lines;
        }
        assert_eq!(before, 300);
        Ok(())
    }

    #[test]
    fn evidence_keeps_whole_rows_and_uncut_cursor_gains_request_options() -> Result<()> {
        let rows = vec![
            json!({"text": "head", "source": {"address": "0x1000", "bytes": "c3"}}),
            json!({"text": "α\t".repeat(1000), "annotated_text": "\\\"".repeat(200)}),
        ];
        let value = json!({
            "status": "partial",
            "offset": 99,
            "lines": rows,
            "next_offset": 101,
            "next_call": {"tool": "decompile", "arguments": {"offset": 100}},
            "decompilation": {"line_count": 400, "artifact_id": "a".repeat(64)},
        });
        let small = fit_decompile_reply(value.clone(), 99, 1024, continuation())?;
        assert_eq!(small["lines"], json!([value["lines"][0]]));
        assert!(small.get("lines_returned").is_none());
        assert_eq!(small["next_offset"], 100);
        assert_eq!(small["next_call"]["arguments"]["offset"], 100);
        assert_eq!(small["next_call"]["arguments"]["annotations"], false);
        assert_eq!(small["next_call"]["arguments"]["detail"], "full");
        let full = fit_decompile_reply(value.clone(), 99, 16384, continuation())?;
        assert_eq!(full["lines"], value["lines"]);
        assert_eq!(full["next_offset"], 101);
        assert_eq!(full["next_call"]["arguments"]["offset"], 101);
        assert_eq!(full["next_call"]["arguments"]["max_reply_bytes"], 16384);
        for page in [&small, &full] {
            let arguments = &page["next_call"]["arguments"];
            for name in [
                "instruction_limit",
                "instruction_address",
                "instruction_before",
                "immediates",
            ] {
                assert!(arguments.get(name).is_none(), "unneeded {name}");
            }
            assert_eq!(arguments["with_evidence"], true);
        }
        Ok(())
    }

    #[test]
    fn oversized_single_line_and_multiline_mismatch_retry_same_offset() -> Result<()> {
        let one = json!({"lines": [{"text": "b".repeat(3000)}], "next_offset": null});
        let original_size = json_bytes(&one)?;
        let retry = fit_decompile_reply(one, 12, 1024, continuation())?;
        assert_eq!(retry["status"], super::super::page_budget::BUDGET_TOO_SMALL);
        assert_eq!(retry["rows_returned"], 0);
        assert!(retry.get("lines").is_none());
        assert_eq!(retry["offset"], 12);
        assert_eq!(retry["required_bytes"], original_size);
        assert_eq!(retry["retry"]["arguments"]["offset"], 12);
        assert!(retry.get("next_offset").is_none());

        let mismatch = json!({
            "pseudocode": format!("{}\nextra\n", "a".repeat(2000)),
            "next_offset": 13,
            "decompilation": {"line_count": 14},
        });
        let mut expected_retry = continuation();
        expected_retry["arguments"]["with_evidence"] = json!(false);
        let retry = fit_decompile_reply(mismatch, 12, 1024, expected_retry.clone())?;
        expected_retry["arguments"]["compact_evidence"] = json!(true);
        expected_retry["arguments"]["offset"] = json!(12);
        expected_retry["arguments"]["max_reply_bytes"] = json!(1024);
        assert_eq!(retry["error"], "reply_budget_too_small");
        assert_eq!(retry["retry_offset"], 12);
        assert_eq!(retry["retry"], expected_retry);
        assert!(retry.get("required_bytes").is_none());
        assert!(retry.get("next_offset").is_none());
        Ok(())
    }

    #[test]
    fn prepares_and_small_terminal_replies_keep_the_original_shape() -> Result<()> {
        for value in [
            json!({"status": "preparing", "retry": continuation()}),
            json!({"status": "complete", "pseudocode": "ret;\n", "next_offset": null}),
            json!({"status": "not_found", "targets": []}),
        ] {
            assert_eq!(
                fit_decompile_reply(value.clone(), 0, 1024, continuation())?,
                value
            );
        }
        Ok(())
    }

    #[test]
    fn retry_minimum_counts_the_digits_of_the_larger_budget() -> Result<()> {
        let value = json!({
            "lines": [{"text": "a".repeat(12000)}, {"text": "b".repeat(12000)}],
            "next_offset": null,
        });
        let retry = fit_decompile_reply(value.clone(), 0, 1024, continuation())?;
        let minimum = ordinal(&retry["required_bytes"]).context("required retry bytes")?;
        let page = fit_decompile_reply(value, 0, minimum, continuation())?;
        assert_eq!(json_bytes(&page)?, minimum);
        assert_eq!(page["next_offset"], 1);
        assert_eq!(page["next_call"]["arguments"]["max_reply_bytes"], minimum);
        Ok(())
    }

    #[test]
    fn exact_prefix_counts_cursor_and_line_count_width_changes() -> Result<()> {
        let rows: Vec<_> = (0..10)
            .map(|index| json!({"text": format!("{index}{}", "é".repeat(75))}))
            .collect();
        let mut value =
            json!({"lines": rows, "lines_returned": 11, "offset": 90, "next_offset": null});
        let mut expected = value.clone();
        expected["next_call"] = continuation();
        set_clipped(&mut expected, 90, 10, 2000)?;
        let budget = json_bytes(&expected)?;
        set_clipped(&mut expected, 90, 10, budget)?;
        assert_eq!(json_bytes(&expected)?, budget);
        value["lines"]
            .as_array_mut()
            .unwrap()
            .push(json!({"text": "tail".repeat(2000)}));
        let reply = fit_decompile_reply(value.clone(), 90, budget, continuation())?;
        assert_eq!(reply, expected);
        assert_eq!(reply["next_offset"], 100);
        let tighter = fit_decompile_reply(value, 90, budget - 1, continuation())?;
        assert_eq!(tighter["lines_returned"], 9);
        assert_eq!(tighter["next_offset"], 99);
        Ok(())
    }
}
