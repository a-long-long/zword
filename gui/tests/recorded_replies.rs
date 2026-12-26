//! Synthetic replies in the wire format recorded by `examples/capture.rs`.
//! The example PE function builds a six-field record and passes it to a
//! helper. Its instruction bytes and pseudocode are hand-written.
//! Each fixture is the `result` of a `tools/call`. Wrapping it in a JSON-RPC
//! response exercises framing, result unwrapping and typed parsing together.

use serde_json::{Value, json};
use zword_gui::mcp::client::{CallError, parse_tool_result};
use zword_gui::mcp::framing::{Incoming, decode_line};
use zword_gui::mcp::tools::{
    BinaryRef, Decompilation, Decompile, FunctionPage, InstructionPage, ListFunctions, Status,
};

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/{name}.result.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// Frame a fixture as the server would send it, decode the line and
/// unwrap the tool answer.
fn through_wire(name: &str, id: u64) -> Result<Value, CallError> {
    decode_result(fixture(name), id)
}

fn decode_result(result: Value, id: u64) -> Result<Value, CallError> {
    let line = json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string() + "\n";
    match decode_line(&line).unwrap().unwrap() {
        Incoming::Response { id: got, result } => {
            assert_eq!(got, id);
            parse_tool_result(&result.unwrap())
        }
        other => panic!("not a response: {other:?}"),
    }
}

const BINARY_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn list_functions_first_page() {
    let page = FunctionPage::parse(&through_wire("list_functions", 1).unwrap());
    assert_eq!(page.status, Status::Partial);
    assert_eq!(page.binary_id.as_deref(), Some(BINARY_ID));
    assert_eq!(page.total, Some(522));
    assert_eq!(page.next_offset, Some(8));
    assert_eq!(page.rows.len(), 8);
    let first = &page.rows[0];
    assert_eq!(first.address, 0x1_4000_1000);
    assert_eq!(first.size, Some(133));
    assert_eq!(first.confidence.as_deref(), Some("runtime_table"));
    assert_eq!(first.extent.as_deref(), Some("declared"));
    assert_eq!(first.evidence, ["unwind_table", "direct_call"]);
    assert!(first.name.is_none());
    assert_eq!(first.display_name(), "sub_140001000");
    assert!(!first.name_is_observed());
    // The incomplete index is explained, not hidden.
    assert!(
        page.partial_reasons
            .iter()
            .any(|r| r.contains("unreached_executable_bytes (9377 bytes)")),
        "{:?}",
        page.partial_reasons
    );
    assert_eq!(page.unexplored_bytes, Some(9377));
    assert_eq!(page.not_read.len(), 1);
}

#[test]
fn list_functions_paging_continues() {
    let first = FunctionPage::parse(&through_wire("list_functions", 1).unwrap());
    let second = FunctionPage::parse(&through_wire("list_functions_page2", 2).unwrap());
    assert_eq!(second.next_offset, Some(16));
    assert_eq!(second.rows[0].address, 0x1_4000_1400);
    // Pages are contiguous in address order.
    let last = first.rows.last().unwrap();
    assert_eq!(last.address + last.size.unwrap(), second.rows[0].address);
    assert_eq!(second.rows[0].extent.as_deref(), Some("next_start"));
    // The next request continues at next_offset with the binary id.
    let request = ListFunctions {
        binary: BinaryRef::BinaryId(BINARY_ID.into()),
        offset: second.next_offset.unwrap(),
        limit: 1000,
        budget_ms: 15_000,
    };
    let args = request.arguments();
    assert_eq!(args["offset"], 16);
    assert_eq!(args["limit"], ListFunctions::MAX_LIMIT);
    assert_eq!(args["binary_id"], BINARY_ID);
    assert!(args.get("path").is_none());
}

#[test]
fn decompile_compact_evidence_lines_cite_instructions() {
    let dec = Decompilation::parse(&through_wire("decompile_compact", 3).unwrap());
    assert_eq!(dec.status, Status::Complete);
    assert_eq!(dec.coverage_status, Status::Complete);
    assert_eq!(dec.ir_status, Status::Partial);
    assert_eq!(dec.graph_status, Status::Complete);
    assert_eq!(dec.analysis_status, Status::Partial);
    assert_eq!(dec.confidence.as_deref(), Some("low"));
    assert_eq!(dec.abi_assumed_calls, 2);
    assert_eq!(dec.heuristic_arity_calls, 1);
    assert_eq!(dec.address, Some(0x1_4000_1000));
    assert_eq!(dec.inferred, ["pseudocode"]);
    assert_eq!(dec.lines.len(), 21);
    assert_eq!(dec.total_lines, Some(21));
    assert!(dec.next_offset.is_none());
    assert!(
        dec.graph_artifact_id
            .as_deref()
            .is_some_and(|g| g.len() == 64)
    );
    // Declarations cite nothing; statements cite their source instruction.
    assert!(dec.lines[0].source.is_none());
    let line = &dec.lines[13];
    let source = line.source.as_ref().unwrap();
    assert_eq!(source.address, 0x1_4000_1019);
    assert_eq!(source.size, 8);
    assert_eq!(source.bytes, "488b8c24c0000000");
    // A call that is also the source instruction appears only once in cited().
    let first_call = &dec.lines[14];
    assert_eq!(first_call.source.as_ref(), first_call.call_sites.first());
    assert_eq!(first_call.call_sites[0].address, 0x1_4000_102f);
    assert_eq!(first_call.cited().len(), 1);
    // The return line cites its call instruction separately.
    let ret = dec
        .lines
        .iter()
        .find(|l| l.text.contains("return"))
        .unwrap();
    assert_eq!(ret.call_sites.len(), 1);
    assert_eq!(ret.call_sites[0].address, 0x1_4000_1078);
    assert_eq!(ret.call_sites[0].bytes, "e883010000");
    let cited: Vec<u64> = ret.cited().iter().map(|s| s.address).collect();
    assert_eq!(cited, [0x1_4000_1062, 0x1_4000_1078]);
}

/// A Mach-O arm64 function that is partial for one unrendered
/// floating-point value (0.2.4 engine, `hier-macho-O2.dylib` at 0x56c):
/// the decompile answer counts the unknown, one diagnostics read names it,
/// and the status hover and Details show the reason, not only the note.
#[test]
fn a_partial_answer_names_its_unknowns_from_one_diagnostics_read() {
    use zword_gui::views::pseudocode;

    let mut dec = Decompilation::parse(&through_wire("decompile_partial_float", 30).unwrap());
    assert_eq!(dec.status, Status::Partial);
    assert_eq!(dec.unknown_count, 1);
    assert!(dec.unknowns.is_none());
    // The generic note alone does not say why.
    assert!(
        dec.note
            .as_deref()
            .unwrap()
            .contains("inferred calling convention")
    );
    let request = dec
        .unknowns_request()
        .expect("a partial answer with unknowns asks");
    assert_eq!(request["address"], "0x56c");
    assert_eq!(request["binary_id"], dec.binary_id.as_deref().unwrap());
    assert_eq!(request["artifact_id"], dec.artifact_id.as_deref().unwrap());
    assert_eq!(request["offset"], 0);
    assert_eq!(request["limit"], 8);
    dec.set_unknowns(through_wire("decompilation_diagnostics", 31).map_err(|e| format!("{e:?}")));
    // Read once: the answer does not ask again.
    assert!(dec.unknowns_request().is_none());
    let unknowns = dec.unknowns.as_ref().unwrap();
    assert_eq!(unknowns.total, 1);
    assert!(unknowns.error.is_none());
    assert_eq!(unknowns.rows.len(), 1);
    assert_eq!(unknowns.rows[0].address, Some(0x56c));
    assert_eq!(
        unknowns.rows[0].reason,
        "floating-point return value is not rendered"
    );
    let row = pseudocode::status_row(&dec, None).unwrap();
    let hover = row.reasons.join("\n");
    assert!(
        hover.contains("0x56c: floating-point return value is not rendered"),
        "{hover}"
    );
    // The reason comes before the generic note.
    let reason = hover.find("floating-point").unwrap();
    let note = hover.find("inferred calling convention").unwrap();
    assert!(reason < note, "{hover}");
    assert!(!hover.contains("more"), "{hover}");

    // A complete answer counts none and asks nothing.
    let mut complete = through_wire("decompile_partial_float", 32).unwrap();
    complete["decompilation"]["unknown_count"] = json!(0);
    assert!(Decompilation::parse(&complete).unknowns_request().is_none());
}

/// Many unknowns: the hover names the first four, Details the eight read,
/// each with "and N more" counting the unsaved ones too; a row without an
/// address shows its reason alone; a failed read keeps the count.
#[test]
fn unknowns_are_bounded_with_the_rest_counted() {
    use zword_gui::views::pseudocode;

    let mut dec = Decompilation::parse(&through_wire("decompile_partial_float", 33).unwrap());
    dec.unknown_count = 12;
    let rows: Vec<Value> = (0..8)
        .map(|i| match i {
            0 => json!({"address": null, "reason": "the order between integer and floating-point parameters is not determined by the registers the body reads"}),
            _ => json!({"address": format!("0x{:x}", 0x56c + 4 * i), "reason": format!("reason {i}")}),
        })
        .collect();
    let page = json!({"structuredContent": {
        "unknown_count": 12, "omitted_unknowns": 3, "unknowns": rows,
        "offset": 0, "next_offset": 8
    }});
    dec.set_unknowns(decode_result(page, 34).map_err(|e| format!("{e:?}")));
    let unknowns = dec.unknowns.as_ref().unwrap();
    assert_eq!(unknowns.total, 15);
    assert_eq!(unknowns.rows.len(), 8);
    assert_eq!(unknowns.rows[0].address, None);
    assert_eq!(unknowns.more(unknowns.rows.len()), 7);
    let details = unknowns.lines(8);
    assert_eq!(details.len(), 9);
    assert_eq!(details[1], "0x570: reason 1");
    assert_eq!(details[8], "and 7 more");
    let hover = pseudocode::status_row(&dec, None).unwrap().reasons;
    assert!(
        hover
            .iter()
            .any(|line| line.contains("15 effects not resolved")),
        "{hover:?}"
    );
    assert!(hover.iter().any(|line| line.trim() == "the order between integer and floating-point parameters is not determined by the registers the body reads"), "{hover:?}");
    assert!(
        hover.iter().any(|line| line.trim() == "0x578: reason 3"),
        "{hover:?}"
    );
    assert!(
        !hover.iter().any(|line| line.contains("reason 4")),
        "{hover:?}"
    );
    assert!(
        hover.iter().any(|line| line.trim() == "and 11 more"),
        "{hover:?}"
    );

    // The read failed: the count stays, with why.
    let mut failed = Decompilation::parse(&through_wire("decompile_partial_float", 35).unwrap());
    failed.set_unknowns(Err("artifact not found".into()));
    let unknowns = failed.unknowns.as_ref().unwrap();
    assert_eq!((unknowns.total, unknowns.rows.len()), (1, 0));
    let hover = pseudocode::status_row(&failed, None)
        .unwrap()
        .reasons
        .join("\n");
    assert!(hover.contains("1 effect not resolved"), "{hover}");
    assert!(
        hover.contains("The reasons were not read (artifact not found)"),
        "{hover}"
    );
}

#[test]
fn declared_elf_start_does_not_require_an_index_row_or_upgrade_coverage() {
    let result = json!({"structuredContent": {
        "address_match": "elf_symbol", "address": "0x40010a", "function": null,
        "status": "partial", "partial_reasons": ["partial index"],
        "decompilation": {"status": "complete"}, "inferred": ["pseudocode"]
    }});
    let reply = decode_result(result, 20).unwrap();
    let dec = Decompilation::parse(&reply);
    assert!(dec.declared_elf_start);
    assert_eq!(dec.address, Some(0x40010a));
    assert!(dec.name.is_none() && dec.named_by.is_empty());
    assert_eq!(dec.status, Status::Partial);
    assert_eq!(dec.partial_reasons, ["partial index"]);
    assert_eq!(dec.coverage_status, Status::Complete);
    assert_eq!(dec.inferred, ["pseudocode"]);
}

#[test]
fn only_an_explicit_elf_symbol_match_declares_the_start() {
    let mut reply = json!({
        "status": "complete", "address": "0x8048108",
        "function": {"address": "0x8048108", "name": "start", "named_by": ["symbol"]}
    });
    assert!(!Decompilation::parse(&reply).declared_elf_start);
    for other in [
        "entry",
        "body",
        "assumed_entry",
        "unresolved",
        "elf_symbol\n",
        "new_kind",
    ] {
        reply["address_match"] = json!(other);
        assert!(!Decompilation::parse(&reply).declared_elf_start);
    }
    reply["address_match"] = Value::Null;
    assert!(!Decompilation::parse(&reply).declared_elf_start);
    reply["address_match"] = json!("elf_symbol");
    reply["status"] = json!("failed");
    assert!(!Decompilation::parse(&reply).declared_elf_start);
    reply["status"] = json!("complete");
    reply["address"] = json!("bad");
    assert!(!Decompilation::parse(&reply).declared_elf_start);
    reply.as_object_mut().unwrap().remove("address");
    let fallback = Decompilation::parse(&reply);
    assert_eq!(fallback.address, Some(0x8048108));
    assert!(!fallback.declared_elf_start);
}

#[test]
fn thumb_declaration_tracks_the_selected_answer_across_pages_and_renames() {
    use zword_gui::model::AppState;
    use zword_gui::worker::Event;

    let mut reply = json!({
        "address_match": "elf_symbol", "address": "0x8048108", "status": "complete",
        "function": {"address": "0x8048108", "name": "start", "named_by": ["symbol"]},
        "decompilation": {"artifact_id": "a"}, "lines": [{"text": "int start(void)"}],
        "next_offset": 1
    });
    let result = json!({"content": [{"type": "text", "text": reply.to_string()}]});
    let first = Decompilation::parse(&decode_result(result, 21).unwrap());
    let mut state = AppState::default();
    state.begin_select(0x8048109, 7);
    state.apply(Event::Decompiled {
        selection: 7,
        address: 0x8048109,
        result: Box::new(first),
        elapsed: Default::default(),
    });
    let view = state.view.as_ref().unwrap();
    assert_eq!(view.address, 0x8048109);
    assert!(view.pseudocode_loading);
    let dec = view.decompilation.as_ref().unwrap();
    assert_eq!(dec.address, Some(0x8048108));
    assert_eq!(dec.name.as_deref(), Some("start"));
    assert_eq!(dec.named_by, ["symbol"]);
    assert!(dec.declared_elf_start);

    // Reading the same artifact by canonical address can report an ordinary entry.
    reply["address_match"] = json!("entry");
    reply["next_offset"] = Value::Null;
    reply["lines"] = json!([{"text": "return 42;"}]);
    state.apply(Event::DecompileMore {
        selection: 7,
        lines: Decompilation::parse(&reply).lines,
        done: true,
    });
    reply["lines"] = json!([
        {"text": "int start(void)", "annotated_text": "int renamed(void)"}, {"text": "return 42;"}
    ]);
    let refresh = |selection, reply: &Value| Event::DecompileRefreshed {
        selection,
        result: Ok(Box::new(Decompilation::parse(reply))),
    };
    state.apply(refresh(7, &reply));
    reply["decompilation"]["artifact_id"] = json!("b");
    state.apply(refresh(6, &reply));
    let view = state.view.as_ref().unwrap();
    assert!(!view.pseudocode_loading);
    assert_eq!(view.lines()[0].shown(), "int renamed(void)");
    assert_eq!(view.lines()[1].shown(), "return 42;");
    assert!(view.decompilation.as_ref().unwrap().declared_elf_start);
    state.apply(refresh(7, &reply));
    let replacement = state.view.unwrap().decompilation.unwrap();
    assert_eq!(replacement.artifact_id.as_deref(), Some("b"));
    assert!(!replacement.declared_elf_start);
}

#[test]
fn decompile_request_asks_for_compact_evidence() {
    let args = Decompile {
        binary: BinaryRef::BinaryId(BINARY_ID.into()),
        address: 0x1_4000_1000,
        offset: 0,
        budget_ms: 15_000,
        max_bytes: Decompile::MAX_BYTES,
    }
    .arguments();
    assert_eq!(args["compact_evidence"], true);
    assert_eq!(args["address"], "0x140001000");
    assert!(args.get("offset").is_none());
}

#[test]
fn pinned_graph_gives_instructions_with_bytes() {
    let page = InstructionPage::parse_pinned(&through_wire("read_pinned_function", 4).unwrap());
    assert_eq!(page.status, Status::Complete);
    assert_eq!(page.instructions.len(), 26);
    assert_eq!(page.next_offset, None);
    assert_eq!(page.total_blocks, Some(1));
    let first = &page.instructions[0];
    assert_eq!(first.address, 0x1_4000_1000);
    assert_eq!(first.text, "mov r10,rcx");
    assert_eq!(first.bytes, "4c8bd1");
    assert_eq!(first.block, Some(0x1_4000_1000));
    assert_eq!(page.instructions.last().unwrap().text, "ret");
    assert!(!page.warnings.is_empty());
    // Every instruction cited by the pseudocode is in the graph.
    let dec = Decompilation::parse(&through_wire("decompile_compact", 3).unwrap());
    for line in &dec.lines {
        for span in line.cited() {
            let instruction = page
                .instructions
                .iter()
                .find(|i| i.address == span.address)
                .unwrap_or_else(|| panic!("0x{:x} not in graph", span.address));
            assert_eq!(instruction.size, span.size);
            assert_eq!(instruction.bytes, span.bytes);
        }
    }
}

#[test]
fn instructions_at_linear_page() {
    let reply = through_wire("instructions_at", 5).unwrap();
    let page = InstructionPage::parse_linear(&reply);
    assert_eq!(page.instructions.len(), 8);
    assert_eq!(page.instructions[1].text, "sub rsp,98h");
    assert_eq!(page.instructions[1].size, 7);
    assert_eq!(
        zword_gui::mcp::tools::parse_address(&reply["next_address"]),
        Some(0x1_4000_1027)
    );
    let graph = InstructionPage::parse_pinned(&fixture_answer("read_pinned_function"));
    for (row, pinned) in page.instructions.iter().zip(&graph.instructions) {
        assert_eq!(row.address, pinned.address);
        assert_eq!(row.text, pinned.text);
        assert_eq!(row.size, pinned.size);
        assert_eq!(row.bytes, pinned.bytes);
    }
}

#[test]
fn failed_tool_call_is_an_error_with_the_server_message() {
    match through_wire("decompile_bad_address", 6) {
        Err(CallError::Tool(message)) => {
            assert_eq!(message, "0x1 is not in file-backed executable memory")
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn reply_budget_error_is_recognised() {
    use zword_gui::mcp::tools::{ReplyError, reply_error};
    // An oversized block in read_pinned_function with the default 16 KiB bound.
    let reply = json!({
        "error": "reply_budget_too_small", "max_reply_bytes": 16384,
        "maximum_reply_bytes": 1572864, "message": "Retry at the same offset with a larger max_reply_bytes.",
        "offset": 229, "required_bytes": 38085, "retry_offset": 229, "status": "partial"
    });
    assert_eq!(
        reply_error(&reply),
        Some(ReplyError::BudgetTooSmall {
            offset: Some(229),
            required: Some(38085),
            maximum: 1572864
        })
    );
    // Without the check this would look like an empty last page.
    let page = InstructionPage::parse_pinned(&reply);
    assert!(page.instructions.is_empty() && page.next_offset.is_none());
    assert_eq!(reply_error(&fixture_answer("read_pinned_function")), None);
    assert_eq!(
        reply_error(&json!({"error": "x", "message": "y"})),
        Some(ReplyError::Other("x: y".into()))
    );
}

#[test]
fn budget_refusal_is_a_typed_wire_error() {
    let reply = json!({
        "status": "reply_budget_too_small", "error": "reply_budget_too_small",
        "rows_returned": 0, "retry_offset": 229, "required_bytes": 38085
    });
    for wire in [
        json!({"isError": true, "content": [{"type": "text", "text": reply.to_string()}]}),
        json!({"isError": true, "structuredContent": reply}),
    ] {
        match parse_tool_result(&wire) {
            Err(CallError::ReplyBudget(refusal)) => {
                assert_eq!(refusal["retry_offset"], 229);
                assert_eq!(refusal["required_bytes"], 38085);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn reference_page_keeps_slots_and_navigation_sites_distinct() {
    use zword_gui::mcp::tools::{ReferenceDirection, ReferencePage, Status};

    let page = ReferencePage::parse(
        &json!({
            "status": "partial", "callees": [
                {"address": "0x1000", "name": "observed", "call_sites": ["0x2000"],
                 "call_site_count": 9, "annotation": {"name": "annotated"}},
                {"slot_address": "0x3000", "name": "import", "library": "test.dll",
                 "via": "call_through_slot", "call_sites": ["0x2004"]}
            ],
            "total": 3, "next_offset": 2, "partial_reasons": ["bounded decode"]
        }),
        ReferenceDirection::Callees,
    )
    .unwrap();
    assert_eq!(page.status, Status::Partial);
    assert_eq!(page.warnings, ["bounded decode"]);
    assert_eq!(page.next_offset, Some(2));
    assert!(page.rows[0].navigable);
    assert_eq!(page.rows[0].name.as_deref(), Some("observed"));
    assert_eq!(page.rows[0].annotated_name.as_deref(), Some("annotated"));
    assert_eq!(page.rows[0].call_site_count, 9);
    assert_eq!(page.rows[1].address, Some(0x3000));
    assert!(!page.rows[1].navigable);
    assert_eq!(page.rows[1].call_sites, [0x2004]);
}

#[test]
fn string_pages_keep_unmapped_coordinates_and_text_extent() {
    use zword_gui::mcp::tools::{StringPage, string_arguments};

    assert!(string_arguments("sample", "", 0).get("query").is_none());
    assert_eq!(string_arguments("sample", "abc", 32)["offset"], 32);
    let page = StringPage::parse(&json!({
        "status": "complete", "total": 33, "next_offset": 32,
        "strings": [{
            "file_offset": 42, "address": null, "text": "abc", "encoding": "ascii",
            "byte_length": 380, "confidence": "low", "text_truncated": true
        }]
    }))
    .unwrap();
    assert_eq!(page.next_offset, Some(32));
    assert_eq!(page.rows[0].address, None);
    assert_eq!(page.rows[0].file_offset, 42);
    assert_eq!(page.rows[0].byte_length, 380);
    assert!(page.rows[0].text_truncated);
}

#[test]
fn hex_keeps_observed_coordinates_and_bounds_short_reads() {
    use zword_gui::mcp::tools::ReadNativeBytes;

    let request = ReadNativeBytes {
        binary_id: "sample",
        address: 0x1000,
        length: 4,
    };
    let mut reply = json!({
        "binary_id": "sample", "address": "0x1000",
        "source_index": 1, "file_offset": 42, "data_base64": "AP8="
    });
    let result = request.parse(&reply).unwrap();
    assert_eq!(result.address, 0x1000);
    assert_eq!(result.file_offset, 42);
    assert_eq!(result.source_index, 1);
    assert_eq!(result.requested_length, 4);
    assert_eq!(result.bytes, [0, 255]);
    reply["data_base64"] = json!("AAECAwQ=");
    assert!(request.parse(&reply).is_err());
    reply["data_base64"] = json!("=!");
    assert!(request.parse(&reply).is_err());
}

#[test]
fn annotation_edits_preserve_provenance_and_require_the_loaded_revision() {
    use zword_gui::mcp::tools::{FunctionAnnotations, annotation_edits, annotation_saved};

    let rename = json!({"revision": 2, "status": "complete", "entries": [
        {"kind": "function_name", "by": "agent", "value": "last_name"}
    ]});
    let comment = json!({"revision": 2, "status": "complete", "entries": []});
    let annotations = FunctionAnnotations::parse(&rename, &comment).unwrap();
    assert_eq!(annotations.rename.as_deref(), Some("last_name"));
    assert_eq!(annotations.rename_by.as_deref(), Some("agent"));
    assert_eq!(annotations.comment, None);
    let args = annotation_edits(
        "sample",
        0x1000,
        Some(""),
        Some("text"),
        annotations.revision,
    )
    .unwrap();
    assert_eq!(args["expected_revision"], 2);
    assert_eq!(args["by"], "user");
    assert_eq!(args["edits"][0]["op"], "remove");
    assert_eq!(args["edits"][1]["value"], "text");
    assert!(annotation_edits("sample", 0x1000, None, None, annotations.revision).is_none());
    assert!(annotation_saved(&json!({"status": "conflict", "revision": 3})).is_err());
    assert!(annotation_saved(&json!({"status": "applied", "revision": 3})).is_ok());
}

fn fixture_answer(name: &str) -> Value {
    parse_tool_result(&fixture(name)).unwrap()
}
