// theme-lint: 0
//! Listings of recorded semantic documents: `ls` (macOS arm64e) through
//! zword-mcp 0.2.2 (`tests/fixtures/semantic/`), `sub_100000700` and
//! `sub_10000317c`. Each fixture is the list of `tools/call` results of
//! `read_semantic_document`, page by page. In IR fixtures, each original
//! instruction byte is replaced by `??` and the document digest recomputed.

use egui::{Context, Pos2, Rect, vec2};
use serde_json::{Value, json};

use super::*;
use crate::mcp::client::parse_tool_result;
use crate::mcp::inspection::SemanticReader;

fn pages(name: &str) -> Vec<Value> {
    let path = format!(
        "{}/tests/fixtures/semantic/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// Read a recorded document the way the worker does.
fn read(name: &str, kind: SemanticKind) -> Result<SemanticDocument, String> {
    let mut reader = None;
    for page in pages(name) {
        let reply = match parse_tool_result(&page) {
            Ok(reply) => reply,
            Err(error) => return SemanticDocument::read_error(kind, error.to_string()),
        };
        let reader = reader.get_or_insert_with(|| {
            SemanticReader::new(
                kind,
                reply["binary_id"].as_str().unwrap().to_owned(),
                u64::from_str_radix(
                    reply["address"].as_str().unwrap().trim_start_matches("0x"),
                    16,
                )
                .unwrap(),
                reply["artifact_id"].as_str().unwrap().to_owned(),
            )
        });
        if let Some(document) = reader.append(&reply)? {
            return Ok(document);
        }
    }
    Err("the fixture ended before the document".into())
}

/// Every address the document holds, as JSON numbers anywhere in it.
fn numbers(value: &Value, out: &mut Vec<u64>) {
    match value {
        Value::Number(number) => out.extend(number.as_u64().filter(|n| *n > 0xffff)),
        Value::Array(items) => items.iter().for_each(|item| numbers(item, out)),
        Value::Object(map) => map.values().for_each(|item| numbers(item, out)),
        _ => {}
    }
}

fn assert_hex_only(document: &SemanticDocument, lines: &[String]) {
    let value: Value = serde_json::from_str(&document.lines.join("\n")).unwrap();
    let mut addresses = Vec::new();
    numbers(&value, &mut addresses);
    assert!(!addresses.is_empty());
    for address in addresses {
        let decimal = address.to_string();
        for line in lines {
            assert!(!line.contains(&decimal), "decimal {decimal} in {line:?}");
        }
    }
}

#[test]
fn ls_ir_lists_one_row_per_effect_with_hex_addresses() {
    let document = read("ls_100000700_ir", SemanticKind::Ir).unwrap();
    let listing = listing_of_lines(&document.lines).expect("an IR listing");
    let lines = listing.lines();
    assert_eq!(listing.addr_width, 16);
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(
        lines[0].starts_with("0000000100000700  0x100000700:"),
        "{lines:?}"
    );
    assert!(lines[0].ends_with("; → 0x1000046f8"), "{lines:?}");
    assert!(lines[1].ends_with("x0 = add x0, 0x68"), "{lines:?}");
    assert!(lines[2].starts_with("0000000100000704"), "{lines:?}");
    assert!(lines[2].ends_with("x1 = add x1, 0x68"), "{lines:?}");
    assert!(lines[3].ends_with("goto 0x1000046f8"), "{lines:?}");
    assert_eq!(listing.rows[0].kind, RowKind::Block);
    assert!(
        listing.rows[1..]
            .iter()
            .all(|row| row.kind == RowKind::Code)
    );
    assert_eq!(listing.meta, "3 instructions in 1 block");
    assert_hex_only(&document, &lines);
}

#[test]
fn ls_ir_of_a_larger_function_keeps_blocks_apart_and_hex() {
    let document = read("ls_10000317c_ir", SemanticKind::Ir).unwrap();
    let listing = listing_of_lines(&document.lines).unwrap();
    let lines = listing.lines();
    let blocks = listing
        .rows
        .iter()
        .filter(|row| row.kind == RowKind::Block)
        .count();
    assert_eq!(blocks, 7);
    // Every row cites an instruction (or its block).
    assert!(listing.rows.iter().all(|row| row.address.is_some()));
    // The common effects read as statements, not as JSON.
    let text = lines.join("\n");
    for expected in [
        "pacib x30, sp",
        "pair m64[sp - 0x20] = x20, x19",
        "call 0x",
        "; aapcs64",
        "trap breakpoint, 0xc471",
        "flags = sub ",
        "if ",
    ] {
        assert!(text.contains(expected), "{expected:?} missing in\n{text}");
    }
    assert!(!text.contains('{') && !text.contains('"'), "{text}");
    // A later effect of one instruction dims its gutter.
    assert!(listing.rows.iter().any(|row| row.continued));
    assert_hex_only(&document, &lines);
}

#[test]
fn ls_ssa_lists_instruction_fates_and_calls_in_hex() {
    let document = read("ls_100000700_ssa", SemanticKind::Ssa).unwrap();
    let listing = listing_of_lines(&document.lines).expect("an SSA listing");
    let lines = listing.lines();
    let text = lines.join("\n");
    assert!(text.contains("aapcs64 (x0, x1)"), "{text}");
    assert!(text.contains("0000000100000700      lowered"), "{text}");
    assert!(
        text.contains("0000000100000708      lowered  tail call strcoll 0x1000046f8"),
        "{text}"
    );
    assert!(text.contains("2 arguments (prototype)"), "{text}");
    assert!(text.contains("inferred call abi"), "{text}");
    assert!(text.contains("1 block · 15 values · 0 phis"), "{text}");
    assert!(listing.note.as_deref().unwrap().contains("not stored"));
    assert_hex_only(&document, &lines);

    let document = read("ls_10000317c_ssa", SemanticKind::Ssa).unwrap();
    let listing = listing_of_lines(&document.lines).unwrap();
    let lines = listing.lines();
    let text = lines.join("\n");
    assert!(text.contains("call tputs 0x"), "{text}");
    assert!(text.contains("dead"), "{text}");
    assert!(text.contains("#1 authenticated return"), "{text}");
    assert_hex_only(&document, &lines);
}

#[test]
fn legacy_ssa_names_versions_per_variable() {
    let document = json!({
        "schema_version": 8,
        "source_schema_version": 32,
        "entry": 0x1000,
        "status": "complete",
        "boundary_confidence": "declared",
        "blocks": [
            {"start": 0x1000, "phis": [], "instructions": [
                {"address": 0x1000, "effects": [
                    {"effect_index": 0, "reads": [0], "writes": [2]}
                ], "clobbers": []}
            ]},
            {"start": 0x1010, "phis": [3], "instructions": [
                {"address": 0x1010, "effects": [
                    {"effect_index": 0, "reads": [3, 1], "writes": []}
                ], "clobbers": [4]}
            ]}
        ],
        "definitions": [
            {"id": 0, "variable": {"kind": "register", "root": "x0"}, "origin": {"kind": "live_in"}},
            {"id": 1, "variable": {"kind": "register", "root": "x1"}, "origin": {"kind": "live_in"}},
            {"id": 2, "variable": {"kind": "register", "root": "x0"},
             "origin": {"kind": "effect", "block": 0x1000, "instruction": 0x1000, "effect_index": 0}},
            {"id": 3, "variable": {"kind": "register", "root": "x0"},
             "origin": {"kind": "phi", "block": 0x1010, "inputs": [
                 {"predecessor": 0x1000, "definition": 2},
                 {"predecessor": null, "definition": 0}
             ]}},
            {"id": 4, "variable": {"kind": "flags"}, "origin": {"kind": "unknown", "block": 0x1010, "instruction": 0x1010}}
        ],
        "issues": []
    });
    let listing = listing(&document).unwrap();
    let lines = listing.lines();
    assert_eq!(listing.addr_width, 8);
    let text = lines.join("\n");
    assert!(
        text.contains("00001000      x0#1 = ƒ(x0#0)  ; effect 0"),
        "{text}"
    );
    assert!(
        text.contains("00001010      x0#2 = φ(x0#1 from 0x1000, x0#0)"),
        "{text}"
    );
    assert!(text.contains("00001010      use(x0#2, x1#0)"), "{text}");
    assert!(text.contains("00001010      clobber flags#0"), "{text}");
    assert!(!text.contains("4096") && !text.contains("4112"), "{text}");
}

#[test]
fn hir_is_absent_once_the_engine_says_so() {
    let hir = read("ls_100000700_hir", SemanticKind::Hir);
    assert!(!has_document(SemanticKind::Hir, Some(&hir)), "{hir:?}");
    // Before any reply, and for documents that exist, the view stays.
    assert!(has_document(SemanticKind::Hir, None));
    let ir = read("ls_100000700_ir", SemanticKind::Ir);
    assert!(has_document(SemanticKind::Ir, Some(&ir)));
    // A transport failure is not an absent document.
    let failed: Result<SemanticDocument, String> = Err("engine stopped".into());
    assert!(has_document(SemanticKind::Hir, Some(&failed)));
}

#[test]
fn unknown_documents_and_raw_mode_show_the_json() {
    let document = read("ls_100000700_ir", SemanticKind::Ir).unwrap();
    let listing = listing_of_lines(&document.lines).unwrap();
    assert!(matches!(
        content(&document, Some(&listing), false),
        Content::Listing(_)
    ));
    match content(&document, Some(&listing), true) {
        Content::Json(lines) => assert!(
            lines
                .iter()
                .any(|line| line.contains("\"schema_version\": 60"))
        ),
        other => panic!("{other:?}"),
    }
    assert!(super::listing(&json!({"schema_version": 1, "values": []})).is_none());
}

// ---- Through egui ----------------------------------------------------------

fn ctx() -> Context {
    let ctx = Context::default();
    crate::theme::install(&ctx);
    ctx
}

fn input(events: Vec<egui::Event>) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 600.0))),
        events,
        ..Default::default()
    }
}

/// One frame: the texts drawn and where, and what a click selected.
fn frame(
    ctx: &Context,
    document: &SemanticDocument,
    events: Vec<egui::Event>,
) -> (Vec<(String, Rect)>, Option<u64>) {
    let mut clicked = None;
    let mut out = ctx.run_ui(input(events), |ui| {
        clicked = show_with(ui, document, Some(0x1_0000_0704));
    });
    out.textures_delta.clear();
    let texts = out
        .shapes
        .iter()
        .filter_map(|clipped| match &clipped.shape {
            egui::Shape::Text(text) => Some((
                text.galley.text().to_owned(),
                text.galley.rect.translate(text.pos.to_vec2()),
            )),
            _ => None,
        })
        .collect();
    (texts, clicked)
}

fn click(ctx: &Context, document: &SemanticDocument, at: Pos2) -> Option<u64> {
    let press = |pressed| egui::Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    frame(ctx, document, vec![egui::Event::PointerMoved(at)]);
    frame(ctx, document, vec![press(true)]);
    frame(ctx, document, vec![press(false)]).1
}

#[test]
fn the_raw_toggle_shows_the_json_and_rows_select_instructions() {
    let ctx = ctx();
    let document = read("ls_100000700_ir", SemanticKind::Ir).unwrap();
    let (texts, _) = frame(&ctx, &document, vec![]);
    let (_, row) = texts
        .iter()
        .find(|(text, _)| text.ends_with("x1 = add x1, 0x68"))
        .unwrap_or_else(|| panic!("{texts:?}"));
    assert!(
        !texts
            .iter()
            .any(|(text, _)| text.contains("schema_version"))
    );
    // A click on a row selects its instruction.
    assert_eq!(click(&ctx, &document, row.center()), Some(0x1_0000_0704));

    let (texts, _) = frame(&ctx, &document, vec![]);
    let (_, toggle) = texts
        .iter()
        .find(|(text, _)| text == RAW_LABEL)
        .unwrap_or_else(|| panic!("{texts:?}"));
    click(&ctx, &document, toggle.center());
    let (texts, _) = frame(&ctx, &document, vec![]);
    assert!(
        texts.iter().any(|(text, _)| text.contains("\"blocks\": [")),
        "{texts:?}"
    );
    assert!(
        !texts
            .iter()
            .any(|(text, _)| text.ends_with("x1 = add x1, 0x68"))
    );
    // And back.
    click(&ctx, &document, toggle.center());
    let (texts, _) = frame(&ctx, &document, vec![]);
    assert!(
        texts
            .iter()
            .any(|(text, _)| text.ends_with("x1 = add x1, 0x68"))
    );
}

#[test]
fn an_absent_document_shows_the_reason_without_an_empty_json_action() {
    let document = SemanticDocument::read_error(
        SemanticKind::Hir,
        "read_semantic_document: this decompilation artifact has no HIR document".into(),
    )
    .unwrap();
    let (shown, _) = frame(&ctx(), &document, vec![]);
    assert!(shown.iter().any(|(s, _)| s == "Unsupported"), "{shown:?}");
    assert!(
        shown
            .iter()
            .any(|(s, _)| s.contains("This decompilation artifact has no HIR document")),
        "{shown:?}"
    );
    assert!(
        !shown
            .iter()
            .any(|(s, _)| s.contains("read_semantic_document") || s == RAW_LABEL)
    );
    assert!(
        document
            .message
            .as_deref()
            .unwrap()
            .starts_with("read_semantic_document:")
    );
}

#[test]
fn the_header_reads_saved_document_in_muted_text() {
    let ctx = ctx();
    let document = read("ls_100000700_ssa", SemanticKind::Ssa).unwrap();
    let mut out = ctx.run_ui(input(vec![]), |ui| {
        show(ui, &document);
    });
    out.textures_delta.clear();
    let meta = out
        .shapes
        .iter()
        .find_map(|clipped| match &clipped.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("Saved document") => {
                Some(text.clone())
            }
            _ => None,
        })
        .expect("the saved document meta");
    let color = meta.galley.job.sections[0].format.color;
    assert_eq!(color, palette().text_muted);
    assert_ne!(color, palette().inferred);
    assert!(
        meta.galley.text().contains("schema 9"),
        "{}",
        meta.galley.text()
    );
}
