//! Linked i386 ELF images with a named leaf separate from the process entry.
//! The fixtures and the CLI's C output are data only.

use std::{
    fs,
    process::{Command, Output},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zword::decompile::{
    SourceLine, confidence::Confidence, origin::Basis, provenance::Provenance, summary::ParamPlace,
    tokens::TokenKind,
};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const PROBE: u32 = 0x0804_8108;
const ADDRESS: &str = "0x8048108";
// mov eax, [esp+4]; optionally add eax, [esp+8]; ret
const ONE: &[u8] = &[0x8b, 0x44, 0x24, 4, 0xc3];
const TWO: &[u8] = &[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc3];

fn elf(code: &[u8]) -> Vec<u8> {
    let mut image = fixtures::elf32();
    // Leave e_entry and the ret at 0x8048100 alone. Extend .text up to
    // the end of probe, before .rodata at file offset 0x120.
    assert!(code.len() <= 0x18);
    image[0x108..0x108 + code.len()].copy_from_slice(code);
    let size = code.len() as u32;
    image[0x23c..0x240].copy_from_slice(&(8 + size).to_le_bytes());
    // Reuse .symtab[1] (GLOBAL FUNC) and its name in .strtab.
    image[0x154..0x158].copy_from_slice(&PROBE.to_le_bytes());
    image[0x158..0x15c].copy_from_slice(&size.to_le_bytes());
    image[0x161..0x166].copy_from_slice(b"probe");
    image
}

struct Cli {
    scratch: fixtures::Scratch,
}

impl Cli {
    fn new() -> Self {
        Self {
            scratch: fixtures::Scratch::new("elf-words"),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_zword"))
            .current_dir(&self.scratch.0)
            .args(args)
            .args(["--store", "store"])
            .answer()
            .expect("running zword")
    }

    fn stdout(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.stdout(args)).expect("JSON reply")
    }

    fn decompile(&self, image: &[u8]) -> Value {
        let path = fixtures::write(&self.scratch.0, image);
        self.json(&["decompile", path.to_str().unwrap(), ADDRESS])
    }

    fn page(&self, id: &str, pin: &str) -> Value {
        let page = self.json(&["read-decompilation", id, ADDRESS, pin]);
        assert_eq!(page["artifact_id"], pin);
        assert_eq!(page["address"], PROBE);
        assert!(page["next_offset"].is_null());
        page
    }

    fn ssa(&self, id: &str, pin: &str) -> Provenance {
        let doc = self.json(&["read-semantic-document", id, ADDRESS, pin, "ssa"]);
        assert_eq!(doc["artifact_id"], pin);
        assert!(doc["next_offset"].is_null());
        let bytes = STANDARD
            .decode(doc["data_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            doc["document_sha256"],
            format!("{:x}", Sha256::digest(&bytes))
        );
        serde_json::from_slice(&bytes).unwrap()
    }
}

fn assert_words(reply: &Value, page: &Value, ssa: &Provenance, count: usize) {
    assert_eq!(reply["detail"], "brief");
    assert_eq!(reply["status"], "complete");
    assert_eq!(reply["complete_text"], true);
    for key in ["status", "ir_status", "ssa_status"] {
        assert_eq!(page[key], "complete");
    }
    assert_eq!(page["boundary_confidence"], "verified");
    assert_eq!(page["unknown_count"], 0);
    assert_eq!(page["coverage"]["recorded_instructions"], count + 1);
    assert_eq!(page["coverage"]["rendered_exact"], count + 1);
    assert_eq!(page["confidence"], reply["decompilation"]["confidence"]);
    assert_eq!(page["confidence"]["min"], "low");
    assert_eq!(page["confidence"]["abi_assumed_calls"], 0);
    assert_eq!(page["confidence"]["alias_assumptions"], 0);
    assert_eq!(page["library_types"]["basis"], "inferred");
    assert_eq!(page["library_types"]["counts"]["parameters"], count);
    assert_eq!(page["library_types"]["counts"]["typed_parameters"], 0);

    let summary = ssa.summary.as_ref().unwrap();
    assert_eq!(summary.entry, u64::from(PROBE));
    assert_eq!(summary.name.as_deref(), Some("probe"));
    assert_eq!(summary.return_register.as_deref(), Some("eax"));
    assert_eq!(summary.stack_pop_bytes, Some(0));
    assert!(summary.convention.is_none());
    assert_eq!(summary.params.len(), count);
    assert_eq!(ssa.confidence.as_ref().unwrap().min, Confidence::Low);

    let lines: Vec<SourceLine> = serde_json::from_value(page["lines"].clone()).unwrap();
    let text: String = lines
        .iter()
        .map(|line| format!("{}\n", line.text))
        .collect();
    assert_eq!(reply["pseudocode"], text);
    let [note, header, body, end] = &lines[..] else {
        panic!("unexpected lines: {text}");
    };
    assert!(
        note.text
            .starts_with("// assumes: inferred 32-bit stack words"),
        "{text}"
    );
    assert!(note.text.contains("entry ESP"), "{text}");
    assert_eq!(end.text, "}");
    let (args, expr) = match count {
        1 => ("uint32_t stack_4", "stack_4"),
        2 => ("uint32_t stack_4, uint32_t stack_8", "stack_4 + stack_8"),
        _ => panic!("unexpected fixture"),
    };
    assert_eq!(header.text, format!("uint64_t probe({args}) {{"));
    assert_eq!(body.text, format!("    return {expr};"));

    // A header is an assumption. Each use must still trace back to
    // the instruction that actually read the word.
    for (index, param) in summary.params.iter().enumerate() {
        let offset = 4 * (index as u32 + 1);
        assert_eq!(param.place, ParamPlace::Stack { offset });
        assert_eq!(param.name, format!("stack_{offset}"));
        assert_eq!(param.confidence, Confidence::Low);
        for (line, origins) in [(header, vec![]), (body, vec![index as u32])] {
            let token = line
                .tokens
                .iter()
                .find(|token| {
                    let start = token.start as usize;
                    line.text[start..start + usize::from(token.len)] == param.name
                })
                .expect("stack word token");
            assert_eq!(token.kind, TokenKind::Param);
            assert_eq!(token.basis, Basis::Assumed);
            assert!(!token.origin_truncated);
            assert_eq!(ssa.members(token.origin), origins);
        }
        assert_eq!(
            ssa.instructions[index],
            (u64::from(PROBE) + 4 * index as u64, 4, 0)
        );
    }
}

#[test]
fn an_incoming_word_is_not_a_saved_pointer_parameter() {
    let cli = Cli::new();
    let before = cli.decompile(&elf(ONE));
    let id = before["binary_id"].as_str().unwrap();
    let pin = before["decompilation"]["artifact_id"].as_str().unwrap();
    let page = cli.page(id, pin);
    assert_words(&before, &page, &cli.ssa(id, pin), 1);

    // Even with matching arity, renaming the header alone would leave an
    // undeclared stack_4 in the body and claim a pointer we never proved.
    let applied = cli.json(&[
        "types-apply",
        id,
        "--address",
        ADDRESS,
        "--signature",
        "uint32_t *probe(uint32_t *provided)",
    ]);
    assert_eq!(applied["stored"], true);
    assert_eq!(applied["status"], "partial");
    let typed = cli.json(&["decompile", id, ADDRESS]);
    assert_eq!(typed["status"], "partial");
    assert_eq!(typed["analysis_status"], "complete");
    assert_eq!(typed["types"]["partial"], true);
    let signature = &typed["types"]["signature"];
    assert_eq!(signature["header_rewritten"], false);
    assert!(
        signature["withheld"]
            .as_str()
            .unwrap()
            .contains("inferred i386 entry stack words")
    );
    assert_eq!(typed["pseudocode"], before["pseudocode"]);
    let plain = cli.json(&["decompile", id, ADDRESS, "--no-types"]);
    assert_eq!(plain["status"], "complete");
    assert_eq!(plain["pseudocode"], before["pseudocode"]);
    assert_eq!(plain["decompilation"], before["decompilation"]);
    assert_eq!(cli.page(id, pin), page);
}

#[test]
fn the_same_words_survive_sweep_resume_c_export_and_detached_reads() {
    let cli = Cli::new();
    let mut image = elf(TWO);
    image[16..18].copy_from_slice(&3_u16.to_le_bytes()); // ET_DYN
    image[7] = 3; // ELFOSABI_GNU
    let before = cli.decompile(&image);
    let id = before["binary_id"].as_str().unwrap();
    let pin = before["decompilation"]["artifact_id"].as_str().unwrap();
    let page = cli.page(id, pin);
    let ssa = cli.ssa(id, pin);
    assert_words(&before, &page, &ssa, 2);

    let plan = cli.json(&["sweep-prepare", id]);
    let sweep = plan["sweep_id"].as_str().unwrap();
    assert_eq!(plan["candidate_count"], 2);
    let first = cli.json(&["sweep-run", id, sweep, "--max-candidates", "1"]);
    assert_eq!(first["pending"], 1);
    let done = cli.json(&["sweep-run", id, sweep, "--all", "--workers", "1"]);
    assert_eq!(done["stop_reason"], "finished");
    assert_eq!(done["progress"]["complete"], 2);
    let saved = cli.json(&["sweep-page", id, sweep]);
    let row = &saved["entries"][1]["result"];
    assert_eq!(row["address"], PROBE);
    assert_eq!(row["status"], "complete");
    assert_eq!(row["graph_artifact_id"], page["graph_artifact_id"]);
    // The sweep and the targeted view can pin different output schemas.
    let swept = row["decompilation_artifact_id"].as_str().unwrap();
    let sweep_page = cli.page(id, swept);
    assert_eq!(sweep_page["lines"], page["lines"]);
    assert_eq!(sweep_page["coverage"], page["coverage"]);
    assert_eq!(cli.ssa(id, swept), ssa);

    let c = cli.stdout(&["decompile", id, "probe", "--emit-c"]);
    let header = c
        .strip_suffix(before["pseudocode"].as_str().unwrap())
        .expect("exact text");
    assert!(header.contains("architecture: i386"));
    assert!(!header.contains("extern "), "{header}");
    let again = cli.json(&["decompile", id, ADDRESS]);
    assert_eq!(again["decompilation"], before["decompilation"]);
    assert_eq!(again["pseudocode"], before["pseudocode"]);
    assert_eq!(cli.json(&["sweep-page", id, sweep]), saved);

    let snapshot = zword::store::open_snapshot(&cli.scratch.0.join("store"), id).unwrap();
    fs::rename(snapshot, cli.scratch.0.join("detached")).unwrap();
    assert_eq!(cli.json(&["sweep-prepare", id])["sweep_id"], sweep);
    assert_eq!(cli.page(id, pin), page);
    assert_eq!(cli.page(id, swept), sweep_page);
    assert_eq!(cli.ssa(id, pin), ssa);
    assert_eq!(cli.ssa(id, swept), ssa);
}

#[test]
fn a_detached_graph_cannot_pin_a_fallback_over_a_future_word_summary() {
    let cli = Cli::new();
    let analyze = |code: &[u8]| {
        let path = fixtures::write(&cli.scratch.0, &elf(code));
        cli.json(&["analyze", path.to_str().unwrap(), "--address", ADDRESS])
    };
    let store = cli.scratch.0.join("store");
    let detached = cli.scratch.0.join("detached");
    let graph = analyze(TWO);
    let id = graph["binary_id"].as_str().unwrap();
    let graph_pin = graph["artifact_id"].as_str().unwrap();
    let snapshot = zword::store::open_snapshot(&store, id).unwrap();
    let pinned = [
        "decompile-id",
        id,
        "--address",
        ADDRESS,
        "--graph-artifact-id",
        graph_pin,
    ];
    let requests = [pinned.as_slice(), &pinned[..4]];

    // Every request is a fresh process. With only a graph, neither form
    // can answer whether this was an ordinary named function.
    fs::rename(&snapshot, &detached).unwrap();
    for args in requests {
        let miss = cli.run(args);
        assert_eq!(miss.status.code(), Some(1), "{args:?}: {miss:?}");
        let error: Value = serde_json::from_slice(&miss.stdout).expect("JSON error");
        assert_eq!(error["status"], "error");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("ELF i386 stack evidence requires the snapshot of the pinned graph"),
            "{error}"
        );
    }
    fs::rename(&detached, &snapshot).unwrap();

    let saved = cli.json(&pinned);
    assert_eq!(saved["graph_artifact_id"], graph_pin);
    let pin = saved["artifact_id"].as_str().unwrap();
    let page = cli.page(id, pin);
    let ssa = cli.ssa(id, pin);
    let view = cli.json(&["decompile", id, ADDRESS]);
    assert_eq!(view["decompilation"]["artifact_id"], pin);
    assert_words(&view, &page, &ssa, 2);

    // A verified result is sufficient for either request while detached.
    fs::rename(&snapshot, &detached).unwrap();
    for args in requests {
        assert_eq!(cli.json(args), saved);
    }
    assert_eq!(cli.page(id, pin), page);
    assert_eq!(cli.ssa(id, pin), ssa);
    fs::rename(&detached, &snapshot).unwrap();
    for args in requests {
        assert_eq!(cli.json(args), saved);
    }
    assert_eq!(cli.page(id, pin), page);
    assert_eq!(cli.ssa(id, pin), ssa);

    // Neither a lone +8 load nor a store to +4 needs incoming-word
    // evidence. A graph alone still works for both.
    for (code, expected) in [
        (
            [0x8b, 0x44, 0x24, 8, 0xc3],
            "    return *(uint32_t*)(esp + 8);",
        ),
        (
            [0x89, 0x44, 0x24, 4, 0xc3],
            "    *(uint32_t*)(esp + 4) = eax;",
        ),
    ] {
        let graph = analyze(&code);
        let id = graph["binary_id"].as_str().unwrap();
        let graph_pin = graph["artifact_id"].as_str().unwrap();
        let snapshot = zword::store::open_snapshot(&store, id).unwrap();
        fs::rename(&snapshot, &detached).unwrap();
        let plain = cli.json(&[
            "decompile-id",
            id,
            "--address",
            ADDRESS,
            "--graph-artifact-id",
            graph_pin,
        ]);
        assert_eq!(plain["status"], "complete");
        let pin = plain["artifact_id"].as_str().unwrap();
        assert_eq!(cli.page(id, pin)["lines"][1]["text"], expected);
        assert!(cli.ssa(id, pin).summary.unwrap().params.is_empty());
        fs::rename(&detached, &snapshot).unwrap();
    }
}

#[test]
fn uncertain_or_conflicting_uses_leave_the_parameter_list_empty() {
    let cli = Cli::new();
    let cases: &[(&str, &[u8])] = &[
        ("return address", &[0x8b, 0x04, 0x24, 0xc3]),
        ("gap", &[0x8b, 0x44, 0x24, 8, 0xc3]),
        ("dead load", &[0x8b, 0x44, 0x24, 4, 0x31, 0xc0, 0xc3]),
        ("entry ecx", &[0x8b, 0x44, 0x24, 4, 0x01, 0xc8, 0xc3]),
        ("ret 4", &[0x8b, 0x44, 0x24, 4, 0xc2, 4, 0]),
        ("ret 0", &[0x8b, 0x44, 0x24, 4, 0xc2, 0, 0]),
        ("unbalanced push", &[0x50, 0x8b, 0x44, 0x24, 8, 0xc3]),
        ("ebp frame", &[0x55, 0x89, 0xe5, 0x8b, 0x45, 8, 0x5d, 0xc3]),
        ("DS override", &[0x3e, 0x8b, 0x44, 0x24, 4, 0xc3]),
        ("byte load", &[0x0f, 0xb6, 0x44, 0x24, 4, 0xc3]),
        (
            "overlapping read",
            &[
                0x8b, 0x44, 0x24, 4, 0x0f, 0xb7, 0x4c, 0x24, 5, 0x01, 0xc8, 0xc3,
            ],
        ),
        (
            "byte store",
            &[0x8b, 0x44, 0x24, 4, 0x88, 0x44, 0x24, 5, 0xc3],
        ),
        (
            "branch",
            &[0x8b, 0x44, 0x24, 4, 0x85, 0xc0, 0x74, 1, 0x40, 0xc3],
        ),
    ];
    for (reason, code) in cases {
        let view = cli.decompile(&elf(code));
        assert_eq!(view["status"], "complete", "{reason}: {view}");
        let text = view["pseudocode"].as_str().unwrap();
        assert!(
            text.lines().any(|line| line == "uint64_t probe() {"),
            "{reason}: {text}"
        );
        // `add eax, ecx` reads ECX as the function received it. A line says so,
        // and the header does not declare the register.
        let told = "ecx is read as the function received it, and is not declared as a parameter";
        assert_eq!(
            text.contains(told),
            *reason == "entry ecx",
            "{reason}: {text}"
        );
        assert!(!text.contains("stack_"), "{reason}: {text}");
        assert_eq!(
            view["decompilation"]["confidence"]["min"], "high",
            "{reason}"
        );
    }

    // A direct call back to the process entry has unmodeled ABI effects.
    let call = cli.decompile(&elf(&[
        0x8b, 0x44, 0x24, 4, 0xe8, 0xef, 0xff, 0xff, 0xff, 0xc3,
    ]));
    assert_eq!(call["status"], "partial");
    let text = call["pseudocode"].as_str().unwrap();
    assert!(text.starts_with("void probe() {"), "{text}");
    assert!(text.contains("unknown arguments"), "{text}");
    assert!(!text.contains("stack_"), "{text}");
}

#[test]
fn identical_bytes_need_an_ordinary_unambiguous_function() {
    let cli = Cli::new();
    let mut process = elf(ONE);
    process[24..28].copy_from_slice(&PROBE.to_le_bytes());
    let mut go = elf(ONE);
    // Append .gopclntab to .shstrtab and give .rodata that name. Even
    // without valid Go function rows, the section is a runtime marker.
    let names = 0x1b0;
    let size = 0x200 + 8 * 40 + 20;
    let end = u32::from_le_bytes(go[size..size + 4].try_into().unwrap());
    let marker = b".gopclntab\0";
    let start = names + end as usize;
    go[start..start + marker.len()].copy_from_slice(marker);
    go[size..size + 4].copy_from_slice(&(end + marker.len() as u32).to_le_bytes());
    go[0x250..0x254].copy_from_slice(&end.to_le_bytes());
    let mut alias = elf(ONE);
    // Change the undefined .dynsym[1] into a second name for probe.
    alias.copy_within(0x154..0x160, 0x184);
    alias[0x191..0x196].copy_from_slice(b"alias");
    let mut no_size = elf(ONE);
    no_size[0x158..0x15c].fill(0);
    let mut ifunc = elf(ONE);
    ifunc[0x15c] = 0x1a; // STB_GLOBAL | STT_GNU_IFUNC
    for (reason, image) in [
        ("process", process),
        ("Go marker", go),
        ("alias", alias),
        ("unsized", no_size),
        ("ifunc", ifunc),
    ] {
        let view = cli.decompile(&image);
        assert_eq!(view["status"], "complete", "{reason}: {view}");
        let text = view["pseudocode"].as_str().unwrap();
        assert!(
            text.ends_with("() {\n    return *(uint32_t*)(esp + 4);\n}\n"),
            "{reason}: {text}"
        );
        assert_eq!(view["decompilation"]["confidence"]["min"], "high");
    }
}

#[test]
fn pe_keeps_its_own_convention_and_return_width() {
    let cli = Cli::new();
    // Convert the fixture to PE32 with the same two-word leaf. Its
    // optional header is 16 bytes shorter and the section rows follow it.
    let mut pe = fixtures::pe64_sections(TWO, &[0]);
    pe[0x84..0x86].copy_from_slice(&0x14c_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xe0_u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x102_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x10b_u16.to_le_bytes());
    pe[0xb0..0xb4].copy_from_slice(&0x2000_u32.to_le_bytes());
    pe[0xb4..0xb8].copy_from_slice(&0x400000_u32.to_le_bytes());
    pe[0x104..0x108].fill(0);
    pe[0xf4..0xf8].copy_from_slice(&16_u32.to_le_bytes());
    pe.copy_within(0x188..0x1d8, 0x178);
    pe[0x1c8..0x1d8].fill(0);

    let input = fixtures::write(&cli.scratch.0, &pe);
    let view = cli.json(&["decompile", input.to_str().unwrap(), "--entry"]);
    assert_eq!(view["status"], "complete");
    assert_eq!(view["decompilation"]["confidence"]["min"], "high");
    assert_eq!(
        view["pseudocode"],
        "uint32_t sub_401000(uint32_t stack_4, uint32_t stack_8) {\n    return stack_4 + stack_8;\n}\n"
    );
}
