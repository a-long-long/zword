//! Data-flow answers on hand-encoded fixtures. Every expected address and
//! value below is a literal of the tables here, not output of the tool.

use std::path::{Path, PathBuf};

use super::*;
use crate::lookup::OpenedImage;
use crate::onecall::{Detail, Session, Subject};
use crate::strings::{fixtures, import_fixture};

#[path = "../../tests/common/onecall_fixtures.rs"]
mod onecall_fixtures;

/// SysV x86-64 code mapped at 0x1000 by `fixtures::elf64_code`.
///
/// | address | bytes          | instruction                      |
/// |---------|----------------|----------------------------------|
/// | 0x1000  | bf 05 00 00 00 | mov edi, 5                       |
/// | 0x1005  | be 07 00 00 00 | mov esi, 7                       |
/// | 0x100a  | e8 11 00 00 00 | call 0x1020 (ends 0x100f)        |
/// | 0x100f  | 48 89 c7       | mov rdi, rax                     |
/// | 0x1012  | e8 09 00 00 00 | call 0x1020 (ends 0x1017)        |
/// | 0x1017  | c3             | ret                              |
/// | 0x1018  | cc x 8         | padding                          |
/// | 0x1020  | 48 8d 04 37    | lea rax, [rdi+rsi]               |
/// | 0x1024  | 31 f6          | xor esi, esi                     |
/// | 0x1026  | c3             | ret                              |
///
/// The callee overwrites rsi, so rsi at the second call is not 7.
fn sysv_code() -> Vec<u8> {
    let mut code = vec![
        0xbf, 0x05, 0x00, 0x00, 0x00, // mov edi, 5
        0xbe, 0x07, 0x00, 0x00, 0x00, // mov esi, 7
        0xe8, 0x11, 0x00, 0x00, 0x00, // call 0x1020
        0x48, 0x89, 0xc7, // mov rdi, rax
        0xe8, 0x09, 0x00, 0x00, 0x00, // call 0x1020
        0xc3, // ret
    ];
    code.extend_from_slice(&[0xcc; 8]);
    code.extend_from_slice(&[0x48, 0x8d, 0x04, 0x37, 0x31, 0xf6, 0xc3]);
    code
}

fn opener<'a>(
    root: &'a Path,
    binary_id: &'a str,
) -> impl Fn() -> Result<(PathBuf, OpenedImage)> + 'a {
    move || {
        let snapshot = store::open_snapshot(root, binary_id)?;
        let image = lookup::open_image(&snapshot, |path| {
            crate::native_view::ImageSource::resolve_in_store(root, path)
        })?;
        Ok((snapshot, image))
    }
}

/// Run `task` on a session over a fresh store holding `bytes`.
fn with_session<T>(name: &str, bytes: &[u8], task: impl FnOnce(&Session<'_>) -> T) -> T {
    let scratch = fixtures::Scratch::new(name);
    let binary_id = import_fixture(&scratch.0, bytes);
    let open = opener(&scratch.0, &binary_id);
    let mut session = Session::new(&scratch.0, &binary_id, &open);
    session.budget = super::super::Budget::new(Some(60_000));
    task(&session)
}

fn kinds(answer: &Value, key: &str) -> Vec<String> {
    answer[key]
        .as_array()
        .unwrap_or_else(|| panic!("no {key} in {answer}"))
        .iter()
        .map(|row| row["kind"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[test]
fn arm32_dataflow_tracks_definition_edits_and_saved_graphs() -> Result<()> {
    use crate::{
        annotations::{Source, tools::Writer},
        arm32::ArmMode::{Arm, Thumb},
        function_definitions::{self, Requested},
        onecall,
    };

    // The entry now returns immediately. At the next word A32 sees MOV R4,
    // MOV R0, #7, BL to the entry, BX LR. Thumb returns at the first halfword.
    const SLOT: u64 = 0x100ac;
    let mut bytes = include_bytes!("../../tests/fixtures/arm32_modes/cortex-a.elf").to_vec();
    let words = [
        0xe12fff1e_u32,
        0xe3a04770,
        0xe3a00007,
        0xebfffffb,
        0xe12fff1e,
    ];
    for (i, word) in words.into_iter().enumerate() {
        let offset = 0xa8 + 4 * i;
        bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    let scratch = fixtures::Scratch::new("dataflow-arm-mode");
    let binary = import_fixture(&scratch.0, &bytes);
    let open = opener(&scratch.0, &binary);
    let new_session = || Session::new(&scratch.0, &binary, &open);
    let define = |mode| -> Result<()> {
        let edit = function_definitions::define(
            &new_session(),
            &[Requested {
                address: hex(SLOT | u64::from(mode == Thumb)),
                name: None,
            }],
            false,
            &Writer {
                by: Source::User,
                ..Default::default()
            },
        )?;
        assert_eq!(edit["defined"], 1, "{edit}");
        Ok(())
    };
    let decompile = || {
        onecall::answered(&new_session(), |session| {
            onecall::decompile(session, &Subject::Address(SLOT), Default::default())
        })
    };
    let origin = |at| {
        onecall::answered(&new_session(), |session| {
            value_origin(session, at, &OriginWhat::Return, Detail::Full)
        })
    };
    let uses = |at| {
        onecall::answered(&new_session(), |session| {
            value_uses(session, at, UsesWhat::Param(1), 0, 4, Detail::Full)
        })
    };

    define(Arm)?;
    let arm = decompile();
    define(Thumb)?;
    let thumb = decompile();
    assert_ne!(
        arm["graph"]["artifact_id"], thumb["graph"]["artifact_id"],
        "{arm} {thumb}"
    );

    // First SSA lookup, with both saved graphs present and A32 longer.
    let first = origin(SLOT);
    assert_eq!(
        first["analysis"]["graph_artifact_id"], thumb["graph"]["artifact_id"],
        "{first}"
    );
    assert_eq!(first["returns"], json!([hex(SLOT)]));
    define(Arm)?;
    let callers = onecall::answered(&new_session(), |session| {
        caller_args(session, &Subject::Address(0x100a8), 1, 0, 8, Detail::Full)
    });
    assert_eq!(
        callers["call_sites"][0]["call_site"],
        hex(SLOT + 8),
        "{callers}"
    );
    assert_eq!(
        callers["call_sites"][0]["sources"][0]["value"], "0x7",
        "{callers}"
    );
    for answer in [origin(SLOT + 4), uses(SLOT + 4)] {
        assert_eq!(
            answer["analysis"]["graph_artifact_id"], arm["graph"]["artifact_id"],
            "{answer}"
        );
    }

    // Both SSA graphs have been prepared in this process. Only A32 owns +4.
    define(Thumb)?;
    for answer in [origin(SLOT + 4), uses(SLOT + 4)] {
        assert_eq!(answer["status"], "not_found", "{answer}");
        assert_eq!(answer["reason"], "not_in_recovered_graph", "{answer}");
    }
    assert_eq!(
        origin(SLOT)["analysis"]["decompilation_artifact_id"],
        thumb["decompilation"]["artifact_id"]
    );
    Ok(())
}

#[test]
fn what_arguments_are_parsed_and_bounded() {
    assert_eq!(OriginWhat::parse("arg:1").unwrap(), OriginWhat::Arg(1));
    assert_eq!(OriginWhat::parse("arg:32").unwrap(), OriginWhat::Arg(32));
    assert_eq!(OriginWhat::parse("return").unwrap(), OriginWhat::Return);
    assert_eq!(OriginWhat::parse("target").unwrap(), OriginWhat::Target);
    assert_eq!(OriginWhat::parse("store").unwrap(), OriginWhat::Store);
    assert_eq!(
        OriginWhat::parse("store_address").unwrap(),
        OriginWhat::StoreAddress
    );
    assert_eq!(
        OriginWhat::parse("reg:RDI").unwrap(),
        OriginWhat::Register("rdi".to_owned())
    );
    for bad in [
        "",
        "arg:",
        "arg:0",
        "arg:33",
        "arg:-1",
        "arg:1x",
        "arg:99999999999999999999",
        "reg:",
        "reg:r d i",
        "reg:abcdefghijklmnopq",
        "reg:%rax",
        "param:1",
        "returns",
    ] {
        assert!(OriginWhat::parse(bad).is_err(), "{bad} was accepted");
    }
    assert!(OriginWhat::parse(&"a".repeat(65)).is_err());
    assert_eq!(UsesWhat::parse("param:2").unwrap(), UsesWhat::Param(2));
    assert_eq!(UsesWhat::parse("result").unwrap(), UsesWhat::Result);
    for bad in ["", "param:0", "param:33", "arg:1", "results", "param:"] {
        assert!(UsesWhat::parse(bad).is_err(), "{bad} was accepted");
    }
}

#[test]
fn backward_answers_on_sysv_code() {
    with_session(
        "dataflow-sysv",
        &fixtures::elf64_code(&sysv_code()),
        |session| {
            // Argument 1 of the first call is the constant 5.
            let first = value_origin(session, 0x100a, &OriginWhat::Arg(1), Detail::Full).unwrap();
            assert_eq!(kinds(&first, "sources"), ["constant"], "{first}");
            assert_eq!(first["sources"][0]["value"], "0x5", "{first}");

            // Argument 2 of the first call is the constant 7.
            let second = value_origin(session, 0x100a, &OriginWhat::Arg(2), Detail::Brief).unwrap();
            assert_eq!(second["sources"][0]["value"], "0x7", "{second}");

            // Argument 1 of the second call is what the first call returned.
            let chained = value_origin(session, 0x1012, &OriginWhat::Arg(1), Detail::Full).unwrap();
            assert_eq!(kinds(&chained, "sources"), ["call_result"], "{chained}");
            assert_eq!(chained["sources"][0]["call_site"], "0x100a", "{chained}");

            // rsi after the first call is clobbered: never a complete answer
            // and never the stale constant 7.
            let clobbered =
                value_origin(session, 0x1012, &OriginWhat::Arg(2), Detail::Full).unwrap();
            assert_ne!(clobbered["status"], "complete", "{clobbered}");
            assert!(
                !clobbered.to_string().contains("\"value\":\"0x7\""),
                "{clobbered}"
            );

            // The callee returns parameter 1 plus parameter 2.
            let returned =
                value_origin(session, 0x1026, &OriginWhat::Return, Detail::Full).unwrap();
            let mut parameters: Vec<u64> = returned["sources"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["kind"] == "parameter")
                .map(|row| row["index"].as_u64().unwrap())
                .collect();
            parameters.sort_unstable();
            assert_eq!(parameters, [1, 2], "{returned}");

            // The caller returns what the second call returned.
            let outer = value_origin(session, 0x1017, &OriginWhat::Return, Detail::Brief).unwrap();
            assert_eq!(kinds(&outer, "sources"), ["call_result"], "{outer}");
            assert_eq!(outer["sources"][0]["call_site"], "0x1012", "{outer}");

            // A direct call's target is encoded.
            let target = value_origin(session, 0x100a, &OriginWhat::Target, Detail::Brief).unwrap();
            assert_eq!(target["sources"][0]["value"], "0x1020", "{target}");
        },
    );
}

#[test]
fn forward_and_caller_answers_on_sysv_code() {
    with_session(
        "dataflow-sysv-forward",
        &fixtures::elf64_code(&sysv_code()),
        |session| {
            // The first call's result becomes argument 1 of the second call.
            let uses = value_uses(session, 0x100a, UsesWhat::Result, 0, 32, Detail::Full).unwrap();
            let rows = uses["uses"].as_array().unwrap();
            assert!(
                rows.iter().any(|row| row["kind"] == "call_argument"
                    && row["at"] == "0x1012"
                    && row["argument"] == 1),
                "{uses}"
            );

            // Parameter 1 of the callee reaches its return.
            let param =
                value_uses(session, 0x1020, UsesWhat::Param(1), 0, 32, Detail::Brief).unwrap();
            assert!(
                kinds(&param, "uses").contains(&"return".to_owned()),
                "{param}"
            );

            // Two direct call sites pass argument 1: the constant 5 and the
            // result of the first call.
            let callers =
                caller_args(session, &Subject::Address(0x1020), 1, 0, 8, Detail::Brief).unwrap();
            assert_eq!(callers["total"], 2, "{callers}");
            let sites = callers["call_sites"].as_array().unwrap();
            assert_eq!(sites[0]["call_site"], "0x100a", "{callers}");
            assert_eq!(sites[0]["sources"][0]["value"], "0x5", "{callers}");
            assert_eq!(sites[1]["call_site"], "0x1012", "{callers}");
            assert_eq!(sites[1]["sources"][0]["kind"], "call_result", "{callers}");

            // Paging: one site per page.
            let page =
                caller_args(session, &Subject::Address(0x1020), 1, 1, 1, Detail::Brief).unwrap();
            assert_eq!(page["call_sites"].as_array().unwrap().len(), 1, "{page}");
            assert_eq!(page["call_sites"][0]["call_site"], "0x1012", "{page}");
            assert!(page["next_offset"].is_null(), "{page}");
        },
    );
}

/// SysV x86-64 code at 0x1000 passing argument 7 on the stack, once with a
/// frame of constant size and once after `sub rsp, rax` with rax returned
/// by a call (a frame of run-time size, as after `__chkstk`; dogfood 4, Q2:
/// notepad's `mov dword [rsp+0x20], 3` before CreateFileW was unknown).
///
/// | address | bytes                | instruction               |
/// |---------|----------------------|---------------------------|
/// | 0x1000  | 48 83 ec 18          | sub rsp, 0x18             |
/// | 0x1004  | c7 04 24 09 00 00 00 | mov dword [rsp], 9        |
/// | 0x100b  | e8 30 00 00 00       | call 0x1040               |
/// | 0x1010  | e8 3b 00 00 00       | call 0x1050 (rax unknown) |
/// | 0x1015  | 48 29 c4             | sub rsp, rax              |
/// | 0x1018  | c7 04 24 0b 00 00 00 | mov dword [rsp], 11       |
/// | 0x101f  | e8 1c 00 00 00       | call 0x1040               |
/// | 0x1024  | c3                   | ret                       |
/// | 0x1040  | 31 c0 c3             | xor eax, eax; ret         |
/// | 0x1050  | 48 8b 07 c3          | mov rax, [rdi]; ret       |
fn stack_argument_code() -> Vec<u8> {
    let mut code = vec![
        0x48, 0x83, 0xec, 0x18, // sub rsp, 0x18
        0xc7, 0x04, 0x24, 0x09, 0x00, 0x00, 0x00, // mov dword [rsp], 9
        0xe8, 0x30, 0x00, 0x00, 0x00, // call 0x1040
        0xe8, 0x3b, 0x00, 0x00, 0x00, // call 0x1050
        0x48, 0x29, 0xc4, // sub rsp, rax
        0xc7, 0x04, 0x24, 0x0b, 0x00, 0x00, 0x00, // mov dword [rsp], 11
        0xe8, 0x1c, 0x00, 0x00, 0x00, // call 0x1040
        0xc3,
    ];
    code.resize(0x40, 0xcc);
    code.extend_from_slice(&[0x31, 0xc0, 0xc3]);
    code.resize(0x50, 0xcc);
    code.extend_from_slice(&[0x48, 0x8b, 0x07, 0xc3]);
    code
}

#[test]
fn stack_arguments_are_read_after_a_frame_of_run_time_size() {
    with_session(
        "dataflow-stack-args",
        &fixtures::elf64_code(&stack_argument_code()),
        |session| {
            let callers =
                caller_args(session, &Subject::Address(0x1040), 7, 0, 8, Detail::Brief).unwrap();
            assert_eq!(callers["total"], 2, "{callers}");
            let sites = callers["call_sites"].as_array().unwrap();
            for (site, (at, value)) in sites.iter().zip([("0x100b", "0x9"), ("0x101f", "0xb")]) {
                assert_eq!(site["call_site"], at, "{callers}");
                assert_eq!(kinds(site, "sources"), ["constant"], "{site}");
                assert_eq!(site["sources"][0]["value"], value, "{site}");
                assert_eq!(site["sources"][0]["bits"], 32, "{site}");
                assert_eq!(site["place"], "stack+0x0", "{site}");
            }
        },
    );
}

#[test]
fn guid_parameters_and_text() {
    // CoCreateInstance(REFCLSID rclsid, LPUNKNOWN, DWORD, REFIID riid, LPVOID *).
    let rclsid = guid_parameter("pe", "CoCreateInstance", 1).unwrap();
    assert!(rclsid.ends_with("rclsid"), "{rclsid}");
    assert!(guid_parameter("pe", "CoCreateInstance", 4).is_some());
    assert_eq!(guid_parameter("pe", "CoCreateInstance", 2), None);
    assert_eq!(guid_parameter("pe", "CoCreateInstance", 3), None);
    // An out-parameter (LPCLSID) is written by the callee, not read.
    assert_eq!(guid_parameter("pe", "CLSIDFromProgID", 2), None);
    assert_eq!(guid_parameter("elf", "CoCreateInstance", 1), None);
    assert_eq!(guid_parameter("pe", "CreateFileW", 1), None);
    // {660b90c8-73a9-4b58-8cae-355b7f55341b} in memory order (shell32,
    // dogfood 4 Q10).
    let bytes = [
        0xc8, 0x90, 0x0b, 0x66, 0xa9, 0x73, 0x58, 0x4b, 0x8c, 0xae, 0x35, 0x5b, 0x7f, 0x55, 0x34,
        0x1b,
    ];
    assert_eq!(guid_text(&bytes), "{660b90c8-73a9-4b58-8cae-355b7f55341b}");
}

#[test]
fn windows_x64_argument_is_a_named_string() {
    let bytes = onecall_fixtures::pe(fixtures::pe64());
    with_session("dataflow-pe", &bytes, |session| {
        // pe_entry: lea rcx, [0x140002000]; call pe_helper. rcx is argument
        // 1 under the Windows x64 convention.
        let answer =
            value_origin(session, 0x1_4000_1007, &OriginWhat::Arg(1), Detail::Full).unwrap();
        assert_eq!(answer["sources"][0]["kind"], "constant", "{answer}");
        assert_eq!(answer["sources"][0]["value"], "0x140002000", "{answer}");
        assert!(
            answer.to_string().contains("Hello from PE"),
            "the string at the address is named: {answer}"
        );
    });
}

#[test]
fn hostile_questions_answer_not_found_or_fail_cleanly() {
    with_session(
        "dataflow-hostile",
        &fixtures::elf64_code(&sysv_code()),
        |session| {
            // No function contains these addresses.
            for at in [0, 0x0fff, 0x1_0000, u64::MAX] {
                let answer = value_origin(session, at, &OriginWhat::Arg(1), Detail::Brief).unwrap();
                assert_eq!(answer["status"], "not_found", "{at:#x}: {answer}");
            }
            // Inside a function, but not an instruction start.
            let middle = value_origin(session, 0x1001, &OriginWhat::Arg(1), Detail::Brief).unwrap();
            assert_eq!(middle["status"], "not_found", "{middle}");
            // Not a call.
            let not_call =
                value_origin(session, 0x1000, &OriginWhat::Arg(1), Detail::Brief).unwrap();
            assert_eq!(not_call["status"], "not_found", "{not_call}");
            let not_call =
                value_uses(session, 0x1000, UsesWhat::Result, 0, 8, Detail::Brief).unwrap();
            assert_eq!(not_call["status"], "not_found", "{not_call}");
            // Not a store.
            let not_store =
                value_origin(session, 0x1000, &OriginWhat::Store, Detail::Brief).unwrap();
            assert_eq!(not_store["status"], "not_found", "{not_store}");
            // An unknown register name is an answer, not a panic.
            let register = value_origin(
                session,
                0x1020,
                &OriginWhat::Register("xyz9".to_owned()),
                Detail::Brief,
            )
            .unwrap();
            assert_ne!(register["status"], "complete", "{register}");
            // Page bounds.
            assert!(value_uses(session, 0x1020, UsesWhat::Param(1), 0, 0, Detail::Brief).is_err());
            assert!(
                value_uses(session, 0x1020, UsesWhat::Param(1), 0, 257, Detail::Brief).is_err()
            );
            assert!(
                caller_args(session, &Subject::Address(0x1020), 1, 0, 0, Detail::Brief).is_err()
            );
            assert!(
                caller_args(session, &Subject::Address(0x1020), 1, 0, 33, Detail::Brief).is_err()
            );
            assert!(
                caller_args(session, &Subject::Address(0x1020), 0, 0, 8, Detail::Brief).is_err()
            );
            assert!(
                caller_args(
                    session,
                    &Subject::Address(0x1020),
                    1,
                    usize::MAX,
                    8,
                    Detail::Brief
                )
                .is_err()
            );
        },
    );
}

#[test]
fn truncated_and_junk_code_never_panics() {
    // Every prefix of the fixture code, and some junk, as the whole image.
    let code = sysv_code();
    for length in [1, 5, 11, 14, 17, 23, 24] {
        let bytes = fixtures::elf64_code(&code[..length]);
        with_session("dataflow-truncated", &bytes, |session| {
            for at in [0x1000, 0x100a, 0x1012] {
                let _ = value_origin(session, at, &OriginWhat::Arg(1), Detail::Full);
                let _ = value_origin(session, at, &OriginWhat::Return, Detail::Full);
                let _ = value_uses(session, at, UsesWhat::Result, 0, 8, Detail::Full);
            }
        });
    }
    let junk: Vec<u8> = (0..512_u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    with_session("dataflow-junk", &fixtures::elf64_code(&junk), |session| {
        for at in (0x1000..0x1200).step_by(17) {
            let _ = value_origin(session, at, &OriginWhat::Arg(1), Detail::Full);
            let _ = value_origin(
                session,
                at,
                &OriginWhat::Register("rax".to_owned()),
                Detail::Full,
            );
            let _ = value_uses(session, at, UsesWhat::Param(1), 0, 8, Detail::Full);
        }
        let _ = caller_args(session, &Subject::Address(0x1000), 1, 0, 8, Detail::Full);
    });
}

/// The values of `rax = rdi; ret` with `count` zero extensions stacked on
/// the entry value of RDI. Returns the function, the entry value and the
/// outermost extension.
fn extension_chain(count: usize) -> (hir::Function, ValueId, ValueId) {
    use crate::decompile::emit::tests::run;
    use crate::decompile::ssa_build::tests::{block, function, read, write};
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rax", read("rdi")),
            crate::ir::Effect::Return { stack_pop_bytes: 0 },
        ],
    )]);
    let output = run(&ir, None);
    let mut f = output.ssa.hir().expect("a pruned SSA document").clone();
    let root = f
        .values
        .iter()
        .position(|value| matches!(value.op, Op::LiveIn(_)))
        .expect("an entry value");
    let mut top = root as ValueId;
    for _ in 0..count {
        let mut value = f.values[root].clone();
        value.op = Op::Ext {
            signed: false,
            v: top,
        };
        f.values.push(value);
        top = (f.values.len() - 1) as ValueId;
    }
    (f, root as ValueId, top)
}

#[test]
fn a_chain_of_extensions_is_printed_without_a_frame_for_each() {
    // Finding 2-P2: `expr` followed `Ext` and `Extract { lo: 0 }` without
    // spending depth, one stack frame per link.
    const PROBE: &str = "dataflow::expr";
    let (f, root, top) = extension_chain(300);
    let labels = HashMap::new();
    let view = View::new(&f, None, &calls::NoCallees, &labels);
    crate::recursion_probe::reset(PROBE);
    let text = view.text(top);
    let depth = crate::recursion_probe::max(PROBE);
    assert_eq!(depth, 1, "300 extensions: {depth} frames for {text}");
    // An extension is printed as its operand.
    assert_eq!(text, "entry(rdi)");
    assert_eq!(text, view.text(root));

    // Past the limit the operand is elided, still in one frame.
    let (f, _, top) = extension_chain(50_000);
    let view = View::new(&f, None, &calls::NoCallees, &labels);
    crate::recursion_probe::reset(PROBE);
    assert_eq!(view.text(top), "…");
    assert_eq!(crate::recursion_probe::max(PROBE), 1);
}
