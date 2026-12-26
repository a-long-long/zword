//! Linked C++ fixtures with compiler-generated FDEs and LSDAs.
//! See tests/fixtures/elf_exceptions/README.md for the source and layout.
//! Only the analysis CLI runs. The shared objects are data.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use zword::decompile::Unknown;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/elf_exceptions")
        .join(name)
}

fn decompile(path: &Path, function: &str) -> (Value, Vec<Unknown>) {
    let scratch = fixtures::Scratch::new("elf-exceptions");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(path)
        .args([function, "--detail", "full", "--store"])
        .arg(&scratch.0)
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{function}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
    let entry = answer["address"]
        .as_str()
        .unwrap()
        .strip_prefix("0x")
        .unwrap();
    let unknowns = zword::decomp_store::read_decompilation_diagnostics(
        &scratch.0,
        answer["binary_id"].as_str().unwrap(),
        u64::from_str_radix(entry, 16).unwrap(),
        answer["decompilation"]["artifact_id"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(answer["complete_text"], true, "{answer}");
    (answer, unknowns)
}

#[test]
fn gcc_cleanup_reads_a_defined_or_undefined_register() {
    let path = fixture("gcc-pad.elf");
    for (name, pad, root) in [
        ("defined_pad", 0x1062, "rax"),
        ("undefined_pad", 0x1092, "rcx"),
    ] {
        let (answer, unknowns) = decompile(&path, name);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(answer["decompilation"]["landing_pads"]["shown"], 1);
        assert!(text.contains(&format!("landing_pad_{pad:x}(")), "{text}");
        assert!(text.contains(&format!(" = {root};")), "{text}");
        if root == "rcx" {
            assert_eq!(answer["status"], "partial");
            assert_eq!(unknowns.len(), 1, "{unknowns:?}");
            assert_eq!(unknowns[0].address, Some(pad));
            assert!(unknowns[0].reason.contains("reads rcx before writing it"));
        } else {
            assert_eq!(answer["status"], "complete");
            assert!(unknowns.is_empty(), "{unknowns:?}");
        }
    }
}

#[test]
fn gcc_scalar_cleanup_can_use_the_floating_point_controls() {
    let (answer, unknowns) = decompile(&fixture("gcc-pad.elf"), "float_pad");
    let text = answer["pseudocode"].as_str().unwrap();
    assert!(text.contains("landing_pad_10c2("), "{text}");
    assert!(text.contains("__x86_float_bits64_add"), "{text}");
    assert_eq!(answer["status"], "complete", "{unknowns:?}");
    assert!(unknowns.is_empty(), "{unknowns:?}");
}

#[test]
fn stopped_gcc_call_site_tables_keep_any_already_read_pads_and_report_the_gap() {
    // Two four-byte call-site records. Move the first beyond its FDE or
    // move the second before the end of the first. Leave the code intact.
    let original = std::fs::read(fixture("gcc-pad.elf")).unwrap();
    assert_eq!(&original[0x2118..0x2120], &[8, 5, 0x12, 0, 0x20, 5, 0, 0]);
    for (offset, replacement, shown) in [(0x2118, 0x7f, false), (0x211c, 1, true)] {
        let scratch = fixtures::Scratch::new("stopped-gcc-lsda");
        let path = scratch.0.join("stopped.elf");
        let mut bytes = original.clone();
        bytes[offset] = replacement;
        std::fs::write(&path, bytes).unwrap();
        let (answer, unknowns) = decompile(&path, "defined_pad");
        assert_eq!(answer["status"], "partial", "{answer}");
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(text.contains("landing_pad_1062("), shown, "{text}");
        assert!(
            unknowns.iter().any(|gap| {
                gap.address == Some(offset as u64) && gap.reason.contains("exception table")
            }),
            "{unknowns:?}"
        );
    }
}

#[test]
fn clang_split_headers_can_point_to_the_hot_or_cold_part() {
    let path = fixture("clang-split.elf");
    for (function, entry, pad) in [
        ("split_sample", "0x14e0", "14f6"),
        ("hot_pad_sample", "0x1510", "1522"),
    ] {
        let (answer, unknowns) = decompile(&path, function);
        assert_eq!(answer["address"], entry);
        assert_eq!(answer["status"], "complete", "{function}: {unknowns:?}");
        assert!(unknowns.is_empty(), "{unknowns:?}");
        assert_eq!(answer["decompilation"]["landing_pads"]["shown"], 1);
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(text.contains(&format!("landing_pad_{pad}(")), "{text}");
        assert!(text.contains("_Unwind_Resume("), "{text}");
    }
}

/// The body returns and has no call that does not. The pad ends in
/// `_Unwind_Resume`, with no trap instruction behind it.
#[test]
fn a_pad_that_ends_in_a_call_shows_no_trap() {
    for (file, function) in [
        ("gcc-pad.elf", "defined_pad"),
        ("pads-aarch64.elf", "cleaned"),
    ] {
        let (answer, _) = decompile(&fixture(file), function);
        let text = answer["pseudocode"].as_str().unwrap();
        let (body, pad) = text.split_once("\n// landing pad 0x").unwrap();
        assert!(body.contains("return"), "{text}");
        assert!(!body.contains("__no_fallthrough"), "{text}");
        assert!(pad.contains("_Unwind_Resume("), "{text}");
        assert!(
            pad.contains("__no_fallthrough(); /* inferred after call */"),
            "{text}"
        );
        assert!(!text.contains("__trap()"), "{text}");
    }
}

#[test]
fn both_clang_fragments_keep_their_distinct_owners() {
    let path = fixture("clang-split.elf");
    for (function, entry, owner, evidence) in [
        (
            "split_sample.cold",
            "0x14f5",
            "0x14e0",
            "names 0x14f6, inside this part, as a landing pad",
        ),
        (
            "hot_pad_sample.cold",
            "0x1534",
            "0x1510",
            "the jump at 0x153b to 0x1520",
        ),
    ] {
        let (answer, unknowns) = decompile(&path, function);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(answer["address"], entry);
        // Isolated fragments still lack their parent's entry state.
        assert_eq!(answer["status"], "partial");
        assert_eq!(
            answer["decompilation"]["unwind_part"]["part_of"], owner,
            "{text}"
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with("// observed:") && line.contains(evidence)),
            "{text}"
        );
        assert_eq!(unknowns.len(), 1, "{unknowns:?}");
        assert!(unknowns[0].reason.contains(owner), "{unknowns:?}");
    }
}

#[test]
fn aarch64_handlers_follow_the_body_as_routines_of_their_own() {
    let path = fixture("pads-aarch64.elf");
    for (function, pads, calls) in [
        (
            "caught",
            &["106f0", "1071c"][..],
            &["__cxa_begin_catch(", "backup(", "_Unwind_Resume("][..],
        ),
        ("cleaned", &["10760"], &["_Unwind_Resume("]),
        ("limited", &["10780"], &["__cxa_call_unexpected("]),
    ] {
        let (answer, unknowns) = decompile(&path, function);
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(
            answer["decompilation"]["landing_pads"]["shown"],
            pads.len(),
            "{text}"
        );
        for pad in pads {
            assert!(text.contains(&format!("landing_pad_{pad}(")), "{text}");
        }
        for call in calls {
            assert!(text.contains(call), "{function} without {call}: {text}");
        }
        // The registers the AArch64 personality sets, not those of x86-64.
        assert!(text.contains(" x0 = the exception object"), "{text}");
        assert!(text.contains(" x1 = the selector"), "{text}");
        assert!(!text.contains("rax") && !text.contains("rsp"), "{text}");
        assert_eq!(answer["status"], "complete", "{function}: {unknowns:?}");
        assert!(unknowns.is_empty(), "{unknowns:?}");
    }
}

/// RISC-V has an index of its frame descriptions, 32-bit ARM an exception
/// index of its own, and the others only the frame descriptions themselves,
/// in both byte orders and pointer widths.
#[test]
fn handlers_of_other_cpus_are_named_and_make_the_function_partial() {
    for (name, record) in [
        ("riscv64", "the FDE at"),
        ("i386", "the FDE at"),
        ("arm", "the exception index row at"),
        ("mips", "the FDE at"),
        ("sparcv9", "the FDE at"),
    ] {
        let path = fixture(&format!("pads-{name}.elf"));
        for (function, count) in [("caught", 2), ("cleaned", 1), ("limited", 1)] {
            let (answer, unknowns) = decompile(&path, function);
            let text = answer["pseudocode"].as_str().unwrap();
            assert_eq!(answer["status"], "partial", "{name}: {text}");
            assert_eq!(
                answer["decompilation"]["landing_pads"]["not_shown"], count,
                "{name}: {text}"
            );
            assert!(
                text.contains(&format!("// landing pads not shown: {count} ("))
                    && text.contains("not shown for this architecture")
                    && text.contains(&format!(", named by {record} 0x")),
                "{name}: {text}"
            );
            assert!(!text.contains("landing_pad_"), "{name}: {text}");
            assert!(
                unknowns
                    .iter()
                    .any(|gap| gap.reason.contains("not shown: code the unwinder enters")),
                "{name}: {unknowns:?}"
            );
        }
    }
}

/// Without an index of the frame descriptions, and in Mach-O images, whose
/// compact unwind rows name the table or leave the function to its frame
/// description. LLD lists the table of such a function too.
#[test]
fn x86_64_handlers_are_shown_whatever_names_their_table() {
    for (name, functions, record) in [
        (
            "pads-x86_64-noindex.elf",
            ["0x1630", "0x1670", "0x16a0", "0x16c0"],
            "the FDE at",
        ),
        (
            "pads-compact.dylib",
            ["0x550", "0x5a0", "0x5e0", "0x600"],
            "the compact unwind descriptor at",
        ),
        (
            "pads-framed.dylib",
            ["0x550", "0x5a0", "0x5e0", "0x600"],
            "the compact unwind descriptor at",
        ),
    ] {
        let path = fixture(name);
        let [caught, cleaned, limited, plain] = functions;
        for (function, count, call) in [
            (caught, 2, "__cxa_begin_catch("),
            (cleaned, 1, "_Unwind_Resume("),
            (limited, 1, "__cxa_call_unexpected("),
        ] {
            let (answer, unknowns) = decompile(&path, function);
            let text = answer["pseudocode"].as_str().unwrap();
            assert_eq!(
                answer["decompilation"]["landing_pads"]["shown"], count,
                "{name}: {text}"
            );
            assert!(
                text.contains(call) && text.contains(&format!(", named by {record} 0x")),
                "{name}: {text}"
            );
            assert_eq!(answer["status"], "complete", "{name}: {unknowns:?}");
        }
        let (answer, _) = decompile(&path, plain);
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(!text.contains("landing pad"), "{name}: {text}");
    }
}

#[test]
fn a_function_without_a_handler_says_nothing_about_handlers() {
    for name in ["aarch64", "riscv64", "i386", "arm", "mips", "sparcv9"] {
        let (answer, unknowns) = decompile(&fixture(&format!("pads-{name}.elf")), "plain");
        let text = answer["pseudocode"].as_str().unwrap();
        // The others are partial for instructions that are not modeled: on
        // i386 the call that reads the program counter.
        if matches!(name, "aarch64" | "riscv64" | "arm") {
            assert_eq!(answer["status"], "complete", "{name}: {unknowns:?}");
        }
        assert!(answer["decompilation"].get("landing_pads").is_none());
        assert!(!text.contains("landing pad"), "{name}: {text}");
    }
}
