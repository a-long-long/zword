//! Wii U executables and libraries (`.rpx`, `.rpl`) laid out as images
//! (src/wiiu_rpx.rs).
//!
//! tests/fixtures/wiiu holds two linked PowerPC programs, made from one
//! source by GNU and by LLVM tools, and the files that make_rpx.py turned
//! them into. The script overwrites every field a relocation covers, so the
//! linked program is the expected value of each byte the layout writes. The
//! script and the layout were written from the same descriptions of the
//! format: these tests do not show that those descriptions are right about
//! files made by the console's own tools.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use object::{Object as _, ObjectSection as _, ObjectSymbol as _};
use zword::elf_rel::LayoutReport;
use zword::image::Image;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        #[cfg(windows)]
        let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let dir = parent.join(format!("zword-wiiu-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(windows)]
        zword::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
            &dir,
        )
        .unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/wiiu")
        .join(name)
}

fn open(scratch: &Scratch, name: &str) -> (Image, LayoutReport) {
    let mut file = std::fs::File::open(fixture(name)).unwrap();
    let length = file.metadata().unwrap().len();
    let layout = zword::wiiu_rpx::layout(&mut file, length, "test").unwrap();
    let path = scratch.0.join(format!("{name}.elf"));
    std::fs::write(&path, &layout.bytes).unwrap();
    (Image::open(&path).unwrap(), layout.report)
}

/// Every byte of the laid-out image is the linked program's, apart from the
/// places that name an imported function, which name its stub.
#[test]
fn the_laid_out_image_is_the_linked_program() {
    let scratch = Scratch::new("linked");
    for (linked, name, call_sites) in [
        ("demo-gnu.elf", "demo-gnu.rpx", 7),
        ("demo-llvm.elf", "demo-llvm.rpl", 7),
    ] {
        let (image, report) = open(&scratch, name);
        assert_eq!(report.relocations_unapplied, 0, "{name}");
        let stubs: BTreeMap<&str, u64> = report
            .externs
            .iter()
            .map(|import| (import.name.as_str(), import.stub))
            .collect();
        assert_eq!(
            stubs.keys().copied().collect::<Vec<_>>(),
            ["OSFatal", "OSGetTick", "OSReport", "memcpy_s"],
            "{name}"
        );
        let bytes = std::fs::read(fixture(linked)).unwrap();
        let elf = object::File::parse(&*bytes).unwrap();
        let mut applied = 0;
        let mut imported = 0;
        for section in elf.sections() {
            let section_name = section.name().unwrap();
            let object::SectionFlags::Elf { sh_flags, .. } = section.flags() else {
                unreachable!()
            };
            if sh_flags.0 & 2 == 0 || section.size() == 0 || section_name.contains("import") {
                continue;
            }
            let start = section.address();
            if section_name == ".bss" {
                let segment = image.info.segments.iter().find(|row| row.address == start);
                let segment = segment.unwrap();
                assert_eq!(
                    (segment.memory_size, segment.file_size),
                    (section.size(), 0)
                );
                continue;
            }
            let mut expected = section.data().unwrap().to_vec();
            for (site, relocation) in section.relocations() {
                applied += 1;
                let object::RelocationTarget::Symbol(symbol) = relocation.target() else {
                    unreachable!()
                };
                let symbol = elf.symbol_by_index(symbol).unwrap();
                let Some(&stub) = stubs.get(symbol.name().unwrap()) else {
                    continue;
                };
                imported += 1;
                let object::RelocationFlags::Elf { r_type, .. } = relocation.flags() else {
                    unreachable!()
                };
                // The site address of a linked file is a virtual address.
                let at = (site - start) as usize;
                let old = u32::from_be_bytes(expected[at..at + 4].try_into().unwrap());
                let new = match r_type.0 {
                    1 => stub as u32,
                    10 => old & 0xfc00_0003 | (stub as u32).wrapping_sub(site as u32) & 0x03ff_fffc,
                    other => panic!("import site of type {other}"),
                };
                expected[at..at + 4].copy_from_slice(&new.to_be_bytes());
            }
            let read = image.read_mapped_bytes(start, expected.len()).unwrap();
            assert_eq!(read.bytes, expected, "{name} {section_name}");
        }
        assert_eq!(report.relocations_applied, applied, "{name}");
        assert_eq!(imported, call_sites, "{name}");
        // The stubs are zword's and carry the imports' names. Every function
        // of the linked program has its name, also `checksum` of the GNU
        // file, which only the export table names.
        let laid_out = std::fs::read(scratch.0.join(format!("{name}.elf"))).unwrap();
        let laid_out = object::File::parse(&*laid_out).unwrap();
        let functions = |file: &object::File<'_>| -> BTreeSet<(u64, String)> {
            file.symbols()
                .filter(|symbol| symbol.kind() == object::SymbolKind::Text)
                .map(|symbol| (symbol.address(), symbol.name().unwrap().to_owned()))
                .collect()
        };
        let mut expected: BTreeSet<_> = functions(&elf)
            .into_iter()
            .filter(|(_, name)| !stubs.contains_key(name.as_str()))
            .collect();
        assert_eq!(expected.len(), 12, "{name}");
        expected.extend(stubs.iter().map(|(name, &stub)| (stub, (*name).to_owned())));
        assert_eq!(functions(&laid_out), expected, "{name}");
    }
}

fn zword(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .answer()
        .unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

fn text(reply: &serde_json::Value) -> &str {
    reply["pseudocode"].as_str().unwrap()
}

/// Through a store: sweep, names, callers of an import, strings, exports,
/// and what the answers say about bytes that are not in the file.
#[test]
fn stored_modules_are_swept_and_answer_by_name() {
    let scratch = Scratch::new("store");
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    for (name, functions) in [("demo-gnu.rpx", 16), ("demo-llvm.rpl", 16)] {
        let path = fixture(name);
        let inspected = zword(&["inspect", path.to_str().unwrap()]);
        let rpx = &inspected["wiiu_rpx"];
        assert_eq!(rpx["module_kind"], name[name.len() - 3..], "{inspected}");
        assert_eq!(rpx["import_modules"][0]["module"], "coreinit");
        assert_eq!(rpx["import_modules"][0]["declared_entries"], 3);
        assert_eq!(rpx["file_info"]["version"], "0xcafe0402");
        let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
        let id = imported["binary_id"].as_str().unwrap().to_owned();
        let ask = |arguments: &[&str]| {
            let mut all = vec![arguments[0], id.as_str()];
            all.extend(&arguments[1..]);
            all.extend(["--store", store]);
            zword(&all)
        };
        let plan = ask(&["sweep-prepare"]);
        assert_eq!(plan["candidate_count"], functions, "{name}: {plan}");
        assert_eq!(plan["discovery_status"], "partial", "{name}");
        let warnings = plan["discovery_warnings"].to_string();
        for part in ["laid out by zword", "stubs zword synthesized", "zero-fill"] {
            assert!(warnings.contains(part), "{name}: {part}: {warnings}");
        }
        let sweep_id = plan["sweep_id"].as_str().unwrap().to_owned();
        let run = ask(&["sweep-run", &sweep_id, "--all"]);
        assert_eq!(run["progress"]["pending"], 0, "{name}");
        assert_eq!(run["progress"]["failed"], 0, "{name}");
        assert_eq!(run["progress"]["unsupported"], 0, "{name}");

        // A sweep row has the status and text `decompile` gives.
        let page = ask(&["sweep-export", "--output", &{
            let path = scratch.0.join(format!("{name}.tsv"));
            path.to_str().unwrap().to_owned()
        }]);
        assert_eq!(page["exported"], functions, "{name}: {page}");
        let table = std::fs::read_to_string(scratch.0.join(format!("{name}.tsv"))).unwrap();
        for row in table.lines() {
            let mut fields = row.split('\t');
            let address = fields.next().unwrap();
            let status = fields.next().unwrap();
            let swept = STANDARD.decode(fields.next().unwrap()).unwrap();
            let one = ask(&["decompile", address]);
            assert_eq!(one["decompilation"]["status"], status, "{name} {address}");
            assert_eq!(
                text(&one).trim_end(),
                String::from_utf8(swept).unwrap().trim_end(),
                "{name} {address}"
            );
        }

        let whole = ask(&["decompile", "countdown"]);
        assert_eq!(whole["status"], "complete", "{name}: {whole}");
        let start = ask(&["decompile", "start"]);
        for part in ["OSReport(\"%s: %s\\012\"", "memcpy_s("] {
            assert!(text(&start).contains(part), "{name}: {part}: {start}");
        }
        // OSFatal does not return, so `allocate` ends there and does not run
        // on into the next function.
        let allocate = ask(&["decompile", "allocate"]);
        assert_eq!(allocate["status"], "complete", "{name}: {allocate}");
        assert!(!text(&allocate).contains("__opaque"), "{allocate}");
        let stub = ask(&["decompile", "OSFatal", "--detail", "full"]);
        assert_eq!(stub["status"], "partial", "{name}: {stub}");
        // Paired singles are named, and not as vector instructions.
        let pairs = ask(&["decompile", "add_pairs"]);
        assert_eq!(pairs["status"], "partial", "{name}");
        assert!(text(&pairs).contains("PowerPC ps_add is not modelled"));

        let callers = ask(&["callers", "OSReport"]);
        let callers: BTreeSet<&str> = callers["callers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            callers,
            BTreeSet::from(["dispatch", "item_report", "start"]),
            "{name}"
        );
        let reads = ask(&["xrefs", "MEMAllocFromDefaultHeap"]);
        assert_eq!(
            reads["references"][0]["function"]["name"], "allocate",
            "{name}: {reads}"
        );
        let found = ask(&["find-string", "out of memory"]);
        assert_eq!(found["total"], 1, "{name}: {found}");
        if name == "demo-gnu.rpx" {
            // LLVM forms the address in three steps, which the reference
            // index does not follow in any PowerPC image.
            assert_eq!(
                found["strings"][0]["functions"][0]["name"], "allocate",
                "{found}"
            );
        }

        let exports = ask(&["symbols", "--view", "exports"]);
        assert_eq!(exports["file_offset_base"], "wiiu_rpx_layout", "{name}");
        let exported: BTreeSet<&str> = exports["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        for symbol in ["checksum", "start", "table", "items"] {
            assert!(exported.contains(symbol), "{name}: {symbol}: {exports}");
        }
        let imports = ask(&["symbols", "--view", "imports"]);
        assert_eq!(imports["total"], 4, "{name}: {imports}");
        // Bytes that are not the file's are not said to be.
        for reply in [
            ask(&["read-native-bytes", "0x2000000", "--length", "8"]),
            ask(&["instructions-at", "0x2000000"]),
        ] {
            assert_eq!(
                reply["file_offset_base"], "wiiu_rpx_layout",
                "{name}: {reply}"
            );
        }
    }
}

/// A relocation that is not applied makes the function that holds it, and
/// one that reads it, partial with the reason; the others stay whole.
#[test]
fn unapplied_relocations_make_their_functions_partial() {
    let scratch = Scratch::new("partial");
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    let path = fixture("demo-partial.rpx");
    let path = path.to_str().unwrap();
    for (function, site) in [
        ("countdown", Some("type 251")),
        ("item_add", Some("R_PPC_DTPMOD32 (68)")),
        ("find_item", None),
    ] {
        let reply = zword(&[
            "decompile",
            path,
            function,
            "--store",
            store,
            "--detail",
            "full",
        ]);
        let reply_text = reply.to_string();
        match site {
            Some(site) => {
                assert_eq!(reply["graph"]["status"], "partial", "{function}: {reply}");
                assert_ne!(reply["status"], "complete", "{function}: {reply}");
                assert!(reply_text.contains(site), "{function}: {reply}");
            }
            None => assert_eq!(reply["status"], "complete", "{function}: {reply}"),
        }
    }
}
