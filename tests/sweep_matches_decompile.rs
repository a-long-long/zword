//! A new sweep's rows and one-function commands give the same answer.
//!
//! For every candidate of a freshly planned sweep, the status and the
//! pseudocode of its row are compared with what `decompile` returns for
//! the same address in the same store. Mach-O arm64 sweeps (v201, v202),
//! raw ARM32 sweeps (v203), sweeps of PE AArch64 images and AArch64 COFF
//! objects (v204), of x86-64 COFF objects (v205) and of thin Mach-O x86-64
//! images (v206) select from the dispatcher one-function commands use, so
//! they must agree on every function; the last test holds the same
//! comparison over one fixture of each other format.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/firmware_files.rs"]
mod firmware_files;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn zword(state: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .env("ZWORD_STATE_DIR", state)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "zword {args:?}: {error}: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

struct Store {
    root: PathBuf,
    store: String,
}

impl Store {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("zword-sweep-matches-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("state")).unwrap();
        let store = root.join("store").to_str().unwrap().to_owned();
        Self { root, store }
    }

    fn run(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.extend(["--store", &self.store]);
        zword(&self.root.join("state"), &args)
    }

    /// The whole text of a pinned decompilation.
    fn text(&self, id: &str, address: &str, artifact: &str) -> String {
        let mut lines = Vec::new();
        let mut offset = 0;
        loop {
            let offset_text = offset.to_string();
            let page = self.run(&[
                "read-decompilation",
                id,
                address,
                artifact,
                "--offset",
                &offset_text,
                "--limit",
                "128",
            ]);
            let rows = page["lines"]
                .as_array()
                .unwrap_or_else(|| panic!("{address} {artifact}: {page}"));
            lines.extend(
                rows.iter()
                    .map(|line| line["text"].as_str().unwrap().to_owned()),
            );
            match page["next_offset"].as_u64() {
                Some(next) => offset = next,
                None => return lines.join("\n"),
            }
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: String,
    text: Option<String>,
}

/// One row of a comparison: the address, the sweep's answer and the
/// one-function answer.
struct Compared {
    profile: String,
    rows: Vec<(String, Answer, Answer)>,
}

impl Compared {
    fn differences(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|(_, sweep, one)| sweep != one)
            .map(|(address, sweep, one)| {
                format!(
                    "{address}: sweep {} / one-function {}\n--- sweep\n{}\n--- one-function\n{}",
                    sweep.status,
                    one.status,
                    sweep.text.as_deref().unwrap_or("<none>"),
                    one.text.as_deref().unwrap_or("<none>"),
                )
            })
            .collect()
    }

    /// The rows that are partial, for a message.
    fn partial(&self) -> String {
        self.rows
            .iter()
            .filter(|(_, sweep, _)| sweep.status == "partial")
            .map(|(address, sweep, _)| {
                format!("{address}\n{}\n", sweep.text.as_deref().unwrap_or_default())
            })
            .collect()
    }

    fn statuses(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for (_, sweep, _) in &self.rows {
            *counts.entry(sweep.status.as_str()).or_default() += 1;
        }
        counts
    }
}

/// Sweep the binary `id` under the profile new plans take and ask for each
/// candidate again with `decompile`.
fn compare(store: &Store, id: &str) -> Compared {
    let plan = store.run(&["sweep-prepare", id]);
    // A universal file is swept through one slice, under the slice's id.
    let id = plan["binary_id"].as_str().unwrap_or(id);
    let sweep = plan["sweep_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{plan}"))
        .to_owned();
    let manifest = Path::new(&store.store)
        .join("sweeps")
        .join(id)
        .join(&sweep)
        .join("manifest.json");
    let manifest = fs::read_to_string(manifest).unwrap();
    let (_, body) = manifest.split_once('\n').unwrap();
    let stored: Value = serde_json::from_str(body).unwrap();
    let profile = stored["profile_version"].as_str().unwrap().to_owned();
    let done = store.run(&["sweep-run", id, &sweep, "--all", "--workers", "2"]);
    assert_eq!(done["progress"]["pending"], 0, "{done}");
    let mut rows = Vec::new();
    let mut offset = 0;
    loop {
        let offset_text = offset.to_string();
        let page = store.run(&[
            "sweep-page",
            id,
            &sweep,
            "--offset",
            &offset_text,
            "--limit",
            "128",
        ]);
        let entries = page["entries"]
            .as_array()
            .unwrap_or_else(|| panic!("{page}"));
        for entry in entries {
            let row = &entry["result"];
            let address = match &row["address"] {
                Value::String(text) => text.clone(),
                Value::Number(number) => format!("{:#x}", number.as_u64().unwrap()),
                other => panic!("row without an address: {other} in {entry}"),
            };
            let status = row["status"].as_str().unwrap().to_owned();
            let text = row["decompilation_artifact_id"]
                .as_str()
                .map(|artifact| store.text(id, &address, artifact));
            rows.push((address, Answer { status, text }));
        }
        match page["next_offset"].as_u64() {
            Some(next) if !entries.is_empty() => offset = next,
            _ => break,
        }
    }
    let rows = rows
        .into_iter()
        .map(|(address, swept)| {
            let ask = |assume: bool| {
                let mut args = vec![
                    "decompile",
                    id,
                    address.as_str(),
                    "--detail",
                    "full",
                    "--budget-ms",
                    "600000",
                ];
                if assume {
                    args.push("--assume-entry");
                }
                store.run(&args)
            };
            // A start nothing calls is the entry of no known function: ask
            // for it as the sweep analyzed it.
            let mut answer = ask(false);
            if answer["address"].as_str() != Some(address.as_str())
                || answer["decompilation"]["artifact_id"].is_null()
            {
                let assumed = ask(true);
                if assumed["address"].as_str() == Some(address.as_str()) {
                    answer = assumed;
                }
            }
            let status = answer["status"].as_str().unwrap_or("none").to_owned();
            let text = answer["decompilation"]["artifact_id"]
                .as_str()
                .map(|artifact| store.text(id, &address, artifact));
            (address, swept, Answer { status, text })
        })
        .collect();
    Compared { profile, rows }
}

fn import(store: &Store, fixture: &str) -> String {
    let path = format!("{FIXTURES}/{fixture}");
    let imported = store.run(&["import", &path]);
    imported["binary_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{fixture}: {imported}"))
        .to_owned()
}

fn select(store: &Store, fixture: &str, view: &[&str]) -> Value {
    let path = format!("{FIXTURES}/{fixture}");
    let mut args = vec!["firmware", "select", path.as_str()];
    args.extend(view);
    let selected = store.run(&args);
    assert!(selected["binary_id"].is_string(), "{fixture}: {selected}");
    selected
}

fn flash(store: &Store, fixture: &str) -> String {
    let selected = select(
        store,
        fixture,
        &["--arch", "cortex-m", "--base", "0x08000000"],
    );
    assert_eq!(selected["view"]["entry_mode"], "thumb", "{selected}");
    selected["binary_id"].as_str().unwrap().to_owned()
}

fn assert_same(name: &str, compared: &Compared) {
    let differences = compared.differences();
    assert!(
        differences.is_empty(),
        "{name} ({}): {} of {} rows differ\n{}",
        compared.profile,
        differences.len(),
        compared.rows.len(),
        differences.join("\n\n")
    );
}

/// New Mach-O arm64 sweeps plan v201: the row-83 dispatcher, which checks
/// the floating-point registers as a one-function command does.
#[test]
fn macho_arm64_sweep_rows_equal_one_function_answers() {
    for (fixture, rows, partial) in [
        ("classes/hier-macho-O2.dylib", 49, 17),
        ("function_definitions/hidden.macho", 2, 0),
        ("macho_catch/lld-arm64-catch", 14, 2),
        ("macho_fixups/lld-arm64-chained.dylib", 3, 0),
    ] {
        let store = Store::new("macho");
        let id = import(&store, fixture);
        let compared = compare(&store, &id);
        assert!(compared.profile.ends_with("+image-sweep-v201"), "{fixture}");
        assert_eq!(compared.rows.len(), rows, "{fixture}");
        assert_same(fixture, &compared);
        // v183 called every one of these `complete`: the functions whose
        // text does not account for a floating-point register.
        assert_eq!(
            compared.statuses().get("partial").copied().unwrap_or(0),
            partial,
            "{fixture}\n{}",
            compared.partial()
        );
    }
}

/// New raw ARM32 sweeps plan v203: the row-85 dispatcher (IR schema 61)
/// with the ARM32 layers of a one-function command.
#[test]
fn raw_arm32_sweep_rows_equal_one_function_answers() {
    for fixture in ["O0", "O2", "gcc-O0", "system-O2"] {
        let store = Store::new("flash");
        let id = flash(&store, &format!("arm32_semantics/cortexm-{fixture}.bin"));
        let compared = compare(&store, &id);
        assert!(compared.profile.ends_with("+image-sweep-v203"), "{fixture}");
        assert!(!compared.rows.is_empty(), "{fixture}");
        assert_same(fixture, &compared);
    }
    // `classify` at -O2 reads its argument from r0 and returns in r0: a
    // v192 row declared `uint64_t sub_8000104()` over a body reading r0.
    let store = Store::new("flash-classify");
    let id = flash(&store, "arm32_semantics/cortexm-O2.bin");
    let compared = compare(&store, &id);
    let (_, classify, _) = compared
        .rows
        .iter()
        .find(|(address, ..)| address == "0x8000104")
        .expect("classify");
    let text = classify.text.as_deref().unwrap();
    assert!(
        text.contains("uint32_t sub_8000104(uint32_t arm_r0)"),
        "{text}"
    );
}

/// A raw ARM32 image and the same bytes as Intel HEX, S-records and UF2 have
/// the same functions with the same status and text, from the sweep and one by
/// one. Where the file shows its processor, nothing has to be passed.
#[test]
fn firmware_files_read_as_the_raw_image_they_hold() {
    let raw_a32 = ["--arch", "arm", "--base", "0x20040000"];
    let flash = ["--arch", "cortex-m", "--base", "0x08000000"];
    for (fixture, base, view) in [
        ("arm32_semantics/cortexm-O2.bin", 0x0800_0000, flash),
        ("arm32_semantics/cortexm-gcc-O0.bin", 0x0800_0000, flash),
        ("raw_arm32/thumb.bin", 0x2004_0000, raw_a32),
        ("raw_arm32/both.bin", 0x2004_0000, raw_a32),
    ] {
        let store = Store::new("firmware-files");
        let raw = select(&store, fixture, &view);
        let raw = compare(&store, raw["binary_id"].as_str().unwrap());
        assert!(raw.rows.len() > 2, "{fixture}");
        assert_same(fixture, &raw);
        let bytes = fs::read(format!("{FIXTURES}/{fixture}")).unwrap();
        let memory = [(base, &bytes[..])];
        for (name, file) in [
            ("hex", firmware_files::intel_hex(&memory, None).into_bytes()),
            ("s37", firmware_files::s_records(3, &memory, 0).into_bytes()),
            ("uf2", firmware_files::uf2(&memory, None)),
        ] {
            let path = store.root.join("firmware.bin");
            fs::write(&path, file).unwrap();
            let path = path.to_str().unwrap();
            let selected = store.run(&["firmware", "select", path, view[0], view[1]]);
            let id = selected["binary_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{selected}"));
            assert_eq!(selected["view"]["base_state"], "declared", "{selected}");
            let read = compare(&store, id);
            assert_same(name, &read);
            assert_eq!(read.profile, raw.profile);
            for (theirs, ours) in raw.rows.iter().zip(&read.rows) {
                assert_eq!(ours, theirs, "{fixture} as {name}");
            }
            assert_eq!(read.rows.len(), raw.rows.len(), "{fixture} as {name}");
        }
    }
}

/// A raw image that starts in A32 state, with Thumb code behind it, A32 code,
/// or both (`tests/fixtures/raw_arm32`): the starts are functions of the
/// program, in the right instruction set, and read as alone.
#[test]
fn raw_a32_entry_sweep_rows_equal_one_function_answers() {
    for (fixture, thumb) in [("thumb", 12), ("a32", 0), ("both", 8)] {
        let store = Store::new("raw-a32");
        let file = format!("raw_arm32/{fixture}.bin");
        let view = ["--arch", "arm", "--base", "0x20040000"];
        let selected = select(&store, &file, &view);
        let id = selected["binary_id"].as_str().unwrap();
        let compared = compare(&store, id);
        assert!(compared.profile.ends_with("+image-sweep-v203"), "{fixture}");
        assert_same(fixture, &compared);
        let list = format!("{FIXTURES}/raw_arm32/{fixture}.functions.txt");
        let list = fs::read_to_string(list).unwrap();
        let mut found = 0;
        for (address, ..) in &compared.rows {
            let row = list.lines().find(|row| address[2..] == row[..8]);
            let row = row.unwrap_or_else(|| panic!("{fixture}: {address} is no function"));
            found += usize::from(row.contains(" thumb "));
        }
        assert_eq!(found, thumb, "{fixture}");
    }
}

/// New raw AArch64 sweeps plan v212: the dispatcher, the layers and the
/// analysis of a one-function command. The image is written here: an entry
/// that calls a function with one shared return, one with two returns, and
/// one that hands its argument back behind a call.
#[test]
fn raw_aarch64_sweep_rows_equal_one_function_answers() {
    let store = Store::new("raw-a64");
    let words = [
        // entry: stp x29, x30, [sp, #-16]!; bl shared; bl two; bl back;
        // ldp x29, x30, [sp], #16; ret
        0xa9bf_7bfd_u32,
        0x9400_0005,
        0x9400_0007,
        0x9400_000a,
        0xa8c1_7bfd,
        0xd65f_03c0,
        // shared: cbz x0, 1f; ldr x0, [x0]; 1: ret
        0xb400_0040,
        0xf940_0000,
        0xd65f_03c0,
        // two: cbz x0, 1f; ldr x0, [x0]; ret; 1: ret
        0xb400_0060,
        0xf940_0000,
        0xd65f_03c0,
        0xd65f_03c0,
        // back: stp x19, x30, [sp, #-16]!; mov x19, x0; bl shared;
        // mov x0, x19; ldp x19, x30, [sp], #16; ret
        0xa9bf_7bf3,
        0xaa00_03f3,
        0x97ff_fff7,
        0xaa13_03e0,
        0xa8c1_7bf3,
        0xd65f_03c0,
    ];
    let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    bytes.resize(0x1000, 0);
    let path = store.root.join("code.bin");
    fs::write(&path, bytes).unwrap();
    let selected = store.run(&[
        "firmware",
        "select",
        path.to_str().unwrap(),
        "--arch",
        "aarch64",
        "--base",
        "0x10000",
    ]);
    assert!(selected["binary_id"].is_string(), "{selected}");
    let compared = compare(&store, selected["binary_id"].as_str().unwrap());
    assert!(compared.profile.ends_with("+image-sweep-v212"));
    assert_eq!(compared.rows.len(), 4);
    for (address, row, _) in &compared.rows[1..] {
        let text = row.text.as_deref().unwrap();
        assert!(!text.contains("return;"), "{address}: {text}");
    }
    assert_same("raw aarch64", &compared);
}

/// New sweeps of PE AArch64 images and AArch64 COFF objects plan v204:
/// the row-83 dispatcher and the status layer over the key of v121, so a
/// function that leaves a `double` in `v0` is `partial` in the sweep as it
/// is for a one-function command. The entry function of `ta64.exe` passes
/// one there, which its call shows.
#[test]
fn pe_aarch64_sweep_rows_equal_one_function_answers() {
    for (fixture, rows, partial) in [
        ("types/pdb/ta64.exe", 4, 1),
        ("relocatable/demo-msvc-arm64.obj", 10, 1),
    ] {
        let store = Store::new("pe-a64");
        let id = import(&store, fixture);
        let compared = compare(&store, &id);
        assert!(compared.profile.ends_with("+image-sweep-v204"), "{fixture}");
        assert_eq!(compared.rows.len(), rows, "{fixture}");
        assert_same(fixture, &compared);
        assert_eq!(
            compared.statuses().get("partial").copied().unwrap_or(0),
            partial,
            "{fixture}\n{}",
            compared.partial()
        );
    }
}

/// New sweeps of x86-64 COFF objects plan v205: the graphs and the key of
/// a one-function command, which resolves the jump table of `apply`.
#[test]
fn coff_x64_object_sweep_rows_equal_one_function_answers() {
    for fixture in [
        "relocatable/demo-msvc-x86_64.obj",
        "relocatable/demo-mingw-x86_64.obj",
    ] {
        let store = Store::new("coff-x64");
        let id = import(&store, fixture);
        let compared = compare(&store, &id);
        assert!(compared.profile.ends_with("+image-sweep-v205"), "{fixture}");
        assert_eq!(compared.rows.len(), 10, "{fixture}");
        assert_same(fixture, &compared);
        assert_eq!(compared.statuses().get("partial"), None, "{fixture}");
        let (_, apply, _) = compared
            .rows
            .iter()
            .find(|(address, ..)| address == "0x10001050")
            .expect("apply");
        let text = apply.text.as_deref().unwrap();
        assert!(text.contains("switch (rcx & 1) {"), "{text}");
    }
}

/// New sweeps of thin Mach-O x86-64 images plan v206: every function is
/// selected from the dispatcher of a one-function command.
#[test]
fn macho_x64_sweep_rows_equal_one_function_answers() {
    let fixture = "macho_scalar/stack.macho";
    let store = Store::new("macho-x64");
    let id = import(&store, fixture);
    let compared = compare(&store, &id);
    assert!(compared.profile.ends_with("+image-sweep-v206"), "{fixture}");
    assert_eq!(compared.rows.len(), 4, "{fixture}");
    assert_same(fixture, &compared);
}

/// A raw 68000 view (v189) is compared like every other input.
#[test]
fn m68k_sweep_rows_equal_one_function_answers() {
    let store = Store::new("m68k");
    let selected = select(
        &store,
        "m68k/rom.bin",
        &["--arch", "m68k", "--base", "0", "--vectors"],
    );
    let compared = compare(&store, selected["binary_id"].as_str().unwrap());
    assert!(compared.profile.ends_with("+image-sweep-v189"));
    assert_eq!(compared.rows.len(), 8);
    assert_same("m68k/rom.bin", &compared);
}

/// PlayStation Vita modules (v210): the image derived from the module, whose
/// readers do not share one capture of the input. Each round is a new store,
/// because a row that depended on the order of the workers showed in some.
#[test]
fn vita_module_rows_match_one_function_commands() {
    for fixture in ["vita/module.velf", "vita/module.self", "vita/exec.velf"] {
        let mut first = None;
        for _ in 0..4 {
            let store = Store::new("vita");
            let id = import(&store, fixture);
            let compared = compare(&store, &id);
            assert!(compared.profile.ends_with("+image-sweep-v210"), "{fixture}");
            assert_same(fixture, &compared);
            let rows = format!("{:?}", compared.statuses());
            assert_eq!(
                *first.get_or_insert_with(|| rows.clone()),
                rows,
                "{fixture}"
            );
        }
    }
}

/// The same comparison over one fixture of each other format the tests
/// cover. A format listed with `false` still differs somewhere (its sweep
/// plans an earlier dispatcher than a one-function command uses); the
/// entry fails when it starts to agree, so that it is then held to it.
#[test]
fn new_sweep_rows_equal_one_function_answers_by_format() {
    let mut wrong = Vec::new();
    for (fixture, agrees) in GUARDED {
        let store = Store::new("guard");
        let id = import(&store, fixture);
        let compared = compare(&store, &id);
        assert!(!compared.rows.is_empty(), "{fixture}");
        let differences = compared.differences();
        if differences.is_empty() != *agrees {
            wrong.push(format!(
                "{fixture} ({}): expected agreement {agrees}, {} of {} rows differ\n{}",
                compared.profile,
                differences.len(),
                compared.rows.len(),
                differences.join("\n\n")
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

const GUARDED: &[(&str, bool)] = &[
    ("classes/hier-gcc-O2", true),
    ("explicit_returns/returns-clang-O2.a64", true),
    ("arm32_gcc/m4-hard-O2.elf", true),
    ("arm32_apcs/apcs-O2.elf", true),
    ("classes/hier-mingw-O2.exe", true),
    ("classes/hier-mingw-i686-O2.exe", true),
    ("classes/hier-msvc-O0.exe", true),
    ("classes/hier-msvc-i686-O2.exe", true),
    ("arm32_kmod/kmod-thumb.ko", true),
    ("relocatable/demo-x86_64.o", true),
    ("relocatable/demo-aarch64.o", true),
    ("universal/x1-universal.macho", true),
    // Big-endian ELF AArch64 (v84), an A32 ELF image, a PE x64 DLL with
    // floating-point saves, ELF x86-64 with floating-point calls and a
    // PE i386 image with a PDB.
    ("explicit_returns/returns-clang-O2.a64be", true),
    ("arm32_modes/cortex-a.elf", true),
    ("float_calls/saves_win.dll", true),
    ("float_calls/floats.so", true),
    ("types/pdb/t32.exe", true),
    // Floating-point arguments of AArch64 and hard-float ARM32 calls.
    ("arm_float_arguments/a64-O2.elf", true),
    ("arm_float_arguments/a32-O2.elf", true),
    ("arm_float_arguments/t32-O0.elf", true),
    ("arm_float_arguments/apple-O2.dylib", true),
    ("arm_float_arguments/windows-O2.dll", true),
    // No format with a code fixture is known to differ.
];
