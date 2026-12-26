//! The imports of a PE32 i386 image are named (tester report H6): the
//! function index lists its import slots and the thunks that jump through
//! them, and a decompiled call through a slot prints the import's name and
//! the arguments its prototype declares, for each common 32-bit call form:
//!
//! - `call dword ptr [__imp__X]` (`FF 15` with the slot's absolute address);
//! - `mov esi, dword ptr [__imp__X]` then `call esi`;
//! - `call thunk` where the thunk is `jmp dword ptr [__imp__X]` (`FF 25`);
//! - a call through a delay-load import slot.
//!
//! The image below follows the Microsoft PE/COFF specification ("The .idata
//! Section", "Delay-Load Import Tables"): `.text` maps file offset 0x400 at
//! RVA 0x1000 and `.rdata` file offset 0x600 at RVA 0x2000, and the image
//! base is 0x400000. Every slot address below is a literal of that layout.

use std::process::Command;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const IMAGE_BASE: u32 = 0x40_0000;
/// Import address table slots (virtual addresses).
const CREATE_FILE_A: u32 = 0x40_2060;
const CLOSE_HANDLE: u32 = 0x40_2064;
const PRINTF: u32 = 0x40_2070;
const MESSAGE_BEEP: u32 = 0x40_2078;
/// The entry function, the `jmp [CloseHandle]` thunk and the delay-load
/// stub the delay IAT points at before the first call.
const ENTRY: u32 = 0x40_1000;
const THUNK: u32 = 0x40_1040;
const DELAY_STUB: u32 = 0x40_1060;
/// The path string the entry passes.
const PATH: u32 = 0x40_2100;
/// The address of the entry's `call [printf]`.
const PRINTF_CALL: u32 = 0x40_1008;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn le16(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

fn le32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

/// The entry at 0x401000, the thunk at 0x401040 and the stub at 0x401060.
fn text() -> Vec<u8> {
    let mut code = Vec::new();
    let mut emit = |bytes: &[u8]| code.extend_from_slice(bytes);
    emit(&[0x56]); // push esi
    emit(&[0x6a, 0x00]); // push 0
    emit(&[0x68]); // push PATH
    emit(&PATH.to_le_bytes());
    emit(&[0xff, 0x15]); // call [printf] at 0x401008
    emit(&PRINTF.to_le_bytes());
    emit(&[0x83, 0xc4, 0x08]); // add esp, 8
    emit(&[0x6a, 0x00]); // push 0 (hTemplateFile)
    emit(&[0x68, 0x80, 0x00, 0x00, 0x00]); // push 0x80 (FILE_ATTRIBUTE_NORMAL)
    emit(&[0x6a, 0x03]); // push 3 (OPEN_EXISTING)
    emit(&[0x6a, 0x00]); // push 0
    emit(&[0x6a, 0x00]); // push 0
    emit(&[0x68, 0x00, 0x00, 0x00, 0x80]); // push 0x80000000 (GENERIC_READ)
    emit(&[0x68]); // push PATH
    emit(&PATH.to_le_bytes());
    emit(&[0x8b, 0x35]); // mov esi, [CreateFileA]
    emit(&CREATE_FILE_A.to_le_bytes());
    emit(&[0xff, 0xd6]); // call esi at 0x401030
    emit(&[0x50]); // push eax
    let mut code_len = code.len();
    // call THUNK
    let next = ENTRY + code_len as u32 + 5;
    code.push(0xe8);
    code.extend_from_slice(&(THUNK.wrapping_sub(next)).to_le_bytes());
    code.extend_from_slice(&[0x6a, 0x00]); // push 0 (MB_OK)
    code.extend_from_slice(&[0xff, 0x15]); // call [MessageBeep]
    code.extend_from_slice(&MESSAGE_BEEP.to_le_bytes());
    code.extend_from_slice(&[0x5e, 0xc3]); // pop esi; ret
    code_len = code.len();
    assert!(
        code_len <= (THUNK - ENTRY) as usize,
        "the entry ends before the thunk"
    );
    code.resize((THUNK - ENTRY) as usize, 0xcc);
    code.extend_from_slice(&[0xff, 0x25]); // jmp [CloseHandle]
    code.extend_from_slice(&CLOSE_HANDLE.to_le_bytes());
    code.resize((DELAY_STUB - ENTRY) as usize, 0xcc);
    code.push(0xc3);
    code
}

/// The PE32 image with an ordinary import table naming KERNEL32.dll's
/// CreateFileA and CloseHandle and msvcrt.dll's printf, and a delay-load
/// table naming USER32.dll's MessageBeep.
fn pe32() -> Vec<u8> {
    const PE: usize = 0x80;
    const OPTIONAL: usize = PE + 24;
    const OPTIONAL_SIZE: usize = 224;
    const DIRECTORIES: usize = OPTIONAL + 96;
    const SECTIONS: usize = OPTIONAL + OPTIONAL_SIZE;
    const TEXT_RAW: usize = 0x400;
    const RDATA_RAW: usize = 0x600;
    // File offset of an `.rdata` RVA.
    let rdata = |rva: u32| RDATA_RAW + (rva - 0x2000) as usize;
    let mut bytes = vec![0_u8; 0xa00];
    put(&mut bytes, 0, b"MZ");
    le32(&mut bytes, 0x3c, PE as u32);
    put(&mut bytes, PE, b"PE\0\0");
    le16(&mut bytes, PE + 4, 0x14c); // IMAGE_FILE_MACHINE_I386
    le16(&mut bytes, PE + 6, 2); // NumberOfSections
    le16(&mut bytes, PE + 20, OPTIONAL_SIZE as u16);
    le16(&mut bytes, PE + 22, 0x102); // EXECUTABLE_IMAGE | 32BIT_MACHINE
    le16(&mut bytes, OPTIONAL, 0x10b); // PE32
    le32(&mut bytes, OPTIONAL + 4, 0x200); // SizeOfCode
    le32(&mut bytes, OPTIONAL + 16, 0x1000); // AddressOfEntryPoint
    le32(&mut bytes, OPTIONAL + 20, 0x1000); // BaseOfCode
    le32(&mut bytes, OPTIONAL + 24, 0x2000); // BaseOfData
    le32(&mut bytes, OPTIONAL + 28, IMAGE_BASE); // ImageBase
    le32(&mut bytes, OPTIONAL + 32, 0x1000); // SectionAlignment
    le32(&mut bytes, OPTIONAL + 36, 0x200); // FileAlignment
    le16(&mut bytes, OPTIONAL + 40, 6); // MajorOperatingSystemVersion
    le16(&mut bytes, OPTIONAL + 48, 6); // MajorSubsystemVersion
    le32(&mut bytes, OPTIONAL + 56, 0x3000); // SizeOfImage
    le32(&mut bytes, OPTIONAL + 60, 0x400); // SizeOfHeaders
    le16(&mut bytes, OPTIONAL + 68, 3); // WINDOWS_CUI
    le32(&mut bytes, OPTIONAL + 92, 16); // NumberOfRvaAndSizes
    // Data directories: 1 import, 12 IAT, 13 delay import.
    le32(&mut bytes, DIRECTORIES + 8, 0x2000);
    le32(&mut bytes, DIRECTORIES + 12, 60);
    le32(&mut bytes, DIRECTORIES + 12 * 8, 0x2060);
    le32(&mut bytes, DIRECTORIES + 12 * 8 + 4, 0x18);
    le32(&mut bytes, DIRECTORIES + 13 * 8, 0x2120);
    le32(&mut bytes, DIRECTORIES + 13 * 8 + 4, 64);
    for (index, (name, virtual_size, rva, raw_size, raw, characteristics)) in [
        (
            &b".text\0\0\0"[..],
            0x200_u32,
            0x1000_u32,
            0x200_u32,
            TEXT_RAW as u32,
            0x6000_0020_u32,
        ),
        (
            &b".rdata\0\0"[..],
            0x400,
            0x2000,
            0x400,
            RDATA_RAW as u32,
            0xc000_0040,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = SECTIONS + index * 40;
        put(&mut bytes, at, name);
        le32(&mut bytes, at + 8, virtual_size);
        le32(&mut bytes, at + 12, rva);
        le32(&mut bytes, at + 16, raw_size);
        le32(&mut bytes, at + 20, raw);
        le32(&mut bytes, at + 36, characteristics);
    }
    let code = text();
    assert!(code.len() <= 0x200, "the fixture's .text holds 0x200 bytes");
    put(&mut bytes, TEXT_RAW, &code);

    // Import descriptors at RVA 0x2000: OriginalFirstThunk, TimeDateStamp,
    // ForwarderChain, Name, FirstThunk; a zero descriptor ends the table.
    for (index, (lookup, name, iat)) in [
        (0x2040_u32, 0x20b0_u32, 0x2060_u32),
        (0x2050, 0x20c0, 0x2070),
    ]
    .into_iter()
    .enumerate()
    {
        let at = rdata(0x2000) + index * 20;
        le32(&mut bytes, at, lookup);
        le32(&mut bytes, at + 12, name);
        le32(&mut bytes, at + 16, iat);
    }
    // Lookup tables and their IAT copies, each ended by a zero entry.
    for (table, entries) in [
        (0x2040_u32, &[0x2080_u32, 0x2090][..]),
        (0x2060, &[0x2080, 0x2090]),
        (0x2050, &[0x20a0]),
        (0x2070, &[0x20a0]),
    ] {
        for (index, entry) in entries.iter().enumerate() {
            le32(&mut bytes, rdata(table) + index * 4, *entry);
        }
    }
    // Hint/name entries (a zero hint, then the name) and library names.
    for (rva, text) in [
        (0x2082_u32, &b"CreateFileA\0"[..]),
        (0x2092, b"CloseHandle\0"),
        (0x20a2, b"printf\0"),
        (0x20b0, b"KERNEL32.dll\0"),
        (0x20c0, b"msvcrt.dll\0"),
        (0x20d0, b"USER32.dll\0"),
        (0x20f2, b"MessageBeep\0"),
        (0x2100, b"cfg.ini\0"),
    ] {
        put(&mut bytes, rdata(rva), text);
    }
    // Delay-load: the IAT at 0x2078 holds the stub, the name table at
    // 0x20e0 the hint/name entry, the module handle lives at 0x2110, and
    // the RVA-based descriptor (attributes 1) at 0x2120 is followed by a
    // zero descriptor.
    le32(&mut bytes, rdata(0x2078), DELAY_STUB);
    le32(&mut bytes, rdata(0x20e0), 0x20f0);
    let descriptor = rdata(0x2120);
    le32(&mut bytes, descriptor, 1);
    le32(&mut bytes, descriptor + 4, 0x20d0);
    le32(&mut bytes, descriptor + 8, 0x2110);
    le32(&mut bytes, descriptor + 12, 0x2078);
    le32(&mut bytes, descriptor + 16, 0x20e0);
    bytes
}

/// Run a zword command on the fixture and return its JSON answer.
fn zword(scratch: &fixtures::Scratch, args: &[&str]) -> serde_json::Value {
    let path = scratch.0.join("pe32-imports.exe");
    if !path.exists() {
        std::fs::write(&path, pe32()).unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg(args[0])
        .arg(&path)
        .args(&args[1..])
        .arg("--store")
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn hex(address: u32) -> String {
    format!("0x{address:x}")
}

#[test]
fn a_pe32_function_index_names_its_ordinary_and_delay_load_imports() {
    let scratch = fixtures::Scratch::new("i386-import-names");
    for (name, slot, library) in [
        ("CreateFileA", CREATE_FILE_A, "KERNEL32.dll"),
        ("CloseHandle", CLOSE_HANDLE, "KERNEL32.dll"),
        ("printf", PRINTF, "msvcrt.dll"),
        ("MessageBeep", MESSAGE_BEEP, "USER32.dll"),
    ] {
        let answer = zword(&scratch, &["find-function", name]);
        let matches = answer["matches"].as_array().expect("matches");
        let import = matches
            .iter()
            .find(|row| row["kind"] == "import")
            .unwrap_or_else(|| panic!("no import row for {name}: {answer}"));
        assert_eq!(import["name"], name, "{answer}");
        assert_eq!(import["address"], hex(slot), "{answer}");
        assert_eq!(import["library"], library, "{answer}");
    }
    // The delay-load slot is marked as one, from the delay import table.
    let answer = zword(&scratch, &["find-function", "MessageBeep"]);
    let import = &answer["matches"][0];
    assert_eq!(import["delay_load"], true, "{answer}");
}

#[test]
fn a_pe32_jump_thunk_is_named_after_its_import() {
    let scratch = fixtures::Scratch::new("i386-import-thunk");
    let answer = zword(&scratch, &["find-function", "CloseHandle"]);
    let thunk = answer["matches"]
        .as_array()
        .expect("matches")
        .iter()
        .find(|row| row["kind"] == "import_thunk")
        .unwrap_or_else(|| panic!("no thunk row: {answer}"));
    assert_eq!(thunk["address"], hex(THUNK), "{answer}");
    assert_eq!(thunk["library"], "KERNEL32.dll", "{answer}");
}

#[test]
fn xrefs_to_a_pe32_import_list_its_call_sites() {
    let scratch = fixtures::Scratch::new("i386-import-xrefs");
    let answer = zword(&scratch, &["xrefs", "printf"]);
    let sources: Vec<&str> = answer["references"]
        .as_array()
        .unwrap_or_else(|| panic!("no references: {answer}"))
        .iter()
        .filter_map(|row| row["source"].as_str())
        .collect();
    assert_eq!(sources, [hex(PRINTF_CALL)], "{answer}");
    let answer = zword(&scratch, &["xrefs", "CreateFileA"]);
    assert!(
        answer["total"].as_u64().is_some_and(|total| total >= 1),
        "the slot load before `call esi` reads CreateFileA's slot: {answer}"
    );
}

/// The entry's pseudocode, decompiled with the CLI.
fn entry_pseudocode(scratch: &fixtures::Scratch) -> String {
    let answer = zword(scratch, &["decompile", &hex(ENTRY)]);
    assert_eq!(answer["address"], hex(ENTRY), "{answer}");
    answer["pseudocode"]
        .as_str()
        .unwrap_or_else(|| panic!("no pseudocode: {answer}"))
        .to_owned()
}

#[test]
fn a_decompiled_pe32_call_through_an_import_slot_is_named() {
    let scratch = fixtures::Scratch::new("i386-import-calls");
    let pseudocode = entry_pseudocode(&scratch);
    // `call [slot]`: msvcrt's printf is variadic __cdecl, so its arguments
    // are the stack words the caller pops after it.
    let printf = pseudocode
        .lines()
        .find(|line| line.contains("printf("))
        .unwrap_or_else(|| panic!("{pseudocode}"));
    assert!(printf.contains(&hex(PATH)), "{pseudocode}");
    // `mov esi, [slot]; call esi`: CreateFileA is WINAPI with seven
    // arguments, in source order.
    assert!(
        pseudocode.contains(&format!(
            "CreateFileA({}, 0x80000000, 0, 0, 3, 0x80, 0)",
            hex(PATH)
        )),
        "{pseudocode}"
    );
    // A delay-load slot: MessageBeep is WINAPI with one argument.
    assert!(pseudocode.contains("MessageBeep(0)"), "{pseudocode}");
    // No call through a slot is left as a call of the slot's contents.
    for slot in [CREATE_FILE_A, CLOSE_HANDLE, PRINTF, MESSAGE_BEEP] {
        assert!(!pseudocode.contains(&format!("g_{slot:x}")), "{pseudocode}");
    }
    assert!(!pseudocode.contains("(*"), "{pseudocode}");
}

#[test]
fn a_decompiled_call_of_a_pe32_jump_thunk_is_named_after_its_import() {
    let scratch = fixtures::Scratch::new("i386-thunk-calls");
    let pseudocode = entry_pseudocode(&scratch);
    // `call thunk`, where the thunk is `jmp dword ptr [CloseHandle]`:
    // CloseHandle is WINAPI with one argument, CreateFileA's result.
    assert!(pseudocode.contains("CloseHandle(v1)"), "{pseudocode}");
    assert!(
        pseudocode.contains("uint32_t v1 = CreateFileA("),
        "{pseudocode}"
    );
    assert!(
        !pseudocode.contains(&format!("sub_{THUNK:x}")),
        "{pseudocode}"
    );
}

#[test]
fn a_new_pe32_sweep_names_every_import_call_form() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let scratch = fixtures::Scratch::new("i386-thunk-sweep");
    let path = scratch.0.join("pe32-imports.exe");
    std::fs::write(&path, pe32()).unwrap();
    let tsv = scratch.0.join("sweep.tsv");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("sweep-export")
        .arg(&path)
        .arg("--output")
        .arg(&tsv)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword sweep-export");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows = std::fs::read_to_string(&tsv).unwrap();
    let row = rows
        .lines()
        .find(|row| row.starts_with(&format!("{}\t", hex(ENTRY))))
        .unwrap_or_else(|| panic!("no entry row: {rows}"));
    let encoded = row.split('\t').nth(2).expect("a pseudocode column");
    let pseudocode = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
    // The PE i386 sweep (v188, semantic row 84) names every import call form.
    for call in ["printf(", "CreateFileA(", "CloseHandle(v", "MessageBeep(0)"] {
        assert!(pseudocode.contains(call), "{call}: {pseudocode}");
    }
    assert!(
        !pseudocode.contains(&format!("sub_{THUNK:x}")),
        "{pseudocode}"
    );
}
