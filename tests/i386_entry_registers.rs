//! A PE32 function's own calling convention comes from the registers its
//! entry reads (tester report M11): a fastcall function's ECX and EDX
//! arguments appear in its parameter list, a thiscall function's ECX does,
//! and a cdecl function's arguments stay on the stack.
//!
//! The image below follows the Microsoft PE/COFF specification: one `.text`
//! section maps file offset 0x400 at RVA 0x1000, the image base is
//! 0x400000, and the entry point is the first byte of the section.

use std::process::Command;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn le16(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

fn le32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

/// The PE32 image: `.text` (RVA 0x1000) holds `code` at address 0x401000,
/// which is the entry point, and `.rdata` (RVA 0x2000) is empty.
fn pe32(code: &[u8]) -> Vec<u8> {
    const PE: usize = 0x80;
    const OPTIONAL: usize = PE + 24;
    const OPTIONAL_SIZE: usize = 224;
    const SECTIONS: usize = OPTIONAL + OPTIONAL_SIZE;
    const TEXT_RAW: usize = 0x400;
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
    le32(&mut bytes, OPTIONAL + 28, 0x40_0000); // ImageBase
    le32(&mut bytes, OPTIONAL + 32, 0x1000); // SectionAlignment
    le32(&mut bytes, OPTIONAL + 36, 0x200); // FileAlignment
    le16(&mut bytes, OPTIONAL + 40, 6); // MajorOperatingSystemVersion
    le16(&mut bytes, OPTIONAL + 48, 6); // MajorSubsystemVersion
    le32(&mut bytes, OPTIONAL + 56, 0x3000); // SizeOfImage
    le32(&mut bytes, OPTIONAL + 60, 0x400); // SizeOfHeaders
    le16(&mut bytes, OPTIONAL + 68, 3); // WINDOWS_CUI
    le32(&mut bytes, OPTIONAL + 92, 16); // NumberOfRvaAndSizes
    for (index, (name, virtual_size, rva, raw_size, raw, characteristics)) in [
        (
            &b".text\0\0\0"[..],
            0x200_u32,
            0x1000_u32,
            0x200_u32,
            0x400_u32,
            0x6000_0020_u32,
        ),
        (&b".rdata\0\0"[..], 0x400, 0x2000, 0x400, 0x600, 0x4000_0040),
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
    assert!(code.len() <= 0x200, "the fixture's .text holds 0x200 bytes");
    put(&mut bytes, TEXT_RAW, code);
    bytes
}

/// Decompile the image's entry with the CLI and return its answer.
fn decompile(scratch: &fixtures::Scratch, code: &[u8]) -> serde_json::Value {
    let path = scratch.0.join("pe32-entry");
    std::fs::write(&path, pe32(code)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg("--entry")
        .arg(&path)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword decompile --entry");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

/// The parameter names of the decompiled entry's header line, in order.
fn parameter_names(pseudocode: &str) -> Vec<String> {
    let header = pseudocode
        .lines()
        .find(|line| line.contains("sub_401000("))
        .unwrap_or_else(|| panic!("no function header in the text:\n{pseudocode}"));
    let inside = header
        .split_once('(')
        .expect("a header has an argument list")
        .1
        .split_once(')')
        .expect("a header closes its argument list")
        .0;
    if inside.is_empty() {
        return Vec::new();
    }
    inside
        .split(", ")
        .map(|param| {
            param
                .rsplit(' ')
                .next()
                .expect("a parameter has a name")
                .to_owned()
        })
        .collect()
}

#[test]
fn a_fastcall_function_lists_its_register_and_stack_arguments() {
    let scratch = fixtures::Scratch::new("i386-fastcall");
    // mov eax, [ecx+4]; add eax, edx; add eax, [esp+4]; ret 4
    let answer = decompile(
        &scratch,
        &[
            0x8b, 0x41, 0x04, 0x03, 0xc2, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00,
        ],
    );
    assert_eq!(answer["address"], "0x401000", "{answer}");
    assert_eq!(answer["status"], "complete", "{answer}");
    let pseudocode = answer["pseudocode"].as_str().expect("pseudocode");
    assert_eq!(parameter_names(pseudocode), ["ecx", "edx", "stack_4"]);
}

#[test]
fn a_thiscall_function_lists_ecx_as_its_first_argument() {
    let scratch = fixtures::Scratch::new("i386-thiscall");
    // mov eax, [ecx+4]; add eax, [esp+4]; ret 4
    let answer = decompile(
        &scratch,
        &[0x8b, 0x41, 0x04, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00],
    );
    assert_eq!(answer["status"], "complete", "{answer}");
    let pseudocode = answer["pseudocode"].as_str().expect("pseudocode");
    assert_eq!(parameter_names(pseudocode), ["ecx", "stack_4"]);
}

#[test]
fn a_cdecl_function_lists_only_its_stack_arguments() {
    let scratch = fixtures::Scratch::new("i386-cdecl");
    // mov eax, [esp+4]; add eax, [esp+8]; ret
    let answer = decompile(
        &scratch,
        &[0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3],
    );
    assert_eq!(answer["status"], "complete", "{answer}");
    let pseudocode = answer["pseudocode"].as_str().expect("pseudocode");
    assert_eq!(parameter_names(pseudocode), ["stack_4", "stack_8"]);
}

#[test]
fn a_register_written_before_it_is_read_is_no_parameter() {
    let scratch = fixtures::Scratch::new("i386-written");
    // mov ecx, 5; mov eax, ecx; ret
    let answer = decompile(&scratch, &[0xb9, 0x05, 0x00, 0x00, 0x00, 0x8b, 0xc1, 0xc3]);
    assert_eq!(answer["status"], "complete", "{answer}");
    let pseudocode = answer["pseudocode"].as_str().expect("pseudocode");
    assert_eq!(parameter_names(pseudocode), Vec::<String>::new());
}
