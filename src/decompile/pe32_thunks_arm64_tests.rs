//! Calls of the import stubs of an AArch64 PE image: `adrp x16, page`,
//! `ldr x16, [x16, #offset]`, `br x16`. Nothing in the image names a stub.
//!
//! The image follows the Microsoft PE/COFF specification ("The .idata
//! Section", "Delay-Load Import Tables"): `.text` is 0x200 bytes at RVA
//! 0x1000 (file offset 0x400), `.rdata` 0x400 bytes at RVA 0x2000 (file
//! offset 0x600). Every address below is a literal of that layout.

use crate::analysis::import_stub_slot;
use crate::image::Image;
use crate::onecall::{self, Budget, DecompileOptions, Session, Subject};
use crate::strings::{fixtures, import_fixture};
use serde_json::Value;

const BASE: u64 = 0x1_4000_0000;
/// `cos` of `ucrtbase.dll`, `floor` of a delay-loaded library, and a slot of
/// the same section that no import table lists.
const COS: u64 = BASE + 0x2060;
const FLOOR: u64 = BASE + 0x20a0;
const OTHER: u64 = BASE + 0x2160;

/// `void f(double *x) { *x = import(*x); }`.
const CALLS_COS: u64 = BASE + 0x1000;
const CALLS_FLOOR: u64 = BASE + 0x1040;
/// `double f(double x) { return cos(x); }` as one jump.
const JUMPS_TO_COS: u64 = BASE + 0x1030;
/// Calls each of [`LOOKALIKES`], then the sequence cut off at the end.
const CALLS_OTHERS: u64 = BASE + 0x1080;

const COS_STUB: u64 = BASE + 0x1100;
const FLOOR_STUB: u64 = BASE + 0x1110;
/// Code that differs from a stub of `cos` in one thing each: the slot is no
/// import, the jump takes another register, the slot is loaded into another
/// register, a landing pad comes first.
const LOOKALIKES: [u64; 4] = [BASE + 0x1120, BASE + 0x1130, BASE + 0x1140, BASE + 0x1150];
/// `adrp` and `ldr` in the last eight bytes of `.text`.
const CUT_OFF: u64 = BASE + 0x11f8;

const BR_X16: u32 = 0xd61f_0200;
const RET: u32 = 0xd65f_03c0;

/// `adrp x16, page` in page 0x1000 of the image, for a slot in page 0x2000.
const ADRP_X16: u32 = 0xb000_0010;

/// `ldr x16, [x16, #offset]`.
fn ldr_x16(slot: u64) -> u32 {
    0xf940_0210 | ((slot & 0xfff) as u32 / 8) << 10
}

/// `bl` (0x94000000) or `b` (0x14000000) at `from` to `to`.
fn branch(opcode: u32, from: u64, to: u64) -> u32 {
    opcode | (to.wrapping_sub(from) >> 2) as u32 & 0x3ff_ffff
}

fn stores_result_of(function: u64, stub: u64) -> Vec<u32> {
    vec![
        0xa9be_7bfd, // stp x29, x30, [sp, #-32]!
        0xf900_0bf3, // str x19, [sp, #16]
        0xaa00_03f3, // mov x19, x0
        0xfd40_0000, // ldr d0, [x0]
        branch(0x9400_0000, function + 16, stub),
        0xfd00_0260, // str d0, [x19]
        0xf940_0bf3, // ldr x19, [sp, #16]
        0xa8c2_7bfd, // ldp x29, x30, [sp], #32
        RET,
    ]
}

fn image() -> Vec<u8> {
    const PE: usize = 0x80;
    const OPTIONAL: usize = PE + 24;
    const DIRECTORIES: usize = OPTIONAL + 112;
    const SECTIONS: usize = DIRECTORIES + 16 * 8;
    let mut bytes = vec![0; 0xa00];
    let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
    put(0, b"MZ");
    put(0x3c, &(PE as u32).to_le_bytes());
    put(PE, b"PE\0\0");
    put(PE + 4, &0xaa64_u16.to_le_bytes());
    put(PE + 6, &2_u16.to_le_bytes());
    put(PE + 20, &240_u16.to_le_bytes());
    put(PE + 22, &0x22_u16.to_le_bytes());
    put(OPTIONAL, &0x20b_u16.to_le_bytes());
    put(OPTIONAL + 24, &BASE.to_le_bytes());
    put(OPTIONAL + 40, &[6]);
    put(OPTIONAL + 48, &[6]);
    put(OPTIONAL + 68, &[3]);
    for (at, value) in [
        (OPTIONAL + 4, 0x200_u32), // SizeOfCode
        (OPTIONAL + 16, 0x1000),   // AddressOfEntryPoint
        (OPTIONAL + 20, 0x1000),   // BaseOfCode
        (OPTIONAL + 32, 0x1000),   // SectionAlignment
        (OPTIONAL + 36, 0x200),    // FileAlignment
        (OPTIONAL + 56, 0x3000),   // SizeOfImage
        (OPTIONAL + 60, 0x400),    // SizeOfHeaders
        (OPTIONAL + 108, 16),      // NumberOfRvaAndSizes
        (DIRECTORIES + 8, 0x2000), // the import directory
        (DIRECTORIES + 12, 40),
        (DIRECTORIES + 13 * 8, 0x2100), // the delay-import directory
        (DIRECTORIES + 13 * 8 + 4, 64),
    ] {
        put(at, &value.to_le_bytes());
    }
    for (index, (name, [size, rva, raw, flags])) in [
        (b".text\0\0\0", [0x200_u32, 0x1000, 0x400, 0x6000_0020]),
        (b".rdata\0\0", [0x400, 0x2000, 0x600, 0xc000_0040]),
    ]
    .into_iter()
    .enumerate()
    {
        let at = SECTIONS + index * 40;
        put(at, name);
        for (field, value) in [(8, size), (12, rva), (16, size), (20, raw), (36, flags)] {
            put(at + field, &value.to_le_bytes());
        }
    }

    let mut code = |function: u64, words: &[u32]| {
        for (index, word) in words.iter().enumerate() {
            let at = (function - BASE) as usize - 0x1000 + 0x400 + index * 4;
            put(at, &word.to_le_bytes());
        }
    };
    code(CALLS_COS, &stores_result_of(CALLS_COS, COS_STUB));
    code(CALLS_FLOOR, &stores_result_of(CALLS_FLOOR, FLOOR_STUB));
    code(JUMPS_TO_COS, &[branch(0x1400_0000, JUMPS_TO_COS, COS_STUB)]);
    let mut others = vec![0xa9bf_7bfd]; // stp x29, x30, [sp, #-16]!
    for to in LOOKALIKES.into_iter().chain([CUT_OFF]) {
        let from = CALLS_OTHERS + others.len() as u64 * 4;
        others.push(branch(0x9400_0000, from, to));
    }
    others.extend([0xa8c1_7bfd, RET]); // ldp x29, x30, [sp], #16
    code(CALLS_OTHERS, &others);
    code(COS_STUB, &[ADRP_X16, ldr_x16(COS), BR_X16]);
    code(FLOOR_STUB, &[ADRP_X16, ldr_x16(FLOOR), BR_X16]);
    code(LOOKALIKES[0], &[ADRP_X16, ldr_x16(OTHER), BR_X16]);
    code(LOOKALIKES[1], &[ADRP_X16, ldr_x16(COS), 0xd61f_0220]); // br x17
    code(LOOKALIKES[2], &[ADRP_X16, ldr_x16(COS) | 1, BR_X16]); // ldr x17
    code(
        LOOKALIKES[3],
        &[0xd503_245f, ADRP_X16, ldr_x16(COS), BR_X16], // bti c
    );
    code(BASE + 0x1180, &[RET]);
    code(CUT_OFF, &[ADRP_X16, ldr_x16(COS)]);

    let rdata = |rva: usize| rva - 0x2000 + 0x600;
    // Import descriptor: lookup table, name, address table.
    for (at, value) in [(0x2000, 0x2040_u32), (0x200c, 0x2090), (0x2010, 0x2060)] {
        put(rdata(at), &value.to_le_bytes());
    }
    // Delay descriptor: attributes, name, module handle, address table,
    // name table.
    for (at, value) in [
        (0x2100, 1_u32),
        (0x2104, 0x20d0),
        (0x2108, 0x20f8),
        (0x210c, 0x20a0),
        (0x2110, 0x20b0),
    ] {
        put(rdata(at), &value.to_le_bytes());
    }
    for (at, value) in [
        (0x2040, 0x2080),
        (0x2060, 0x2080),
        // The delay slot holds the address of its load routine until then.
        (0x20a0, BASE + 0x1180),
        (0x20b0, 0x20c0),
        (0x2160, BASE + 0x1180),
    ] {
        put(rdata(at), &value.to_le_bytes());
    }
    for (at, text) in [
        (0x2082, &b"cos\0"[..]),
        (0x2090, b"ucrtbase.dll\0"),
        (0x20c2, b"floor\0"),
        (0x20d0, b"api-ms-win-crt-math-l1-1-0.dll\0"),
    ] {
        put(rdata(at), text);
    }
    bytes
}

/// The text of the function at `address` and its status.
fn decompile(name: &str, address: u64) -> (String, String) {
    let scratch = fixtures::Scratch::new(name);
    let binary = import_fixture(&scratch.0, &image());
    let open = || {
        Ok((
            crate::store::open_snapshot(&scratch.0, &binary)?,
            crate::lookup::open_image_in_store(&scratch.0, &binary)?,
        ))
    };
    let mut session = Session::new(&scratch.0, &binary, &open);
    session.budget = Budget::unbounded();
    let options = DecompileOptions {
        assume_entry: true,
        ..DecompileOptions::default()
    };
    let answer = onecall::decompile(&session, &Subject::Address(address), options).unwrap();
    let text = |field: &str| match &answer[field] {
        Value::String(text) => text.clone(),
        _ => panic!("no {field} in {answer}"),
    };
    (text("pseudocode"), text("status"))
}

#[test]
fn a_call_of_an_arm64_stub_takes_its_float_argument() {
    let (text, status) = decompile("arm64-stub-call", CALLS_COS);
    assert!(text.contains("cos(/*double*/ "), "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert_eq!(status, "complete", "{text}");
}

#[test]
fn a_tail_jump_to_an_arm64_stub_takes_its_float_argument() {
    let (text, _) = decompile("arm64-stub-tail", JUMPS_TO_COS);
    assert!(text.contains("cos(/*double*/ "), "{text}");
    assert!(!text.contains("unknown"), "{text}");
}

#[test]
fn a_delay_loaded_arm64_stub_takes_its_float_argument() {
    let (text, status) = decompile("arm64-stub-delay", CALLS_FLOOR);
    assert!(text.contains("floor(/*double*/ "), "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert_eq!(status, "complete", "{text}");
}

#[test]
fn other_code_is_no_arm64_stub_and_has_no_float_argument_of_an_import() {
    let bytes = image();
    let path = std::path::Path::new("stubs.dll");
    let opened = Image::open_snapshot_bytes(path, bytes.into()).unwrap();
    assert_eq!(import_stub_slot(&opened, COS_STUB), Some(COS));
    assert_eq!(import_stub_slot(&opened, FLOOR_STUB), Some(FLOOR));
    for address in LOOKALIKES.into_iter().chain([
        CUT_OFF,
        COS_STUB + 2,
        COS_STUB + 4,
        FLOOR,
        BASE + 0x1200,
        u64::MAX - 3,
    ]) {
        assert_eq!(import_stub_slot(&opened, address), None, "{address:#x}");
    }
    let (text, _) = decompile("arm64-stub-others", CALLS_OTHERS);
    assert!(!text.contains("cos("), "{text}");
    for address in LOOKALIKES.into_iter().chain([CUT_OFF]) {
        assert!(text.contains(&format!("sub_{address:x}(")), "{text}");
    }
}
