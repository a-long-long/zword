use super::*;
use crate::decompile::float_look::tests::program;
use crate::decompile::float_look::{self, look};
use crate::decompile::side_look;
use crate::ir::CallConvention;

const ENTRY: u64 = 0x1000;
const END: usize = 36;
const TABLE: u8 = 24;

/// A function whose switch has the rows `rows` in a table right behind it,
/// which starts with the instruction `case` in the first of its two cases.
/// `last`: what the index is compared with.
fn function(case: [u8; 4], last: u8, rows: &[i32]) -> Vec<u8> {
    // cmp edi, last; ja second
    let mut code = vec![0x83, 0xff, last, 0x77, 25];
    // lea rdx, [rip+table]; movsxd rax, dword ptr [rdx+rdi*4]
    code.extend([0x48, 0x8d, 0x15, TABLE, 0, 0, 0, 0x48, 0x63, 0x04, 0xba]);
    // add rax, rdx; jmp rax
    code.extend([0x48, 0x01, 0xd0, 0xff, 0xe0]);
    code.extend(case);
    // movsd [rsi], xmm1; ret
    code.extend([0xf2, 0x0f, 0x11, 0x0e, 0xc3]);
    // second: mov eax, 1; ret
    code.extend([0xb8, 1, 0, 0, 0, 0xc3]);
    assert_eq!(code.len(), END);
    code.extend(rows.iter().flat_map(|row| row.to_le_bytes()));
    code
}

/// xorpd xmm1, xmm1
const ZERO: [u8; 4] = [0x66, 0x0f, 0x57, 0xc9];
const NOP: [u8; 4] = [0x0f, 0x1f, 0x40, 0];

fn open(code: &[u8]) -> Image {
    let size = code.len() as u64;
    let end = ENTRY + END as u64;
    program(code, 62, &[(ENTRY, END as u64), (end + 12, size - 48)])
}

fn targets(code: &[u8]) -> Option<Vec<u64>> {
    let found = switches(&open(code), ENTRY)?;
    assert_eq!(found.targets(ENTRY + END as u64), None);
    Some(found.targets(ENTRY + 19).unwrap().to_vec())
}

/// Behind the two rows there is one of another table, and then code.
#[test]
fn the_rows_of_a_table_are_the_places_a_switch_leads_to() {
    let with = |last, third| {
        let mut code = function(ZERO, last, &[-15, -6, third]);
        code.push(0xc3);
        targets(&code)
    };
    // Into another function, into an instruction, and to no code.
    for third in [12, -5, 0x100_0000] {
        assert_eq!(with(1, third), Some(vec![0x1015, 0x101e]));
        // The comparison leaves more rows than there are.
        assert_eq!(with(5, third), None);
    }
    // To an instruction of the function: it could be one more.
    assert_eq!(with(1, -36), Some(vec![0x1000, 0x1015, 0x101e]));
    // The third row leads into another part of the function.
    assert_eq!(with(2, 12), Some(vec![0x1015, 0x101e, 0x1030]));
}

/// The unwind table of an ELF file without symbols is read for the starts of
/// functions only.
#[test]
fn a_function_without_an_end_goes_as_far_as_the_next_one() {
    let mut code = function(ZERO, 1, &[-15, -6, 12]);
    code.push(0xc3);
    let end = ENTRY + END as u64;
    for size in [END as u64, 0] {
        let image = program(&code, 62, &[(ENTRY, size), (end, 13)]);
        assert_eq!(image.function_extents()[&ENTRY].is_some(), size != 0);
        let found = switches(&image, ENTRY).unwrap();
        assert_eq!(found.targets(ENTRY + 19), Some(&[0x1015, 0x101e][..]));
        assert_eq!(found.targets(end), None);
    }
    let alone = program(&code, 62, &[(ENTRY, 0)]);
    assert!(switches(&alone, ENTRY).is_none());
}

#[test]
fn a_jump_without_a_table_of_its_own_is_not_told() {
    // jmp rax behind another function's result: call; jmp rax
    let call = [0xe8, 2, 0, 0, 0, 0xff, 0xe0, 0xc3];
    let image = program(&call, 62, &[(ENTRY, 7), (ENTRY + 7, 1)]);
    assert!(switches(&image, ENTRY).is_none());
    // A second jump, `add rax, rdx; jmp rax`, in the place of the second case.
    let mut code = function(ZERO, 1, &[-15, -6, 0]);
    code[30..35].copy_from_slice(&[0x48, 0x01, 0xd0, 0xff, 0xe0]);
    code.push(0xc3);
    assert_eq!(targets(&code), None);
}

/// Both looks follow the switch.
#[test]
fn the_looks_go_on_in_the_cases() {
    for (case, reads) in [(ZERO, false), (NOP, true)] {
        let mut code = function(case, 1, &[-15, -6, 0x100_0000]);
        code.push(0xc3);
        let image = open(&code);
        let found = look(&image, ENTRY, float_look::Code::SysvAmd64);
        assert_eq!(found.reads != 0, reads);
        assert!(!found.unknown);
        assert!(side_look::nothing(&image, ENTRY, CallConvention::SysvAmd64));
    }
}
