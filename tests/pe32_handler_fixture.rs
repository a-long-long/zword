//! 32-bit Windows programs with a function that registers an exception
//! handler, made from its parts.
#![allow(dead_code)]

#[path = "pe_import_fixture.rs"]
mod imports;

use imports::{Body, Import, Library};

/// The function, and the other places of the code.
pub const FUNCTION: u32 = 0x40_10c0;
/// The routine that hands the table to the runtime.
pub const ROUTINE: u32 = FUNCTION + 0x80;
/// A function of the program.
pub const CALLEE: u32 = FUNCTION + 0xc0;
/// The handler that functions with `__try` share.
pub const SHARED: u32 = FUNCTION + 0xe0;
/// The helper of the compiler's library that registers a handler.
pub const HELPER: u32 = FUNCTION + 0x100;
/// The first `catch` or `__except` block. One more is sixteen bytes further,
/// and so on.
pub const CATCH: u32 = FUNCTION + 0x140;
pub const TABLE: u32 = FUNCTION + 0x280;
/// All of the code has this many bytes.
const LENGTH: usize = 0x400;
/// The slot of `_CxxThrowException`.
pub const THROW: u32 = 0x40_2050;

/// `push ebp; mov ebp, esp; push -1; push ROUTINE; mov eax, fs:[0]; push eax;
/// mov fs:[0], esp`.
pub const REGISTER: [&[u8]; 3] = [
    &[0x55, 0x8b, 0xec, 0x6a, 0xff, 0x68],
    &ROUTINE.to_le_bytes(),
    &[0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0],
];
/// `push 0; push 0; call [_CxxThrowException]; int3`.
pub const THROWS: [&[u8]; 3] = [
    &[0x6a, 0, 0x6a, 0, 0xff, 0x15],
    &THROW.to_le_bytes(),
    &[0xcc],
];
/// `xor eax, eax; mov ecx, [ebp-0xc]; mov fs:[0], ecx; mov esp, ebp; pop ebp;
/// ret 4`.
pub const RETURNS: &[u8] = &[
    0x33, 0xc0, 0x8b, 0x4d, 0xf4, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x8b, 0xe5, 0x5d, 0xc2, 4, 0,
];

/// `push ebp; mov ebp, esp; push -2; push TABLE; push SHARED; mov eax, fs:[0];
/// push eax; lea eax, [ebp-0x10]; mov fs:[0], eax`.
pub const REGISTER_SHARED: [&[u8]; 5] = [
    &[0x55, 0x8b, 0xec, 0x6a, 0xfe, 0x68],
    &TABLE.to_le_bytes(),
    &[0x68],
    &SHARED.to_le_bytes(),
    &[
        0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x8d, 0x45, 0xf0, 0x64, 0xa3, 0, 0, 0, 0,
    ],
];
/// `xor eax, eax; mov ecx, [ebp-0x10]; mov fs:[0], ecx; mov esp, ebp; pop ebp;
/// ret`.
pub const RETURNS_SHARED: &[u8] = &[
    0x33, 0xc0, 0x8b, 0x4d, 0xf0, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x8b, 0xe5, 0x5d, 0xc3,
];

/// `mov dword ptr [ebp-4], LEVEL`: the function enters the `__try` block of
/// this row, or leaves all of them (-2).
pub fn level(level: u32) -> Vec<u8> {
    [&[0xc7, 0x45, 0xfc][..], &level.to_le_bytes()].concat()
}

/// The words of a table for `_except_handler4` with `rows`: the row of the
/// `__try` block around, the filter and the block.
pub fn scopes(rows: &[[u32; 3]]) -> Vec<u32> {
    let mut words = vec![-2_i32 as u32, 0, -0x1c_i32 as u32, 0];
    words.extend(rows.iter().copied().flatten());
    words
}

/// `call TARGET` as the instruction at `at`.
pub fn call(at: u32, target: u32) -> [u8; 5] {
    let mut bytes = [0xe8; 5];
    bytes[1..].copy_from_slice(&target.wrapping_sub(at + 5).to_le_bytes());
    bytes
}

/// `mov eax, TABLE; jmp CALLEE`, and that function: `ret`.
pub fn routine() -> Vec<u8> {
    let load = [&[0xb8][..], &TABLE.to_le_bytes()].concat();
    let mut jump = call(ROUTINE + 5, CALLEE);
    jump[0] = 0xe9;
    [&load[..], &jump].concat()
}

/// The words of a `FuncInfo` for one `try` block for each list of `blocks`,
/// which are the addresses of its `catch` blocks.
pub fn func_info(blocks: &[&[u32]]) -> Vec<u32> {
    let unwind = TABLE + 36;
    let tries = unwind + 16;
    let mut handlers = tries + 20 * blocks.len() as u32;
    let map = if blocks.is_empty() { 0 } else { tries };
    let count = blocks.len() as u32;
    let mut words = vec![0x1993_0522, 2, unwind, count, map, 0, 0, 0, 1];
    words.extend([u32::MAX, 0, u32::MAX, 0]);
    for catches in blocks {
        words.extend([0, 0, 1, catches.len() as u32, handlers]);
        handlers += 16 * catches.len() as u32;
    }
    for block in blocks.iter().copied().flatten() {
        words.extend([0x40, 0, 0, *block]);
    }
    words
}

/// The file with `parts` of the code, the routine and the table; whatever
/// comes later in `parts` wins. All else is `int3`.
pub fn program(table: &[u32], parts: &[(u32, &[u8])]) -> Vec<u8> {
    let library = Library {
        name: "msvcrt.dll".to_owned(),
        delay: false,
        imports: vec![Import::Name("_CxxThrowException".to_owned())],
    };
    let made = imports::image(false, &[library], &[(Body::Call, 0); LENGTH / 32]);
    let places = (made.functions[0], made.slots[0]);
    assert_eq!(places, (FUNCTION.into(), THROW.into()));
    let mut bytes = made.bytes;
    // `.text` is at 0x400 in the file and at 0x401000 in the image. The
    // program starts with a `ret` of its own.
    let offset = |address: u32| (address - 0x40_1000) as usize + 0x400;
    bytes[0x400..offset(FUNCTION) + LENGTH].fill(0xcc);
    bytes[0x400] = 0xc3;
    let table: Vec<u8> = table.iter().flat_map(|word| word.to_le_bytes()).collect();
    let common: [(u32, &[u8]); 3] = [(ROUTINE, &routine()), (CALLEE, &[0xc3]), (TABLE, &table)];
    for &(at, part) in common.iter().chain(parts) {
        assert!((at - FUNCTION) as usize + part.len() <= LENGTH);
        bytes[offset(at)..offset(at) + part.len()].copy_from_slice(part);
    }
    bytes
}
