//! 32-bit Windows functions with an exception handler of their own.

use super::{
    AnalysisProfile, AnalysisStatus, FunctionGraph, Limits, analyze_function_with_profile,
};
use crate::image::Image;
use crate::x86_32_abi::callee_summaries;
use fixture::{
    CALLEE, CATCH, FUNCTION, HELPER, REGISTER, REGISTER_SHARED, RETURNS, RETURNS_SHARED, ROUTINE,
    SHARED, TABLE, THROWS, call, func_info, level, program, scopes,
};

#[path = "../../tests/pe32_handler_fixture.rs"]
mod fixture;

const LIMITS: Limits = Limits {
    max_instructions: 256,
    max_blocks: 64,
};
/// What names the handler of the program.
const HANDLER: &str = "C++ exceptions: the handler at 0x401140 with the table 0x401340 ";

fn graph(bytes: Vec<u8>, at: u32, profile: AnalysisProfile) -> FunctionGraph {
    let image = Image::open_snapshot_bytes("handler.exe".as_ref(), bytes.into()).unwrap();
    analyze_function_with_profile(&image, at.into(), LIMITS, profile, None).unwrap()
}

/// What the graph of the function says of its handlers. It is partial for
/// nothing else.
fn noted(bytes: Vec<u8>) -> Vec<String> {
    let graph = graph(bytes, FUNCTION, AnalysisProfile::Current);
    let of_handler = |warning: &&String| warning.contains(" exceptions: ");
    let noted: Vec<String> = graph.warnings.iter().filter(of_handler).cloned().collect();
    let status = match noted.is_empty() {
        true => AnalysisStatus::Complete,
        false => AnalysisStatus::Partial,
    };
    assert_eq!(graph.status, status, "{:?}", graph.warnings);
    noted
}

/// A function that registers the routine and throws.
fn thrower() -> Vec<u8> {
    [REGISTER.concat(), THROWS.concat()].concat()
}

/// A function that registers the routine and calls another one.
fn caller() -> Vec<u8> {
    let mut code = REGISTER.concat();
    code.extend(call(FUNCTION + code.len() as u32, CALLEE));
    code.extend_from_slice(RETURNS);
    code
}

/// What the graph of [`caller`] says with the table `table`.
fn with_table(table: &[u32]) -> Vec<String> {
    noted(program(table, &[(FUNCTION, &caller())]))
}

const NOT_SHOWN: &str = "goes on in the catch block at 0x401200, which is not shown";

#[test]
fn the_catch_block_of_a_function_that_throws_is_named() {
    let bytes = program(&func_info(&[&[CATCH]]), &[(FUNCTION, &thrower())]);
    assert_eq!(noted(bytes), [format!("{HANDLER}{NOT_SHOWN}")]);
}

#[test]
fn so_is_that_of_a_function_whose_callee_may_throw() {
    let table = func_info(&[&[CATCH]]);
    assert_eq!(with_table(&table), [format!("{HANDLER}{NOT_SHOWN}")]);
}

/// The exception leaves the function, whose text is whole.
#[test]
fn a_table_with_destructors_only_says_nothing() {
    assert_eq!(with_table(&func_info(&[])), [""; 0]);
}

#[test]
fn the_graphs_of_earlier_plans_stay_as_they_are() {
    let bytes = program(&func_info(&[&[CATCH]]), &[(FUNCTION, &caller())]);
    let before = graph(bytes, FUNCTION, AnalysisProfile::PreOutputs025);
    assert_eq!(before.status, AnalysisStatus::Complete);
    assert!(!before.warnings.iter().any(|text| text.contains("handler")));
}

#[test]
fn every_catch_block_is_named_once_and_up_to_six() {
    let at = |index: u32| CATCH + 16 * index;
    let table = func_info(&[&[at(0), at(1)], &[at(1), at(2)]]);
    let named = "goes on in the catch blocks at 0x401200, 0x401210, 0x401220, which are not shown";
    assert_eq!(with_table(&table), [format!("{HANDLER}{named}")]);
    let many: Vec<u32> = (0..9).map(at).collect();
    let [said] = &with_table(&func_info(&[&many]))[..] else {
        panic!("one handler");
    };
    assert!(said.ends_with("0x401240, 0x401250 and 3 more, which are not shown"));
}

/// Microsoft's compiler checks the stack cookies in front of the load.
#[test]
fn a_routine_that_checks_the_stack_cookies_first_is_known() {
    // nop; nop; mov edx, [esp+8]; lea eax, [edx+0xc]; mov ecx, [edx-0x3c];
    // xor ecx, eax; call CALLEE
    let mut routine = vec![0x90, 0x90, 0x8b, 0x54, 0x24, 8, 0x8d, 0x42, 0x0c];
    routine.extend([0x8b, 0x4a, 0xc4, 0x33, 0xc8]);
    routine.extend(call(ROUTINE + routine.len() as u32, CALLEE));
    routine.push(0xb8);
    routine.extend(TABLE.to_le_bytes());
    let mut jump = call(ROUTINE + routine.len() as u32, CALLEE);
    jump[0] = 0xe9;
    routine.extend(jump);
    let parts: [(u32, &[u8]); 2] = [(FUNCTION, &caller()), (ROUTINE, &routine)];
    let bytes = program(&func_info(&[&[CATCH]]), &parts);
    assert_eq!(noted(bytes), [format!("{HANDLER}{NOT_SHOWN}")]);
}

/// `mov eax, ROUTINE; call HELPER; ret`, and a helper that writes `fs:[0]`:
/// `push eax; mov eax, fs:[0]; push eax; lea eax, [esp]; mov fs:[0], eax;
/// ret`.
fn through_the_helper(helper: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut code = vec![0xb8];
    code.extend(ROUTINE.to_le_bytes());
    code.extend(call(FUNCTION + 5, HELPER));
    code.push(0xc3);
    vec![(FUNCTION, code), (HELPER, helper.to_vec())]
}
const HELPER_CODE: [u8; 18] = [
    0x50, 0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x8d, 0x04, 0x24, 0x64, 0xa3, 0, 0, 0, 0, 0xc3,
];

fn borrowed(parts: &[(u32, Vec<u8>)]) -> Vec<(u32, &[u8])> {
    parts.iter().map(|(at, code)| (*at, &code[..])).collect()
}

/// The handlers a graph names, whatever else it is partial for.
fn handlers(bytes: Vec<u8>) -> Vec<String> {
    let graph = graph(bytes, FUNCTION, AnalysisProfile::Current);
    let of_handler = |warning: &String| warning.contains(" exceptions: ");
    graph.warnings.into_iter().filter(of_handler).collect()
}

#[test]
fn a_handler_the_library_registers_is_known() {
    let parts = through_the_helper(&HELPER_CODE);
    let bytes = program(&func_info(&[&[CATCH]]), &borrowed(&parts));
    assert_eq!(handlers(bytes), [format!("{HANDLER}{NOT_SHOWN}")]);
}

/// Clang writes the address into the frame: `mov [ebp-8], ROUTINE; mov eax,
/// fs:[0]`.
#[test]
fn a_handler_written_into_the_frame_is_known() {
    // push ebp; mov ebp, esp; sub esp, 12; mov dword [ebp-8], ROUTINE
    let mut code = vec![0x55, 0x8b, 0xec, 0x83, 0xec, 12, 0xc7, 0x45, 0xf8];
    code.extend(ROUTINE.to_le_bytes());
    // mov eax, fs:[0]; mov [ebp-0xc], eax; lea eax, [ebp-0xc]; mov fs:[0], eax
    code.extend([0x64, 0xa1, 0, 0, 0, 0, 0x89, 0x45, 0xf4, 0x8d, 0x45, 0xf4]);
    code.extend([0x64, 0xa3, 0, 0, 0, 0]);
    code.extend_from_slice(RETURNS);
    let bytes = program(&func_info(&[&[CATCH]]), &[(FUNCTION, &code)]);
    assert_eq!(noted(bytes), [format!("{HANDLER}{NOT_SHOWN}")]);
}

/// The end of what is said of the table `table`.
fn unread(table: &[u32]) -> String {
    let said = with_table(table);
    let [said] = &said[..] else {
        panic!("one handler: {said:?}");
    };
    let why = said
        .strip_prefix(HANDLER)
        .and_then(|said| said.strip_prefix("has a table that cannot be read ("))
        .and_then(|said| said.strip_suffix("), so its catch blocks are not known"));
    why.unwrap_or_else(|| panic!("{said}")).to_owned()
}

/// A damaged table never reads as one without a `try`.
#[test]
fn a_table_that_cannot_be_read_is_said_so() {
    const OUTSIDE: &str = "a part of it is outside the file";
    const TOO_MANY: &str = "it counts too many rows";
    // Words of the table: 0 signature, 1 states, 2 unwind rows, 3 `try`
    // blocks, 4 their rows; the `try` row from 13 on, with the number of
    // `catch` blocks in 16 and their rows in 17; the block's address in 21.
    for (word, value, why) in [
        (0, 0x1993_0523, "it does not begin like one"),
        (0, 0, "it does not begin like one"),
        (1, 4097, TOO_MANY),
        (1, u32::MAX, TOO_MANY),
        (2, 0x7000_0000, OUTSIDE),
        (2, 0xffff_fffc, OUTSIDE),
        (3, 4097, TOO_MANY),
        (3, u32::MAX, TOO_MANY),
        (4, 0x7000_0000, OUTSIDE),
        (4, 0xffff_fff0, OUTSIDE),
        (16, 0, "a try block of it has no catch block"),
        (16, u32::MAX, TOO_MANY),
        (17, 0x7000_0000, OUTSIDE),
        (21, 0x40_2050, "a catch block of it is not in code"),
        (21, 0, "a catch block of it is not in code"),
    ] {
        let mut table = func_info(&[&[CATCH]]);
        table[word] = value;
        assert_eq!(unread(&table), why, "word {word} = {value:#x}");
    }
    // The upper three bits of the signature are flags.
    let mut table = func_info(&[&[CATCH]]);
    table[0] |= 0xe000_0000;
    assert_eq!(with_table(&table), [format!("{HANDLER}{NOT_SHOWN}")]);
    // The unwind rows may end outside the file although they begin in it.
    let mut table = func_info(&[]);
    table[1] = 4096;
    assert_eq!(unread(&table), OUTSIDE);
}

/// The bound is one for all `try` blocks of a table, and none of their rows
/// is read before: a small file cannot ask for millions of reads.
#[test]
fn many_try_blocks_cannot_share_the_same_rows() {
    let mut table = func_info(&[&[CATCH], &[CATCH], &[CATCH]]);
    for row in 0..3 {
        table[13 + 5 * row + 3] = 1400;
    }
    assert_eq!(unread(&table), "it counts too many rows");
}

/// Nor can a function with many handlers.
#[test]
fn the_tables_of_sixteen_handlers_are_read() {
    // mov eax, TABLE; jmp
    let mut routine = vec![0xb8];
    routine.extend(TABLE.to_le_bytes());
    routine.extend([0xe9, 0, 0, 0, 0]);
    let said = |count: u8| {
        let place = |index: u8| CATCH + 16 * u32::from(index);
        let mut code = Vec::new();
        for index in 0..count {
            code.push(0x68);
            code.extend(place(index).to_le_bytes());
        }
        // add esp, 4 * count; ret
        code.extend([0x83, 0xc4, 4 * count, 0xc3]);
        let mut parts: Vec<(u32, &[u8])> = vec![(FUNCTION, &code)];
        parts.extend((0..count).map(|index| (place(index), &routine[..])));
        noted(program(&func_info(&[&[CALLEE]]), &parts))
    };
    assert_eq!(said(16).len(), 16);
    let more = said(17);
    assert_eq!(more.len(), 17);
    assert_eq!(
        more[16],
        "C++ exceptions: the function registers more than 16 handlers, so not all of its catch \
         blocks are known"
    );
}

/// A function may have the form of such a routine, and its address may be an
/// ordinary value.
#[test]
fn an_address_that_nothing_registers_is_no_handler() {
    let mut table = func_info(&[&[CATCH]]);
    table[0] = 0;
    // The helper does not write the list.
    let parts = through_the_helper(&[0xc3]);
    assert_eq!(handlers(program(&table, &borrowed(&parts))), [""; 0]);
    let parts = through_the_helper(&HELPER_CODE);
    let said = handlers(program(&table, &borrowed(&parts)));
    assert!(said[0].contains("it does not begin like one"), "{said:?}");
    // `push ROUTINE` as an argument.
    let mut code = vec![0x68];
    code.extend(ROUTINE.to_le_bytes());
    code.extend(call(FUNCTION + 5, CALLEE));
    code.extend([0x59, 0xc3]);
    assert_eq!(noted(program(&table, &[(FUNCTION, &code)])), [""; 0]);
}

/// The routine has to end in the jump, with the table loaded last.
#[test]
fn another_routine_is_no_handler() {
    // xor eax, eax; ret
    for code in [
        &[0x33, 0xc0, 0xc3][..],
        // mov eax, TABLE; nop; jmp
        &[0xb8, 0x40, 0x13, 0x40, 0, 0x90, 0xe9, 0, 0, 0, 0],
        // mov eax, TABLE; ret
        &[0xb8, 0x40, 0x13, 0x40, 0, 0xc3],
        // mov ecx, TABLE; jmp
        &[0xb9, 0x40, 0x13, 0x40, 0, 0xe9, 0, 0, 0, 0],
    ] {
        assert_eq!(TABLE, 0x40_1340);
        let parts: [(u32, &[u8]); 2] = [(FUNCTION, &caller()), (ROUTINE, code)];
        let bytes = program(&func_info(&[&[CATCH]]), &parts);
        assert_eq!(noted(bytes), [""; 0], "{code:x?}");
    }
}

/// What the function removes from the stack is read from its returns, and
/// its callers keep it.
#[test]
fn callers_still_know_what_the_function_removes() {
    // push 1; call FUNCTION; ret
    let at = HELPER;
    let mut code = vec![0x6a, 1];
    code.extend(call(at + 2, FUNCTION));
    code.push(0xc3);
    let parts: [(u32, &[u8]); 2] = [(FUNCTION, &caller()), (at, &code)];
    let bytes = program(&func_info(&[&[CATCH]]), &parts);
    let graph = graph(bytes, at, AnalysisProfile::Current);
    let summary = &callee_summaries(&graph)[&FUNCTION.into()];
    assert_eq!(summary.pops, Ok(4));
    assert_eq!(graph.status, AnalysisStatus::Complete);
}

/// What names the handler of a function with `__try`.
const OF_TRY: &str =
    "structured exceptions: the handler at 0x4011a0 with the table 0x401340 goes on in the ";
/// The row of a `__try` block that is in no other, in the two tables.
const OUTER: u32 = -2_i32 as u32;
const OUTER_3: u32 = u32::MAX;
const FILTER: u32 = CATCH + 0x80;

/// A function with `__try` that enters the blocks of the rows `levels`.
fn tries(levels: &[u32]) -> Vec<u8> {
    let mut code = REGISTER_SHARED.concat();
    for &row in levels {
        code.extend(level(row));
    }
    code.extend(call(FUNCTION + code.len() as u32, CALLEE));
    code.extend(level(OUTER));
    code.extend_from_slice(RETURNS_SHARED);
    code
}

/// What the graph of [`tries`] says with the table `table`.
fn with_scopes(table: &[u32], levels: &[u32]) -> Vec<String> {
    let parts: [(u32, &[u8]); 2] = [(FUNCTION, &tries(levels)), (SHARED, &[0xc3])];
    noted(program(table, &parts))
}

const EXCEPT_NOT_SHOWN: &str = "__except block at 0x401200 (filter 0x401280), which is not shown";

#[test]
fn an_except_block_is_named_with_its_filter() {
    let table = scopes(&[[OUTER, FILTER, CATCH]]);
    let expected = [format!("{OF_TRY}{EXCEPT_NOT_SHOWN}")];
    assert_eq!(with_scopes(&table, &[0]), expected);
    // No constant is written to the frame.
    assert_eq!(with_scopes(&table, &[]), expected);
}

/// The exception leaves the function, whose text is whole.
#[test]
fn finally_blocks_alone_say_nothing() {
    assert_eq!(with_scopes(&scopes(&[[OUTER, 0, CATCH]]), &[0]), [""; 0]);
    // The compiler found nothing to do in the block.
    assert_eq!(with_scopes(&scopes(&[[OUTER, 0, 0]]), &[0]), [""; 0]);
    let table = scopes(&[[OUTER, 0, CATCH + 16], [0, FILTER, CATCH]]);
    let expected = [format!("{OF_TRY}{EXCEPT_NOT_SHOWN}")];
    assert_eq!(with_scopes(&table, &[0, 1]), expected);
}

#[test]
fn graphs_of_earlier_plans_say_nothing_of_except_blocks() {
    let table = scopes(&[[OUTER, FILTER, CATCH]]);
    let bytes = program(&table, &[(FUNCTION, &tries(&[0]))]);
    let before = graph(bytes, FUNCTION, AnalysisProfile::PreOutputs025);
    assert_eq!(before.status, AnalysisStatus::Complete);
    assert!(!before.warnings.iter().any(|text| text.contains("handler")));
}

#[test]
fn three_except_blocks_are_named() {
    let row = |index: u32| [OUTER, FILTER + index, CATCH + 16 * index];
    let table = scopes(&[row(0), row(1), row(2), row(3), row(4)]);
    let named = "0x401200 (filter 0x401280), 0x401210 (filter 0x401281), \
                 0x401220 (filter 0x401282)";
    assert_eq!(
        with_scopes(&table, &[0]),
        [format!(
            "{OF_TRY}__except blocks at {named} and 2 more, which are not shown"
        )]
    );
}

/// Nothing stands between two tables for `_except_handler3`, so the rows
/// behind those the function uses may be of another one.
#[test]
fn a_table_without_a_beginning_has_the_rows_the_function_uses() {
    let table = [
        [OUTER_3, FILTER, CATCH],
        [OUTER_3, FILTER + 1, CATCH + 16],
        [OUTER_3, FILTER + 2, CATCH + 32],
    ]
    .concat();
    let expected = [format!("{OF_TRY}{EXCEPT_NOT_SHOWN}")];
    assert_eq!(with_scopes(&table, &[0]), expected);
    let two = "0x401200 (filter 0x401280), 0x401210 (filter 0x401281)";
    assert_eq!(
        with_scopes(&table, &[0, 1]),
        [format!(
            "{OF_TRY}__except blocks at {two}, which are not shown"
        )]
    );
}

/// [`tries`] with row 0, and `store` in front of it, which begins at the
/// address given back.
fn with_store(store: &[u8]) -> (Vec<u8>, u32) {
    let registered = REGISTER_SHARED.concat();
    let mut code = tries(&[0]);
    let call_at = registered.len() + level(0).len();
    code.splice(registered.len()..registered.len(), store.iter().copied());
    // The call goes to the same place from further on.
    let at = call_at + store.len();
    code[at..at + 5].copy_from_slice(&call(FUNCTION + at as u32, CALLEE));
    (code, FUNCTION + registered.len() as u32)
}

/// What the graph of `code` says with the table `table`.
fn said_of(table: &[u32], code: &[u8]) -> Vec<String> {
    noted(program(table, &[(FUNCTION, code), (SHARED, &[0xc3])]))
}

/// `xor eax, eax; inc eax; mov [ebp-4], eax`: row 1, which no constant shows.
const COMPUTED: &[u8] = &[0x33, 0xc0, 0x40, 0x89, 0x45, 0xfc];

/// A table without a beginning has the rows the function uses, and here one
/// of them is not known.
#[test]
fn a_row_number_that_is_no_constant_leaves_the_rows_open() {
    let (code, store) = with_store(COMPUTED);
    let open = format!(
        "structured exceptions: not all rows of the table 0x401340 are known, because the row \
         number written at 0x{:x} is no constant",
        store + 3
    );
    let table = [[OUTER_3, FILTER, CATCH], [0, FILTER, CATCH + 16]].concat();
    let first = format!("{OF_TRY}{EXCEPT_NOT_SHOWN}");
    assert_eq!(said_of(&table, &code), [first, open.clone()]);
    // The row that is known has no `__except` block: the other may have one.
    let table = [[OUTER_3, 0, CATCH], [0, FILTER, CATCH + 16]].concat();
    assert_eq!(said_of(&table, &code), [open]);
}

/// All rows of a table with a beginning are read, whatever the function
/// writes.
#[test]
fn a_table_with_a_beginning_shows_the_row_of_such_a_number() {
    let (code, _) = with_store(COMPUTED);
    let table = scopes(&[[OUTER, 0, CATCH], [0, FILTER, CATCH + 16]]);
    let block = "__except block at 0x401210 (filter 0x401280), which is not shown";
    assert_eq!(said_of(&table, &code), [format!("{OF_TRY}{block}")]);
}

/// `and [ebp-4], 0`, `or [ebp-4], -1`, and stores to the words beside it.
#[test]
fn short_forms_of_constants_leave_no_row_open() {
    let table = [[OUTER_3, 0, CATCH], [0, FILTER, CATCH + 16]].concat();
    for store in [
        &[0x83, 0x65, 0xfc, 0][..],
        &[0x83, 0x4d, 0xfc, 0xff],
        &[0x89, 0x45, 0xf8],
        &[0x89, 0x45, 0],
        // cmp [ebp-4], eax
        &[0x39, 0x45, 0xfc],
    ] {
        assert_eq!(said_of(&table, &with_store(store).0), [""; 0], "{store:x?}");
    }
    // inc [ebp-4]; pop [ebp-4]; mov byte ptr [ebp-4], 1; mov byte ptr [ebp-1], 1
    for store in [
        &[0xff, 0x45, 0xfc][..],
        &[0x6a, 1, 0x8f, 0x45, 0xfc],
        &[0xc6, 0x45, 0xfc, 1],
        &[0xc6, 0x45, 0xff, 1],
    ] {
        let said = said_of(&table, &with_store(store).0);
        assert_eq!(said.len(), 1, "{store:x?}: {said:?}");
        assert!(said[0].contains("not all rows of the table"), "{said:?}");
    }
}

/// `push 8; push TABLE; call HELPER; ret`, and a helper like `__SEH_prolog4`:
/// `push SHARED; push fs:[0]; lea eax, [esp]; mov fs:[0], eax; ret`.
#[test]
fn a_try_that_the_library_registers_is_known() {
    let mut code = vec![0x6a, 8, 0x68];
    code.extend(TABLE.to_le_bytes());
    code.extend(call(FUNCTION + code.len() as u32, HELPER));
    code.push(0xc3);
    let mut library = vec![0x68];
    library.extend(SHARED.to_le_bytes());
    library.extend([0x64, 0xff, 0x35, 0, 0, 0, 0, 0x8d, 0x04, 0x24]);
    library.extend([0x64, 0xa3, 0, 0, 0, 0, 0xc3]);
    let table = scopes(&[[OUTER, FILTER, CATCH]]);
    let said = |library: &[u8]| {
        let parts: [(u32, &[u8]); 2] = [(FUNCTION, &code), (HELPER, library)];
        handlers(program(&table, &parts))
    };
    assert_eq!(said(&library), [format!("{OF_TRY}{EXCEPT_NOT_SHOWN}")]);
    // A function that registers a handler for itself: it has a call, and
    // writes the list again before it returns.
    assert_eq!(said(&tries(&[0])), [""; 0]);
    let mut own = library.clone();
    own.pop();
    own.extend([0x64, 0xa3, 0, 0, 0, 0, 0xc3]);
    assert_eq!(said(&own), [""; 0]);
}

/// Clang's form: `mov [ebp-0x10], -1; mov [ebp-0x14], TABLE; lea ecx,
/// [ebp-0x1c]; mov [ebp-0x18], SHARED; mov edx, fs:[0]; mov [ebp-0x1c], edx;
/// mov fs:[0], ecx`.
#[test]
fn a_try_of_clang_is_known() {
    let store = |place: u8, value: u32| [&[0xc7, 0x45, place][..], &value.to_le_bytes()].concat();
    let code = |outside: u32, rows: &[u32]| {
        // push ebp; mov ebp, esp; sub esp, 0x20
        let mut code = vec![0x55, 0x8b, 0xec, 0x83, 0xec, 0x20];
        code.extend(store(0xf0, outside));
        code.extend(store(0xec, TABLE));
        code.extend([0x8d, 0x4d, 0xe4]);
        code.extend(store(0xe8, SHARED));
        code.extend([0x64, 0x8b, 0x15, 0, 0, 0, 0, 0x89, 0x55, 0xe4]);
        code.extend([0x64, 0x89, 0x0d, 0, 0, 0, 0]);
        for &row in rows {
            code.extend(store(0xf0, row));
        }
        // mov eax, [ebp-0x1c]; mov fs:[0], eax; mov esp, ebp; pop ebp; ret
        code.extend([
            0x8b, 0x45, 0xe4, 0x64, 0xa3, 0, 0, 0, 0, 0x8b, 0xe5, 0x5d, 0xc3,
        ]);
        code
    };
    let table = [[OUTER_3, FILTER, CATCH], [0, FILTER, CATCH + 16]].concat();
    let said = |code: &[u8]| noted(program(&table, &[(FUNCTION, code)]));
    let expected = [format!("{OF_TRY}{EXCEPT_NOT_SHOWN}")];
    assert_eq!(said(&code(OUTER_3, &[0])), expected);
    let both = "0x401200 (filter 0x401280), 0x401210 (filter 0x401280)";
    assert_eq!(
        said(&code(OUTER_3, &[0, 1])),
        [format!(
            "{OF_TRY}__except blocks at {both}, which are not shown"
        )]
    );
    // The three words are no registration without the first.
    assert_eq!(said(&code(5, &[0])), [""; 0]);
}

/// Code written by hand registers a handler without a table.
#[test]
fn a_handler_without_a_table_says_nothing() {
    // push SHARED; push fs:[0]; mov fs:[0], esp; pop fs:[0]; add esp, 4; ret
    let mut code = vec![0x68];
    code.extend(SHARED.to_le_bytes());
    code.extend([0x64, 0xff, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0]);
    code.extend([0x64, 0x8f, 0x05, 0, 0, 0, 0, 0x83, 0xc4, 4, 0xc3]);
    let table = scopes(&[[OUTER, FILTER, CATCH]]);
    assert_eq!(handlers(program(&table, &[(FUNCTION, &code)])), [""; 0]);
    // Nor is what stands in front of it a table: `push 5` for `push -2`.
    let mut code = tries(&[0]);
    assert_eq!(code[4], 0xfe);
    code[4] = 5;
    assert_eq!(handlers(program(&table, &[(FUNCTION, &code)])), [""; 0]);
}

/// A damaged table never reads as one without an `__except` block.
#[test]
fn a_scope_table_that_cannot_be_read_is_said_so() {
    const NO_ROW: &str = "a row of it is not one";
    let table = scopes(&[[OUTER, FILTER, CATCH], [0, FILTER, CATCH]]);
    let changed = |word: usize, value: u32| {
        let mut table = table.clone();
        table[word] = value;
        table
    };
    let code = tries(&[0, 1]);
    // The operand of `push TABLE`.
    let far = |table: u32| {
        let mut code = code.clone();
        code[6..10].copy_from_slice(&table.to_le_bytes());
        code
    };
    for (table, code, why) in [
        (changed(5, 0x40_2050), code.clone(), NO_ROW),
        (changed(6, 0x40_2050), code.clone(), NO_ROW),
        (changed(6, 0), code.clone(), NO_ROW),
        // A block is inside one that comes before it.
        (changed(4, 0), code.clone(), NO_ROW),
        (changed(7, 1), code.clone(), NO_ROW),
        // The function uses a row that is not there.
        (table.clone(), tries(&[0, 2]), NO_ROW),
        (table.clone(), tries(&[4096]), "it counts too many rows"),
        (
            table.clone(),
            far(0x7000_0000),
            "a part of it is outside the file",
        ),
        (
            table.clone(),
            far(0xffff_fffe),
            "a part of it is outside the file",
        ),
    ] {
        let said = noted(program(&table, &[(FUNCTION, &code)]));
        let [said] = &said[..] else {
            panic!("one handler: {said:?}");
        };
        let tail = format!(
            " has a table that cannot be read ({why}), so its __except blocks are not known"
        );
        assert!(said.ends_with(&tail), "{said}");
    }
}
