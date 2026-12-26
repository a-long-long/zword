//! Code of 32-bit Windows functions that only an exception reaches.
//!
//! **C++.** A function with a `try` puts a handler of its own on the list at
//! `fs:[0]`: a short routine the compiler makes for it, which loads the
//! address of the function's exception table (`FuncInfo`) into EAX and jumps
//! to `__CxxFrameHandler3`. When the function or one that it calls throws,
//! the runtime runs a `catch` block the table names, and goes on in the
//! function at the address that block returns. No instruction leads to
//! either place, so a graph made from the function's entry has neither.
//!
//! **C.** Functions with `__try` share a handler of the compiler's library
//! (`_except_handler3`, `_except_handler4`) and register it with a table of
//! their own, either themselves or through a helper (`__SEH_prolog4`). A row
//! of it is a `__try` block: the address of the filter and of the `__except`
//! block, or no filter and the address of a `__finally` block. The function
//! writes the number of the row it is in to its frame.
//!
//! [`note`] says so. Observed: the operands with these addresses, the
//! routine, the table and what is in it. That the system goes on in the
//! blocks is inferred from the form of the table. Where a table has neither
//! `catch` nor `__except`, the exception leaves the function, and the text is
//! whole without the code that then runs (destructors and `__finally`).

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};

use super::{AnalysisStatus, Block, FunctionGraph, Image, InstructionRecord, push_warning};
use crate::x86_32_abi::decode;

/// `magicNumber` of the tables `__CxxFrameHandler` to `__CxxFrameHandler3`
/// read; its upper three bits are flags.
const SIGNATURES: std::ops::RangeInclusive<u32> = 0x1993_0520..=0x1993_0522;
const SIGNATURE_BITS: u32 = 0x1fff_ffff;
/// The longest routine of Microsoft's compiler checks two stack cookies in
/// front of the load: twelve instructions, 38 bytes.
const MAX_ROUTINE_INSTRUCTIONS: usize = 16;
/// `__EH_prolog3_catch_GS` and its relatives write `fs:[0]` with their 32nd
/// instruction at the latest.
const MAX_HELPER_INSTRUCTIONS: usize = 48;
/// Where a function calls such a helper for `__try`: with its first
/// instructions, or not at all.
const FIRST_INSTRUCTIONS: usize = 8;
const MAX_CODE_BYTES: usize = 256;
/// Rows of one table that are read. One with more is not believed: the
/// largest of the 32-bit system files has 79.
const MAX_ROWS: u32 = 4096;
/// Blocks that a warning names, and those it names with their filters. The
/// answer of `decompile` cuts a reason off after 240 characters.
const MAX_NAMED: usize = 6;
const MAX_NAMED_WITH_FILTERS: usize = 3;
/// Handlers of one function whose tables are read. Compilers register one.
const MAX_HANDLERS: usize = 16;

/// The row a function that uses `_except_handler4` writes outside of every
/// `__try` block. With `_except_handler3` it is -1.
const OUTSIDE_ALL: u32 = u32::MAX - 1;
const OUTSIDE: &str = "a part of it is outside the file";
const TOO_MANY: &str = "it counts too many rows";

/// Mark `graph` partial for each handler it registers whose table has `catch`
/// or `__except` blocks, or cannot be read whole.
pub(super) fn note(image: &Image, graph: &mut FunctionGraph) {
    if graph.format != "pe" || graph.architecture != "i386" {
        return;
    }
    let mut warnings = cxx_handlers(image, graph);
    warnings.extend(c_handler(image, graph));
    for warning in warnings {
        graph.status = AnalysisStatus::Partial;
        push_warning(&mut graph.warnings, warning);
    }
}

/// What to say of the C++ handlers that `graph` registers.
fn cxx_handlers(image: &Image, graph: &FunctionGraph) -> Vec<String> {
    let mut read: Vec<u64> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    'function: for block in &graph.blocks {
        for (index, record) in block.instructions.iter().enumerate() {
            let Some(routine) = address_operand(record.bytes.as_slice()) else {
                continue;
            };
            if read.contains(&routine) {
                continue;
            }
            let Some(table) = cxx_table_of(image, routine) else {
                continue;
            };
            let header = words(image, table);
            let signed = header.is_some_and(|[signature, ..]: [u32; 5]| is_signed(signature));
            // Another function may have the form of such a routine. Then only
            // the way its address is used says that it is one.
            let registered = || {
                let next = block.instructions.get(index + 1).and_then(decode);
                next.is_some_and(|next| registers_handler(image, &next))
            };
            if !signed && !registered() {
                continue;
            }
            if read.len() == MAX_HANDLERS {
                warnings.push(format!(
                    "C++ exceptions: the function registers more than {MAX_HANDLERS} handlers, so \
                     not all of its catch blocks are known"
                ));
                break 'function;
            }
            read.push(routine);
            let what = match catch_blocks(image, header) {
                Ok(blocks) if blocks.is_empty() => continue,
                Ok(blocks) => {
                    let blocks: Vec<String> =
                        blocks.iter().map(|block| format!("0x{block:x}")).collect();
                    not_shown("catch block", &blocks, MAX_NAMED)
                }
                Err(why) => format!(
                    "has a table that cannot be read ({why}), so its catch blocks are not known"
                ),
            };
            warnings.push(format!(
                "C++ exceptions: the handler at 0x{routine:x} with the table 0x{table:x} {what}"
            ));
        }
    }
    warnings
}

/// What to say of the handler that `graph` registers for `__try`.
fn c_handler(image: &Image, graph: &FunctionGraph) -> Vec<String> {
    let registered = graph
        .blocks
        .iter()
        .find_map(|block| registered_scopes(image, block, block.start == graph.entry));
    let Some(Scopes {
        table,
        handler,
        level,
    }) = registered
    else {
        return Vec::new();
    };
    let (highest, computed) = written_rows(graph, level);
    let mut warnings = Vec::new();
    let what = match except_blocks(image, table, highest) {
        Ok(Rows { blocks, all }) => {
            if let Some(store) = computed.filter(|_| !all) {
                warnings.push(format!(
                    "structured exceptions: not all rows of the table 0x{table:x} are known, \
                     because the row number written at 0x{store:x} is no constant"
                ));
            }
            if blocks.is_empty() {
                return warnings;
            }
            let blocks: Vec<String> = blocks
                .iter()
                .map(|(filter, block)| format!("0x{block:x} (filter 0x{filter:x})"))
                .collect();
            not_shown("__except block", &blocks, MAX_NAMED_WITH_FILTERS)
        }
        Err(why) => {
            format!("has a table that cannot be read ({why}), so its __except blocks are not known")
        }
    };
    let said = format!(
        "structured exceptions: the handler at 0x{handler:x} with the table 0x{table:x} {what}"
    );
    warnings.insert(0, said);
    warnings
}

/// `goes on in the KIND at A, which is not shown`, or the same of several, of
/// which the first `limit` are named.
fn not_shown(kind: &str, blocks: &[String], limit: usize) -> String {
    if let [block] = blocks {
        return format!("goes on in the {kind} at {block}, which is not shown");
    }
    let named = blocks[..blocks.len().min(limit)].join(", ");
    let more = match blocks.len().saturating_sub(limit) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!("goes on in the {kind}s at {named}{more}, which are not shown")
}

/// The last operand of `push imm32`, `mov r32, imm32` or `mov r/m32, imm32`,
/// from the bytes of the instruction. Compilers register a handler with one
/// of the three.
fn address_operand(bytes: &[u8]) -> Option<u64> {
    let (0x68 | 0xb8..=0xbf | 0xc7, rest) = bytes.split_first()? else {
        return None;
    };
    let operand = rest.last_chunk::<4>()?;
    Some(u64::from(u32::from_le_bytes(*operand)))
}

/// The instructions at `address`, up to `limit`.
fn code(image: &Image, address: u64, limit: usize) -> Vec<Instruction> {
    if !image.is_executable_address(address) {
        return Vec::new();
    }
    let Ok(read) = image.read_mapped_prefix(address, MAX_CODE_BYTES) else {
        return Vec::new();
    };
    Decoder::with_ip(32, &read.bytes, address, DecoderOptions::NONE)
        .into_iter()
        .take(limit)
        .take_while(|instruction| !instruction.is_invalid())
        .collect()
}

/// What the routine at `address` hands to the C++ runtime: `mov eax, table;
/// jmp`, behind the checks of the stack cookies if there are any.
fn cxx_table_of(image: &Image, address: u64) -> Option<u64> {
    let mut table = None;
    for instruction in code(image, address, MAX_ROUTINE_INSTRUCTIONS) {
        match instruction.mnemonic() {
            Mnemonic::Jmp => return table,
            Mnemonic::Mov
                if instruction.op0_register() == Register::EAX
                    && instruction.op1_kind() == OpKind::Immediate32 =>
            {
                table = Some(u64::from(instruction.immediate32()));
            }
            Mnemonic::Nop | Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Xor | Mnemonic::Call => {
                table = None;
            }
            _ => return None,
        }
    }
    None
}

/// Whether `next`, the instruction behind the operand, goes on to put a
/// handler on the list: it reads the head of the list, or calls a helper of
/// the compiler's library that does both.
fn registers_handler(image: &Image, next: &Instruction) -> bool {
    match called(next) {
        Some(target) => helper(image, target).is_some(),
        None => reads_list(next),
    }
}

/// The function that a direct call enters.
fn called(instruction: &Instruction) -> Option<u64> {
    (instruction.mnemonic() == Mnemonic::Call && instruction.op0_kind() == OpKind::NearBranch32)
        .then(|| instruction.near_branch_target())
}

/// `fs:[0]`.
fn is_list(instruction: &Instruction) -> bool {
    instruction.memory_segment() == Register::FS
        && instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && instruction.memory_displacement64() == 0
}

fn reads_list(instruction: &Instruction) -> bool {
    let memory = match instruction.mnemonic() {
        Mnemonic::Mov => instruction.op1_kind(),
        Mnemonic::Push => instruction.op0_kind(),
        _ => return false,
    };
    memory == OpKind::Memory && is_list(instruction)
}

/// Whether the function at `address` is a helper that registers a handler
/// for its caller: straight code that reads the head of the list, writes it
/// and returns. A function that registers one for itself has the write of
/// its end too, with code between them. The answer is the address the helper
/// pushes, which is the handler if it is one for `__try`.
fn helper(image: &Image, address: u64) -> Option<Option<u64>> {
    let (mut read, mut written) = (false, false);
    let mut pushed = None;
    for instruction in code(image, address, MAX_HELPER_INSTRUCTIONS) {
        match instruction.mnemonic() {
            Mnemonic::Ret => return written.then_some(pushed),
            Mnemonic::Push if instruction.op0_kind() == OpKind::Immediate32 => {
                let operand = u64::from(instruction.immediate32());
                if image.is_executable_address(operand) {
                    pushed = Some(operand);
                }
            }
            Mnemonic::Mov if instruction.op0_kind() == OpKind::Memory && is_list(&instruction) => {
                if !read || written {
                    return None;
                }
                written = true;
            }
            _ if instruction.flow_control() != FlowControl::Next => return None,
            _ => {}
        }
        read |= reads_list(&instruction);
    }
    None
}

/// What a function registers for `__try`.
struct Scopes {
    table: u64,
    handler: u64,
    /// The place in the frame, from EBP, where the function writes the row it
    /// is in.
    level: i8,
}

/// What `block` registers for `__try`. Microsoft's compiler writes `push -2;
/// push TABLE; push HANDLER` in front of a read of the list or, with the
/// `first` instructions of a function, `push TABLE; call HELPER`. Clang writes
/// `mov [ebp+n+8], -1; mov [ebp+n+4], TABLE; mov [ebp+n], HANDLER`.
fn registered_scopes(image: &Image, block: &Block, first: bool) -> Option<Scopes> {
    const LEVEL: i8 = -4;
    let records = &block.instructions;
    let pushed = |index: usize| {
        let bytes = records.get(index)?.bytes.as_slice();
        address_operand(bytes).filter(|_| bytes[0] == 0x68)
    };
    let decoded = |index: usize| records.get(index).and_then(decode);
    let list_follows = |index: usize| decoded(index + 1).is_some_and(|next| reads_list(&next));
    let in_frame = |before: usize, place: i8| {
        let mut stores = records[..before].iter().rev().filter_map(stored_in_frame);
        stores.find_map(|(at, value)| (at == place).then_some(value))
    };
    for index in 0..records.len() {
        if let Some((place, handler)) = stored_in_frame(&records[index])
            && image.is_executable_address(handler.into())
            && list_follows(index)
            && let (Some(table), Some(level)) = (place.checked_add(4), place.checked_add(8))
            && in_frame(index, level).is_some_and(|row| row >= OUTSIDE_ALL)
            && let Some(table) = in_frame(index, table)
        {
            return Some(Scopes {
                table: table.into(),
                handler: handler.into(),
                level,
            });
        }
        let Some(table) = pushed(index) else {
            continue;
        };
        if let Some(handler) = pushed(index + 1)
            && index > 0
            && matches!(records[index - 1].bytes.as_slice(), [0x6a, 0xfe | 0xff])
            && image.is_executable_address(handler)
            && list_follows(index + 1)
        {
            return Some(Scopes {
                table,
                handler,
                level: LEVEL,
            });
        }
        if first
            && index < FIRST_INSTRUCTIONS
            && let Some(target) = decoded(index + 1).as_ref().and_then(called)
            && let Some(Some(handler)) = helper(image, target)
        {
            return Some(Scopes {
                table,
                handler,
                level: LEVEL,
            });
        }
    }
    None
}

/// `mov dword ptr [ebp+n], imm32`: the place and the value.
fn stored_in_frame(record: &InstructionRecord) -> Option<(i8, u32)> {
    let &[0xc7, 0x45, place, a, b, c, d] = record.bytes.as_slice() else {
        return None;
    };
    Some((place.cast_signed(), u32::from_le_bytes([a, b, c, d])))
}

/// The highest number of a row that the code of `graph` writes as a constant
/// to `level` in its frame, and the address of the first instruction that
/// writes something else there.
fn written_rows(graph: &FunctionGraph, level: i8) -> (u32, Option<u64>) {
    let mut factory = InstructionInfoFactory::new();
    let mut highest = 0_u32;
    let mut computed = None;
    let records = graph.blocks.iter().flat_map(|block| &block.instructions);
    for record in records {
        let Some(instruction) = decode(record) else {
            continue;
        };
        if !writes_frame_word(&mut factory, &instruction, level) {
            continue;
        }
        match constant_written(&instruction, level) {
            Some(row) if row >= OUTSIDE_ALL => {}
            Some(row) => highest = highest.max(row),
            None => computed = computed.or(Some(record.address)),
        }
    }
    (highest, computed)
}

/// Whether `instruction` writes a byte of the word at `place` from EBP.
fn writes_frame_word(
    factory: &mut InstructionInfoFactory,
    instruction: &Instruction,
    place: i8,
) -> bool {
    let place = i64::from(place);
    let used = factory.info(instruction).used_memory();
    used.iter().any(|memory| {
        let at = i64::from((memory.displacement() as u32).cast_signed());
        memory.base() == Register::EBP
            && memory.index() == Register::None
            && at < place + 4
            && at + memory.memory_size().size() as i64 > place
            && matches!(
                memory.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
    })
}

/// What `mov`, `and` with 0 or `or` with -1 leaves in the word at `place` from
/// EBP. Compilers that look for short code write 0 and -1 with the last two.
fn constant_written(instruction: &Instruction, place: i8) -> Option<u32> {
    let displacement = (instruction.memory_displacement64() as u32).cast_signed();
    if displacement != i32::from(place) || instruction.memory_size().size() != 4 {
        return None;
    }
    let value = instruction.try_immediate(1).ok()? as u32;
    match (instruction.mnemonic(), value) {
        (Mnemonic::Mov, _) | (Mnemonic::And, 0) | (Mnemonic::Or, u32::MAX) => Some(value),
        _ => None,
    }
}

/// What a table for `__try` says.
struct Rows {
    /// The filters and `__except` blocks.
    blocks: Vec<(u64, u64)>,
    /// Whether these are of all its rows. Otherwise they are of the rows the
    /// function is known to use.
    all: bool,
}

/// The rows of the table at `table`, which the function uses up to number
/// `highest`; or why it cannot be read.
fn except_blocks(image: &Image, table: u64, highest: u32) -> Result<Rows, &'static str> {
    if highest >= MAX_ROWS {
        return Err(TOO_MANY);
    }
    let [first] = words(image, table).ok_or(OUTSIDE)?;
    // The table for `_except_handler4` begins with where the stack cookies
    // are: four words, of which the first is -2 or a place in the frame. That
    // for `_except_handler3` begins with its first row, which is in no other.
    let headed = first != u32::MAX;
    let rows = table + if headed { 16 } else { 0 };
    // No table says how many rows it has. The words that begin the next one
    // are no row of a table with such a beginning, and may be one of a table
    // without: there only the rows the function writes are certain.
    let end = if headed { MAX_ROWS } else { highest + 1 };
    let mut blocks = Vec::new();
    for index in 0..end {
        let used = index <= highest;
        let Some([enclosing, filter, block]) = words(image, rows + u64::from(index) * 12) else {
            if used {
                return Err(OUTSIDE);
            }
            break;
        };
        let is_code = |word: u32| image.is_executable_address(u64::from(word));
        let row = (enclosing >= OUTSIDE_ALL || enclosing < index)
            && match (filter, block) {
                // Nothing is left of the `__finally` block.
                (0, 0) => true,
                (0, block) => is_code(block),
                (filter, block) => is_code(filter) && is_code(block),
            };
        if !row {
            if used {
                return Err("a row of it is not one");
            }
            break;
        }
        if filter != 0 {
            blocks.push((u64::from(filter), u64::from(block)));
        }
    }
    Ok(Rows {
        blocks,
        all: headed,
    })
}

fn is_signed(signature: u32) -> bool {
    SIGNATURES.contains(&(signature & SIGNATURE_BITS))
}

/// The `catch` blocks of the table that begins with `header`, in its order,
/// each once; or why it cannot be read.
fn catch_blocks(image: &Image, header: Option<[u32; 5]>) -> Result<Vec<u64>, &'static str> {
    let [signature, states, unwind, tries, try_map] = header.ok_or(OUTSIDE)?;
    if !is_signed(signature) {
        return Err("it does not begin like one");
    }
    if states > MAX_ROWS || tries > MAX_ROWS {
        return Err(TOO_MANY);
    }
    if let Some(last) = states.checked_sub(1) {
        let last = u64::from(unwind) + u64::from(last) * 8;
        words::<2>(image, u64::from(unwind)).ok_or(OUTSIDE)?;
        words::<2>(image, last).ok_or(OUTSIDE)?;
    }
    let mut lists = Vec::new();
    let mut rows = 0_u32;
    for index in 0..tries {
        let row = u64::from(try_map) + u64::from(index) * 20;
        let [_, _, _, catches, handlers] = words(image, row).ok_or(OUTSIDE)?;
        if catches == 0 {
            return Err("a try block of it has no catch block");
        }
        rows = rows.saturating_add(catches);
        lists.push((catches, handlers));
    }
    // The bound is one for all `try` blocks together.
    if rows > MAX_ROWS {
        return Err(TOO_MANY);
    }
    let mut blocks = Vec::new();
    for (catches, handlers) in lists {
        for index in 0..catches {
            let row = u64::from(handlers) + u64::from(index) * 16;
            let [_, _, _, block] = words(image, row).ok_or(OUTSIDE)?;
            if !image.is_executable_address(u64::from(block)) {
                return Err("a catch block of it is not in code");
            }
            blocks.push(u64::from(block));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    blocks.retain(|&block| seen.insert(block));
    Ok(blocks)
}

/// `N` little-endian words at `address`.
fn words<const N: usize>(image: &Image, address: u64) -> Option<[u32; N]> {
    let read = image.read_mapped_bytes(address, N * 4).ok()?;
    let mut words = [0; N];
    for (word, bytes) in words.iter_mut().zip(read.bytes.chunks_exact(4)) {
        *word = u32::from_le_bytes(bytes.try_into().ok()?);
    }
    Some(words)
}
