//! A printf conversion in a translation's source message is weak evidence
//! about how the caller uses an input. The translation may use a different
//! format. Never use it to count arguments or as a callee declaration.

use super::{
    ArgPlace, CallConvention, CallTable, Callee, CalleeSource, Family, Function, Op, RecoveredCall,
    Source, Target, Terminator, ValueId, calls, protos,
};
use crate::decompile::confidence::Confidence;
use crate::decompile::hir::{Class, IssueKind, RetLoc};

const ABI: CallConvention = CallConvention::SysvAmd64;

/// An ELF PLT binding, including a variadic call whose argument count
/// remains a heuristic. A same-named definition alone has no such row.
fn bound(
    function: &Function,
    callees: &dyn CalleeSource,
    call: &RecoveredCall,
) -> Option<protos::Prototype> {
    if call.kind != calls::CalleeKind::Symbol
        || call.convention != Some(ABI)
        || call.inferred.is_some()
        || call.via.is_some()
        || call.tail
        || call.cfg_dispatch
        || call.keeps_result
        || call.incomplete_arguments
        || call.float_withheld != 0
        || call.unplaced_sysv_slots != 0
        || call.carried.is_some()
        || call.slot.is_some()
        || call.import.is_some()
    {
        return None;
    }
    let target = call.target?;
    let prototype = callees.prototype(&Callee::Address(target))?;
    let row = protos::by_row_id(protos::RowId(prototype.row))?;
    let registers = calls::argument_registers(ABI);
    if row.family() != Family::Posix
        || row.is_unprototyped()
        || row.param_count() == 0
        || Some(row.symbol()) != call.name.as_deref()
        || row.is_variadic() != prototype.variadic
        || row.param_count() != usize::from(prototype.parameters)
        || call.args.len() > registers.len()
        || call.args.iter().zip(registers).any(|(arg, register)| {
            arg.float.is_some()
                || arg.confidence == Confidence::Low
                || matches!(function.value(arg.value).op, Op::Unknown { .. })
                || !matches!(arg.place, ArgPlace::Register(var) if function.var_is(var, register))
        })
    {
        return None;
    }
    Some(row)
}

/// Accept only ordinary narrow conversions. The shared parser maps the
/// integer arguments, including stars. Its wider grammar also accepts
/// modified strings, floats, and incomplete flag sequences.
fn ordinary(mut message: &str) -> bool {
    while let Some((_, tail)) = message.split_once('%') {
        let Some(rest) = [
            "%", "s", "*s", ".*s", "*.*s", "c", "d", "i", "u", "x", "X", "ld", "lu",
        ]
        .iter()
        .find_map(|prefix| tail.strip_prefix(prefix)) else {
            return false;
        };
        message = rest;
    }
    true
}

pub(super) fn message<'a>(
    function: &Function,
    table: &'a CallTable,
    callees: &dyn CalleeSource,
    format: ValueId,
) -> Option<&'a str> {
    let value = function.value(format);
    let Op::CallResult {
        call,
        loc: RetLoc::Integer(reg),
    } = value.op
    else {
        return None;
    };
    let producer = table.of_value(call)?;
    if !function.var_is(reg, "rax")
        || value.bits != 64
        || value.class != Class::Int
        || producer.arity != Source::Prototype
        || producer.result != Some(format)
    {
        return None;
    }
    let row = bound(function, callees, producer)?;
    let index = match row.symbol() {
        "gettext" => 0,
        "dgettext" | "dcgettext" => 1,
        _ => return None,
    };
    let message = function.value(producer.args.get(index)?.value);
    if row.is_variadic()
        || producer.args.len() != row.param_count()
        || message.bits != 64
        || !matches!(message.op, Op::Const(_))
    {
        return None;
    }
    // Only the complete NUL-terminated read-only string recorded by
    // call recovery. The partial windows of Pass::format_text cannot
    // establish the format of a whole message.
    let (_, text, wide) = producer
        .arg_strings
        .iter()
        .find(|(i, _, _)| *i as usize == index)?;
    (!wide && text.len() <= super::MAX_FORMAT_BYTES && !text.contains('\0') && ordinary(text))
        .then_some(text)
}

/// A single use at the recovered call. Raw call operands include every
/// candidate argument register, even for a fixed, prototyped callee.
fn only_use(function: &Function, table: &CallTable, value: ValueId) -> bool {
    let uses = table
        .calls
        .iter()
        .flat_map(|call| call.args.iter().chain(&call.carried))
        .filter(|arg| arg.value == value)
        .take(2)
        .count();
    if uses != 1 {
        return false;
    }
    let mut operands = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in block.phis.iter().chain(&block.body) {
            match &function.value(id).op {
                Op::Call(site) => {
                    if matches!(site.target, Target::Indirect { value: target } if target == value)
                    {
                        return false;
                    }
                }
                op => {
                    let mut read = false;
                    op.for_each_operand(|v| read |= v == value);
                    if read {
                        return false;
                    }
                }
            }
        }
        crate::decompile::emit::terminator_operands(function, table, index as u32, &mut operands);
        if operands.contains(&value)
            || matches!(
                block.term,
                Terminator::Unrecovered { .. }
                    | Terminator::IndirectJump { .. }
                    | Terminator::TailCall { .. }
            )
        {
            return false;
        }
    }
    true
}

/// Bit per incoming integer register, for the printer only (bit 113).
pub(in crate::decompile) fn parameters(
    function: &Function,
    table: &CallTable,
    callees: &dyn CalleeSource,
) -> u8 {
    // Bound the repeated single-use checks. A function without a translation
    // call does not need an operand walk or a prototype query.
    if !(2..=32).contains(&table.calls.len())
        || function.values.len() > 4096
        || !table.calls.iter().any(|call| {
            matches!(
                call.name.as_deref(),
                Some("gettext" | "dgettext" | "dcgettext")
            )
        })
        || function.omitted_issues != 0
        || function
            .issues
            .iter()
            .any(|issue| issue.kind != IssueKind::InferredCallAbi)
    {
        return 0;
    }
    let mut mask = 0;
    for call in &table.calls {
        if call.arity != Source::Heuristic
            || !matches!(
                call.name.as_deref(),
                Some(
                    "printf"
                        | "fprintf"
                        | "sprintf"
                        | "snprintf"
                        | "asprintf"
                        | "dprintf"
                        | "error"
                        | "syslog"
                        | "warn"
                        | "warnx"
                        | "err"
                        | "errx"
                        | "__printf_chk"
                        | "__fprintf_chk"
                        | "__sprintf_chk"
                        | "__snprintf_chk"
                        | "__syslog_chk"
                )
            )
        {
            continue;
        }
        let Some(row) = bound(function, callees, call).filter(|row| row.is_variadic()) else {
            continue;
        };
        let fixed = row.param_count();
        let Some(format) = call.args.get(fixed - 1) else {
            continue;
        };
        let Some(text) = message(function, table, callees, format.value) else {
            continue;
        };
        let Some(strings) = calls::printf_string_arguments(row.symbol(), text) else {
            continue;
        };
        let others = || call.args[fixed..].iter().filter(|arg| arg.float.is_none());
        if strings.len() > others().count()
            || !strings.contains(&true)
            || !only_use(function, table, format.value)
        {
            continue;
        }
        for (is_string, arg) in strings.into_iter().zip(others()) {
            let value = function.value(arg.value);
            if is_string
                && value.bits == 64
                && value.class == Class::Int
                && let Op::LiveIn(var) = value.op
                && let Some(index) = calls::argument_registers(ABI)
                    .iter()
                    .position(|name| function.var_is(var, name))
                && only_use(function, table, arg.value)
            {
                mask |= 1 << index;
            }
        }
    }
    // An ELF32 x32 image also has machine EM_X86_64. The existing libc
    // query vetoes it and any image without evidence of the GNU LP64 ABI.
    if mask != 0 && callees.prototype(&super::C_LIBRARY_QUERY).is_some() {
        return 0;
    }
    mask
}
