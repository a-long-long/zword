//! Bit 116. An ARM leaf can write one scalar result without ever passing
//! its address on. Prove the store in the lift and in the printed body.
//! This is local access evidence, never part of the callee summary.

use super::*;
use crate::analysis::HexArg;
use crate::decompile::hir::{Status, VarId};
use crate::decompile::inferred_types::{Decl, Inferred};
use crate::decompile::library_types::Typing;
use crate::ir::{CallConvention, EffectiveAddress, InstructionIr};

pub(super) const ROLE: &str =
    "one constant store shows the access width. Signedness and the enclosing type are unknown";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Other,
    /// Another incoming argument, or one full-width move of it.
    Input,
    InputCopy,
    Frame(i64),
    Argument,
    Reload,
    Immediate,
    Literal,
}

fn reg(slice: &RegisterSlice, bits: u16) -> Option<usize> {
    if slice.root.len() > 7 || slice.low_bit != 0 || u16::from(slice.bits) != bits {
        return None;
    }
    let n = match *slice.root.strip_prefix("arm_r")?.as_bytes() {
        [one @ b'0'..=b'9'] => usize::from(one - b'0'),
        [b'1', one @ b'0'..=b'4'] => 10 + usize::from(one - b'0'),
        _ => return None,
    };
    Some(n)
}

fn source(value: &IrValue, bits: u16) -> Option<usize> {
    let IrValue::Read { location } = value else {
        return None;
    };
    let Location::Register { slice } = location.as_ref() else {
        return None;
    };
    reg(slice, bits)
}

/// Require a directly encoded integer, not an address built by MOVW/MOVT,
/// a literal-pool load, a copied value or a folded pointer expression.
fn immediate(insn: &InstructionIr, rd: usize, number: u64) -> bool {
    if insn.bytes.len() > 8 {
        return false;
    }
    let mut bytes = [0; 4];
    match (&insn.bytes).decode_into(&mut bytes) {
        Some(2) => {
            rd < 8 && u32::from_le_bytes(bytes) == (0x2000 | (rd as u32) << 8 | number as u32)
        }
        Some(4) => u32::from_le_bytes(bytes) == (0xe3a0_0000 | (rd as u32) << 12 | number as u32),
        _ => false,
    }
}

fn base(address: &EffectiveAddress, regs: &[Held; 15]) -> Option<Held> {
    if address.address_bits != 32
        || address.segment.is_some()
        || address.linear_bits.is_some()
        || address.index.is_some()
        || address.index_signed
        || address.scale != 1
    {
        return None;
    }
    if address.absolute.is_some() {
        return None;
    }
    match regs[reg(address.base.as_ref()?, 32)?] {
        Held::Frame(at) => Some(Held::Frame(at.checked_add(address.displacement)?)),
        value if address.displacement == 0 => Some(value),
        _ => None,
    }
}

/// Nothing can read or overwrite a copied return value before BX LR.
/// The normal frame checks below must still prove that SP balances.
fn only_stack_restore(rest: &[InstructionIr]) -> bool {
    let [last] = rest else {
        return rest.is_empty();
    };
    matches!(last.effects.as_slice(), [Effect::Write {
        destination: Location::Register { slice },
        value: IrValue::Binary { op: BinaryOp::Add, left, .. },
        ..
    }] if reg(slice, 32) == Some(13) && source(left, 32) == Some(13))
}

/// The original effects also include uses subsequently eliminated. Follow
/// the stack pointer, frame setup and one private spill. A separate byte of
/// another argument must be disjoint and unread. It never supplies a value.
fn exact(ir: &FunctionIr, arg: usize, bits: u16, number: u64, spilled: bool) -> Option<()> {
    use Held::*;
    let [block] = ir.blocks.as_slice() else {
        return None;
    };
    let (last, body) = block.instructions.split_last()?;
    if !block.successors.is_empty()
        || block.instructions.len() > 48
        || last.status != LiftStatus::Exact
    {
        return None;
    }
    let [Effect::Arm32Return { target }] = last.effects.as_slice() else {
        return None;
    };
    if source(target, 32)? != 14 {
        return None;
    }
    let mut regs = [Other; 15];
    regs[..4].fill(Input);
    regs[13] = Frame(0);
    regs[arg] = Argument;
    let mut slot = None;
    let mut byte = None;
    let mut other_word = false;
    let mut fresh_literal = None;
    let mut saved = 0;
    let mut frame_register = None;
    let mut loaded = false;
    let mut stored = false;
    for (index, insn) in body.iter().enumerate() {
        if insn.status != LiftStatus::Exact || insn.effects.len() > 8 || insn.effects.is_empty() {
            return None;
        }
        let before = regs;
        let previous_literal = fresh_literal.take();
        let Frame(bottom) = before[13] else {
            return None;
        };
        let allocated = |at: i64| bottom <= at && at <= -4 && at % 4 == 0;
        for effect in &insn.effects {
            match effect {
                Effect::Nop => {}
                Effect::Flags {
                    left: IrValue::Constant { .. },
                    right: IrValue::Constant { .. },
                    ..
                } => {}
                // A Thumb frame teardown can adjust the frame pointer
                // with ADDS before moving it back to SP.
                Effect::Flags {
                    op: BinaryOp::Add | BinaryOp::Subtract,
                    left,
                    right: IrValue::Constant { .. },
                    ..
                } if matches!(before[source(left, 32)?], Frame(_)) => {}
                // Permit a saved frame pointer, restored from exactly
                // this slot. Do not accept clobbered preserved registers.
                Effect::StoreWords32 { address, values }
                    if index == 0
                        && values.len() == 1
                        && base(address, &before) == Some(Frame(-4)) =>
                {
                    let fp = source(&values[0], 32)?;
                    if !matches!(fp, 7 | 11) {
                        return None;
                    }
                    saved = -4;
                    frame_register = Some(fp);
                }
                Effect::Write {
                    destination:
                        Location::Memory {
                            address,
                            bits: width,
                        },
                    value,
                    ..
                } if insn.effects.len() == 1 => {
                    let data = before[source(value, *width)?];
                    match base(address, &before)? {
                        Frame(at) if *width == 8 && matches!(data, Input | InputCopy) => {
                            // The only other data access is the pointer's aligned
                            // spill and reload. Exclude earlier and later accesses
                            // to any other word, including one covering this byte.
                            let start = slot?;
                            if byte.is_some()
                                || other_word
                                || loaded
                                || stored
                                || at < bottom
                                || at >= saved
                                || (start..start + 4).contains(&at)
                            {
                                return None;
                            }
                            byte = Some(at);
                        }
                        Frame(at)
                            if *width == 32 && allocated(at) && at < saved && slot != Some(at) =>
                        {
                            match data {
                                Argument if spilled && slot.is_none() => slot = Some(at),
                                Other | Input | InputCopy if byte.is_none() => other_word = true,
                                _ => return None,
                            }
                        }
                        addr if addr == (if spilled { Reload } else { Argument })
                            && *width == bits
                            && data == Immediate
                            && !stored =>
                        {
                            stored = true
                        }
                        _ => return None,
                    }
                }
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    ..
                } => {
                    let rd = reg(slice, 32)?;
                    let mut restored = false;
                    let held = match value {
                        IrValue::Constant { value, bits: 32 }
                            if *value == number && immediate(insn, rd, number) =>
                        {
                            Immediate
                        }
                        IrValue::Constant { .. } => Other,
                        IrValue::Read { location } => match location.as_ref() {
                            Location::Register { slice } => {
                                let src = reg(slice, 32)?;
                                match before[src] {
                                    Frame(at) => Frame(at),
                                    Input if matches!(rd, 0..=3 | 12) => InputCopy,
                                    Other | Input | InputCopy => Other,
                                    // Only the immediately preceding post-store
                                    // load can supply the entire return word.
                                    Literal
                                        if rd == 0
                                            && previous_literal == Some(src)
                                            && insn.effects.len() == 1
                                            && only_stack_restore(&body[index + 1..]) =>
                                    {
                                        Other
                                    }
                                    _ => return None,
                                }
                            }
                            Location::Memory { address, bits: 32 }
                                if address.absolute.is_some()
                                    && address.base.is_none()
                                    && address.index.is_none() =>
                            {
                                if stored
                                    && matches!(rd, 1..=3 | 12)
                                    && insn.effects.len() == 1
                                    && address.address_bits == 32
                                    && address.segment.is_none()
                                    && address.linear_bits.is_none()
                                    && address.displacement == 0
                                {
                                    fresh_literal = Some(rd);
                                }
                                Literal
                            }
                            Location::Memory { address, bits: 32 } => match base(address, &before)?
                            {
                                Frame(at) if allocated(at) => {
                                    if at == saved {
                                        if frame_register.take() != Some(rd) || bottom != at {
                                            return None;
                                        }
                                        restored = true;
                                        Other
                                    } else if slot == Some(at) {
                                        if loaded {
                                            return None;
                                        }
                                        loaded = true;
                                        Reload
                                    } else if byte.is_none() {
                                        other_word = true;
                                        Other
                                    } else {
                                        return None;
                                    }
                                }
                                // Only the address of the literal is known. The
                                // pointer loaded from it could reach the private
                                // byte, even if this read disappears from the HIR.
                                Literal if byte.is_none() => {
                                    other_word = true;
                                    Other
                                }
                                _ => return None,
                            },
                            _ => return None,
                        },
                        IrValue::Binary {
                            op,
                            left,
                            right,
                            bits: 32,
                        } => {
                            let Frame(at) = before[source(left, 32)?] else {
                                return None;
                            };
                            let IrValue::Constant { value, bits: 32 } = right.as_ref() else {
                                return None;
                            };
                            let by = i64::from(u16::try_from(*value).ok()?);
                            Frame(match op {
                                BinaryOp::Add => at + by,
                                BinaryOp::Subtract => at - by,
                                _ => return None,
                            })
                        }
                        _ => return None,
                    };
                    if rd == 14
                        || matches!(held, Reload) && !matches!(rd, 0..=3 | 12)
                        || rd == 13 && !matches!(held, Frame(_))
                        || matches!(held, Frame(_)) && !matches!(rd, 7 | 11 | 13)
                    {
                        return None;
                    }
                    if let Frame(at) = held
                        && (at > 0 || at % 4 != 0 || rd != 13 && at < bottom)
                    {
                        return None;
                    }
                    if (4..=11).contains(&rd)
                        && !(frame_register == Some(rd) && matches!(held, Frame(_))
                            || restored && held == Other)
                    {
                        return None;
                    }
                    regs[rd] = held;
                }
                _ => return None,
            }
        }
        if frame_register.is_some() && matches!(regs[13], Frame(sp) if sp > saved) {
            return None;
        }
        // Neither private slot may be released and acquired again
        // while the output store still depends on the frame proof.
        if let Frame(sp) = regs[13]
            && !stored
            && (slot.is_some_and(|at| sp > at) || byte.is_some_and(|at| sp > at))
        {
            return None;
        }
    }
    (stored
        && loaded == spilled
        && regs[13] == Frame(0)
        && frame_register.is_none()
        && !matches!(regs[7], Frame(_))
        && !matches!(regs[11], Frame(_)))
    .then_some(())
}

/// Apply the inferred declaration to the header and report only. The
/// original access cast survives a later change to the declared type.
pub(super) fn declaration(answer: Option<(VarId, Decl)>, register: VarId) -> Option<Decl> {
    let (var, decl) = answer?;
    (var == register).then_some(decl)
}

/// Ask for the additional image fact only when the HIR contains
/// a plausible constant store. The complete proof follows at print time.
pub(in crate::decompile) fn candidate(
    ir: &FunctionIr,
    f: &Function,
    summary: &FunctionSummary,
) -> bool {
    summary.convention == Some(CallConvention::Aapcs32Vfp)
        && summary.call_count == 0
        && summary.tail_call_count == 0
        && summary.return_count == 1
        && ir.status == crate::analysis::AnalysisStatus::Complete
        && ir.partial_count == 0
        && ir.opaque_count == 0
        && ir.exact_count <= 48
        && ir.blocks.len() == 1
        && f.status == Status::Complete
        && f.blocks.len() == 1
        && f.values.len() <= 1024
        && f.values.iter().any(|value| {
            let Op::Store { v, .. } = value.op else {
                return false;
            };
            let data = f.value(v);
            matches!(data.bits, 16 | 32)
                && matches!(data.op,Op::Const(n) if (1..=i8::MAX as u128).contains(&n.get()))
        })
}

pub(super) fn output(
    ir: &FunctionIr,
    f: &Function,
    calls: &CallTable,
    tree: &Tree,
    summary: &FunctionSummary,
    types: &Typing,
    decls: &Inferred,
) -> Option<(VarId, &'static str, Decl)> {
    let convention = summary.convention?;
    let [block] = f.blocks.as_slice() else {
        return None;
    };
    if !calls.arm32
        || !calls.arm32_output_layout
        || convention != CallConvention::Aapcs32Vfp
        || summary.call_count != 0
        || summary.tail_call_count != 0
        || summary.return_count != 1
        || !calls.calls.is_empty()
        || ir.status != crate::analysis::AnalysisStatus::Complete
        || ir.partial_count != 0
        || ir.opaque_count != 0
        || ir.exact_count > 48
        || f.status != Status::Complete
        || !f.issues.is_empty()
        || f.omitted_issues != 0
        || !block.phis.is_empty()
        || f.values.len() > 1024
        || !matches!(block.term, Terminator::Return { .. })
        || decls.escapes_assumed
    {
        return None;
    }
    let mut candidate = None;
    for (i, value) in f.values.iter().enumerate() {
        if value.tainted
            || matches!(
                value.op,
                Op::Unknown { .. }
                    | Op::OpaqueEffect { .. }
                    | Op::Call(_)
                    | Op::Select { .. }
                    | Op::Phi { .. }
            )
        {
            return None;
        }
        let Op::Store { addr, v, .. } = value.op else {
            continue;
        };
        let source = f.value(v);
        let Op::Const(n) = source.op else { continue };
        let entry = decls.forwarded.get(&addr).copied().unwrap_or(addr);
        let Op::LiveIn(var) = f.value(entry).op else {
            continue;
        };
        // Only positive signed-byte immediates in both instruction sets.
        // Decline null, negative sentinels and words assembled out of
        // more than one instruction.
        if !matches!(source.bits, 16 | 32)
            || !(1..=i8::MAX as u128).contains(&n.get())
            || tree.var(addr).is_some()
            || tree.var(v).is_some()
            || calls.constants.contains(v)
            || candidate.is_some()
        {
            return None;
        }
        candidate = Some((i as ValueId, entry, addr, var, source.bits, n.get() as u64));
    }
    let (store, entry, addr, var, bits, number) = candidate?;
    let param = summary
        .params
        .iter()
        .find(|p| p.place == ParamPlace::Register(var))?;
    let regs = crate::decompile::calls::argument_registers(convention);
    let arg = regs.iter().position(|&name| name == param.name)?;
    if param.confidence == Confidence::Low
        || !f.var_is(var, regs[arg])
        || decls.params.contains_key(&var)
        || types.call_pointers & (0x101 << arg) != 0
        || types.call_widths & (3 << (2 * arg)) != 0
        || exact(ir, arg, bits, number, entry != addr).is_none()
    {
        return None;
    }
    // The only other use may be the hidden store to the frame that
    // forward_spills proved is the source of this precise reload.
    let mut spill = false;
    for (index, value) in f.values.iter().enumerate() {
        let id = index as ValueId;
        if id == store {
            continue;
        }
        if let Op::Store { v, .. } = value.op
            && entry != addr
            && v == entry
            && !spill
            && decls.forwarded_stores.contains(&id)
        {
            spill = true;
            continue;
        }
        let mut other = false;
        value
            .op
            .for_each_operand(|v| other |= v == entry || v == addr);
        if other {
            return None;
        }
    }
    if spill != (entry != addr)
        || !types.permits_call_pointer(f, tree, decls, calls, (var, convention), false)
    {
        return None;
    }
    Some((var, regs[arg], Decl::Pointer(bits)))
}

#[cfg(test)]
mod tests {
    use crate::arm32::ArmMode;
    use crate::decompile::DecompilationStatus;
    use crate::decompile::calls::CalleeSource;
    use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
    use crate::decompile::profile::{self, SemanticProfile};
    use crate::decompile::system_float_values_tests::graph;
    use crate::ir::lift_function_for_profile;

    const MOV: &[u8] = &[0x07, 0x22]; // movs r2,#7
    const HALF: &[u8] = &[0x02, 0x80]; // strh r2,[r0]
    const WORD: &[u8] = &[0x02, 0x60]; // str r2,[r0]
    const ZERO: &[u8] = &[0x00, 0x20]; // movs r0,#0
    const RET: &[u8] = &[0x70, 0x47];
    const SUB_SP: &[u8] = &[0x82, 0xb0];
    const SPILL: &[u8] = &[0x01, 0x90]; // str r0,[sp,#4]
    const RELOAD: &[u8] = &[0x01, 0x9b]; // ldr r3,[sp,#4]
    const OUT: &[u8] = &[0x1a, 0x80]; // strh r2,[r3]
    const ADD_SP: &[u8] = &[0x02, 0xb0];

    struct Evidence(u16, u16);

    impl CalleeSource for Evidence {
        fn arm32_vfp_arguments(&self) -> bool {
            true
        }
        fn arm32_output_layout(&self) -> bool {
            true
        }
        fn call_pointers(&self, _: u64) -> u16 {
            self.0
        }
        fn call_widths(&self, _: u64) -> u16 {
            self.1
        }
    }

    fn run(
        mode: ArmMode,
        code: &[&[u8]],
        dispatcher: &'static SemanticProfile,
        facts: Evidence,
    ) -> Output {
        using(mode, code, dispatcher, &facts)
    }
    fn using(
        mode: ArmMode,
        code: &[&[u8]],
        dispatcher: &'static SemanticProfile,
        facts: &dyn CalleeSource,
    ) -> Output {
        let mut graph = graph("elf", "arm", 0x8000, &[(code, &[])]);
        graph.arm_mode = Some(mode);
        let (last, body) = graph.blocks[0].instructions.split_last_mut().unwrap();
        last.flow = "return".into();
        for insn in body {
            insn.successors = vec![insn.address + u64::from(insn.size)].into();
        }
        let profile = profile::for_graph(dispatcher, &graph);
        let ir = lift_function_for_profile(&graph, profile);
        let side = GraphSideInfo::for_semantics(&graph, profile, facts);
        native(ir, side, profile, &build_options(profile), facts)
    }

    fn versions(mode: ArmMode, code: &[&[u8]]) -> (String, Output) {
        let old = run(
            mode,
            code,
            profile::before_arm32_call_arguments(),
            Evidence(0, 0),
        );
        let new = run(
            mode,
            code,
            profile::before_aarch64_call_arguments(),
            Evidence(0, 0),
        );
        assert_eq!(
            old.profile.id ^ new.profile.id,
            profile::ARM32_CALL_ARGUMENTS_PROFILE_OFFSET
        );
        assert_eq!(old.decompilation.status, new.decompilation.status);
        assert_eq!(
            old.emitted.as_ref().map(|e| &e.summary),
            new.emitted.as_ref().map(|e| &e.summary)
        );
        (old.decompilation.text(), new)
    }

    fn positive(mode: ArmMode, code: &[&[u8]], bits: u16) {
        let (before, new) = versions(mode, code);
        assert_eq!(new.decompilation.status, DecompilationStatus::Complete);
        let after = new.decompilation.text();
        let ty = format!("uint{bits}_t *");
        assert!(before.contains("uint32_t arm_r0"), "{before}");
        let expected = before.replacen("uint32_t arm_r0", &format!("{ty}arm_r0"), 1);
        assert_eq!(after, expected);
        assert!(
            after.contains(&format!("*(uint{bits}_t*)")) && after.contains(" = 7;"),
            "{after}"
        );
        assert!(
            new.decompilation
                .library_types
                .as_ref()
                .unwrap()
                .inferred
                .iter()
                .any(|row| row.name == "arm_r0"
                    && row.ty == ty
                    && row.source == "inferred_from_use"
                    && row.role == super::ROLE)
        );
        crate::decompile::emit::tests::check_citations("ARM local output", &new);
    }

    #[test]
    fn single_stores_keep_the_assignment_and_return() {
        positive(ArmMode::Thumb, &[MOV, HALF, ZERO, RET], 16);
        positive(ArmMode::Thumb, &[MOV, WORD, ZERO, RET], 32);
        positive(
            ArmMode::Arm,
            &[
                &[0x07, 0x20, 0xa0, 0xe3], // mov r2,#7
                &[0x00, 0x20, 0x80, 0xe5], // str r2,[r0]
                &[0x00, 0x00, 0xa0, 0xe3], // mov r0,#0
                &[0x1e, 0xff, 0x2f, 0xe1],
            ],
            32,
        );
    }

    #[test]
    fn private_spill_is_a_copy_only_when_the_frame_proof_forwards_it() {
        positive(
            ArmMode::Thumb,
            &[SUB_SP, SPILL, RELOAD, MOV, OUT, ADD_SP, ZERO, RET],
            16,
        );
        positive(
            ArmMode::Thumb,
            &[
                &[0x80, 0xb4],
                SUB_SP,
                &[0x00, 0xaf], // push {r7}; sub sp,#8; add r7,sp,#0
                &[0x78, 0x60],
                &[0x7b, 0x68], // str r0,[r7,#4]; ldr r3,[r7,#4]
                MOV,
                OUT,
                ZERO,
                &[0x08, 0x37], // adds r7,#8
                &[0xbd, 0x46],
                &[0x80, 0xbc],
                RET, // mov sp,r7; pop {r7}; bx lr
            ],
            16,
        );
    }

    const BYTE_ARG: &[u8] = &[0x8d, 0xf8, 0x03, 0x10]; // strb.w r1,[sp,#3]
    const ARG_COPY: &[u8] = &[0x0b, 0x46]; // mov r3,r1
    const BYTE_COPY: &[u8] = &[0x8d, 0xf8, 0x01, 0x30]; // strb.w r3,[sp,#1]
    const PC_WORD: &[u8] = &[0x09, 0x4b]; // ldr r3,[pc,#36]
    const TO_RESULT: &[u8] = &[0x18, 0x46]; // mov r0,r3

    fn declined(code: &[&[u8]]) {
        let (before, after) = versions(ArmMode::Thumb, code);
        assert_eq!(
            after.decompilation.status,
            DecompilationStatus::Complete,
            "{code:x?}"
        );
        assert_eq!(before, after.decompilation.text(), "{code:x?}");
        assert!(
            !after
                .decompilation
                .library_types
                .as_ref()
                .is_some_and(|report| report.inferred.iter().any(|row| row.role == super::ROLE))
        );
    }

    fn refused_between_spill_and_reload(extra: &[&[u8]]) {
        let mut code = vec![SUB_SP, SPILL];
        code.extend_from_slice(extra);
        code.extend([RELOAD, MOV, OUT, ADD_SP, ZERO, RET]);
        declined(&code);
    }

    #[test]
    fn one_separate_byte_of_another_argument_cannot_supply_address_evidence() {
        // The pointer occupies [sp+4, sp+8). The single byte just before it is disjoint.
        positive(
            ArmMode::Thumb,
            &[SUB_SP, SPILL, BYTE_ARG, RELOAD, MOV, OUT, ADD_SP, ZERO, RET],
            16,
        );
        positive(
            ArmMode::Thumb,
            &[
                SUB_SP, SPILL, ARG_COPY, MOV, BYTE_COPY, RELOAD, OUT, ADD_SP, ZERO, RET,
            ],
            16,
        );
        // A wider read may include the spilled byte.
        for extra in [
            &[0x00, 0x9a][..],         // ldr r2,[sp] overlaps the byte
            &[0x9d, 0xf8, 0x03, 0x20], // ldrb.w r2,[sp,#3]
            &[0xbd, 0xf8, 0x02, 0x20], // ldrh.w r2,[sp,#2]
            &[0x00, 0x91],             // str r1,[sp] covers the byte
            &[0x8d, 0xf8, 0x04, 0x10], // strb.w r1,[sp,#4] overlaps the pointer
            BYTE_ARG,
        ] {
            refused_between_spill_and_reload(&[BYTE_ARG, extra]);
        }
        for bad in [
            &[0x8d, 0xf8, 0x04, 0x10][..], // first byte of the pointer
            &[0x8d, 0xf8, 0x07, 0x10],     // last byte of the pointer
            &[0x8d, 0xf8, 0x08, 0x10],     // outside the allocation
            &[0x8d, 0xf8, 0x03, 0x00],     // low byte of the output address itself
            &[0xad, 0xf8, 0x02, 0x10],     // strh.w r1,[sp,#2] is a separate width
        ] {
            refused_between_spill_and_reload(&[bad]);
        }
        // A prior word access in the byte's lane, or a slot used after its lifetime.
        refused_between_spill_and_reload(&[&[0x00, 0x91], BYTE_ARG]);
        refused_between_spill_and_reload(&[BYTE_ARG, &[0x01, 0xb0], &[0x81, 0xb0]]);
        // A separate byte cannot overwrite the saved frame pointer.
        declined(&[
            &[0x80, 0xb4],
            SUB_SP,
            SPILL,
            &[0x8d, 0xf8, 0x08, 0x10],
            RELOAD,
            MOV,
            OUT,
            ADD_SP,
            &[0x80, 0xbc],
            ZERO,
            RET,
        ]);
        // The extra input must be an unchanged argument. A literal or result is not one.
        refused_between_spill_and_reload(&[PC_WORD, BYTE_COPY]);
        refused_between_spill_and_reload(&[&[0x03, 0x23], BYTE_COPY]);
        // Two moves of the input, or no proven pointer slot yet.
        refused_between_spill_and_reload(&[&[0x0a, 0x46], &[0x13, 0x46], BYTE_COPY]);
        declined(&[SUB_SP, BYTE_ARG, SPILL, RELOAD, MOV, OUT, ADD_SP, ZERO, RET]);
    }

    #[test]
    fn an_indirect_word_read_may_alias_the_private_byte_in_either_order() {
        // LDR r2,[r3] leaves the byte source r1 untouched. MOV replaces
        // r2 before it is read, so check the original effects directly.
        const INDIRECT: &[u8] = &[0x1a, 0x68];
        for middle in [[BYTE_ARG, PC_WORD, INDIRECT], [PC_WORD, INDIRECT, BYTE_ARG]] {
            let mut code = vec![SUB_SP, SPILL];
            code.extend(middle);
            code.extend([RELOAD, MOV, OUT, ADD_SP, ZERO, RET]);
            let (before, after) = versions(ArmMode::Thumb, &code);
            assert_eq!(after.decompilation.status, DecompilationStatus::Complete);
            assert!(super::exact(&after.ir, 0, 16, 7, true).is_none());
            assert_eq!(before, after.decompilation.text());
        }
        // The existing word-only proof has no additional byte to protect.
        let words = &[
            SUB_SP, SPILL, PC_WORD, INDIRECT, RELOAD, MOV, OUT, ADD_SP, ZERO, RET,
        ];
        let old = run(ArmMode::Thumb, words, profile::current(), Evidence(0, 0));
        assert!(super::exact(&old.ir, 0, 16, 7, true).is_some());
    }

    #[test]
    fn a_fresh_literal_only_for_return_is_independent_of_the_output() {
        positive(ArmMode::Thumb, &[MOV, WORD, PC_WORD, TO_RESULT, RET], 32);
        // The physical base register is overwritten by the new load before the copy.
        positive(
            ArmMode::Thumb,
            &[
                SUB_SP, SPILL, RELOAD, MOV, OUT, PC_WORD, TO_RESULT, ADD_SP, RET,
            ],
            16,
        );
        // Both independent allowances together. The header is the only textual difference.
        positive(
            ArmMode::Thumb,
            &[
                SUB_SP, SPILL, ARG_COPY, MOV, BYTE_COPY, RELOAD, OUT, PC_WORD, TO_RESULT, ADD_SP,
                RET,
            ],
            16,
        );
        for code in [
            &[PC_WORD, MOV, WORD, TO_RESULT, RET][..], // pre-store literal
            &[MOV, WORD, PC_WORD, &[0x19, 0x46], ZERO, RET], // result copied elsewhere
            &[MOV, WORD, PC_WORD, TO_RESULT, ZERO, RET], // result overwritten
            &[MOV, WORD, PC_WORD, TO_RESULT, &[0x01, 0x68], RET], // reused as an address
            &[MOV, WORD, PC_WORD, TO_RESULT, &[0x01, 0x30], RET], // arithmetic on the result
            &[MOV, WORD, PC_WORD, TO_RESULT, &[0x02, 0x60], RET], // used in another store
            &[PC_WORD, &[0x1a, 0x46], WORD, ZERO, RET], // copied literal supplies the payload
            &[
                SUB_SP, SPILL, RELOAD, MOV, PC_WORD, OUT, TO_RESULT, ADD_SP, RET,
            ], // base overwritten
            &[MOV, WORD, PC_WORD, &[0x00, 0xbf], TO_RESULT, RET], // stale literal
            &[
                SUB_SP,
                SPILL,
                RELOAD,
                MOV,
                OUT,
                PC_WORD,
                TO_RESULT,
                &[0x00, 0x90],
                ADD_SP,
                RET,
            ],
        ] {
            declined(code);
        }
    }

    fn has_local_output(out: &Output) -> bool {
        out.decompilation
            .library_types
            .as_ref()
            .is_some_and(|report| report.inferred.iter().any(|row| row.role == super::ROLE))
    }

    #[test]
    fn thumb_second_output_keeps_the_other_input_byte_separate() {
        const SAVE_R1: &[u8] = &[0x01, 0x91]; // str r1,[sp,#4]
        const SAVE_R0_BYTE: &[u8] = &[0x8d, 0xf8, 0x03, 0x00]; // strb.w r0,[sp,#3]
        const SAVE_LOW: &[u8] = &[0x00, 0x91]; // str r1,[sp]
        const LOAD_LOW: &[u8] = &[0x00, 0x9b]; // ldr r3,[sp]
        const SAVE_HIGH_BYTE: &[u8] = &[0x8d, 0xf8, 0x04, 0x00]; // strb.w r0,[sp,#4]

        // Test both ends of the half-open pointer interval. In each case
        // r0 supplies the byte and is subsequently used for the return.
        for (save, byte, load) in [
            (SAVE_R1, SAVE_R0_BYTE, RELOAD),
            (SAVE_LOW, SAVE_HIGH_BYTE, LOAD_LOW),
        ] {
            let code = [
                SUB_SP, save, byte, load, MOV, OUT, PC_WORD, TO_RESULT, ADD_SP, RET,
            ];
            let (before, after) = versions(ArmMode::Thumb, &code);
            assert_eq!(after.decompilation.status, DecompilationStatus::Complete);
            assert!(super::exact(&after.ir, 1, 16, 7, true).is_some());
            assert!(before.contains("uint32_t arm_r1"), "{before}");
            assert_eq!(
                after.decompilation.text(),
                before.replacen("uint32_t arm_r1", "uint16_t *arm_r1", 1)
            );
            let mut rows = after
                .decompilation
                .library_types
                .as_ref()
                .unwrap()
                .inferred
                .iter()
                .filter(|row| row.role == super::ROLE);
            let row = rows.next().unwrap();
            assert_eq!(row.name, "arm_r1");
            assert_eq!(row.ty, "uint16_t *");
            assert_eq!(row.source, "inferred_from_use");
            assert!(rows.next().is_none());
            crate::decompile::emit::tests::check_citations("ARM r1 output", &after);
        }

        // The same encodings cease to be independent when the output
        // register supplies the byte or the byte hits the pointer word.
        for byte in [BYTE_ARG, SAVE_HIGH_BYTE] {
            let code = [
                SUB_SP, SAVE_R1, byte, RELOAD, MOV, OUT, PC_WORD, TO_RESULT, ADD_SP, RET,
            ];
            let (before, after) = versions(ArmMode::Thumb, &code);
            assert_eq!(after.decompilation.status, DecompilationStatus::Complete);
            assert!(super::exact(&after.ir, 1, 16, 7, true).is_none());
            assert_eq!(before, after.decompilation.text());
            assert!(!has_local_output(&after));
        }
    }

    #[test]
    fn either_pointer_lane_or_width_bit_can_veto_the_second_output() {
        const HALF_R1: &[u8] = &[0x0a, 0x80]; // strh r2,[r1]
        let code = [MOV, HALF_R1, ZERO, RET];
        let check = |pointers, widths| {
            let out = run(
                ArmMode::Thumb,
                &code,
                profile::current(),
                Evidence(pointers, widths),
            );
            assert_eq!(out.decompilation.status, DecompilationStatus::Complete);
            has_local_output(&out)
        };
        assert!(check(0, 0));
        // Look for this local rule, since independent caller information
        // could legitimately produce a typed parameter of its own.
        for (pointers, widths) in [(0x002, 0), (0x200, 0), (0, 4), (0, 8)] {
            assert!(!check(pointers, widths), "{pointers:x} {widths:x}");
        }
    }

    #[test]
    fn a32_literal_return_and_private_byte_have_independent_proofs() {
        const ALLOC: &[u8] = &[0x08, 0xd0, 0x4d, 0xe2]; // sub sp,sp,#8
        const SAVE: &[u8] = &[0x04, 0x00, 0x8d, 0xe5]; // str r0,[sp,#4]
        const BYTE: &[u8] = &[0x03, 0x10, 0xcd, 0xe5]; // strb r1,[sp,#3]
        const OVERLAP: &[u8] = &[0x04, 0x10, 0xcd, 0xe5]; // strb r1,[sp,#4]
        const LOAD: &[u8] = &[0x04, 0x30, 0x9d, 0xe5]; // ldr r3,[sp,#4]
        const SEVEN: &[u8] = &[0x07, 0x20, 0xa0, 0xe3]; // mov r2,#7
        const DIRECT: &[u8] = &[0x00, 0x20, 0x80, 0xe5]; // str r2,[r0]
        const STORE: &[u8] = &[0x00, 0x20, 0x83, 0xe5]; // str r2,[r3]
        const LITERAL: &[u8] = &[0x24, 0x30, 0x9f, 0xe5]; // ldr r3,[pc,#36]
        const COPY: &[u8] = &[0x03, 0x00, 0xa0, 0xe1]; // mov r0,r3
        const FREE: &[u8] = &[0x08, 0xd0, 0x8d, 0xe2]; // add sp,sp,#8
        const CLEAR: &[u8] = &[0x00, 0x00, 0xa0, 0xe3]; // mov r0,#0
        const RETURN: &[u8] = &[0x1e, 0xff, 0x2f, 0xe1]; // bx lr
        positive(ArmMode::Arm, &[SEVEN, DIRECT, LITERAL, COPY, RETURN], 32);
        positive(
            ArmMode::Arm,
            &[ALLOC, SAVE, BYTE, LOAD, SEVEN, STORE, FREE, CLEAR, RETURN],
            32,
        );
        positive(
            ArmMode::Arm,
            &[
                ALLOC, SAVE, BYTE, LOAD, SEVEN, STORE, LITERAL, COPY, FREE, RETURN,
            ],
            32,
        );
        for (byte, penultimate, last) in [(OVERLAP, COPY, FREE), (BYTE, FREE, COPY)] {
            // Move the byte one position, or separate the load and copy
            // with the stack restoration while still balancing SP.
            let code = [
                ALLOC,
                SAVE,
                byte,
                LOAD,
                SEVEN,
                STORE,
                LITERAL,
                penultimate,
                last,
                RETURN,
            ];
            let (before, after) = versions(ArmMode::Arm, &code);
            assert_eq!(after.decompilation.status, DecompilationStatus::Complete);
            assert!(super::exact(&after.ir, 0, 32, 7, true).is_none());
            assert_eq!(before, after.decompilation.text());
            assert!(!has_local_output(&after));
        }
    }

    #[test]
    fn other_uses_and_ambiguous_storage_keep_the_previous_text() {
        for code in [
            &[MOV, &[0x02, 0x70], ZERO, RET][..], // byte access has its own rules
            &[MOV, &[0x42, 0x80], ZERO, RET],     // strh at +2
            &[MOV, HALF, HALF, ZERO, RET],
            &[&[0x07, 0x24], &[0x04, 0x80], ZERO, RET], // unsaved r4
            &[
                &[0x80, 0xb4],
                &[0x01, 0xb0],
                &[0x81, 0xb0],
                MOV,
                HALF,
                ZERO,
                &[0x80, 0xbc],
                RET,
            ], // released save
            &[&[0x00, 0xaf], &[0x00, 0x27], MOV, HALF, ZERO, RET], // clobbered frame register
            &[MOV, WORD, HALF, ZERO, RET],
            &[MOV, &[0x03, 0x68], WORD, ZERO, RET], // dead load through the argument
            &[&[0x03, 0x46], MOV, WORD, ZERO, RET], // dead copy of the address
            &[&[0x01, 0x30], MOV, HALF, ZERO, RET], // adds r0,#1
            &[&[0x00, 0x22], WORD, ZERO, RET],      // null
            &[&[0xff, 0x22], WORD, ZERO, RET],      // sentinel
            &[&[0x00, 0x4a], WORD, ZERO, RET],      // literal pool
            &[WORD, ZERO, RET],                     // stored word supplied by the caller
            &[SUB_SP, SPILL, RELOAD, RELOAD, MOV, OUT, ADD_SP, ZERO, RET],
            &[
                SUB_SP,
                SPILL,
                &[0x01, 0x91],
                RELOAD,
                MOV,
                OUT,
                ADD_SP,
                ZERO,
                RET,
            ],
            &[SUB_SP, SPILL, RELOAD, MOV, OUT, &[0x18, 0x46], ADD_SP, RET], // return the address
        ] {
            let (before, new) = versions(ArmMode::Thumb, code);
            assert_eq!(before, new.decompilation.text(), "{code:x?}");
        }
    }

    #[test]
    fn the_second_argument_needs_its_own_evidence_and_a_positive_layout() {
        let code = &[MOV, &[0x0a, 0x80], ZERO, RET]; // strh r2,[r1]
        let (before, new) = versions(ArmMode::Thumb, code);
        assert!(before.contains("uint32_t arm_r1"), "{before}");
        assert_eq!(
            new.decompilation.text(),
            before.replace("uint32_t arm_r1", "uint16_t *arm_r1")
        );
        for mask in [Evidence(0x202, 0), Evidence(0, 4)] {
            let new = run(ArmMode::Thumb, code, profile::current(), mask);
            assert!(!new.decompilation.text().contains("uint16_t *arm_r1"));
        }
        struct Layout(bool, bool);
        impl CalleeSource for Layout {
            fn arm32_vfp_arguments(&self) -> bool {
                self.0
            }
            fn arm32_output_layout(&self) -> bool {
                self.1
            }
        }
        for layout in [
            Layout(true, false),
            Layout(false, true),
            Layout(false, false),
        ] {
            let old = using(
                ArmMode::Thumb,
                code,
                profile::before_arm32_call_arguments(),
                &layout,
            );
            let now = using(ArmMode::Thumb, code, profile::current(), &layout);
            assert_eq!(old.decompilation.text(), now.decompilation.text());
        }
    }

    #[test]
    fn pinned_elf_layout_and_recorded_reprint_agree() {
        use crate::decomp_store::Recording;
        use crate::decompile::callees::for_binary;
        use crate::strings::{fixtures::Scratch, import_fixture};
        let mut bytes = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/arm32_modes/cortex-a.elf"
        ))
        .to_vec();
        // Declare hard-float arguments in the ELF flags even if the
        // optional attribute section below is renamed.
        bytes[37] = (bytes[37] & !2) | 4;
        let at = bytes
            .windows(16)
            .position(|x| x == b".ARM.attributes\0")
            .unwrap();
        let root = Scratch::new("arm32-output");
        let retry = Scratch::new("arm32-output-retry");
        let id = import_fixture(&root.0, &bytes);
        assert!(!for_binary(&retry.0, &id, None).arm32_output_layout());
        assert_eq!(import_fixture(&retry.0, &bytes), id);
        let names = for_binary(&retry.0, &id, None);
        assert!(names.arm32_vfp_arguments() && names.arm32_output_layout());
        let cached = for_binary(&retry.0, &id, None);
        assert!(cached.arm32_output_layout());

        let code = &[MOV, HALF, ZERO, RET];
        let run =
            |source: &dyn CalleeSource| using(ArmMode::Thumb, code, profile::current(), source);
        let live = run(names.as_ref());
        let text = live.decompilation.text();
        assert!(text.contains("uint16_t *arm_r0"), "{text}");
        let recording = Recording::for_profile(names.as_ref(), live.profile);
        assert_eq!(run(&recording).decompilation.text(), text);
        let log = recording.into_log();
        assert!(log.arm32_output_layout());
        assert_eq!(run(&log).decompilation.text(), text);
        assert!(
            !run(&crate::decompile::calls::NoCallees)
                .decompilation
                .text()
                .contains("uint16_t *arm_r0")
        );

        // Capture names while the fixture is available, then retire its
        // store before the first lazy body lookup. The layout answer must
        // survive even a reader that remembers the missing snapshot.
        let opened = {
            let temp = Scratch::new("arm32-output-late-miss");
            let id = import_fixture(&temp.0, &bytes);
            for_binary(&temp.0, &id, None)
        };
        assert!(opened.stored_reads().unwrap().image().is_none());
        assert!(opened.arm32_vfp_arguments() && opened.arm32_output_layout());
        assert_eq!(run(opened.as_ref()).decompilation.text(), text);

        let tag = b".gopclntab\0";
        bytes[at..at + tag.len()].copy_from_slice(tag);
        let go = import_fixture(&root.0, &bytes);
        let names = for_binary(&root.0, &go, None);
        assert!(names.arm32_vfp_arguments());
        assert!(!names.arm32_output_layout());
        assert!(
            !run(names.as_ref())
                .decompilation
                .text()
                .contains("uint16_t *arm_r0")
        );
    }

    #[test]
    fn existing_evidence_wins_and_incomplete_input_never_supplies_a_store() {
        for facts in [Evidence(1, 0), Evidence(0, 1)] {
            let out = run(
                ArmMode::Thumb,
                &[MOV, HALF, ZERO, RET],
                profile::current(),
                facts,
            );
            assert!(!out.decompilation.text().contains("uint16_t *arm_r0"));
        }
        let mut out = run(
            ArmMode::Thumb,
            &[MOV, HALF, ZERO, RET],
            profile::current(),
            Evidence(0, 0),
        );
        let check = |ir: &crate::ir::FunctionIr| super::exact(ir, 0, 16, 7, false).is_some();
        assert!(check(&out.ir));
        // A balanced stack at the return does not prove the spill was
        // private when it was consumed. It cannot overwrite a save either.
        for code in [
            &[SUB_SP, SPILL, ADD_SP, RELOAD, MOV, OUT, ZERO, RET][..],
            &[
                SUB_SP, SPILL, ADD_SP, SUB_SP, RELOAD, MOV, OUT, ADD_SP, ZERO, RET,
            ],
            &[
                &[0x80, 0xb4],
                &[0x00, 0x90],
                &[0x00, 0x9b],
                MOV,
                OUT,
                ZERO,
                &[0x80, 0xbc],
                RET,
            ],
            &[SUB_SP, SPILL, RELOAD, ADD_SP, MOV, OUT, ZERO, RET],
        ] {
            let bad = run(ArmMode::Thumb, code, profile::current(), Evidence(0, 0));
            assert!(super::exact(&bad.ir, 0, 16, 7, true).is_none());
            assert!(!bad.decompilation.text().contains("uint16_t *arm_r0"));
        }
        let below = run(
            ArmMode::Arm,
            &[
                &[0x04, 0x00, 0x0d, 0xe5],
                &[0x04, 0x30, 0x1d, 0xe5], // str r0,[sp,#-4]; ldr r3,[sp,#-4]
                &[0x07, 0x20, 0xa0, 0xe3],
                &[0x00, 0x20, 0x83, 0xe5], // mov r2,#7; str r2,[r3]
                &[0x00, 0x00, 0xa0, 0xe3],
                &[0x1e, 0xff, 0x2f, 0xe1],
            ],
            profile::current(),
            Evidence(0, 0),
        );
        assert!(super::exact(&below.ir, 0, 32, 7, true).is_none());
        assert!(!below.decompilation.text().contains("uint32_t *arm_r0"));
        for status in [
            crate::ir::LiftStatus::Partial,
            crate::ir::LiftStatus::Opaque,
        ] {
            out.ir.blocks[0].instructions[1].status = status;
            assert!(!check(&out.ir));
        }
        out.ir.blocks[0].instructions[1].status = crate::ir::LiftStatus::Exact;
        out.ir.blocks[0].successors.push(0x8000);
        assert!(!check(&out.ir));
    }
}
