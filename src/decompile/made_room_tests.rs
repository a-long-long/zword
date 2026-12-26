//! Tests of the pushes that only make room on the stack (`made_room`): what
//! the pops that drop such a slot leave behind is no argument, no result and
//! no parameter, and a push whose value something means stays.

use std::sync::Arc;

use super::callee_reads;
use super::callees::{self, CalleeNames};
use super::calls::{CalleeSource, NoCallees};
use super::pipeline;
use super::profile::{self, SemanticProfile};
use super::ssa_build::BuildOptions;
use super::stack_arguments::{StackReads, StackWidths};
use crate::analysis::{
    AnalysisProfile, Limits, TAIL_JUMP_WARNING_PREFIX, analyze_function_with_profile,
};
use crate::image::Image;
use crate::ir::CallConvention;
use crate::strings::fixtures::Scratch;

/// A call of a function outside the fixture, and a jump to one.
const CALL: &[u8] = &[0xe8, 0x00, 0x10, 0, 0];
const JUMP: &[u8] = &[0xe9, 0x00, 0x10, 0, 0];
const RET: &[u8] = &[0xc3];
/// add rsp, 8
const DROP_SLOT: &[u8] = &[0x48, 0x83, 0xc4, 8];
/// mov edi, 1; mov esi, 2; mov edx, 3; mov ecx, 4; mov r8d, 5; mov r9d, 6
const EDI: &[u8] = &[0xbf, 1, 0, 0, 0];
const ESI: &[u8] = &[0xbe, 2, 0, 0, 0];
const EDX: &[u8] = &[0xba, 3, 0, 0, 0];
const ECX: &[u8] = &[0xb9, 4, 0, 0, 0];
const R8D: &[u8] = &[0x41, 0xb8, 5, 0, 0, 0];
const R9D: &[u8] = &[0x41, 0xb9, 6, 0, 0, 0];

type Blocks<'a> = &'a [(&'a [&'a [u8]], &'a [usize])];

fn text_under(
    format: &str,
    blocks: Blocks,
    callees: &dyn CalleeSource,
    requested: &'static SemanticProfile,
) -> String {
    let mut graph = super::system_float_values_tests::graph(format, "x86_64", 0x1000, blocks);
    // The analysis names a jump to another function.
    let instructions = graph.blocks.iter().flat_map(|block| &block.instructions);
    let jumps: Vec<String> = instructions
        .filter(|instruction| instruction.bytes.as_slice() == JUMP)
        .map(|jump| {
            format!(
                "{TAIL_JUMP_WARNING_PREFIX}jump at 0x{:x} to 0x{:x}, a function",
                jump.address,
                jump.address + 0x1005
            )
        })
        .collect();
    graph.warnings.extend(jumps);
    // It also says which instruction is a call, and the layer is chosen for a
    // Windows function by that.
    let instructions = graph.blocks.iter_mut();
    for instruction in instructions.flat_map(|block| &mut block.instructions) {
        if instruction.bytes.as_slice()[0] == CALL[0] {
            instruction.flow = "call".into();
        }
    }
    let selected = profile::for_graph_with_callees(requested, &graph, callees);
    let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
    let side = pipeline::GraphSideInfo::for_semantics(&graph, selected, callees);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    pipeline::native(ir, side, selected, &options, callees)
        .decompilation
        .text()
}

fn text(format: &str, blocks: Blocks, callees: &dyn CalleeSource) -> String {
    text_under(format, blocks, callees, profile::current())
}

/// One System V block, and its text before the layer.
fn sysv(code: &[&[u8]]) -> (String, String) {
    let blocks: Blocks = &[(code, &[])];
    (
        text("elf", blocks, &NoCallees),
        text_under("elf", blocks, &NoCallees, profile::before_outputs_025()),
    )
}

/// The text without its comment lines, which name the pushes left out.
fn code_of(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The line that opens the function.
fn header(text: &str) -> &str {
    text.lines()
        .find(|line| line.ends_with('{') && line.contains("sub_") && !line.starts_with(' '))
        .unwrap_or_else(|| panic!("no header in {text}"))
}

/// A callee that reads the registers and stack slots of the masks.
struct Reads {
    registers: u32,
    slots: u32,
}

impl CalleeSource for Reads {
    fn argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        (address >= 0x2000).then_some(self.registers)
    }

    fn stack_argument_reads(&self, address: u64, _: CallConvention) -> Option<StackReads> {
        (address >= 0x2000).then_some(StackReads {
            registers: self.registers,
            slots: self.slots,
        })
    }

    fn stack_argument_widths(&self, address: u64, _: CallConvention) -> Option<StackWidths> {
        let mut widths = StackWidths::default();
        for (slot, bytes) in widths.bytes.iter_mut().enumerate() {
            *bytes = if self.slots >> slot & 1 != 0 { 8 } else { 0 };
        }
        (address >= 0x2000).then_some(widths)
    }

    fn stack_arguments_end(&self, _: u64, _: CallConvention) -> Option<u8> {
        Some((u32::BITS - self.slots.leading_zeros()) as u8)
    }
}

#[test]
fn a_popped_slot_sets_no_argument_register() {
    // push <register>; call; mov edi, 1; mov esi, 2; mov edx, 3; pop rcx;
    // jmp out. RAX, R10 and R8 are none of the values the jump passes.
    for (push, register) in [
        (&[0x50][..], "rax"),
        (&[0x41, 0x52][..], "r10"),
        (&[0x41, 0x50][..], "r8"),
    ] {
        let (now, before) = sysv(&[push, CALL, EDI, ESI, EDX, &[0x59], JUMP]);
        assert!(now.contains("(1, 2, 3)"), "{now}");
        assert!(!code_of(&now).contains(register), "{now}");
        assert!(
            now.contains(&format!("stack-alignment push of {register} not shown")),
            "{now}"
        );
        assert!(!before.contains("(1, 2, 3)"), "{before}");
    }
}

/// The compiler picks a register for such a pop that nothing needs, so the
/// function behind it takes neither that register nor one further on.
#[test]
fn a_popped_slot_ends_the_arguments() {
    // push rbx; mov rbx, rdi; push r8; call; pop <rcx, rdx, rsi>; mov rdi, rbx;
    // pop rbx; jmp out: RDI is put back for the jump.
    let restored = |pop: u8, callees: &dyn CalleeSource| {
        let pop = [pop];
        let code: &[&[u8]] = &[
            &[0x53],
            &[0x48, 0x89, 0xfb],
            &[0x41, 0x50],
            CALL,
            &pop,
            &[0x48, 0x89, 0xdf],
            &[0x5b],
            JUMP,
        ];
        text("elf", &[(code, &[])], callees)
    };
    // The callee's code is not known, or it is said to read R9 too, which the
    // call has overwritten.
    let far = Reads {
        registers: 0b10_0001,
        slots: 0,
    };
    let jump = |text: &str| {
        let mut lines = text.lines();
        let line = lines.find(|line| line.ends_with("/* tail call */"));
        line.unwrap_or_else(|| panic!("{text}")).to_owned()
    };
    for pop in [0x59, 0x5a, 0x5e] {
        let now = restored(pop, &NoCallees);
        assert!(jump(&now).contains("(rdi) /*"), "{pop:x} {now}");
        assert!(!header(&now).contains(','), "{pop:x} {now}");
        // Here the call in front gets all that the function received.
        let now = restored(pop, &far);
        assert!(jump(&now).contains("(rdi) /*"), "{pop:x} {now}");
    }
    // push rcx; cmp byte [rdi + 0x70], 0; jne; pop <rdx, rcx>; jmp out, for a
    // function that is said to read RDI, RCX and R9, all as they were at the
    // entry. RDX is not passed, so R9 is not either. RCX popped back is the
    // last argument.
    let far = Reads {
        registers: 0b10_1001,
        slots: 0,
    };
    let entered = |pop: u8| {
        let pop = [pop];
        let test: &[&[u8]] = &[&[0x51], &[0x80, 0x7f, 0x70, 0], &[0x75, 6]];
        let out: &[&[u8]] = &[&pop, JUMP];
        let call: &[&[u8]] = &[CALL, &[0x58], RET];
        jump(&text(
            "elf",
            &[(test, &[1, 2]), (out, &[]), (call, &[])],
            &far,
        ))
    };
    let now = entered(0x5a);
    assert!(now.contains("(rdi, /*?*/ rsi) /*"), "{now}");
    let now = entered(0x59);
    assert!(now.contains("(rdi, rsi, rdx, rcx) /*"), "{now}");
}

#[test]
fn a_callee_that_reads_the_register_is_shown_what_the_pop_left() {
    let code: &[&[u8]] = &[&[0x50], CALL, EDI, ESI, EDX, &[0x59], JUMP];
    let reads = Reads {
        registers: 0b1111,
        slots: 0,
    };
    let now = text("elf", &[(code, &[])], &reads);
    assert!(!now.contains("(1, 2, 3)"), "{now}");
    assert!(code_of(&now).contains("rax"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
}

#[test]
fn a_register_popped_back_is_restored_and_a_move_through_the_stack_is_none() {
    // push rcx; call; mov edi, 1; mov esi, 2; mov edx, 3; pop rcx; jmp out:
    // the fourth argument the function received, kept over the call.
    let (now, _) = sysv(&[&[0x51], CALL, EDI, ESI, EDX, &[0x59], JUMP]);
    assert!(!now.contains("(1, 2, 3)"), "{now}");
    assert!(header(&now).contains("rcx"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    // push rcx; pop rsi; mov edi, 1; jmp out
    let (now, before) = sysv(&[&[0x51], &[0x5e], EDI, JUMP]);
    assert!(header(&now).contains("rcx"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    assert_eq!(code_of(&now), code_of(&before));
    // push rcx; call; pop rdx; lea rax, [rdx + 1]; ret: an instruction reads
    // what the pop loaded.
    let (now, _) = sysv(&[&[0x51], CALL, &[0x5a], &[0x48, 0x8d, 0x42, 1], RET]);
    assert!(header(&now).contains("rcx"), "{now}");
    assert!(code_of(&now).contains("+ 1"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    // push rcx; call; pop rdx; mov rax, rdx; ret: so does a copy.
    let (now, before) = sysv(&[&[0x51], CALL, &[0x5a], &[0x48, 0x89, 0xd0], RET]);
    assert!(header(&now).contains("rcx"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    assert_eq!(code_of(&now), code_of(&before));
}

#[test]
fn a_slot_for_room_is_no_stack_argument_unless_the_callee_reads_it() {
    // push rax; six register arguments; call; add rsp, 8; ret
    let code: &[&[u8]] = &[&[0x50], EDI, ESI, EDX, ECX, R8D, R9D, CALL, DROP_SLOT, RET];
    let (now, before) = sysv(code);
    assert!(now.contains("(1, 2, 3, 4, 5, 6)"), "{now}");
    assert!(
        now.contains("stack-alignment push of rax not shown"),
        "{now}"
    );
    assert!(before.contains("/*?*/ rax"), "{before}");
    let reads = Reads {
        registers: 0b11_1111,
        slots: 1,
    };
    let known = text("elf", &[(code, &[])], &reads);
    assert!(known.contains("(1, 2, 3, 4, 5, 6, "), "{known}");
    assert!(!known.contains("stack-alignment"), "{known}");
    // push rdi in place of push rax: an argument register can hold the
    // seventh argument, which stays marked as uncertain.
    let mut code = code.to_vec();
    code[0] = &[0x57];
    let (now, _) = sysv(&code);
    assert!(now.contains("/*?*/ rdi"), "{now}");
    assert!(header(&now).contains("rdi"), "{now}");
    // push rdi; push 7: the callee reads one stack argument, the 7. Behind
    // it RDI only makes room.
    code.insert(1, &[0x6a, 7]);
    code[9] = &[0x48, 0x83, 0xc4, 16];
    let known = text("elf", &[(&code, &[])], &reads);
    assert!(!code_of(&known).contains("rdi"), "{known}");
    let two = Reads {
        registers: 0b11_1111,
        slots: 0b11,
    };
    let known = text("elf", &[(&code, &[])], &two);
    assert!(header(&known).contains("rdi"), "{known}");
    // mov [rdi], rax in front of push rax: the function reads RAX, so
    // someone may have passed it.
    code.remove(1);
    code[0] = &[0x50];
    code[8] = DROP_SLOT;
    code.insert(0, &[0x48, 0x89, 0x07]);
    let (now, _) = sysv(&code);
    assert!(now.contains("/*?*/ rax"), "{now}");
}

#[test]
fn a_parameter_passed_on_the_stack_stays() {
    // gsl_spline2d_eval_e of GSL 2.7: sub rsp, 0x10; mov r8, rsi; mov r9,
    // rdx; mov rsi, [rdi + 0x40]; push rcx; mov rdx, [rdi + 0x48]; mov rcx,
    // [rdi + 0x50]; call; add rsp, 0x18; ret. Nothing but the push reads the
    // fourth parameter, and it is the seventh argument of the call.
    let start: &[&[u8]] = &[
        &[0x48, 0x83, 0xec, 0x10],
        &[0x49, 0x89, 0xf0],
        &[0x49, 0x89, 0xd1],
        &[0x48, 0x8b, 0x77, 0x40],
        &[0x51],
        &[0x48, 0x8b, 0x57, 0x48],
        &[0x48, 0x8b, 0x4f, 0x50],
    ];
    let end: &[&[u8]] = &[&[0x48, 0x83, 0xc4, 0x18], RET];
    // call [rdi + 0x20], a callee nobody can ask.
    for call in [CALL, &[0xff, 0x57, 0x20]] {
        let code = [start, &[call], end].concat();
        let reads = Reads {
            registers: 0b11_1111,
            slots: 1,
        };
        for callees in [&NoCallees as &dyn CalleeSource, &reads] {
            let now = text("elf", &[(&code, &[])], callees);
            assert!(header(&now).contains("rcx"), "{now}");
            assert!(code_of(&now).contains("rcx)"), "{now}");
            assert!(!now.contains("stack-alignment"), "{now}");
        }
    }
}

#[test]
fn a_popped_slot_is_no_result() {
    // push r10; call; pop rax; ret
    let (now, before) = sysv(&[&[0x41, 0x52], CALL, &[0x58], RET]);
    assert!(header(&now).starts_with("void "), "{now}");
    assert!(!code_of(&now).contains("r10"), "{now}");
    assert!(before.contains("return r10"), "{before}");
    // Nobody passes anything in R10.
    assert!(!now.contains("no result"), "{now}");
    // push rdx; mov edi, 1; mov esi, 2; mov edx, 3; call; pop rax; ret: no
    // call can take what RDX held at the entry.
    let (now, before) = sysv(&[&[0x52], EDI, ESI, EDX, CALL, &[0x58], RET]);
    assert!(header(&now).starts_with("void "), "{now}");
    assert!(!code_of(&now).contains("rdx"), "{now}");
    assert!(before.contains("return rdx"), "{before}");
    let line = "what pop rax leaves at the return (rdx) is taken for no result";
    assert!(now.contains(line), "{now}");
    assert!(!before.contains("no result"), "{before}");
    // push rdi; call; pop rax; ret: the call may take RDI, and the function
    // may return it.
    let (now, _) = sysv(&[&[0x57], CALL, &[0x58], RET]);
    assert!(code_of(&now).contains("rdi"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    assert!(!now.contains("no result"), "{now}");
}

/// The same in Windows code, with the shadow space of the call below the slot.
#[test]
fn a_popped_slot_of_a_windows_function_is_no_result() {
    // push rcx; sub rsp, 0x20; (mov ecx, 5;) call; add rsp, 0x20; pop rax; ret
    let with = |set: &'static [u8]| -> Vec<&'static [u8]> {
        let code: [&'static [u8]; 7] = [
            &[0x51],
            &[0x48, 0x83, 0xec, 0x20],
            set,
            CALL,
            &[0x48, 0x83, 0xc4, 0x20],
            &[0x58],
            RET,
        ];
        code.into_iter().filter(|code| !code.is_empty()).collect()
    };
    let line = "what pop rax leaves at the return (rcx) is taken for no result";
    let set = with(&[0xb9, 5, 0, 0, 0]);
    let now = text("pe", &[(set.as_slice(), &[])], &NoCallees);
    assert!(header(&now).starts_with("void "), "{now}");
    assert!(!code_of(&now).contains("rcx"), "{now}");
    assert!(now.contains(line), "{now}");
    // The call may take RCX as it was: the function may return it.
    let handed = with(&[]);
    let now = text("pe", &[(handed.as_slice(), &[])], &NoCallees);
    assert!(code_of(&now).contains("return rcx"), "{now}");
    assert!(!now.contains("no result"), "{now}");
}

#[test]
fn a_result_made_on_another_path_stays() {
    // push r10; call; test eax, eax; je second
    // mov eax, 0x5a5; pop rcx; jmp out
    // second: pop rax
    // out: ret
    let start: (&[&[u8]], &[usize]) = (
        &[&[0x41, 0x52], CALL, &[0x85, 0xc0], &[0x74, 0x08]],
        &[1, 2],
    );
    let out: (&[&[u8]], &[usize]) = (&[RET], &[]);
    let made: Blocks = &[
        start,
        (&[&[0xb8, 0xa5, 5, 0, 0], &[0x59], &[0xeb, 0x01]], &[3]),
        (&[&[0x58]], &[3]),
        out,
    ];
    let now = text("elf", made, &NoCallees);
    assert!(code_of(&now).contains("0x5a5"), "{now}");
    assert!(code_of(&now).contains("return "), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    // rdtsc; nop: an instruction with two results makes one as well.
    let two: Blocks = &[
        start,
        (
            &[&[0x0f, 0x31], &[0x0f, 0x1f, 0], &[0x59], &[0xeb, 0x01]],
            &[3],
        ),
        (&[&[0x58]], &[3]),
        out,
    ];
    let now = text("elf", two, &NoCallees);
    assert!(code_of(&now).contains("return "), "{now}");
    // A call in place of the constant: what it leaves in RAX is no evidence of
    // a result where the other path returns none.
    let left: Blocks = &[
        start,
        (&[CALL, &[0x59], &[0xeb, 0x01]], &[3]),
        (&[&[0x58]], &[3]),
        out,
    ];
    let now = text("elf", left, &NoCallees);
    assert!(header(&now).starts_with("void "), "{now}");
    assert!(!code_of(&now).contains("r10"), "{now}");
}

#[test]
fn a_push_outside_the_entry_block_makes_room_too() {
    // test rdi, rdi; je out
    // push rcx; call; pop rdx
    // out: ret
    let blocks: Blocks = &[
        (&[&[0x48, 0x85, 0xff], &[0x74, 0x07]], &[1, 2]),
        (&[&[0x51], CALL, &[0x5a]], &[2]),
        (&[RET], &[]),
    ];
    let now = text("elf", blocks, &NoCallees);
    assert!(!code_of(&now).contains("rcx"), "{now}");
    assert!(header(&now).contains("rdi"), "{now}");
    assert!(
        now.contains("stack-alignment push of rcx not shown"),
        "{now}"
    );
}

/// `push rdi; ret` jumps to what RDI holds.
#[test]
fn a_slot_that_a_ret_takes_makes_no_room() {
    let push: &[u8] = &[0x57];
    let (now, _) = sysv(&[push, RET]);
    assert!(header(&now).contains("rdi"), "{now}");
    let (now, _) = sysv(&[push, CALL, DROP_SLOT, RET]);
    assert!(!header(&now).contains("rdi"), "{now}");
    // test rsi, rsi; push rdi; je out; add rsp, 8; ret; out: ret
    let blocks: Blocks = &[
        (&[&[0x48, 0x85, 0xf6], push, &[0x74, 0x05]], &[1, 2]),
        (&[DROP_SLOT, RET], &[]),
        (&[RET], &[]),
    ];
    let now = text("elf", blocks, &NoCallees);
    assert!(header(&now).contains("rdi"), "{now}");
}

#[test]
fn a_push_of_a_windows_function_makes_room_too() {
    // push rax; sub rsp, 0x20; call; add rsp, 0x20; pop rcx; ret
    let code: &[&[u8]] = &[
        &[0x50],
        &[0x48, 0x83, 0xec, 0x20],
        CALL,
        &[0x48, 0x83, 0xc4, 0x20],
        &[0x59],
        RET,
    ];
    let now = text("pe", &[(code, &[])], &NoCallees);
    assert!(!code_of(&now).contains("rax"), "{now}");
    assert!(
        now.contains("stack-alignment push of rax not shown"),
        "{now}"
    );
}

/// The distance of the functions of [`program`].
const SLOT: u64 = 0x200;

/// One piece of a function: instructions, or a call of another function of
/// the program or a jump to it, by its number.
enum Piece {
    Code(&'static [u8]),
    Call(u64),
    Jump(u64),
}

/// A System V ELF file of one executable segment whose functions begin
/// [`SLOT`] bytes apart, the first at 0x1000.
fn program(functions: &[&[Piece]]) -> Vec<u8> {
    let mut code = vec![0xcc_u8; functions.len() * SLOT as usize];
    for (number, pieces) in functions.iter().enumerate() {
        let start = number * SLOT as usize;
        let mut body = Vec::new();
        for piece in *pieces {
            match piece {
                Piece::Code(bytes) => body.extend_from_slice(bytes),
                Piece::Call(to) | Piece::Jump(to) => {
                    let next = (start + body.len() + 5) as i64;
                    let call = matches!(piece, Piece::Call(_));
                    body.push(if call { 0xe8 } else { 0xe9 });
                    body.extend_from_slice(&((to * SLOT) as i64 - next).to_le_bytes()[..4]);
                }
            }
        }
        assert!(body.len() <= SLOT as usize);
        code[start..start + body.len()].copy_from_slice(&body);
    }
    let mut file = vec![0_u8; 0x100];
    file[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    let mut put = |at: usize, value: u64, bytes: usize| {
        file[at..at + bytes].copy_from_slice(&value.to_le_bytes()[..bytes]);
    };
    // An executable for x86-64 with one program header.
    put(16, 2, 2);
    put(18, 62, 2);
    put(20, 1, 4);
    put(24, 0x1000, 8);
    put(32, 64, 8);
    put(52, 64, 2);
    put(54, 56, 2);
    put(56, 1, 2);
    // PT_LOAD, read and execute.
    put(64, 1, 4);
    put(68, 5, 4);
    put(72, 0x100, 8);
    put(80, 0x1000, 8);
    put(88, 0x1000, 8);
    put(96, code.len() as u64, 8);
    put(104, code.len() as u64, 8);
    file.extend_from_slice(&code);
    file
}

struct Stored {
    _root: Scratch,
    image: Image,
    callees: Arc<CalleeNames>,
}

impl Stored {
    fn new(functions: &[&[Piece]]) -> Self {
        let root = Scratch::new("made-room");
        let path = crate::strings::fixtures::write(&root.0, &program(functions));
        let snapshot = crate::store::snapshot_input(&path, &root.0, 1 << 20).unwrap();
        let image = Image::open(&snapshot.path).unwrap();
        let callees = callees::for_binary(&root.0, &snapshot.binary_id, Some(&image));
        Self {
            _root: root,
            image,
            callees,
        }
    }

    fn text(&self, number: u64, requested: &'static SemanticProfile) -> String {
        let limits = Limits {
            max_instructions: 256,
            max_blocks: 64,
        };
        let graph = analyze_function_with_profile(
            &self.image,
            0x1000 + number * SLOT,
            limits,
            AnalysisProfile::Current,
            None,
        )
        .unwrap();
        let context = pipeline::Context::for_profile(requested);
        pipeline::run_with(&graph, &context, self.callees.as_ref())
            .decompilation
            .text()
    }

    /// The argument registers the function reads, and those it only pushes.
    fn reads(&self, number: u64) -> (u32, u32) {
        let entry = 0x1000 + number * SLOT;
        let reads = callee_reads::analyze(&self.image, entry, CallConvention::SysvAmd64).unwrap();
        (reads.direct, reads.direct & !reads.taken)
    }
}

/// mov dword [rdi], 1
const STORE: &[u8] = &[0xc7, 0x07, 1, 0, 0, 0];

#[test]
fn a_parameter_that_only_a_push_reads_is_none_in_the_header_and_at_the_callers() {
    let stored = Stored::new(&[
        // mov edi, 1; call the second; ret
        &[Piece::Code(EDI), Piece::Call(1), Piece::Code(RET)],
        // mov dword [rdi], 1; push rcx; call the third; pop rdx; ret
        &[
            Piece::Code(STORE),
            Piece::Code(&[0x51]),
            Piece::Call(2),
            Piece::Code(&[0x5a, 0xc3]),
        ],
        &[Piece::Code(RET)],
        // call the second; ret: what the callee reads, the caller hands on.
        &[Piece::Call(1), Piece::Code(RET)],
    ]);
    // Both profiles from one cache of what the callee reads, in both orders.
    for _ in 0..2 {
        let before = stored.text(1, profile::before_outputs_025());
        assert!(header(&before).contains("rcx"), "{before}");
        let before = stored.text(3, profile::before_outputs_025());
        assert!(header(&before).contains("rcx"), "{before}");
        assert!(before.contains("rcx)"), "{before}");
        let callee = stored.text(1, profile::current());
        assert!(header(&callee).contains("rdi)"), "{callee}");
        assert!(
            callee.contains("stack-alignment push of rcx not shown"),
            "{callee}"
        );
        let caller = stored.text(0, profile::current());
        assert!(caller.contains("sub_1200(1)"), "{caller}");
        let caller = stored.text(3, profile::current());
        assert!(header(&caller).contains("(uint64_t rdi)"), "{caller}");
        assert!(caller.contains("sub_1200(rdi)"), "{caller}");
    }
}

#[test]
fn a_callee_reads_a_pushed_register_wherever_the_value_can_go_on() {
    let stored = Stored::new(&[
        &[Piece::Code(RET)],
        // push rcx; call; pop rdx; ret, and with add rsp, 8 or pop rcx in
        // place of the pop.
        &[
            Piece::Code(&[0x51]),
            Piece::Call(0),
            Piece::Code(&[0x5a, 0xc3]),
        ],
        &[
            Piece::Code(&[0x51]),
            Piece::Call(0),
            Piece::Code(&[0x48, 0x83, 0xc4, 8, 0xc3]),
        ],
        &[
            Piece::Code(&[0x51]),
            Piece::Call(0),
            Piece::Code(&[0x59, 0xc3]),
        ],
        // push rcx; pop rdx; mov [rdi], rdx; ret
        &[Piece::Code(&[0x51, 0x5a, 0x48, 0x89, 0x17, 0xc3])],
        // push rcx; call; pop rdx; mov [rbx], rdx; ret
        &[
            Piece::Code(&[0x51]),
            Piece::Call(0),
            Piece::Code(&[0x5a, 0x48, 0x89, 0x13, 0xc3]),
        ],
        // push rcx; call; pop rsi; call; ret: maybe an argument of the
        // second call.
        &[
            Piece::Code(&[0x51]),
            Piece::Call(0),
            Piece::Code(&[0x5e]),
            Piece::Call(0),
            Piece::Code(RET),
        ],
        // push rcx; mov r9d, 6; call; add rsp, 8; ret: maybe the seventh
        // argument.
        &[
            Piece::Code(&[0x51]),
            Piece::Code(R9D),
            Piece::Call(0),
            Piece::Code(&[0x48, 0x83, 0xc4, 8, 0xc3]),
        ],
        // push rcx; mov rdi, rsp; call; add rsp, 8; ret
        &[
            Piece::Code(&[0x51, 0x48, 0x89, 0xe7]),
            Piece::Call(0),
            Piece::Code(&[0x48, 0x83, 0xc4, 8, 0xc3]),
        ],
        // push rcx; call; pop rax; ret: the call finds RCX as it was.
        &[
            Piece::Code(&[0x51]),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        // push rcx; mov ecx, 4; call; pop rax; ret
        &[
            Piece::Code(&[0x51]),
            Piece::Code(ECX),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        // The same with xor ecx, ecx; with cmp edi, 1; sbb ecx, ecx, which
        // reads the flag alone; and with sbb ecx, edi behind it.
        &[
            Piece::Code(&[0x51, 0x31, 0xc9]),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        &[
            Piece::Code(&[0x51, 0x83, 0xff, 0x01, 0x19, 0xc9]),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        &[
            Piece::Code(&[0x51, 0x83, 0xff, 0x01, 0x19, 0xf9]),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        // push rcx; test edi, edi; mov r9d, 6; je over; mov r9d, 5; over:
        // call; add rsp, 8; ret: maybe the seventh argument, on both paths.
        &[
            Piece::Code(&[0x51, 0x85, 0xff]),
            Piece::Code(R9D),
            Piece::Code(&[0x74, 6, 0x41, 0xb9, 5, 0, 0, 0]),
            Piece::Call(0),
            Piece::Code(&[0x48, 0x83, 0xc4, 8, 0xc3]),
        ],
        // push rcx; or ecx, -1; call; pop rax; ret
        &[
            Piece::Code(&[0x51, 0x83, 0xc9, 0xff]),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        // No push, but or rcx, -1; and ecx, 0; xor ecx, ecx; each with
        // mov [rdi], rcx; ret behind it.
        &[Piece::Code(&[
            0x48, 0x83, 0xc9, 0xff, 0x48, 0x89, 0x0f, 0xc3,
        ])],
        &[Piece::Code(&[0x83, 0xe1, 0x00, 0x48, 0x89, 0x0f, 0xc3])],
        &[Piece::Code(&[0x31, 0xc9, 0x48, 0x89, 0x0f, 0xc3])],
        // or ecx, 1; mov [rdi], rcx; ret
        &[Piece::Code(&[0x83, 0xc9, 0x01, 0x48, 0x89, 0x0f, 0xc3])],
        // movzx eax, cl; or ecx, -1; ret
        &[Piece::Code(&[0x0f, 0xb6, 0xc1, 0x83, 0xc9, 0xff, 0xc3])],
    ]);
    const RCX: u32 = 1 << 3;
    for (number, room) in [
        (1, RCX),
        (2, RCX),
        (3, RCX),
        (4, 0),
        (5, 0),
        (6, 0),
        (7, 0),
        (8, 0),
        (9, 0),
        (10, RCX),
        (11, RCX),
        (12, RCX),
        (13, 0),
        (14, 0),
        (15, RCX),
        (16, RCX),
        (17, RCX),
        (18, RCX),
        (19, 0),
        (20, 0),
    ] {
        let (reads, unread) = stored.reads(number);
        assert_eq!(reads & RCX, RCX, "function {number}");
        assert_eq!(unread, room, "function {number}");
    }
}

/// `sshlog` of OpenSSH 9.6, a variadic function: it reads its seventh argument,
/// the format, and `va_start` stores the address of the eighth.
const LOG: &[Piece] = &[
    // sub rsp, 0xd8; mov r10, [rsp + 0xe0]; lea rax, [rsp + 0xe8];
    // mov dword [rsp], 0x30; mov [rsp + 8], rax; mov rax, rsp; push rax;
    // push r10
    Piece::Code(&[0x48, 0x81, 0xec, 0xd8, 0, 0, 0]),
    Piece::Code(&[0x4c, 0x8b, 0x94, 0x24, 0xe0, 0, 0, 0]),
    Piece::Code(&[0x48, 0x8d, 0x84, 0x24, 0xe8, 0, 0, 0]),
    Piece::Code(&[0xc7, 0x04, 0x24, 0x30, 0, 0, 0]),
    Piece::Code(&[0x48, 0x89, 0x44, 0x24, 8]),
    Piece::Code(&[0x48, 0x89, 0xe0, 0x50, 0x41, 0x52]),
    Piece::Call(1),
    // pop rax; pop rdx; add rsp, 0xd8; ret
    Piece::Code(&[0x58, 0x5a, 0x48, 0x81, 0xc4, 0xd8, 0, 0, 0, 0xc3]),
];

/// The registers a function pushes for a variadic callee, on the word of the
/// format string and without a gap, are arguments. RAX is none.
#[test]
fn pushed_registers_above_a_format_string_are_arguments() {
    let stored = Stored::new(&[
        LOG,
        &[Piece::Code(RET)],
        // send_data of OpenSSH 9.6 without its saves: lea rax, [rip + n];
        // xor ecx, ecx; lea rsi, [rip + n]; xor r9d, r9d; mov r8d, 5;
        // sub rsp, 8; push rdx; mov edx, 0x257; push rdi; lea rdi, [rip + n];
        // push rax; xor eax, eax; call; add rsp, 0x20; ret
        &[
            Piece::Code(&[0x48, 0x8d, 0x05, 0x94, 0xd6, 1, 0, 0x31, 0xc9]),
            Piece::Code(&[0x48, 0x8d, 0x35, 0x59, 0xe2, 1, 0, 0x45, 0x31, 0xc9]),
            Piece::Code(&[0x41, 0xb8, 5, 0, 0, 0, 0x48, 0x83, 0xec, 8]),
            Piece::Code(&[0x52, 0xba, 0x57, 2, 0, 0]),
            Piece::Code(&[0x57, 0x48, 0x8d, 0x3d, 0xb6, 0xd2, 1, 0]),
            Piece::Code(&[0x50, 0x31, 0xc0]),
            Piece::Call(0),
            Piece::Code(&[0x48, 0x83, 0xc4, 0x20, 0xc3]),
        ],
        // match_test_missing_fatal: push rax; pop rax; lea rax, [rip + n];
        // xor r9d, r9d; xor ecx, ecx; mov r8d, 1; mov edx, 0x402;
        // sub rsp, 0x10; push rsi; lea rsi, [rip + n]; push rdi;
        // lea rdi, [rip + n]; push rax; xor eax, eax; call
        &[
            Piece::Code(&[0x50, 0x58, 0x48, 0x8d, 0x05, 0x7f, 0x9f, 0x0b, 0]),
            Piece::Code(&[0x45, 0x31, 0xc9, 0x31, 0xc9, 0x41, 0xb8, 1, 0, 0, 0]),
            Piece::Code(&[0xba, 2, 4, 0, 0, 0x48, 0x83, 0xec, 0x10]),
            Piece::Code(&[0x56, 0x48, 0x8d, 0x35, 0xcb, 0xaf, 0x0b, 0]),
            Piece::Code(&[0x57, 0x48, 0x8d, 0x3d, 0xd1, 0x91, 0x0b, 0]),
            Piece::Code(&[0x50, 0x31, 0xc0]),
            Piece::Call(0),
        ],
        // The first call of check_new_gid of shadow 4.13: push r12; push rbx;
        // push rdx; call; pop rax; pop rbx; pop r12; ret
        &[
            Piece::Code(&[0xbf, 1, 0, 0, 0, 0x41, 0x54, 0x53, 0x52]),
            Piece::Call(1),
            Piece::Code(&[0x58, 0x5b, 0x41, 0x5c, 0xc3]),
        ],
    ]);
    for (number, passed, parameters) in [
        (
            2,
            "/*?*/ rdi, /*?*/ rdx)",
            "(uint64_t rdi, uint64_t rsi, uint64_t rdx)",
        ),
        (3, "/*?*/ rdi, /*?*/ rsi)", "(uint64_t rdi, uint64_t rsi)"),
    ] {
        let text = stored.text(number, profile::current());
        assert!(text.contains(passed), "{text}");
        assert!(header(&text).contains(parameters), "{text}");
        assert!(!code_of(&text).contains("rax"), "{text}");
        for register in ["rdi", "rsi", "rdx"] {
            assert!(!text.contains(&format!("{register} not shown")), "{text}");
        }
    }
    let text = stored.text(4, profile::current());
    assert!(!code_of(&text).contains("rdx"), "{text}");
    let line = "the stack-alignment push of rdx not shown";
    assert!(text.contains(line), "{text}");
}

/// The same behind the one word that a callee with a fixed list reads. The push
/// makes room only if the callee is known to read nothing of that word.
#[test]
fn a_pushed_register_makes_room_behind_the_last_word_a_callee_reads() {
    // push rdx; push 7; six register arguments; call; add rsp, 16; ret
    const BEFORE: &[u8] = &[0x52, 0x6a, 7];
    const AFTER: &[u8] = &[0x48, 0x83, 0xc4, 16, 0xc3];
    // mov rax, [rsp + 8]
    const SEVENTH: &[u8] = &[0x48, 0x8b, 0x44, 0x24, 8];
    // add rax, [rsp + 0x10]
    const EIGHTH: &[u8] = &[0x48, 0x03, 0x44, 0x24, 0x10];
    // test edi, edi; je over; nop, so often that the other questions about a
    // callee do not read it to its end
    let long: &[u8] = [0x85, 0xff, 0x74, 1, 0x90].repeat(70).leak();
    let callees: [(&[Piece], bool); 15] = [
        (&[Piece::Code(SEVENTH), Piece::Code(RET)], true),
        (
            &[Piece::Code(SEVENTH), Piece::Code(long), Piece::Code(RET)],
            true,
        ),
        (
            &[
                Piece::Code(SEVENTH),
                Piece::Code(long),
                Piece::Code(EIGHTH),
                Piece::Code(RET),
            ],
            false,
        ),
        // One that jumps on, to a function that reads nothing of the stack.
        (&[Piece::Code(SEVENTH), Piece::Jump(0)], true),
        // And to one that reads the word behind.
        (&[Piece::Code(SEVENTH), Piece::Jump(1)], false),
        // One that calls: what it calls gets no address of its stack.
        (
            &[Piece::Code(SEVENTH), Piece::Call(0), Piece::Code(RET)],
            true,
        ),
        // call rdi: nobody knows which function, but it gets none either.
        (
            &[
                Piece::Code(&[0xff, 0xd7]),
                Piece::Code(SEVENTH),
                Piece::Code(RET),
            ],
            true,
        ),
        // It reads the word behind, and writes it as well (mov [rsp + 0x10],
        // rax).
        (
            &[
                Piece::Code(SEVENTH),
                Piece::Code(EIGHTH),
                Piece::Code(&[0x48, 0x89, 0x44, 0x24, 0x10, 0xc3]),
            ],
            false,
        ),
        // lea rcx, [rsp + 0x10]; mov [rdi], rcx: the address is stored.
        (
            &[
                Piece::Code(SEVENTH),
                Piece::Code(&[0x48, 0x8d, 0x4c, 0x24, 0x10, 0x48, 0x89, 0x0f, 0xc3]),
            ],
            false,
        ),
        // lea rdi, [rsp + 0x10]; call; ret: the address is passed on.
        (
            &[
                Piece::Code(SEVENTH),
                Piece::Code(&[0x48, 0x8d, 0x7c, 0x24, 0x10]),
                Piece::Call(0),
                Piece::Code(RET),
            ],
            false,
        ),
        // add rax, [rsp + rdi * 8 + 0x10]; ret
        (
            &[
                Piece::Code(SEVENTH),
                Piece::Code(&[0x48, 0x03, 0x44, 0xfc, 0x10, 0xc3]),
            ],
            false,
        ),
        // test edi, edi; je over; push rax; pop rcx; over: add rax, [rsp +
        // 0x10]: two paths meet in front of the read.
        (
            &[
                Piece::Code(SEVENTH),
                Piece::Code(&[0x85, 0xff, 0x74, 2, 0x50, 0x59]),
                Piece::Code(EIGHTH),
                Piece::Code(RET),
            ],
            false,
        ),
        // The body is not read whole: jmp rax, a jump out of the file, and
        // int 0x2c, which no model covers.
        (&[Piece::Code(SEVENTH), Piece::Code(&[0xff, 0xe0])], false),
        (&[Piece::Code(SEVENTH), Piece::Code(JUMP)], false),
        (
            &[Piece::Code(SEVENTH), Piece::Code(&[0xcd, 0x2c, 0xc3])],
            false,
        ),
    ];
    for (number, (callee, room)) in callees.into_iter().enumerate() {
        let stored = Stored::new(&[
            &[Piece::Code(STORE), Piece::Code(RET)],
            // mov rax, [rsp + 0x10]; ret
            &[Piece::Code(&[0x48, 0x8b, 0x44, 0x24, 0x10, 0xc3])],
            callee,
            &[
                Piece::Code(BEFORE),
                Piece::Code(EDI),
                Piece::Code(ESI),
                Piece::Code(EDX),
                Piece::Code(ECX),
                Piece::Code(R8D),
                Piece::Code(R9D),
                Piece::Call(2),
                Piece::Code(AFTER),
            ],
        ]);
        let text = stored.text(3, profile::current());
        assert!(
            text.contains("6, 7") || text.contains("6, /*?*/ 7"),
            "{number} {text}"
        );
        assert_eq!(!code_of(&text).contains("rdx"), room, "{number} {text}");
        let line = "the stack-alignment push of rdx not shown";
        assert_eq!(text.contains(line), room, "{number} {text}");
    }
}

/// `_PyArg_UnpackKeywords` of Python 3.12 changes its ninth argument: its reads
/// end behind that word all the same.
#[test]
fn a_pushed_register_makes_room_behind_a_word_the_callee_changes() {
    let stored = Stored::new(&[
        // mov rax, [rsp + 8]; add [rsp + 0x10], rax; add rax, [rsp + 0x10]; ret
        &[
            Piece::Code(&[0x48, 0x8b, 0x44, 0x24, 8, 0x48, 0x01, 0x44, 0x24, 0x10]),
            Piece::Code(&[0x48, 0x03, 0x44, 0x24, 0x10, 0xc3]),
        ],
        // push rdx; push 8; push 7; six register arguments; call;
        // add rsp, 24; ret
        &[
            Piece::Code(&[0x52, 0x6a, 8, 0x6a, 7]),
            Piece::Code(EDI),
            Piece::Code(ESI),
            Piece::Code(EDX),
            Piece::Code(ECX),
            Piece::Code(R8D),
            Piece::Code(R9D),
            Piece::Call(0),
            Piece::Code(&[0x48, 0x83, 0xc4, 24, 0xc3]),
        ],
    ]);
    let text = stored.text(1, profile::current());
    assert!(text.contains("6, /*?*/ 7, /*?*/ 8)"), "{text}");
    assert!(!code_of(&text).contains("rdx"), "{text}");
}

/// The call does not show a word that the function reads back, nor what lies
/// behind it. A push there is no push for room.
#[test]
fn a_pushed_register_behind_a_word_the_call_does_not_show_stays() {
    // test rdi, rdi; je out; push rdx; push [rdi + 8]; six register
    // arguments; call; pop rax; mov [rax], eax; pop rcx; out: ret, as in
    // identity_sign of OpenSSH 9.6
    let start: &[&[u8]] = &[&[0x52], &[0xff, 0x77, 8]];
    let set: &[&[u8]] = &[EDI, ESI, EDX, ECX, R8D, R9D, CALL];
    let end: &[&[u8]] = &[&[0x58], &[0x89, 0x00], &[0x59]];
    let behind = |code: &[&[u8]]| {
        let length: usize = code.iter().map(|code| code.len()).sum();
        let over = [0x74, length as u8];
        let test: &[&[u8]] = &[&[0x48, 0x85, 0xff], &over];
        let blocks: Blocks = &[(test, &[1, 2]), (code, &[2]), (&[RET], &[])];
        text("elf", blocks, &NoCallees)
    };
    let now = behind(&[start, set, end].concat());
    assert!(now.contains("(1, 2, 3, 4, 5, 6)"), "{now}");
    assert!(code_of(&now).contains("= rdx;"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    // push rbp; mov rbp, rsp; push rdx; test rdi, rdi; je out; push [rdi + 8];
    // ...; pop rax; mov [rax], eax; out: leave; ret: pushed for the whole
    // function, RDX makes room.
    let code = [&start[1..], set, &end[..2]].concat();
    let length: usize = code.iter().map(|code| code.len()).sum();
    let over = [0x74, length as u8];
    let enter: &[&[u8]] = &[&[0x55], &[0x48, 0x89, 0xe5], &[0x52]];
    let enter = [enter, &[&[0x48, 0x85, 0xff], &over]].concat();
    let blocks: Blocks = &[(&enter, &[1, 2]), (&code, &[2]), (&[&[0xc9], RET], &[])];
    let now = text("elf", blocks, &NoCallees);
    assert!(!code_of(&now).contains("rdx"), "{now}");
    // Without the word in front, and with a register argument less: RDX makes
    // room.
    let now = behind(&[&start[..1], &set[..5], &set[6..], &end[2..]].concat());
    assert!(!code_of(&now).contains("rdx"), "{now}");
    assert!(
        now.contains("the stack-alignment push of rdx not shown"),
        "{now}"
    );
}

/// A caller can read what such a function leaves in RAX. The rule does not ask
/// the callers, so the function says what it takes the value for.
#[test]
fn a_popped_argument_register_that_a_caller_reads_is_named() {
    let stored = Stored::new(&[
        &[Piece::Code(STORE), Piece::Code(RET)],
        // push rdi; lea rdi, [rsi]; call the first; pop rax; ret
        &[
            Piece::Code(&[0x57, 0x48, 0x8d, 0x3e]),
            Piece::Call(0),
            Piece::Code(&[0x58, 0xc3]),
        ],
        // push rbx; mov rbx, rdx; call the second; mov [rbx], rax; pop rbx; ret
        &[
            Piece::Code(&[0x53, 0x48, 0x89, 0xd3]),
            Piece::Call(1),
            Piece::Code(&[0x48, 0x89, 0x03, 0x5b, 0xc3]),
        ],
    ]);
    let line = "what pop rax leaves at the return (rdi) is taken for no result";
    let text = stored.text(1, profile::current());
    assert!(header(&text).starts_with("void "), "{text}");
    assert!(text.contains(line), "{text}");
    let before = stored.text(1, profile::before_outputs_025());
    assert!(before.contains("return rdi"), "{before}");
    let caller = stored.text(2, profile::current());
    assert!(!caller.contains("no result"), "{caller}");
}

/// A callee that sets a register to a constant takes nothing in it, so a
/// caller that leaves the register alone passes nothing there.
#[test]
fn a_register_that_the_callee_sets_to_a_constant_is_no_argument() {
    let stored = Stored::new(&[
        // or ecx, -1; mov [rdi], ecx; ret
        &[Piece::Code(&[0x83, 0xc9, 0xff, 0x89, 0x0f, 0xc3])],
        // xor ecx, ecx; mov [rdi], ecx; ret
        &[Piece::Code(&[0x31, 0xc9, 0x89, 0x0f, 0xc3])],
        // or ecx, 1; mov [rdi], ecx; ret
        &[Piece::Code(&[0x83, 0xc9, 0x01, 0x89, 0x0f, 0xc3])],
        &[Piece::Call(0), Piece::Code(RET)],
        &[Piece::Call(1), Piece::Code(RET)],
        &[Piece::Call(2), Piece::Code(RET)],
    ]);
    for (number, passed) in [(3, false), (4, false), (5, true)] {
        let before = stored.text(number, profile::before_outputs_025());
        assert!(header(&before).contains("rcx"), "{before}");
        let text = stored.text(number, profile::current());
        assert_eq!(header(&text).contains("rcx"), passed, "{text}");
        assert_eq!(text.contains(" rcx) /* arg"), passed, "{text}");
        assert!(header(&text).contains("rdi"), "{text}");
    }
}
