//! 32-bit x86 calls (IR schema 49) checked against executed code.
//!
//! The host cannot run 32-bit code in this 64-bit process, so the code is
//! executed by the emulator's evaluator over the lifted instructions, with
//! the call's push of the return address and the return's pop done here at
//! 4 bytes. Every callee runs for real (nothing is summarized during the
//! run). The model is then checked against that execution:
//!
//! - what `x86_32_abi` reads from each callee's code (the bytes its
//!   returns pop) is what the stack pointer did across the executed call;
//! - the arguments the decompiler shows at each modeled call are the words
//!   at the stack pointer, and ECX/EDX, at the moment the call executed;
//! - every stack address the decompiled caller uses after a modeled call
//!   is the address the executed instruction used.

use std::collections::HashMap;

use super::super::eval::{Control, Exec, Machine, Writes, commit};
use super::super::memory::{Loader, Memory, Region, RegionKind};
use crate::analysis::FunctionGraph;
use crate::decompile::hir::Op;
use crate::ir::{ControlTarget, Effect, I386_ABI_IR_SCHEMA_VERSION, Value};
use crate::x86_32_abi::tests::{block, graph};

const STACK_TOP: u64 = 0x0080_0000;
const SENTINEL: u64 = 0xdead_0000;

/// One function's code at its address.
struct Code {
    address: u64,
    bytes: Vec<u8>,
}

/// What the execution saw at each call instruction.
#[derive(Debug, Default, Clone)]
struct Seen {
    /// The stack pointer at the call, before it pushes the return address.
    esp: u64,
    /// The first words at that stack pointer.
    words: Vec<u32>,
    ecx: u32,
    edx: u32,
    /// The stack pointer when the call's continuation runs.
    after: Option<u64>,
}

/// Run `entry` with the stack at `STACK_TOP`, returning to `SENTINEL`.
/// Returns what each call saw (by the call's address) and, for every
/// instruction of `traced` that addresses memory through ESP or EBP, the
/// address it used, as an offset from the entry stack pointer.
fn execute(code: &[Code], entry: u64, traced: u64) -> (HashMap<u64, Seen>, Vec<(u64, i64)>) {
    let mut memory = Memory::new(Loader::new(None), 1 << 20, 1 << 24);
    memory
        .map(Region {
            start: STACK_TOP - 0x10000,
            end: STACK_TOP + 0x1000,
            writable: true,
            kind: RegionKind::Stack,
            freed: false,
        })
        .unwrap();
    let mut machine = Machine::default();
    let entry_esp = STACK_TOP - 4;
    memory
        .write_value(entry_esp, 32, u128::from(SENTINEL))
        .unwrap();
    machine.set("esp", u128::from(entry_esp));
    for (root, value) in [
        ("ebp", 0x1111_0000u32),
        ("ebx", 0x2222),
        ("esi", 0x3333),
        ("edi", 0x4444),
    ] {
        machine.set(root, u128::from(value));
    }
    let decode = |pc: u64| {
        let function = code
            .iter()
            .find(|function| {
                (function.address..function.address + function.bytes.len() as u64).contains(&pc)
            })
            .unwrap_or_else(|| panic!("no code at 0x{pc:x}"));
        let bytes = &function.bytes[(pc - function.address) as usize..];
        let length = iced_x86::Decoder::with_ip(32, bytes, pc, iced_x86::DecoderOptions::NONE)
            .decode()
            .len();
        block(pc, &bytes[..length], &[])
            .instructions
            .into_iter()
            .next()
            .unwrap()
    };
    let mut seen: HashMap<u64, Seen> = HashMap::new();
    let mut returns: Vec<(u64, u64)> = Vec::new();
    let mut accesses = Vec::new();
    let mut writes = Writes::default();
    let mut pc = entry;
    for _ in 0..10_000 {
        if pc == SENTINEL {
            return (seen, accesses);
        }
        let record = decode(pc);
        let lifted = crate::ir::lift_i386_record(&record, I386_ABI_IR_SCHEMA_VERSION);
        let next = pc + u64::from(record.size);
        let esp = machine.register("esp") as u64;
        if traced != 0 {
            let in_traced = code
                .iter()
                .find(|function| function.address == traced)
                .is_some_and(|function| {
                    (function.address..function.address + function.bytes.len() as u64).contains(&pc)
                });
            if in_traced {
                for effect in &lifted.effects {
                    let mut addresses = Vec::new();
                    collect_addresses(effect, &mut addresses);
                    for address in addresses {
                        let base = match address.base.as_ref().map(|base| base.root.as_str()) {
                            Some("esp") => esp,
                            Some("ebp") => machine.register("ebp") as u64,
                            _ => continue,
                        };
                        let at = base.wrapping_add(address.displacement as u64) as u32;
                        accesses.push((pc, i64::from(at) - entry_esp as i64));
                    }
                }
            }
        }
        match lifted.effects.as_slice() {
            [
                Effect::Call {
                    target: ControlTarget::Direct { address },
                },
                Effect::Opaque { .. },
            ] => {
                let mut words = Vec::new();
                for index in 0..8 {
                    words.push(memory.read_value(esp + 4 * index, 32).unwrap_or(0) as u32);
                }
                seen.insert(
                    pc,
                    Seen {
                        esp,
                        words,
                        ecx: machine.register("ecx") as u32,
                        edx: machine.register("edx") as u32,
                        after: None,
                    },
                );
                let pushed = esp - 4;
                memory.write_value(pushed, 32, u128::from(next)).unwrap();
                machine.set("esp", u128::from(pushed));
                returns.push((next, pc));
                pc = *address;
                continue;
            }
            [Effect::Return { stack_pop_bytes }] => {
                let target = memory.read_value(esp, 32).unwrap() as u64;
                let after = esp + 4 + u64::from(*stack_pop_bytes);
                machine.set("esp", u128::from(after));
                if let Some(position) = returns.iter().rposition(|(back, _)| *back == target) {
                    let (_, call) = returns.remove(position);
                    seen.get_mut(&call).unwrap().after = Some(after);
                }
                pc = target;
                continue;
            }
            _ => {}
        }
        assert_eq!(
            lifted.status,
            crate::ir::LiftStatus::Exact,
            "the fixture uses only modeled instructions: {:?} at 0x{pc:x}",
            record.text
        );
        let mut exec = Exec::new(
            &machine,
            &mut memory,
            next,
            true,
            1000,
            std::mem::take(&mut writes),
        );
        exec.run(&lifted.effects).unwrap();
        let (control, _, _, finished) = exec.finish();
        writes = finished;
        commit(&mut writes, &mut machine, &mut memory, false).unwrap();
        pc = match control {
            Control::Next => next,
            Control::Jump(target) => target,
            other => panic!("unexpected control {other:?} at 0x{pc:x}"),
        };
    }
    panic!("the fixture did not return");
}

fn collect_addresses(effect: &Effect, out: &mut Vec<crate::ir::EffectiveAddress>) {
    fn value(v: &Value, out: &mut Vec<crate::ir::EffectiveAddress>) {
        match v {
            Value::Read { location } => {
                if let crate::ir::Location::Memory { address, .. } = location.as_ref() {
                    out.push(address.clone());
                }
            }
            Value::Binary { left, right, .. } => {
                value(left, out);
                value(right, out);
            }
            _ => {}
        }
    }
    match effect {
        Effect::Write {
            destination,
            value: v,
            ..
        } => {
            if let crate::ir::Location::Memory { address, .. } = destination {
                out.push(address.clone());
            }
            value(v, out);
        }
        Effect::Flags { left, right, .. } => {
            value(left, out);
            value(right, out);
        }
        _ => {}
    }
}

fn summaries(callees: &[(u64, FunctionGraph)]) -> Vec<(u64, crate::x86_32_abi::CalleeStack)> {
    callees
        .iter()
        .map(|(address, graph)| {
            (
                *address,
                crate::x86_32_abi::summarize_graph(
                    crate::x86_32_abi::ReadRule::Outputs025,
                    graph,
                    &|_| false,
                    &|_| None,
                    &mut |_| Default::default(),
                ),
            )
        })
        .collect()
}

#[test]
fn modeled_calls_agree_with_executed_calls() {
    // Callees, each one block.
    // A (stdcall, 2 args): push ebp; mov ebp, esp; mov eax, [ebp+8];
    //   sub eax, [ebp+0Ch]; pop ebp; ret 8
    let a = vec![
        0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x2b, 0x45, 0x0c, 0x5d, 0xc2, 0x08, 0x00,
    ];
    // B (cdecl, 1 arg): mov eax, [esp+4]; add eax, eax; ret
    let b = vec![0x8b, 0x44, 0x24, 0x04, 0x03, 0xc0, 0xc3];
    // C (thiscall, 1 arg): mov eax, [ecx]; add eax, [esp+4]; ret 4
    let c = vec![0x8b, 0x01, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00];
    // D (fastcall, 3 args): lea eax, [ecx+edx]; add eax, [esp+4]; ret 4
    let d = vec![0x8d, 0x04, 0x11, 0x03, 0x44, 0x24, 0x04, 0xc2, 0x04, 0x00];
    let (a_at, b_at, c_at, d_at) = (0x402000, 0x402100, 0x402200, 0x402300);
    // The caller, without a frame pointer:
    let mut caller: Vec<u8> = Vec::new();
    let base = 0x401000u64;
    let call = |code: &mut Vec<u8>, target: u64| {
        let next = base + code.len() as u64 + 5;
        code.push(0xe8);
        code.extend_from_slice(&((target.wrapping_sub(next)) as u32).to_le_bytes());
    };
    caller.extend_from_slice(&[0x83, 0xec, 0x08]); // sub esp, 8
    caller.extend_from_slice(&[0x6a, 0x07, 0x6a, 0x05]); // push 7; push 5
    call(&mut caller, a_at); // A(5, 7)
    caller.extend_from_slice(&[0x89, 0x44, 0x24, 0x04]); // mov [esp+4], eax
    caller.extend_from_slice(&[0x6a, 0x03]); // push 3
    call(&mut caller, b_at); // B(3)
    caller.extend_from_slice(&[0x83, 0xc4, 0x04]); // add esp, 4
    caller.extend_from_slice(&[0x8d, 0x4c, 0x24, 0x04]); // lea ecx, [esp+4]
    caller.extend_from_slice(&[0x6a, 0x09]); // push 9
    call(&mut caller, c_at); // C(this=&local, 9)
    caller.extend_from_slice(&[0x89, 0x04, 0x24]); // mov [esp], eax
    caller.extend_from_slice(&[0xb9, 0x02, 0, 0, 0, 0xba, 0x04, 0, 0, 0]); // mov ecx, 2; mov edx, 4
    caller.extend_from_slice(&[0x6a, 0x01]); // push 1
    call(&mut caller, d_at); // D(2, 4, 1)
    caller.extend_from_slice(&[0x03, 0x04, 0x24]); // add eax, [esp]
    caller.extend_from_slice(&[0x83, 0xc4, 0x08, 0xc3]); // add esp, 8; ret
    let code = [
        Code {
            address: base,
            bytes: caller.clone(),
        },
        Code {
            address: a_at,
            bytes: a.clone(),
        },
        Code {
            address: b_at,
            bytes: b.clone(),
        },
        Code {
            address: c_at,
            bytes: c.clone(),
        },
        Code {
            address: d_at,
            bytes: d.clone(),
        },
    ];
    let (seen, accesses) = execute(&code, base, base);
    assert_eq!(seen.len(), 4);

    // What the callees' code says they pop is what the execution did.
    let callees = [
        (a_at, graph(vec![block(a_at, &a, &[])])),
        (b_at, graph(vec![block(b_at, &b, &[])])),
        (c_at, graph(vec![block(c_at, &c, &[])])),
        (d_at, graph(vec![block(d_at, &d, &[])])),
    ];
    let summaries = summaries(&callees);
    let mut caller_graph = graph(vec![block(base, &caller, &[])]);
    let calls: Vec<(u64, u64)> = caller_graph.blocks[0]
        .instructions
        .iter()
        .filter(|record| record.flow == "call")
        .map(|record| (record.address, record.successors[0]))
        .collect();
    for (at, target) in &calls {
        let execution = &seen[at];
        let (_, summary) = summaries
            .iter()
            .find(|(address, _)| address == target)
            .unwrap();
        let popped = execution.after.unwrap() as i64 - execution.esp as i64;
        assert_eq!(Ok(popped as u16), summary.pops, "call at 0x{at:x}");
    }
    let mut words = std::collections::BTreeMap::new();
    for (address, summary) in &summaries {
        words.insert(*address, summary.words());
    }
    caller_graph
        .warnings
        .extend(crate::callee_effects::warnings(
            crate::x86_32_abi::CALLEE_STACK_WARNING_PREFIX,
            &words,
        ));

    // The decompiled caller: each call's arguments are what the execution
    // had at the call.
    let output = crate::decompile::pipeline::run(
        &caller_graph,
        &crate::decompile::pipeline::Context::current(),
    );
    let text: Vec<&str> = output
        .decompilation
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect();
    let text = text.join("\n");
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{text}\n{:?}",
        output.decompilation.unknowns
    );
    let crate::decompile::pipeline::SsaDocument::Pruned(ssa) = &output.ssa else {
        panic!("native output");
    };
    let function = &ssa.function;
    let esp_var = function
        .vars
        .iter()
        .position(
            |var| matches!(&var.variable, crate::ssa::Variable::Register { root } if root == "esp"),
        )
        .unwrap() as crate::decompile::hir::VarId;
    let entry_esp = STACK_TOP - 4;
    let table = &output.emitted.as_ref().unwrap().calls;
    assert_eq!(table.calls.len(), 4, "{text}");
    for recovered in &table.calls {
        let address = function.insns[recovered.instruction as usize].address;
        let execution = &seen[&address];
        for arg in &recovered.args {
            let executed = match arg.place {
                crate::decompile::calls::ArgPlace::Stack { offset } => {
                    i128::from(execution.words[(offset / 4) as usize])
                }
                crate::decompile::calls::ArgPlace::Register(var) => {
                    match function.var_name(var).as_str() {
                        "ecx" => i128::from(execution.ecx),
                        "edx" => i128::from(execution.edx),
                        other => panic!("argument in {other}"),
                    }
                }
            };
            let shown = match function.value(arg.value).op {
                Op::Const(constant) => constant.get() as i128,
                _ => {
                    // A stack address: compare offsets from the entry
                    // stack pointer.
                    let offset = crate::decompile::calls::entry_stack_offset(
                        function, arg.value, esp_var,
                    )
                    .unwrap_or_else(|| panic!("argument at 0x{address:x} is neither a constant nor a stack address\n{text}"));
                    (entry_esp as i128 + i128::from(offset)) & 0xffff_ffff
                }
            };
            assert_eq!(
                shown, executed,
                "argument {arg:?} of the call at 0x{address:x}\n{text}"
            );
        }
        let expected = match function.insns[recovered.instruction as usize].address {
            at if at == calls[0].0 => 2,
            at if at == calls[1].0 => 1,
            at if at == calls[2].0 => 2,
            _ => 3,
        };
        assert_eq!(
            recovered.args.len(),
            expected,
            "call at 0x{address:x}\n{text}"
        );
    }
    // Every stack slot the decompiled caller loads or stores is the one
    // the executed instruction used.
    let executed: HashMap<u64, Vec<i64>> =
        accesses
            .iter()
            .fold(HashMap::new(), |mut map, (pc, offset)| {
                map.entry(*pc).or_default().push(*offset);
                map
            });
    let mut checked = 0;
    for value in &function.values {
        let address = match &value.op {
            Op::Load { addr, .. } | Op::Store { addr, .. } => *addr,
            _ => continue,
        };
        let Some(offset) = crate::decompile::calls::entry_stack_offset(function, address, esp_var)
        else {
            continue;
        };
        let Some(&insn) = function.origins.members(value.origin).first() else {
            continue;
        };
        let pc = function.insns[insn as usize].address;
        let Some(offsets) = executed.get(&pc) else {
            continue;
        };
        assert!(
            offsets.contains(&offset),
            "the access at 0x{pc:x} is at entry{offset:+} in the model and {offsets:?} when executed\n{text}"
        );
        checked += 1;
    }
    assert!(
        checked >= 6,
        "only {checked} stack accesses compared\n{text}"
    );
}
