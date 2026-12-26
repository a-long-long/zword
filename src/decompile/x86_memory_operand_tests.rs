//! A complete function shows the memory operand of every x86 instruction it
//! has: with another address its text is another one.

use super::DecompilationStatus;
use super::eval::{Event, check_refines, run_hir, run_ir};
use super::hir::{Function, Op, Value};
use super::pipeline::{Context, build_options, run};
use super::profile::{self, SemanticProfile};
use super::ssa_build;
use super::system_float_values_tests::graph;
use crate::analysis::FunctionGraph;
use crate::ir::lift_function_for_profile;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, Register};
use std::collections::HashSet;

const ENTRY: u64 = 0x1_0000;
const RETURN: &[u8] = &[0xc3];

fn code(bitness: u32, instructions: &[&[u8]]) -> FunctionGraph {
    let (format, architecture) = if bitness == 64 {
        ("elf", "x86_64")
    } else {
        ("pe", "i386")
    };
    graph(format, architecture, ENTRY, &[(instructions, &[])])
}

fn shown(
    bitness: u32,
    instructions: &[&[u8]],
    requested: &'static SemanticProfile,
) -> (DecompilationStatus, String) {
    let output = run(
        &code(bitness, instructions),
        &Context::for_profile(requested),
    );
    let text = output.decompilation.text();
    (output.decompilation.status, text)
}

/// RCL, RCR, SHLD and SHRD of the memory at `[rcx+18h]` (`[ecx+18h]`), by one,
/// by CL and by an immediate, at every width: the bytes, and the place of the
/// displacement in them.
fn rotates_and_shifts(bitness: u32) -> Vec<(String, Vec<u8>, usize)> {
    let mut found = Vec::new();
    for (bits, prefix) in [(8, &[][..]), (16, &[0x66]), (32, &[]), (64, &[0x48])] {
        if bits == 64 && bitness == 32 {
            continue;
        }
        let wide = u8::from(bits != 8);
        for (name, digit) in [("rcl", 2), ("rcr", 3)] {
            let address = 0x41 | digit << 3;
            for (count, opcode, immediate) in
                [("1", 0xd0, &[][..]), ("cl", 0xd2, &[]), ("3", 0xc0, &[3])]
            {
                let bytes = [prefix, &[opcode | wide, address, 0x18], immediate].concat();
                found.push((format!("{name}{bits} {count}"), bytes, prefix.len() + 2));
            }
        }
        for (name, opcode) in [("shld", 0xa4), ("shrd", 0xac)] {
            if bits == 8 {
                continue;
            }
            // The other operand is EDX.
            for (count, by_cl, immediate) in [("3", 0, &[3][..]), ("cl", 1, &[])] {
                let bytes = [prefix, &[0x0f, opcode | by_cl, 0x51, 0x18], immediate].concat();
                found.push((format!("{name}{bits} {count}"), bytes, prefix.len() + 3));
            }
        }
    }
    found
}

/// The operand at `[rcx+at]` as the text writes it: the element of an array
/// of its width, or the address.
fn places(bits: usize, at: usize) -> [String; 2] {
    let index = at / (bits / 8);
    let index = if index < 10 {
        format!("[{index}]")
    } else {
        format!("[{index:#x}]")
    };
    [index, format!("cx + {at:#x})")]
}

/// The operand width in a name such as `rcl16 cl`.
fn width(name: &str) -> usize {
    let digits = name.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    digits.split(' ').next().unwrap().parse().unwrap()
}

#[test]
fn a_rotated_or_shifted_memory_word_is_read_and_stored() {
    for bitness in [64, 32] {
        for (name, bytes, at) in rotates_and_shifts(bitness) {
            let (status, text) = shown(bitness, &[&bytes, RETURN], profile::current());
            // By CL it is not modeled: a count of zero writes nothing.
            if name.ends_with(" cl") {
                let mnemonic = name.split(|c: char| c.is_ascii_digit()).next().unwrap();
                let reason = if bitness == 64 {
                    "__opaque(\"a zero shift count may suppress a memory write\", memory)"
                        .to_owned()
                } else {
                    format!("is not modeled for 32-bit x86: {mnemonic} ")
                };
                assert_eq!(status, DecompilationStatus::Partial, "{name}\n{text}");
                assert!(text.contains(&reason), "{bitness}: {name}\n{text}");
                continue;
            }
            assert_eq!(status, DecompilationStatus::Complete, "{name}\n{text}");
            assert!(text.contains("src="), "{name}\n{text}");
            let [here, there] = [0x18, 0x28].map(|at| places(width(&name), at));
            let is_store = |line: &str| {
                line.split_once(" = ")
                    .is_some_and(|(left, _)| here.iter().any(|place| left.contains(place)))
            };
            assert_eq!(
                text.lines().filter(|line| is_store(line)).count(),
                1,
                "{bitness}: {name}\n{text}"
            );
            let mut other = bytes.clone();
            other[at] = 0x28;
            let (_, other) = shown(bitness, &[&other, RETURN], profile::current());
            let moved = text
                .replace(&here[0], &there[0])
                .replace(&here[1], &there[1]);
            assert_eq!(moved, other, "{bitness}: {name}");
        }
    }
    // Version 0.2.4 showed neither the address nor the store, and a plan of
    // that version still does.
    for (name, bytes, _) in rotates_and_shifts(64) {
        let (_, text) = shown(64, &[&bytes, RETURN], profile::before_outputs_025());
        for place in places(width(&name), 0x18) {
            assert!(!text.contains(&place), "{name}\n{text}");
        }
    }
}

/// BT, BTS, BTR and BTC of bit 5 of the memory at `[rcx+18h]` (`[ecx+18h]`).
fn bit_tests(bitness: u32) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    for (bits, prefix) in [(16, &[0x66][..]), (32, &[]), (64, &[0x48])] {
        if bits == 64 && bitness == 32 {
            continue;
        }
        for (name, digit) in [("bt", 4), ("bts", 5), ("btr", 6), ("btc", 7)] {
            let bytes = [prefix, &[0x0f, 0xba, 0x41 | digit << 3, 0x18, 5]].concat();
            found.push((format!("{name}{bits} 5"), bytes));
        }
    }
    found
}

/// The bit comes from the word in memory, which is loaded once, also where
/// the instruction changes it.
#[test]
fn a_bit_test_of_memory_shows_the_word_it_tests() {
    // sbb eax, eax
    const FROM_CARRY: &[u8] = &[0x19, 0xc0];
    for bitness in [64, 32] {
        for (name, bytes) in bit_tests(bitness) {
            let instructions = [&bytes[..], FROM_CARRY, RETURN];
            let (status, text) = shown(bitness, &instructions, profile::current());
            let name = format!("{bitness}: {name}\n{text}");
            assert_eq!(status, DecompilationStatus::Complete, "{name}");
            let shows_bit = [" >> 5) & 1", "__extract16_1_at5("]
                .iter()
                .any(|bit| text.contains(bit));
            assert!(shows_bit, "{name}");
            assert!(!text.contains("__x86_bit_test"), "{name}");
            let built = |instructions: &[&[u8]]| {
                let graph = code(bitness, instructions);
                let profile = profile::for_graph(profile::current(), &graph);
                let ir = lift_function_for_profile(&graph, profile);
                let hir = ssa_build::build(&ir, &build_options(profile))
                    .unwrap()
                    .function;
                (ir, hir)
            };
            let loads = |hir: &Function| {
                let is_load = |value: &&Value| matches!(value.op, Op::Load { .. });
                hir.values.iter().filter(is_load).count()
            };
            let (ir, hir) = built(&instructions);
            let (_, without) = built(&instructions[1..]);
            assert_eq!(loads(&hir), loads(&without) + 1, "{name}");
            for seed in 1..9 {
                let expected = run_ir(&ir, seed, 16).unwrap();
                let built = run_hir(&hir, seed, 16).unwrap();
                check_refines(&expected, &built)
                    .unwrap_or_else(|error| panic!("{name}, seed {seed}: {error}"));
            }
        }
    }
    // Version 0.2.4 showed a test of the address register, and a plan of that
    // version still does.
    for (name, bytes) in bit_tests(64) {
        let instructions = [&bytes[..], FROM_CARRY, RETURN];
        let (_, text) = shown(64, &instructions, profile::before_outputs_025());
        assert!(text.contains("__flags(rcx="), "{name}\n{text}");
    }
}

/// `bt [mem], reg` addresses a string of bits, which can lie outside the
/// operand: not modeled, with the reason in the text.
#[test]
fn a_bit_test_of_memory_by_a_register_is_partial() {
    for bitness in [64, 32] {
        for opcode in [0xa3, 0xab, 0xb3, 0xbb] {
            let bytes = [0x0f, opcode, 0x51, 0x18];
            let (status, text) = shown(bitness, &[&bytes, RETURN], profile::current());
            assert_eq!(status, DecompilationStatus::Partial, "{bitness}\n{text}");
            assert!(text.contains("__opaque("), "{bitness}\n{text}");
        }
    }
}

/// The value stored is the one the processor computes: the HIR runs like the
/// lifted instructions, with one load and one store at the same address.
#[test]
fn a_rotated_or_shifted_memory_word_has_its_value() {
    // stc
    const CARRY: &[u8] = &[0xf9];
    for bitness in [64, 32] {
        for (name, bytes, _) in rotates_and_shifts(bitness) {
            if name.ends_with(" cl") {
                continue;
            }
            let graph = code(bitness, &[CARRY, &bytes, RETURN]);
            let profile = profile::for_graph(profile::current(), &graph);
            let ir = lift_function_for_profile(&graph, profile);
            let options = ssa_build::BuildOptions {
                observe_all_exits: true,
                ..build_options(profile)
            };
            let hir = ssa_build::build(&ir, &options).unwrap().function;
            for seed in 1..9 {
                let expected = run_ir(&ir, seed, 16).unwrap();
                let built = run_hir(&hir, seed, 16).unwrap();
                check_refines(&expected, &built)
                    .unwrap_or_else(|error| panic!("{bitness}: {name}, seed {seed}: {error}"));
                let stores = |events: &[Event]| {
                    events
                        .iter()
                        .filter(|event| matches!(event, Event::Store { .. }))
                        .count()
                };
                assert_eq!(stores(&expected.events), 1, "{bitness}: {name}");
                assert_eq!(stores(&built.events), 1, "{bitness}: {name}");
            }
        }
    }
}

/// One encoding of every instruction with a memory operand at `[rcx+18h]`
/// (`[ecx+18h]`), and the place of the displacement in it. Not the ones that
/// only name an address (LEA, prefetches, the long NOP), nor branches.
fn instructions(bitness: u32) -> Vec<(String, Vec<u8>, usize)> {
    let mut heads: Vec<Vec<u8>> = Vec::new();
    let wide: &[&[u8]] = if bitness == 64 {
        &[&[], &[0x48]]
    } else {
        &[&[]]
    };
    for opcode in 0..=u8::MAX {
        for register in 0..8 {
            let address = 0x41 | register << 3;
            for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3]] {
                for &wide in wide {
                    for map in [&[][..], &[0x0f], &[0x0f, 0x38], &[0x0f, 0x3a]] {
                        heads.push([prefix, wide, map, &[opcode, address]].concat());
                    }
                }
            }
            // VEX.128 and VEX.256 with W0 and W1, the third operand XMM2.
            for map in 1..4 {
                for rest in 0..16_u8 {
                    let rest = 0x68 | rest & 7 | (rest & 8) << 4;
                    heads.push(vec![0xc4, 0xe0 | map, rest, opcode, address]);
                }
            }
        }
    }
    let base = if bitness == 64 {
        Register::RCX
    } else {
        Register::ECX
    };
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for mut bytes in heads {
        let at = bytes.len();
        bytes.extend([0x18, 1, 0, 0, 0, 0, 0, 0, 0]);
        let instruction = Decoder::with_ip(bitness, &bytes, ENTRY, DecoderOptions::NONE).decode();
        let mnemonic = instruction.mnemonic();
        if instruction.is_invalid()
            || instruction.len() <= at
            || instruction.memory_base() != base
            || instruction.memory_index() != Register::None
            || instruction.memory_displacement64() != 0x18
            || instruction.flow_control() != FlowControl::Next
            || matches!(
                mnemonic,
                Mnemonic::Lea | Mnemonic::Nop | Mnemonic::Reservednop
            )
            || format!("{mnemonic:?}").starts_with("Prefetch")
            || !seen.insert(instruction.code())
        {
            continue;
        }
        bytes.truncate(instruction.len());
        found.push((format!("{:?}", instruction.code()), bytes, at));
    }
    found
}

#[test]
fn a_complete_function_shows_the_address_of_every_memory_operand() {
    for (bitness, least) in [(64, 300), (32, 200)] {
        // seta byte ptr [rcx], for the instructions that only set flags.
        let flags: &[u8] = &[0x0f, 0x97, 0x01];
        // movups [rcx+40h], xmm0: a function of 32 bits does not return XMM0,
        // and a load that nothing reads is not shown.
        let vector: &[u8] = &[0x0f, 0x11, 0x41, 0x40, 0x0f, 0x97, 0x01];
        let mut complete = 0;
        let mut hidden = Vec::new();
        for (name, mut bytes, at) in instructions(bitness) {
            let used = if name.contains("_xmm_") || name.contains("_ymm_") {
                vector
            } else {
                flags
            };
            let (status, text) = shown(bitness, &[&bytes, used, RETURN], profile::current());
            if status != DecompilationStatus::Complete {
                continue;
            }
            complete += 1;
            bytes[at] = 0x28;
            let (_, other) = shown(bitness, &[&bytes, used, RETURN], profile::current());
            if text == other {
                hidden.push(format!("{name}\n{text}"));
            }
        }
        assert!(hidden.is_empty(), "{bitness}: {}", hidden.join("\n"));
        assert!(complete >= least, "{bitness}: {complete} are complete");
    }
}
