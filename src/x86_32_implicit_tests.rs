use super::super::{Layers, lift_record_with_layers};
use super::*;
use crate::decompile::pipeline::{Context, run};
use crate::decompile::profile::{self, SemanticProfile};
use crate::ir::{I386_ABI_IR_SCHEMA_VERSION, LiftStatus, Location, Value};
use crate::x86_32_abi::tests::{block, graph, pops, warn};

fn lift_bytes(code: &[u8], outputs_025: bool) -> (LiftStatus, Vec<Effect>) {
    let block = block(0x401000, code, &[]);
    let [record] = block.instructions.as_slice() else {
        panic!("one instruction: {:?}", block.instructions);
    };
    let layers = Layers {
        outputs_025,
        ..Layers::default()
    };
    let ir = lift_record_with_layers(record, I386_ABI_IR_SCHEMA_VERSION, layers);
    (ir.status, ir.effects)
}

/// Every width and signedness of the four instructions, on registers and in
/// memory, as Intel's manual lists them under F6 and F7.
#[test]
fn a_multiply_or_a_divide_names_its_operand_and_the_width() {
    use crate::ir::Effect::{X86Divide, X86WideMultiply};
    for (code, name, bits, is_divide, is_signed) in [
        (&[0xf7, 0xe1][..], "mul ecx", 32, false, false),
        (&[0xf7, 0xe9], "imul ecx", 32, false, true),
        (&[0xf7, 0xf1], "div ecx", 32, true, false),
        (&[0xf7, 0xf9], "idiv ecx", 32, true, true),
        (&[0xf6, 0xe1], "mul cl", 8, false, false),
        (&[0xf6, 0xfd], "idiv ch", 8, true, true),
        (&[0x66, 0xf7, 0xf1], "div cx", 16, true, false),
        (
            &[0xf7, 0x7d, 0x08],
            "idiv dword ptr [ebp+8]",
            32,
            true,
            true,
        ),
        (
            &[0x64, 0xf7, 0x20],
            "mul dword ptr fs:[eax]",
            32,
            false,
            false,
        ),
        (
            &[0xf7, 0x35, 0, 0x30, 0x40, 0],
            "div dword ptr [403000h]",
            32,
            true,
            false,
        ),
    ] {
        assert_eq!(lift_bytes(code, false).0, LiftStatus::Opaque, "{name}");
        let (status, effects) = lift_bytes(code, true);
        assert_eq!(status, LiftStatus::Exact, "{name}");
        let (operand, shape) = match effects.as_slice() {
            [
                X86Divide {
                    divisor,
                    bits,
                    signed,
                    ia32,
                    ..
                },
            ] => (divisor, (*bits, true, *signed, *ia32)),
            [
                X86WideMultiply {
                    multiplier,
                    bits,
                    signed,
                    ia32,
                    ..
                },
            ] => (multiplier, (*bits, false, *signed, *ia32)),
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(shape, (bits, is_divide, is_signed, true), "{name}");
        let Value::Read { location } = operand else {
            panic!("{name}: {operand:?}");
        };
        match location.as_ref() {
            Location::Register { slice } => {
                assert_eq!(
                    (&*slice.root, u16::from(slice.bits)),
                    ("ecx", bits),
                    "{name}"
                );
                assert_eq!(slice.low_bit, if name.ends_with("ch") { 8 } else { 0 });
            }
            Location::Memory {
                address,
                bits: read,
            } => {
                assert_eq!((address.address_bits, *read), (32, bits), "{name}");
                assert_eq!(address.segment.is_some(), name.contains("fs"), "{name}");
            }
        }
    }
}

/// The two and three operand forms of IMUL were lifted before.
#[test]
fn the_other_forms_of_imul_keep_their_effects() {
    for code in [&[0x0f, 0xaf, 0xc1][..], &[0x6b, 0xc1, 0x0c]] {
        let (status, effects) = lift_bytes(code, true);
        assert_eq!(status, LiftStatus::Exact);
        assert_eq!((status, effects), lift_bytes(code, false));
    }
}

fn shown(code: &[u8], requested: &'static SemanticProfile) -> (String, String) {
    shown_in("pe", code, requested)
}

fn shown_in(format: &str, code: &[u8], requested: &'static SemanticProfile) -> (String, String) {
    let mut graph = graph(vec![block(0x401000, code, &[])]);
    graph.format = format.to_owned();
    let output = run(&graph, &Context::for_profile(requested));
    let status = format!("{:?}", output.decompilation.status);
    (status, output.decompilation.text())
}

/// The operators of C where the dividend is one register, as in 64-bit code.
#[test]
fn a_whole_function_shows_the_operator() {
    // mov eax, [esp+4]
    const LOAD: [u8; 4] = [0x8b, 0x44, 0x24, 0x04];
    for (code, name, operator) in [
        (
            &[0x99, 0xf7, 0x7c, 0x24, 0x08, 0xc3][..],
            "cdq; idiv [esp+8]",
            " / ",
        ),
        (
            &[0x99, 0xf7, 0x7c, 0x24, 0x08, 0x8b, 0xc2, 0xc3],
            "cdq; idiv [esp+8]; mov eax, edx",
            " % ",
        ),
        (
            &[0x33, 0xd2, 0xf7, 0x74, 0x24, 0x08, 0xc3],
            "xor edx, edx; div [esp+8]",
            " / ",
        ),
        (
            &[0xf7, 0x64, 0x24, 0x08, 0x8b, 0xc2, 0xc3],
            "mul [esp+8]; mov eax, edx",
            ") >> 32)",
        ),
        (
            &[0xb9, 0x0a, 0, 0, 0, 0x33, 0xd2, 0xf7, 0xf1, 0xc3],
            "mov ecx, 10; xor edx, edx; div ecx",
            " / ",
        ),
    ] {
        let code = [&LOAD[..], code].concat();
        let (status, text) = shown(&code, profile::current());
        assert_eq!(status, "Complete", "{name}\n{text}");
        assert!(text.contains(operator), "{name}\n{text}");
        assert!(!text.contains("ia32"), "{name}\n{text}");
        // The operand is a load like any other, so it declares its argument.
        let declared = text.contains("uint32_t stack_8)");
        assert_eq!(declared, name.contains("[esp+8]"), "{name}\n{text}");
        let (status, text) = shown(&code, profile::before_outputs_025());
        assert_eq!(status, "Partial", "{name}\n{text}");
        assert!(!text.contains(operator), "{name}\n{text}");
    }
}

/// `div ecx` with EDX as the function got it: a dividend of 64 bits.
#[test]
fn a_dividend_of_two_registers_names_both() {
    let (_, text) = shown(&[0xf7, 0xf1, 0xc3], profile::current());
    assert!(text.contains("__x86_divide_bits32__eax"), "{text}");
    for operand in ["eax=", "edx=", "src="] {
        assert!(text.contains(operand), "{operand}\n{text}");
    }
    assert!(!text.contains("rax") && !text.contains("ia32"), "{text}");
}

/// The memory operand of a divide, a bit scan and an SSE operation is in the
/// text. Without it `div [ecx+8]` and `div [ecx+12]` read alike, and so did
/// the two forms of `bsf` before 0.2.5.
#[test]
fn a_memory_operand_is_shown() {
    for (name, code, displacement) in [
        ("div [ecx+8]", &[0xf7, 0x71, 0x08, 0xc3][..], 2),
        ("bsf eax, [ecx+8]", &[0x0f, 0xbc, 0x41, 0x08, 0xc3], 3),
        (
            "mulss xmm0, [ecx+8]; movss [ecx], xmm0",
            &[0xf3, 0x0f, 0x59, 0x41, 0x08, 0xf3, 0x0f, 0x11, 0x01, 0xc3],
            4,
        ),
    ] {
        let (_, text) = shown(code, profile::current());
        let (_, operand) = text
            .split_once("src=")
            .unwrap_or_else(|| panic!("{name}\n{text}"));
        assert!(operand.contains("ecx"), "{name}\n{text}");
        let mut other = code.to_vec();
        other[displacement] = 0x0c;
        assert_ne!(text, shown(&other, profile::current()).1, "{name}");
    }
    // Nothing else in this Linux function reads differently.
    let (_, text) = shown_in("elf", &[0x0f, 0xbd, 0x41, 8, 0xc3], profile::current());
    assert!(text.contains("src="), "{text}");
    let before = |displacement| {
        let code = [0x0f, 0xbc, 0x41, displacement, 0xc3];
        shown(&code, profile::before_outputs_025()).1
    };
    assert!(!before(8).contains("src="), "{}", before(8));
    assert_eq!(before(8), before(12));
}

#[test]
fn a_string_instruction_uses_the_32_bit_registers() {
    use crate::ir::X86Repeat::{Count, None, WhileEqual, WhileNotEqual};
    use crate::ir::X86StringOp::{Compare, Load, Move, Scan, Store};
    for (code, expected) in [
        (&[0xa4][..], Some((Move, 8, None))),
        (&[0xf3, 0xa5], Some((Move, 32, Count))),
        (&[0x66, 0xf3, 0xab], Some((Store, 16, Count))),
        (&[0xab], Some((Store, 32, None))),
        (&[0xac], Some((Load, 8, None))),
        (&[0xf3, 0xa6], Some((Compare, 8, WhileEqual))),
        (&[0xf2, 0xae], Some((Scan, 8, WhileNotEqual))),
        // rep movsd with 16-bit addresses, and from FS:
        (&[0x67, 0xf3, 0xa5], Option::None),
        (&[0x64, 0xf3, 0xa5], Option::None),
        // repne movsd is reserved.
        (&[0xf2, 0xa5], Option::None),
    ] {
        assert_eq!(lift_bytes(code, false).0, LiftStatus::Opaque, "{code:02x?}");
        let (status, effects) = lift_bytes(code, true);
        let Some((op, element_bits, repeat)) = expected else {
            assert_eq!(status, LiftStatus::Opaque, "{code:02x?}");
            continue;
        };
        let effect = Effect::X86String {
            op,
            element_bits,
            repeat,
            ia32: true,
            registers: std::option::Option::None,
        };
        assert_eq!((status, effects), (LiftStatus::Exact, vec![effect]));
    }
}

#[test]
fn a_flag_instruction_and_an_ignored_prefix_are_exact() {
    for (code, plain) in [
        (&[0xf3, 0xc3][..], Some(&[0xc3][..])),
        (&[0xf2, 0xc2, 8, 0], Some(&[0xc2, 8, 0])),
        (&[0xf3, 0x0f, 0x1e, 0xfb], None),
        (&[0xfc], None),
        (&[0xfd], None),
        (&[0xf8], None),
        (&[0xf9], None),
        (&[0xf5], None),
    ] {
        assert_eq!(lift_bytes(code, false).0, LiftStatus::Opaque, "{code:02x?}");
        let lifted = lift_bytes(code, true);
        assert_eq!(lifted.0, LiftStatus::Exact, "{code:02x?}");
        if let Some(plain) = plain {
            assert_eq!(lifted, lift_bytes(plain, true), "{code:02x?}");
        }
    }
}

/// `push 2; push 1`, then `between`, then a call of a function that removes
/// two words.
fn passes_two_words(between: &[u8]) -> (String, String) {
    let address = 0x401000 + 4 + between.len() as u64;
    let distance = (0x402000 - (address + 5)) as u32;
    let code = [
        &[0x6a, 0x02, 0x6a, 0x01][..],
        between,
        &[0xe8],
        &distance.to_le_bytes(),
    ]
    .concat();
    // add esp, 20h; pop edi; pop esi; ret
    let after = [0x83, 0xc4, 0x20, 0x5f, 0x5e, 0xc3];
    // push esi; push edi; sub esp, 20h
    let code = [&[0x56, 0x57, 0x83, 0xec, 0x20][..], &code, &after].concat();
    let mut graph = graph(vec![block(0x401000 - 5, &code, &[])]);
    warn(&mut graph, 0x402000, &pops(8));
    let output = run(&graph, &Context::current());
    let text = output.decompilation.text();
    let (_, call) = text
        .split_once("sub_402000(")
        .unwrap_or_else(|| panic!("the call\n{text}"));
    let call = call.lines().next().unwrap_or_default();
    (
        format!("{:?}", output.decompilation.status),
        call.to_owned(),
    )
}

/// A string instruction between the pushes of a call and the call.
#[test]
fn a_string_store_changes_only_the_words_it_reaches() {
    // xor eax, eax; mov ecx, 8; rep stosd
    const CLEAR: [u8; 9] = [0x33, 0xc0, 0xb9, 8, 0, 0, 0, 0xf3, 0xab];
    let clear_at = |edi: &[u8]| passes_two_words(&[edi, &CLEAR].concat());
    let both = ("Complete".to_owned(), "1, 2);".to_owned());
    // lea edi, [esp+8]: the 32 bytes above the two words.
    assert_eq!(clear_at(&[0x8d, 0x7c, 0x24, 0x08]), both);
    // lea edi, [esp+4]: the second word is not 2 any more.
    let (status, call) = clear_at(&[0x8d, 0x7c, 0x24, 0x04]);
    assert_eq!(status, "Partial");
    assert!(call.starts_with('1') && !call.contains('2'), "{call}");
    // lea edi, [esp-32]: up to the first word, not into it.
    assert_eq!(clear_at(&[0x8d, 0x7c, 0x24, 0xe0]), both);
    // lea edi, [esp-31]: one byte into it.
    let (status, call) = clear_at(&[0x8d, 0x7c, 0x24, 0xe1]);
    assert_eq!(status, "Partial");
    assert!(!call.contains('1') && !call.contains('2'), "{call}");
    // lea edi, [esp+8]; std; rep stosd; cld: downwards from there.
    let down = [&[0x8d, 0x7c, 0x24, 0x08, 0xfd][..], &CLEAR, &[0xfc]].concat();
    let (status, call) = passes_two_words(&down);
    assert_eq!(status, "Partial");
    assert!(!call.contains('1') && !call.contains('2'), "{call}");
    // lea edi, [esp+8]; mov ecx, [esi]; rep stosd: an unknown count.
    let (status, call) = passes_two_words(&[0x8d, 0x7c, 0x24, 0x08, 0x8b, 0x0e, 0xf3, 0xab]);
    assert_eq!(status, "Partial");
    assert!(!call.contains('1') && !call.contains('2'), "{call}");
}

/// A word of the frame that `rep movsd` replaces does not keep the value an
/// earlier store gave it.
#[test]
fn a_string_store_replaces_a_local_word() {
    // push esi; push edi; sub esp, 8; mov dword ptr [esp], 7
    const BEFORE: [u8; 12] = [0x56, 0x57, 0x83, 0xec, 0x08, 0xc7, 0x04, 0x24, 7, 0, 0, 0];
    // mov eax, [esp]; add esp, 8; pop edi; pop esi; ret
    const AFTER: [u8; 9] = [0x8b, 0x04, 0x24, 0x83, 0xc4, 0x08, 0x5f, 0x5e, 0xc3];
    let result = |between: &[u8]| {
        let (_, text) = shown(&[&BEFORE[..], between, &AFTER].concat(), profile::current());
        assert!(text.contains("= 7;"), "{text}");
        let result = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("return "))
            .unwrap_or_else(|| panic!("a result\n{text}"));
        (result.to_owned(), text.clone())
    };
    assert_eq!(result(&[]).0, "local_10;");
    // mov esi, [esp+14h]; mov edi, esp; mov ecx, 2; rep movsd
    let copy = [
        0x8b, 0x74, 0x24, 0x14, 0x8b, 0xfc, 0xb9, 2, 0, 0, 0, 0xf3, 0xa5,
    ];
    // The word is read where the instruction wrote it, not as the variable.
    let (result, text) = result(&copy);
    assert!(result.starts_with("*(uint32_t*)"), "{text}");
}
