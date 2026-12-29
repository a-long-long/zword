//! The call pointer summary as an input to the x86-64 printer.

use super::calls::{Callee, CalleeSource, Prototype};
use super::pipeline::{self, Context, Output};
use super::{profile, protos, structure_check};
use crate::ir::CallConvention;

const ENTRY: u64 = 0x1000;
const TARGET: u64 = 0x2000;
const CALL: &[u8] = &[0xe8, 0xfb, 0x0f, 0, 0, 0xc3]; // call 2000; ret

struct Answers {
    pointers: Option<u16>,
    widths: Option<u16>,
    prototype: Option<&'static str>,
}

impl CalleeSource for Answers {
    fn call_pointers(&self, address: u64) -> u16 {
        assert_eq!(address, ENTRY);
        self.pointers
            .expect("earlier profiles never read this summary")
    }

    fn call_widths(&self, address: u64) -> u16 {
        assert_eq!(address, ENTRY);
        self.widths
            .expect("earlier profiles never read this summary")
    }

    fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        (address == TARGET).then_some(1)
    }

    fn name(&self, address: u64) -> Option<String> {
        self.prototype
            .filter(|_| address == TARGET)
            .map(str::to_owned)
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let Callee::Address(TARGET) = *callee else {
            return None;
        };
        let found = protos::lookup(protos::Family::for_format("elf")?, None, self.prototype?)?;
        super::callees::convert(found.prototype, "elf", "x86_64")
    }
}

fn compare(
    format: &str,
    bytes: &[u8],
    mask: u16,
    prototype: Option<&'static str>,
) -> (String, Output) {
    let mut graph = crate::analysis::test_x64_graph(bytes, ENTRY, ENTRY);
    graph.format = format.to_owned();
    let run = |profile, pointers| {
        pipeline::run_owned_with(
            graph.clone(),
            &Context::for_profile(profile),
            &Answers {
                pointers,
                widths: pointers.map(|_| 0),
                prototype,
            },
        )
    };
    let old = run(profile::before_call_pointers(), None);
    let empty = run(profile::before_argument_slots(), Some(0));
    let new = run(profile::before_argument_slots(), Some(mask));
    assert_eq!(
        old.profile.id ^ new.profile.id,
        profile::CALL_POINTERS_PROFILE_OFFSET
    );
    assert!(old.fallback.is_none() && new.fallback.is_none());
    assert_eq!(old.decompilation.status, new.decompilation.status);
    assert_eq!(old.decompilation.text(), empty.decompilation.text());
    (old.decompilation.text(), new)
}

#[test]
fn unchanged_arguments_and_forwarded_spills_acquire_byte_pointers() {
    let frame = [
        0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, // frame
        0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x7d, 0xf8, // spill rdi, reload it
        0xe8, 0xeb, 0x0f, 0, 0, 0xc9, 0xc3, // call 2000; leave; ret
    ];
    for bytes in [CALL, &frame] {
        let (old, new) = compare("elf", bytes, 0x0101, None);
        let text = new.decompilation.text();
        assert!(old.contains("uint64_t rdi"), "{old}");
        assert!(text.contains("uint8_t *rdi"), "{text}");
        assert!(text.contains("sub_2000(rdi)"), "{text}");
        let report = new.decompilation.library_types.as_ref().unwrap();
        let row = report
            .inferred
            .iter()
            .find(|row| row.name == "rdi")
            .unwrap();
        assert_eq!(row.kind, "parameter");
        assert_eq!(row.ty, "uint8_t *");
        assert_eq!(row.source, "inferred_from_use");
        assert!(row.role.contains("argument flow"));
    }
}

#[test]
fn generic_pointer_uses_the_image_abi_and_never_needs_an_integer_cast() {
    for (format, reg, instruction) in [("elf", "rdi", 0xf8), ("pe", "rcx", 0xc8)] {
        // Passed on: a pointer with no known width.
        let (old, new) = compare(format, CALL, 1, None);
        let text = new.decompilation.text();
        assert!(old.contains(&format!("uint64_t {reg}")), "{old}");
        assert!(text.contains(&format!("void *{reg}")), "{text}");
        assert!(text.contains(&format!("sub_2000({reg})")), "{text}");
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..4),
            structure_check::TextCheck::Passed { compared: 4 }
        );
        // mov rax, first argument; ret. The result would convert the
        // pointer back to an integer: the declaration stays an integer.
        let (old, new) = compare(format, &[0x48, 0x89, instruction, 0xc3], 1, None);
        assert_eq!(old, new.decompilation.text());
        assert!(!old.contains("(uint64_t)"), "{old}");
    }
    // mov [rsi], rdi; call 2000; ret. Storing the value needs an integer.
    let (old, new) = compare(
        "elf",
        &[0x48, 0x89, 0x3e, 0xe8, 0xf8, 0x0f, 0, 0, 0xc3],
        0x0101,
        None,
    );
    assert_eq!(old, new.decompilation.text());
}

#[test]
fn no_type_for_a_gap_and_no_overriding_narrow_or_documented_parameters() {
    // mov rdi, rsi; call 2000; ret. RDI is only a gap in the argument list.
    let (_, new) = compare(
        "elf",
        &[0x48, 0x89, 0xf7, 0xe8, 0xf8, 0x0f, 0, 0, 0xc3],
        0x0203,
        None,
    );
    let text = new.decompilation.text();
    assert!(text.contains("uint64_t rdi, uint8_t *rsi"), "{text}");

    // mov eax, edi; ret
    let (old, new) = compare("elf", &[0x89, 0xf8, 0xc3], 0x0101, None);
    assert!(old.contains("uint32_t rdi"), "{old}");
    assert_eq!(old, new.decompilation.text());
    for name in ["malloc", "strlen", "isatty"] {
        let (old, new) = compare("elf", CALL, 0x0101, Some(name));
        assert!(old.contains(&format!("{name}(rdi)")), "{old}");
        assert_eq!(old, new.decompilation.text());
    }

    // A second, full-width use prevents narrowing. The prototype still
    // requires an integer and must veto a pointer even on an untyped input.
    // mov [rsi], rdi; call isatty; ret
    let (old, new) = compare(
        "elf",
        &[0x48, 0x89, 0x3e, 0xe8, 0xf8, 0x0f, 0, 0, 0xc3],
        0x0101,
        Some("isatty"),
    );
    assert!(old.contains("uint64_t rdi"), "{old}");
    assert_eq!(old, new.decompilation.text());
}

#[test]
fn no_dependency_without_a_register_parameter() {
    let graph = crate::analysis::test_x64_graph(&[0xb8, 7, 0, 0, 0, 0xc3], ENTRY, ENTRY);
    let result = pipeline::run_owned_with(
        graph,
        &Context::for_profile(profile::current()),
        &Answers {
            pointers: None,
            widths: None,
            prototype: None,
        },
    );
    assert!(result.profile.has_call_pointers());
    assert!(result.emitted.unwrap().summary.params.is_empty());
}

/// The texts without and with bit 124, for the widths a callee reads.
fn widths(format: &str, bytes: &[u8], mask: u16, name: Option<&'static str>) -> (String, Output) {
    let mut graph = crate::analysis::test_x64_graph(bytes, ENTRY, ENTRY);
    graph.format = format.to_owned();
    let run = |profile, widths| {
        pipeline::run_owned_with(
            graph.clone(),
            &Context::for_profile(profile),
            &Answers {
                pointers: Some(0),
                widths,
                prototype: name,
            },
        )
    };
    let old = run(profile::before_call_widths(), None);
    let new = run(profile::current(), Some(mask));
    assert_eq!(old.profile.id ^ new.profile.id, 1 << 124);
    assert!(old.fallback.is_none() && new.fallback.is_none());
    assert_eq!(old.decompilation.status, new.decompilation.status);
    let empty = run(profile::current(), Some(0));
    assert_eq!(old.decompilation.text(), empty.decompilation.text());
    (old.decompilation.text(), new)
}

#[test]
fn a_parameter_only_passed_on_takes_the_width_the_callee_reads() {
    for (format, reg) in [("elf", "rdi"), ("pe", "rcx")] {
        for (level, ty) in [(1, "uint8_t"), (2, "uint16_t"), (3, "uint32_t")] {
            let (old, new) = widths(format, CALL, level, None);
            let text = new.decompilation.text();
            assert!(old.contains(&format!("uint64_t {reg}")), "{old}");
            assert!(text.contains(&format!("{ty} {reg}")), "{text}");
            assert!(text.contains(&format!("sub_2000({reg})")), "{text}");
            assert_eq!(
                structure_check::check(&new.ir, &new, 0..4),
                structure_check::TextCheck::Passed { compared: 4 }
            );
            let report = new.decompilation.library_types.as_ref().unwrap();
            let row = report.inferred.iter().find(|row| row.name == reg).unwrap();
            assert_eq!(
                (row.kind.as_str(), row.ty.as_str(), row.source.as_str()),
                ("parameter", ty, "inferred_from_use")
            );
            assert!(row.role.contains("the functions it is passed to"));
        }
    }
    // test edi, edi; call 2000; ret
    let (old, new) = widths("elf", &[0x85, 0xff, 0xe8, 0xf9, 0x0f, 0, 0, 0xc3], 3, None);
    assert!(old.contains("uint64_t rdi"), "{old}");
    let text = new.decompilation.text();
    assert!(text.contains("uint32_t rdi"), "{text}");
}

#[test]
fn arithmetic_on_the_low_bits_keeps_its_value() {
    // lea eax, [rdi-7]; ret, and lea eax, [rdi+rsi*4+1]; ret
    for (bytes, sum) in [
        (&[0x8d, 0x47, 0xf9, 0xc3][..], "- 7"),
        (&[0x8d, 0x44, 0xb7, 1, 0xc3], "+ 1"),
    ] {
        let (old, new) = widths("elf", bytes, 3, None);
        assert!(old.contains("uint64_t rdi"), "{old}");
        let text = new.decompilation.text();
        assert!(text.contains("uint32_t rdi"), "{text}");
        assert!(text.contains(sum), "{text}");
        assert_eq!(
            structure_check::check(&new.ir, &new, 0..4),
            structure_check::TextCheck::Passed { compared: 4 }
        );
    }
}

#[test]
fn a_width_never_replaces_another_type_or_reaches_a_whole_read() {
    // mov [rsi], rdi; call 2000; ret, and mov rax, rdi; ret.
    for bytes in [
        &[0x48, 0x89, 0x3e, 0xe8, 0xf8, 0x0f, 0, 0, 0xc3][..],
        &[0x48, 0x89, 0xf8, 0xc3],
    ] {
        let (old, new) = widths("elf", bytes, 3, None);
        assert_eq!(old, new.decompilation.text());
    }
    // A documented pointer keeps its type.
    let (old, new) = widths("elf", CALL, 3, Some("strlen"));
    assert!(old.contains("strlen(rdi)"), "{old}");
    assert_eq!(old, new.decompilation.text());
    // movzx eax, dil; call 2000; ret: a read wider than the answer.
    let (old, new) = widths(
        "elf",
        &[0x0f, 0xb7, 0xc7, 0xe8, 0xf8, 0x0f, 0, 0, 0xc3],
        1,
        None,
    );
    assert_eq!(old, new.decompilation.text());
}

#[test]
fn string_slots_refine_only_compatible_parameters_and_keep_word_accesses_explicit() {
    struct Slots(bool, Option<&'static str>);
    impl CalleeSource for Slots {
        fn string_slots(&self, address: u64) -> u8 {
            assert!(self.0, "earlier profile asked for string slots");
            assert_eq!(address, ENTRY);
            1
        }

        fn call_pointers(&self, _: u64) -> u16 {
            1
        }

        fn closed_argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
            (address == TARGET).then_some(1)
        }

        fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
            let Callee::Address(TARGET) = *callee else {
                return None;
            };
            let found = protos::lookup(protos::Family::for_format("elf")?, None, self.1?)?;
            super::callees::convert(found.prototype, "elf", "x86_64")
        }
        fn name(&self, address: u64) -> Option<String> {
            self.1.filter(|_| address == TARGET).map(str::to_owned)
        }
    }
    let render = |code: &[u8], new: bool, name| {
        let mut graph = crate::analysis::test_x64_graph(code, ENTRY, ENTRY);
        graph.format = "elf".to_owned();
        let profile = if new {
            profile::current()
        } else {
            profile::before_string_slots()
        };
        pipeline::run_owned_with(graph, &Context::for_profile(profile), &Slots(new, name))
    };
    let old = render(CALL, false, None);
    let new = render(CALL, true, None);
    let text = new.decompilation.text();
    let slots = pipeline::run_owned_with(
        crate::analysis::test_x64_graph(CALL, ENTRY, ENTRY),
        &Context::for_profile(profile::before_ssa_provenance()),
        &Slots(true, None),
    );
    assert_eq!(old.profile.id ^ slots.profile.id, 1 << 113);
    let status = pipeline::run_owned_with(
        crate::analysis::test_x64_graph(CALL, ENTRY, ENTRY),
        &Context::for_profile(profile::before_individual_frame_declarations()),
        &Slots(true, None),
    );
    assert_eq!(status.profile.id ^ slots.profile.id, 1 << 105);
    assert_eq!(
        new.profile.id ^ status.profile.id,
        (1 << 60)
            | (1 << 88)
            | (1 << 89)
            | (1 << 93)
            | (1 << 94)
            | (1 << 96)
            | (1 << 98)
            | (1 << 106)
            | (1 << 107)
            | (1 << 108)
    );
    assert_eq!(status.decompilation.text(), new.decompilation.text());
    assert_eq!(slots.decompilation.text(), text);
    assert!(old.decompilation.text().contains("void *rdi"));
    assert!(
        text.contains("char **rdi") && text.contains("sub_2000(rdi)"),
        "{text}"
    );
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = report
        .inferred
        .iter()
        .find(|row| row.name == "rdi")
        .unwrap();
    assert_eq!(row.ty, "char **");
    assert_eq!(row.source, "inferred_from_use");
    assert!(row.role.contains("prototype") && row.role.contains("Qualifiers"));
    // A single-use load folded into a pointer argument stays a pointer.
    let duplicate = [
        0x53, 0x48, 0x89, 0xfb, 0x48, 0x8b, 0x3f, 0xe8, 0xf4, 0x0f, 0, 0, 0x48, 0x89, 0x03, 0x5b,
        0xc3,
    ];
    let text = render(&duplicate, true, Some("strdup"))
        .decompilation
        .text();
    assert!(text.contains("char **rdi"), "{text}");
    assert!(!text.contains("strdup((uint64_t)*rdi)"), "{text}");
    assert!(
        text.contains("strdup(*rdi)") || text.contains("strdup(v"),
        "{text}"
    );
    // A shared cursor is stored as an integer for the byte sum, then
    // converted back to the pointer the prototype expects.
    let materialized = [
        0x55, 0x53, 0x48, 0x89, 0xfb, 0x48, 0x83, 0xec, 0x08, // rbx = rdi
        0x48, 0x8b, 0x2f, 0x48, 0x89, 0xef, // rbp = *rdi, rdi = rbp
        0xe8, 0xec, 0x0f, 0, 0, // call strlen
        0x48, 0x8d, 0x44, 0x05, 1, // rax = rbp + rax + 1
        0x48, 0x89, 0x03, 0x48, 0x83, 0xc4, 0x08, 0x5b, 0x5d, 0xc3,
    ];
    let text = render(&materialized, true, Some("strlen"))
        .decompilation
        .text();
    assert!(
        text.contains("char **rdi") && text.contains("strlen((const char *)v1)"),
        "{text}"
    );
    // A load and an integer store must keep all 64 bits. No implicit
    // conversion from an integer to the pointed-to char pointer.
    let word = [0x48, 0x8b, 0x07, 0x48, 0x89, 0x37, 0xc3];
    let old = render(&word, false, None).decompilation.text();
    let text = render(&word, true, None).decompilation.text();
    assert!(old.contains("uint64_t *rdi"), "{old}");
    assert!(
        text.contains("char **rdi")
            && text.contains("(uint64_t)*rdi")
            && text.contains("*rdi = (char *)rsi"),
        "{text}"
    );
    for (code, name) in [
        (CALL, Some("strlen")),
        (CALL, Some("malloc")),
        (&[0x48, 0x89, 0xf8, 0xc3][..], None), // return value
        (&[0x0f, 0xb6, 7, 0xc3], None),        // byte pointer
        (&[0x48, 0x89, 0x3e, 0xc3], None),     // store of the argument
    ] {
        assert_eq!(
            render(code, true, name).decompilation.text(),
            render(code, false, name).decompilation.text()
        );
    }
}
