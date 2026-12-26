//! Semantic bit 108: the image's structure evidence types a parameter.

use super::calls::{CalleeSource, CallerStructs};
use super::pipeline::{self, Context, Output};
use super::{profile, protos};
use std::cell::Cell;

const ENTRY: u64 = 0x1000;
/// push rbp; mov rbp,rsp; mov [rbp-8],rdi; mov rax,[rbp-8];
/// mov eax,[rax+0x18]; pop rbp; ret: the `st_mode` of a `struct stat`.
const MODE: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0x8b, 0x40, 0x18, 0x5d,
    0xc3,
];

struct Evidence {
    answer: CallerStructs,
    asked: Cell<u32>,
}

impl CalleeSource for Evidence {
    fn caller_structs(&self, address: u64) -> CallerStructs {
        assert_eq!(address, ENTRY);
        self.asked.set(self.asked.get() + 1);
        self.answer
    }
}

/// The prototype row of `name` and its parameter `param`.
fn parameter(name: &str, param: u8) -> Option<(u32, u8)> {
    let found = protos::lookup(protos::Family::for_format("elf")?, None, name)?;
    let converted = super::callees::convert(found.prototype, "elf", "x86_64")?;
    Some((converted.row, param))
}

fn run(
    format: &str,
    chosen: &'static profile::SemanticProfile,
    answer: CallerStructs,
) -> (Output, u32) {
    let mut graph = crate::analysis::test_x64_graph(MODE, ENTRY, ENTRY);
    graph.format = format.to_owned();
    let evidence = Evidence {
        answer,
        asked: Cell::new(0),
    };
    let output = pipeline::run_owned_with(graph, &Context::for_profile(chosen), &evidence);
    (output, evidence.asked.get())
}

fn stat() -> CallerStructs {
    let mut answer = CallerStructs::default();
    answer.0[0] = parameter("stat", 1);
    assert!(answer.0[0].is_some());
    answer
}

#[test]
fn a_parameter_callers_agree_on_takes_the_structure_without_its_fields() {
    let (old, asked) = run("elf", profile::before_caller_structs(), stat());
    assert_eq!(asked, 0, "earlier profiles never ask");
    let (new, asked) = run("elf", profile::before_loop_counter_names(), stat());
    assert!(asked > 0);
    assert_eq!(
        old.profile.id ^ new.profile.id,
        profile::CALLER_STRUCTS_PROFILE_OFFSET
    );
    let (before, text) = (old.decompilation.text(), new.decompilation.text());
    assert!(!before.contains("struct stat"), "{before}");
    assert!(text.contains("(struct stat *rdi)"), "{text}");
    // The accesses keep their offsets: the evidence names no field.
    assert!(!text.contains("st_mode"), "{text}");
    assert!(text.contains("0x18"), "{text}");
    assert_eq!(old.decompilation.status, new.decompilation.status);
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = report
        .inferred
        .iter()
        .find(|row| row.name == "rdi")
        .unwrap();
    assert_eq!(row.kind, "parameter");
    assert_eq!(row.ty, "struct stat *");
    assert_eq!(row.source, "call_evidence");
}

#[test]
fn no_answer_keeps_the_text_of_the_prior_profile() {
    let (old, _) = run(
        "elf",
        profile::before_caller_structs(),
        CallerStructs::default(),
    );
    let (new, _) = run("elf", profile::current(), CallerStructs::default());
    assert_eq!(old.decompilation.text(), new.decompilation.text());
    // Only ELF x86-64 takes the layer: elsewhere nothing is asked.
    for format in ["pe", "macho"] {
        let (other, asked) = run(format, profile::current(), stat());
        assert_eq!(asked, 0, "{format}");
        assert!(!other.decompilation.text().contains("struct stat"));
    }
}

#[test]
fn a_documented_parameter_type_is_never_replaced() {
    // The text hands RDI to `strlen`: a documented `const char *`.
    let bytes = [0xe8, 0xfb, 0x0f, 0, 0, 0xc3]; // call 2000; ret
    let mut graph = crate::analysis::test_x64_graph(&bytes, ENTRY, ENTRY);
    graph.format = "elf".to_owned();
    struct Strlen(CallerStructs);
    impl CalleeSource for Strlen {
        fn caller_structs(&self, _: u64) -> CallerStructs {
            self.0
        }
        fn prototype(&self, callee: &super::calls::Callee<'_>) -> Option<super::calls::Prototype> {
            let super::calls::Callee::Address(0x2000) = *callee else {
                return None;
            };
            let found = protos::lookup(protos::Family::for_format("elf")?, None, "strlen")?;
            super::callees::convert(found.prototype, "elf", "x86_64")
        }
    }
    let output = pipeline::run_owned_with(
        graph,
        &Context::for_profile(profile::current()),
        &Strlen(stat()),
    );
    let text = output.decompilation.text();
    assert!(text.contains("const char *rdi"), "{text}");
    assert!(!text.contains("struct stat"), "{text}");
}
