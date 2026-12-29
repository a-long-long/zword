//! Profile bit 96 (PassSet bit 108): a parameter takes the pointer type
//! the image's call evidence forwards to it.

use super::calls::{Callee, CalleeSource, CallerStructs, Prototype};
use super::pipeline::{self, Context, Output};
use super::{profile, protos};
use std::cell::Cell;

const ENTRY: u64 = 0x1000;
const LIBRARY: u64 = 0x3000;

/// `char *find_user_command(const char *name)` built without
/// optimization: it hands its parameter on to a local function and returns
/// what that returns.
const FORWARD: &[u8] = &[
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp,rsp
    0x48, 0x83, 0xec, 0x10, // sub rsp,0x10
    0x48, 0x89, 0x7d, 0xf8, // mov [rbp-8],rdi
    0x48, 0x8b, 0x45, 0xf8, // mov rax,[rbp-8]
    0xbe, 0x24, 0x00, 0x00, 0x00, // mov esi,0x24
    0x48, 0x89, 0xc7, // mov rdi,rax
    0xe8, 0xe3, 0x0f, 0x00, 0x00, // call 0x2000
    0xc9, // leave
    0xc3, // ret
];

struct Evidence {
    structs: CallerStructs,
    forwarded: CallerStructs,
    asked: Cell<u32>,
    /// The name of the prototype the call to `LIBRARY` has, if any.
    library: Option<&'static str>,
}

impl CalleeSource for Evidence {
    fn caller_structs(&self, _: u64) -> CallerStructs {
        self.structs
    }

    fn forwarded_pointers(&self, address: u64) -> CallerStructs {
        assert_eq!(address, ENTRY);
        self.asked.set(self.asked.get() + 1);
        self.forwarded
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let Callee::Address(LIBRARY) = *callee else {
            return None;
        };
        let found = protos::lookup(protos::Family::for_format("elf")?, None, self.library?)?;
        super::callees::convert(found.prototype, "elf", "x86_64")
    }
}

/// The prototype row of `name` and its parameter `param`.
fn parameter(name: &str, param: u8) -> Option<(u32, u8)> {
    let found = protos::lookup(protos::Family::for_format("elf")?, None, name)?;
    let converted = super::callees::convert(found.prototype, "elf", "x86_64")?;
    Some((converted.row, param))
}

fn answer(name: &str, param: u8) -> CallerStructs {
    let mut answer = CallerStructs::default();
    answer.0[0] = parameter(name, param);
    assert!(answer.0[0].is_some());
    answer
}

fn run_with(
    bytes: &[u8],
    format: &str,
    chosen: &'static profile::SemanticProfile,
    evidence: Evidence,
) -> (Output, u32) {
    let mut graph = crate::analysis::test_x64_graph(bytes, ENTRY, ENTRY);
    graph.format = format.to_owned();
    let output = pipeline::run_owned_with(graph, &Context::for_profile(chosen), &evidence);
    (output, evidence.asked.get())
}

fn run(
    format: &str,
    chosen: &'static profile::SemanticProfile,
    forwarded: CallerStructs,
) -> (Output, u32) {
    let evidence = Evidence {
        structs: CallerStructs::default(),
        forwarded,
        asked: Cell::new(0),
        library: None,
    };
    run_with(FORWARD, format, chosen, evidence)
}

#[test]
fn a_forwarded_parameter_takes_the_type_its_callees_agree_on() {
    let (old, asked) = run(
        "elf",
        profile::before_forwarded_pointers(),
        answer("strlen", 0),
    );
    assert_eq!(asked, 0, "earlier profiles never ask");
    let (new, asked) = run("elf", profile::current(), answer("strlen", 0));
    assert!(asked > 0);
    assert_eq!(
        old.profile.id ^ new.profile.id,
        profile::FORWARDED_POINTERS_PROFILE_OFFSET
            | profile::ITANIUM_NAMES_PROFILE_OFFSET
            | profile::OUTPUTS_025_PROFILE_OFFSET
            | profile::OUTPUTS_026_PROFILE_OFFSET
            | profile::OUTPUTS_027_PROFILE_OFFSET
    );
    let (before, text) = (old.decompilation.text(), new.decompilation.text());
    assert!(before.contains("(uint64_t rdi)"), "{before}");
    // Spelled without `const`: the same answer whichever prototype of
    // that type the image names first.
    assert!(text.contains("(char *rdi)"), "{text}");
    assert_eq!(old.decompilation.status, new.decompilation.status);
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = report
        .inferred
        .iter()
        .find(|row| row.name == "rdi")
        .unwrap();
    assert_eq!(row.kind, "parameter");
    assert_eq!(row.ty, "char *");
    assert_eq!(row.source, "call_evidence");
    // A pointer to a pointer as well.
    let (new, _) = run("elf", profile::current(), answer("strtoul", 1));
    let text = new.decompilation.text();
    assert!(text.contains("(char **rdi)"), "{text}");
    // The answer of `strcpy`'s destination prints as that of `strlen`.
    let (other, _) = run("elf", profile::current(), answer("strcpy", 0));
    let (strlen, _) = run("elf", profile::current(), answer("strlen", 0));
    assert_eq!(other.decompilation.text(), strlen.decompilation.text());
    // A typedef keeps its name.
    let (time, _) = run("elf", profile::current(), answer("time", 0));
    let text = time.decompilation.text();
    assert!(text.contains("(time_t *rdi)"), "{text}");
}

#[test]
fn no_answer_keeps_the_text_of_the_prior_profile() {
    let (old, _) = run(
        "elf",
        profile::before_forwarded_pointers(),
        CallerStructs::default(),
    );
    let (new, _) = run("elf", profile::current(), CallerStructs::default());
    assert_eq!(old.decompilation.text(), new.decompilation.text());
    // Only ELF x86-64 takes the layer: elsewhere nothing is asked.
    for format in ["pe", "macho"] {
        let (other, asked) = run(format, profile::current(), answer("strlen", 0));
        assert_eq!(asked, 0, "{format}");
        assert!(!other.decompilation.text().contains("char *rdi"));
    }
}

#[test]
fn a_structure_or_a_documented_type_comes_first() {
    // Bit 108's structure stands where both answer.
    let evidence = Evidence {
        structs: answer("stat", 1),
        forwarded: answer("strlen", 0),
        asked: Cell::new(0),
        library: None,
    };
    let (output, _) = run_with(FORWARD, "elf", profile::current(), evidence);
    let text = output.decompilation.text();
    assert!(text.contains("(struct stat *rdi)"), "{text}");
    // The text hands RDI to `strlen`, a documented `const char *`: the
    // forwarded `void *` does not replace it.
    let bytes = [0xe8, 0xfb, 0x1f, 0, 0, 0xc3]; // call 0x3000; ret
    let evidence = Evidence {
        structs: CallerStructs::default(),
        forwarded: answer("memset", 0),
        asked: Cell::new(0),
        library: Some("strlen"),
    };
    let (output, _) = run_with(&bytes, "elf", profile::current(), evidence);
    let text = output.decompilation.text();
    assert!(text.contains("const char *rdi"), "{text}");
    assert!(!text.contains("void *rdi"), "{text}");
}
