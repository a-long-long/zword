//! Profile bit 94 (PassSet bit 104): pointer types from comparisons
//! with typed pointers and from the `%s` conversions of a format string
//! handed to a call no prototype types.

use super::calls::CalleeSource;
use super::pipeline::{self, Context, Output};
use super::profile;

const ENTRY: u64 = 0x1000;
const FORMAT: u64 = 0x3000;

/// `size_t esclen(const char *start, const char *p)` built without
/// optimization: the count of 0x81 bytes before `p`, back to `start`.
const ESCLEN: &[u8] = &[
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp,rsp
    0x48, 0x89, 0x7d, 0xe8, // mov [rbp-0x18],rdi
    0x48, 0x89, 0x75, 0xe0, // mov [rbp-0x20],rsi
    0x48, 0xc7, 0x45, 0xf8, 0, 0, 0, 0, // mov qword [rbp-8],0
    0xeb, 0x05, // jmp check
    0x48, 0x83, 0x45, 0xf8, 0x01, // count: add qword [rbp-8],1
    0x48, 0x8b, 0x45, 0xe0, // check: mov rax,[rbp-0x20]
    0x48, 0x3b, 0x45, 0xe8, // cmp rax,[rbp-0x18]
    0x76, 0x10, // jbe out
    0x48, 0x83, 0x6d, 0xe0, 0x01, // sub qword [rbp-0x20],1
    0x48, 0x8b, 0x45, 0xe0, // mov rax,[rbp-0x20]
    0x0f, 0xb6, 0x00, // movzx eax,byte [rax]
    0x3c, 0x81, // cmp al,0x81
    0x74, 0xe1, // je count
    0x48, 0x8b, 0x45, 0xf8, // out: mov rax,[rbp-8]
    0x5d, // pop rbp
    0xc3, // ret
];

/// `void badnum(const char *s) { sh_error("Illegal number: %s", s); }`
/// built with optimization: the callee has no prototype.
const BADNUM: &[u8] = &[
    0x48, 0x89, 0xfe, // mov rsi,rdi
    0x48, 0x8d, 0x3d, 0xf6, 0x1f, 0x00, 0x00, // lea rdi,[rip+0x1ff6] (0x3000)
    0x31, 0xc0, // xor eax,eax
    0xe8, 0xef, 0x0f, 0x00, 0x00, // call 0x2000
    0xc3, // ret
];

/// The format string at 0x3000, and the argument registers the function
/// at 0x2000 reads: all six, as a variadic function saving them for
/// `va_start` does, unless a test says otherwise.
struct Strings(&'static str, u32);

impl CalleeSource for Strings {
    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        (address == FORMAT).then(|| (self.0.to_owned(), false))
    }

    fn argument_reads(&self, address: u64, _: crate::ir::CallConvention) -> Option<u32> {
        (address == 0x2000).then_some(self.1)
    }
}

fn run(bytes: &[u8], chosen: &'static profile::SemanticProfile, format: &'static str) -> Output {
    run_reading(bytes, chosen, format, 0x3f)
}

fn run_reading(
    bytes: &[u8],
    chosen: &'static profile::SemanticProfile,
    format: &'static str,
    reads: u32,
) -> Output {
    let mut graph = crate::analysis::test_x64_graph(bytes, ENTRY, ENTRY);
    graph.format = "elf".to_owned();
    pipeline::run_owned_with(
        graph,
        &Context::for_profile(chosen),
        &Strings(format, reads),
    )
}

#[test]
fn a_parameter_compared_with_a_byte_pointer_takes_its_type() {
    let old = run(ESCLEN, profile::before_pointer_evidence(), "");
    let new = run(ESCLEN, profile::current(), "");
    assert_eq!(
        old.profile.id ^ new.profile.id,
        profile::POINTER_EVIDENCE_PROFILE_OFFSET
            | profile::FORWARDED_POINTERS_PROFILE_OFFSET
            | profile::ITANIUM_NAMES_PROFILE_OFFSET
            | profile::OUTPUTS_025_PROFILE_OFFSET
            | profile::OUTPUTS_026_PROFILE_OFFSET
            | profile::OUTPUTS_027_PROFILE_OFFSET
    );
    let (before, text) = (old.decompilation.text(), new.decompilation.text());
    assert!(before.contains("uint64_t rdi"), "{before}");
    assert!(before.contains("(uint64_t)var_20 > rdi"), "{before}");
    assert!(text.contains("(uint8_t *rdi, uint8_t *rsi)"), "{text}");
    assert!(text.contains("var_20 > rdi"), "{text}");
    assert!(!text.contains("(uint64_t)var_20"), "{text}");
    assert_eq!(old.decompilation.status, new.decompilation.status);
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = report
        .inferred
        .iter()
        .find(|row| row.name == "rdi")
        .unwrap();
    assert_eq!(row.ty, "uint8_t *");
    assert_eq!(row.source, "inferred_from_use");
}

#[test]
fn the_string_conversion_of_a_wrapped_format_types_its_argument() {
    let old = run(
        BADNUM,
        profile::before_pointer_evidence(),
        "Illegal number: %s",
    );
    let new = run(BADNUM, profile::current(), "Illegal number: %s");
    let (before, text) = (old.decompilation.text(), new.decompilation.text());
    assert!(before.contains("(uint64_t rdi)"), "{before}");
    assert!(text.contains("(char *rdi)"), "{text}");
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = (report.variables.iter())
        .chain(&report.inferred)
        .find(|row| row.name == "rdi")
        .unwrap();
    assert_eq!(row.ty, "char *");
    assert_eq!(row.source, "inferred_format_wrapper");
    assert_eq!(old.decompilation.status, new.decompilation.status);
}

#[test]
fn a_callee_reading_only_its_fixed_parameters_wraps_no_format() {
    // `vlog("%s", ap)` or `register_conv("%s", handler)`: the callee reads
    // RDI and RSI and no register a variadic tail would use.
    for reads in [0b11, 0b1, 0b11_1011] {
        let old = run_reading(BADNUM, profile::before_pointer_evidence(), "%s", reads);
        let new = run_reading(BADNUM, profile::current(), "%s", reads);
        let text = new.decompilation.text();
        assert!(text.contains("(uint64_t rdi)"), "{reads:#b}: {text}");
        assert_eq!(old.decompilation.text(), text);
    }
}

#[test]
fn other_conversions_and_plain_strings_type_nothing() {
    for format in ["Illegal number: %d", "Illegal number", "%ls", "100%"] {
        let old = run(BADNUM, profile::before_pointer_evidence(), format);
        let new = run(BADNUM, profile::current(), format);
        let text = new.decompilation.text();
        assert!(text.contains("(uint64_t rdi)"), "{format}: {text}");
        assert_eq!(
            old.decompilation.text(),
            text,
            "{format}: only the profile changes"
        );
    }
}

/// A callee source whose function at 0x2000 is `strlen`.
struct Strlen;

impl CalleeSource for Strlen {
    fn prototype(&self, callee: &super::calls::Callee<'_>) -> Option<super::calls::Prototype> {
        let super::calls::Callee::Address(0x2000) = *callee else {
            return None;
        };
        let found =
            super::protos::lookup(super::protos::Family::for_format("elf")?, None, "strlen")?;
        super::callees::convert(found.prototype, "elf", "x86_64")
    }
}

fn run_strlen(bytes: &[u8], chosen: &'static profile::SemanticProfile) -> String {
    let mut graph = crate::analysis::test_x64_graph(bytes, ENTRY, ENTRY);
    graph.format = "elf".to_owned();
    let output = pipeline::run_owned_with(graph, &Context::for_profile(chosen), &Strlen);
    output.decompilation.text()
}

#[test]
fn an_array_read_only_as_strings_is_an_array_of_strings() {
    // `strlen(v[i])`: RDI is indexed by whole pointers, and the one word
    // read through it is one the prototype types.
    let bytes = [
        0x48, 0x8b, 0x3c, 0xf7, // mov rdi,[rdi+rsi*8]
        0xe8, 0xf7, 0x0f, 0x00, 0x00, // call 0x2000
        0xc3, // ret
    ];
    let before = run_strlen(&bytes, profile::before_pointer_evidence());
    let text = run_strlen(&bytes, profile::current());
    assert!(!before.contains("char **rdi"), "{before}");
    assert!(text.contains("char **rdi"), "{text}");
    // `strlen(s->name)` at a constant offset says nothing of an array:
    // it is as likely the field of a structure as `argv[1]`.
    let bytes = [
        0x48, 0x8b, 0x7f, 0x08, // mov rdi,[rdi+8]
        0xe8, 0xf7, 0x0f, 0x00, 0x00, // call 0x2000
        0xc3, // ret
    ];
    let before = run_strlen(&bytes, profile::before_pointer_evidence());
    assert_eq!(run_strlen(&bytes, profile::current()), before);
    assert!(!before.contains("char **"), "{before}");
    // `struct { long id; char *name; }`: the other word is an integer.
    let bytes = [
        0x48, 0x8b, 0x07, // mov rax,[rdi]
        0x48, 0xc1, 0xe0, 0x04, // shl rax,4
        0x48, 0x89, 0x07, // mov [rdi],rax
        0x48, 0x8b, 0x7f, 0x08, // mov rdi,[rdi+8]
        0xe8, 0xed, 0x0f, 0x00, 0x00, // call 0x2000
        0xc3, // ret
    ];
    let text = run_strlen(&bytes, profile::current());
    assert!(!text.contains("char **"), "{text}");
    // A word read only at the pointer itself may be a structure's first
    // field: `strlen(*p)` says nothing of an array.
    let bytes = [
        0x48, 0x8b, 0x3f, // mov rdi,[rdi]
        0xe8, 0xf8, 0x0f, 0x00, 0x00, // call 0x2000
        0xc3, // ret
    ];
    let before = run_strlen(&bytes, profile::before_pointer_evidence());
    assert_eq!(run_strlen(&bytes, profile::current()), before);
    assert!(!before.contains("char **"), "{before}");
    // Another word read through it is itself a pointer the code reaches
    // memory through: a structure, as a list node is.
    let bytes = [
        0x48, 0x8b, 0x47, 0x10, // mov rax,[rdi+0x10]
        0x48, 0xc7, 0x00, 0, 0, 0, 0, // mov qword [rax],0
        0x48, 0x8b, 0x7f, 0x08, // mov rdi,[rdi+8]
        0xe8, 0xec, 0x0f, 0x00, 0x00, // call 0x2000
        0xc3, // ret
    ];
    let text = run_strlen(&bytes, profile::current());
    assert!(!text.contains("char **"), "{text}");
    // A narrower access through the same pointer may be a field.
    let bytes = [
        0xc7, 0x47, 0x04, 0, 0, 0, 0, // mov dword [rdi+4],0
        0x48, 0x8b, 0x7f, 0x08, // mov rdi,[rdi+8]
        0xe8, 0xf0, 0x0f, 0x00, 0x00, // call 0x2000
        0xc3, // ret
    ];
    let before = run_strlen(&bytes, profile::before_pointer_evidence());
    let text = run_strlen(&bytes, profile::current());
    assert_eq!(before, text);
    assert!(!text.contains("char **"), "{text}");
}
