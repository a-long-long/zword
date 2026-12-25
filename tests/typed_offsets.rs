//! A step of typed-pointer arithmetic is printed in elements, because C
//! scales it: a declared `uint32_t *p` at byte offset 4 is `p + 1`, and a
//! step that is no whole element is taken through `(char*)` (tester report
//! H3).

use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// An ELF whose function at 0x1000 starts with `code` and returns.
fn image(code: &[u8]) -> Vec<u8> {
    let mut body = vec![0x90_u8; 0x10];
    body[..code.len()].copy_from_slice(code);
    fixtures::elf64_code(&body)
}

fn write_image(scratch: &fixtures::Scratch, name: &str, code: &[u8]) -> String {
    let path = scratch.0.join(name);
    std::fs::write(&path, image(code)).unwrap();
    path.to_str().unwrap().to_owned()
}

fn run(scratch: &fixtures::Scratch, arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn json(scratch: &fixtures::Scratch, arguments: &[&str]) -> Value {
    serde_json::from_str(&run(scratch, arguments)).expect("JSON output")
}

fn apply_signature(scratch: &fixtures::Scratch, path: &str, signature: &str) -> Value {
    json(
        scratch,
        &[
            "types-apply",
            path,
            "--address",
            "0x1000",
            "--signature",
            signature,
        ],
    )
}

fn typed(scratch: &fixtures::Scratch, path: &str) -> Value {
    json(scratch, &["decompile", path, "0x1000"])
}

/// `mov rax, rsi; add rax, <step>; ret`.
fn add(step: u8) -> Vec<u8> {
    vec![0x48, 0x89, 0xf0, 0x48, 0x83, 0xc0, step, 0xc3]
}

/// `mov rax, rsi; sub rax, <step>; ret`.
fn subtract(step: u8) -> Vec<u8> {
    vec![0x48, 0x89, 0xf0, 0x48, 0x83, 0xe8, step, 0xc3]
}

#[test]
fn a_typed_pointer_step_is_printed_in_elements() {
    let scratch = fixtures::Scratch::new("typed-offset");
    let path = write_image(&scratch, "typed-offset", &add(4));
    let applied = apply_signature(
        &scratch,
        &path,
        "uint32_t *next(const char *s, uint32_t *out)",
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("out + 1"), "{text}");
    assert!(!text.contains("out + 4"), "{text}");
    assert!(text.contains("uint32_t *"), "{text}");
    assert_eq!(answer["types"]["pointer_steps"]["scaled"], 1, "{answer}");
}

#[test]
fn a_step_no_element_reaches_is_taken_through_a_char_pointer() {
    // `mov rax, rsi; add rax, 5; ret`: five bytes are no whole number of
    // uint32_t elements, so the step is taken through `(char*)out`.
    let scratch = fixtures::Scratch::new("typed-odd-offset");
    let path = write_image(&scratch, "typed-odd", &add(5));
    apply_signature(
        &scratch,
        &path,
        "uint32_t *next(const char *s, uint32_t *out)",
    );
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("(char*)out + 5"), "{text}");
}

#[test]
fn subtract_and_wrapped_negative_constants_scale_with_their_sign() {
    let scratch = fixtures::Scratch::new("typed-subtract");
    let signature = "uint32_t *next(const char *s, uint32_t *out)";

    // `sub rax, 4` is the same four-byte step backwards: `out - 1`.
    let path = write_image(&scratch, "sub-four", &subtract(4));
    apply_signature(&scratch, &path, signature);
    let text = typed(&scratch, &path)["pseudocode"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.contains("out - 1"), "{text}");

    // `add rax, -4` is printed with the wrapped constant; it is also a
    // negative step: `out - 1`.
    let path = write_image(&scratch, "add-wrapped", &add(0xfc));
    apply_signature(&scratch, &path, signature);
    let text = typed(&scratch, &path)["pseudocode"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.contains("out - 1"), "{text}");
    assert!(!text.contains("out + 0x"), "{text}");

    // `sub rax, -4` is a positive step: `out + 1`.
    let path = write_image(&scratch, "sub-wrapped", &subtract(0xfc));
    apply_signature(&scratch, &path, signature);
    let text = typed(&scratch, &path)["pseudocode"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.contains("out + 1"), "{text}");
}

#[test]
fn a_struct_or_typedef_pointer_step_uses_the_declared_layout() {
    let scratch = fixtures::Scratch::new("typed-struct-offset");
    let path = write_image(&scratch, "typed-struct", &add(8));
    let defined = json(
        &scratch,
        &[
            "types-define",
            &path,
            "--c",
            "struct pair { unsigned a; unsigned b; }; typedef struct pair pair_t;",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = apply_signature(
        &scratch,
        &path,
        "struct pair *next(const char *s, struct pair *out)",
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let text = typed(&scratch, &path)["pseudocode"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.contains("out + 1"), "{text}");

    let path = write_image(&scratch, "typedef-offset", &{
        let mut code = vec![0x90];
        code.extend(add(8));
        code
    });
    // Types are stored per binary: define the typedef for this image.
    let defined = json(
        &scratch,
        &[
            "types-define",
            &path,
            "--c",
            "struct pair { unsigned a; unsigned b; }; typedef struct pair pair_t;",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = apply_signature(&scratch, &path, "pair_t *next(const char *s, pair_t *out)");
    assert_eq!(applied["status"], "applied", "{applied}");
    let text = typed(&scratch, &path)["pseudocode"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.contains("out + 1"), "{text}");
}

#[test]
fn a_dynamic_step_prints_through_a_char_pointer() {
    // `mov rax, rsi; add rax, rdi; ret`: the step is another value, so C
    // would scale `out + n` by the element size. The byte arithmetic is
    // printed through `(char*)`, which C does not scale.
    let scratch = fixtures::Scratch::new("typed-dynamic-offset");
    let path = write_image(
        &scratch,
        "typed-dynamic",
        &[0x48, 0x89, 0xf0, 0x48, 0x01, 0xf8, 0xc3],
    );
    apply_signature(&scratch, &path, "uint32_t *next(uint64_t n, uint32_t *out)");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("(char*)out + n"), "{text}");
    let steps = &answer["types"]["pointer_steps"];
    assert_eq!(steps["scaled"], 1, "{answer}");
    assert!(steps["unresolved"].is_null(), "{answer}");
}

/// Whether the answer lists a step of `out`'s register as unresolved.
fn step_unresolved(answer: &Value) -> bool {
    answer["types"]["pointer_steps"]["unresolved"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
}

#[test]
fn a_constant_followed_by_more_arithmetic_is_not_scaled() {
    // `mov rax, rsi; add rax, 4; add rax, rdi; ret`: `out + 4 + n` bytes.
    // Scaling only the constant (`out + 1 + n`) would make C scale `n`, so
    // the whole step is one of bytes.
    let scratch = fixtures::Scratch::new("typed-step-then-more");
    let path = write_image(
        &scratch,
        "typed-step-then-more",
        &[
            0x48, 0x89, 0xf0, 0x48, 0x83, 0xc0, 0x04, 0x48, 0x01, 0xf8, 0xc3,
        ],
    );
    apply_signature(&scratch, &path, "uint32_t *f(uint64_t n, uint32_t *out)");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("return (char*)out + 4 + n;"), "{text}");
    assert!(!step_unresolved(&answer), "{answer}");
    assert_eq!(answer["status"], "complete", "{answer}");
}

#[test]
fn a_scaled_index_step_is_not_scaled() {
    // `lea rax, [rsi + rdi*8]; ret`: `out + n * 8` bytes is no constant
    // step, and no part of it may be divided by the element size.
    let scratch = fixtures::Scratch::new("typed-step-factor");
    let path = write_image(
        &scratch,
        "typed-step-factor",
        &[0x48, 0x8d, 0x04, 0xfe, 0xc3],
    );
    apply_signature(&scratch, &path, "uint32_t *f(uint64_t n, uint32_t *out)");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("return (char*)out + n * 8;"), "{text}");
    assert!(!step_unresolved(&answer), "{answer}");
    assert_eq!(answer["status"], "complete", "{answer}");
}

#[test]
fn a_step_by_an_index_reads_the_bytes_of_the_text() {
    // `mov eax, [rsi + rdi*4]; ret`: the stored body reads
    // `*(uint32_t *)(rsi + rdi * 4)`. Under the prototype `out + n * 4`
    // would be sixteen bytes a step in C.
    let scratch = fixtures::Scratch::new("typed-step-index");
    let path = write_image(&scratch, "typed-step-index", &[0x8b, 0x04, 0xbe, 0xc3]);
    let applied = apply_signature(&scratch, &path, "uint32_t *f(uint64_t n, uint32_t *out)");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(
        text.contains("return *(uint32_t*)((char*)out + n * 4);"),
        "{text}"
    );
    assert!(!step_unresolved(&answer), "{answer}");
    assert_eq!(answer["status"], "complete", "{answer}");
    assert_eq!(applied["status"], "applied", "{applied}");
}

/// The reporter's structure (issue 2): `x` at 0x195f8, `y` at 0x53158.
const BIG: &str = "struct P { uint8_t a[0x195f8]; uint64_t x; uint8_t b[0x39b58]; uint32_t *y; };";

/// `push rbx; mov rbx, rdi; mov rdi, [rdi + 0x195f8]; call 0x1040;
/// lea rdi, [rbx + 0x53158]; call 0x1050;` then, when `unmapped`,
/// `mov rdi, [rbx + 8]; call 0x1040;`, then `pop rbx; ret`, with a `ret`
/// at 0x1040 and at 0x1050. The stored text reads `rdi[0x32bf]` and
/// `rdi + 0xa62b /* 0x53158 bytes */` (and `rdi[1]`) of a `uint64_t *rdi`.
fn indexed_struct_reads(unmapped: bool) -> Vec<u8> {
    let mut code = vec![
        0x53, 0x48, 0x89, 0xfb, 0x48, 0x8b, 0xbf, 0xf8, 0x95, 0x01, 0x00, 0xe8, 0x30, 0x00, 0x00,
        0x00, 0x48, 0x8d, 0xbb, 0x58, 0x31, 0x05, 0x00, 0xe8, 0x34, 0x00, 0x00, 0x00,
    ];
    if unmapped {
        code.extend([0x48, 0x8b, 0x7b, 0x08, 0xe8, 0x1b, 0x00, 0x00, 0x00]);
    }
    code.extend([0x5b, 0xc3]);
    code.resize(0x40, 0x90);
    code.push(0xc3);
    code.resize(0x50, 0x90);
    code.push(0xc3);
    code
}

fn write_code(scratch: &fixtures::Scratch, name: &str, code: &[u8]) -> String {
    let path = scratch.0.join(name);
    std::fs::write(&path, fixtures::elf64_code(code)).unwrap();
    path.to_str().unwrap().to_owned()
}

fn types_reason(answer: &Value) -> Option<String> {
    answer["partial_reasons"].as_array().and_then(|reasons| {
        reasons
            .iter()
            .filter_map(Value::as_str)
            .find(|reason| reason.starts_with("types: "))
            .map(str::to_owned)
    })
}

/// Issue 2, cause 1: a parameter typed `struct P *` by a prototype shows
/// the members its constant subscript and its address step reach, where
/// the stored text indexes a `uint64_t *`.
#[test]
fn a_struct_pointer_prototype_names_indexed_and_address_members() {
    let scratch = fixtures::Scratch::new("typed-indexed-members");
    let path = write_code(&scratch, "indexed", &indexed_struct_reads(false));
    let before = typed(&scratch, &path);
    let text = before["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("rdi[0x32bf]"), "{text}");
    assert!(text.contains("rdi + 0xa62b /* 0x53158 bytes */"), "{text}");
    let defined = json(&scratch, &["types-define", &path, "--c", BIG]);
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = apply_signature(&scratch, &path, "void prm(struct P *p)");
    assert_eq!(applied["status"], "applied", "{applied}");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("void prm(struct P *p)"), "{text}");
    assert!(text.contains("(p->x)"), "{text}");
    assert!(text.contains("(&p->y)"), "{text}");
    // No raw step of `p` is left for C to count in sizeof(struct P).
    assert!(!text.contains("p["), "{text}");
    assert!(!text.contains("p + "), "{text}");
    assert!(answer["types"]["fields_unresolved"].is_null(), "{answer}");
    assert_eq!(types_reason(&answer), None, "{answer}");
}

/// The same reads with one the structure has no member for: the mapped
/// ones are named, the other reads through the stored pointer type, and
/// both the answer and the applied variable type are partial.
#[test]
fn an_unmapped_use_does_not_block_the_mapped_ones() {
    let scratch = fixtures::Scratch::new("typed-indexed-mixed");
    let path = write_code(&scratch, "indexed-mixed", &indexed_struct_reads(true));
    let defined = json(&scratch, &["types-define", &path, "--c", BIG]);
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = json(
        &scratch,
        &[
            "types-apply",
            &path,
            "--address",
            "0x1000",
            "--variable",
            "rdi",
            "--type",
            "struct P *",
        ],
    );
    assert_eq!(applied["status"], "partial", "{applied}");
    assert!(
        applied["message"]
            .as_str()
            .is_some_and(|message| message.contains("shown only in part")),
        "{applied}"
    );
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(text.contains("(struct P *rdi)"), "{text}");
    assert!(text.contains("(rdi->x)"), "{text}");
    assert!(text.contains("(&rdi->y)"), "{text}");
    assert!(text.contains("(((uint64_t *)rdi)[1])"), "{text}");
    assert!(!text.contains(" rdi["), "{text}");
    assert!(!text.contains("(rdi["), "{text}");
    assert_eq!(answer["types"]["fields_unresolved"]["count"], 1, "{answer}");
    assert_eq!(answer["status"], "partial", "{answer}");
    assert!(
        types_reason(&answer).is_some_and(|reason| reason.contains("rdi[1]")),
        "{answer}"
    );
}

/// Issue 2, cause 2: a prototype with fewer parameters than the code uses
/// still types the ones it covers; the rest keep their inferred types and
/// the answer is partial.
#[test]
fn a_prototype_with_fewer_parameters_types_the_ones_it_covers() {
    // `mov rax, [rdi + 0x90]; add rax, rsi; add rax, rdx; ret`.
    let scratch = fixtures::Scratch::new("typed-fewer-parameters");
    let path = write_image(
        &scratch,
        "fewer",
        &[
            0x48, 0x8b, 0x87, 0x90, 0x00, 0x00, 0x00, 0x48, 0x01, 0xf0, 0x48, 0x01, 0xd0, 0xc3,
        ],
    );
    let defined = json(
        &scratch,
        &[
            "types-define",
            &path,
            "--c",
            "struct Input { uint8_t pad[0x90]; uint64_t client; uint32_t code; };",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = apply_signature(
        &scratch,
        &path,
        "uint64_t OnKeyDown(struct Input *this, uint64_t keycode)",
    );
    assert_eq!(applied["status"], "partial", "{applied}");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(
        text.contains("uint64_t OnKeyDown(struct Input *this, uint64_t keycode, "),
        "{text}"
    );
    assert!(text.contains("this->client"), "{text}");
    assert!(!text.contains("this["), "{text}");
    let reason = answer["types"]["signature"]["header_partial"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("the applied prototype has 2 parameters, the code uses 3"),
        "{answer}"
    );
    assert_eq!(answer["status"], "partial", "{answer}");
    assert!(
        types_reason(&answer).is_some_and(|reason| reason.contains("in part")),
        "{answer}"
    );
}

/// A declared prototype with more parameters than the code uses is the
/// header: C allows a parameter that is not used.
#[test]
fn a_declared_prototype_with_more_parameters_is_the_header() {
    // `mov rax, [rdi + 0x90]; ret`.
    let scratch = fixtures::Scratch::new("typed-more-parameters");
    let path = write_image(
        &scratch,
        "more",
        &[0x48, 0x8b, 0x87, 0x90, 0x00, 0x00, 0x00, 0xc3],
    );
    json(
        &scratch,
        &[
            "types-define",
            &path,
            "--c",
            "struct Input { uint8_t pad[0x90]; uint64_t client; uint32_t code; };",
        ],
    );
    let applied = apply_signature(
        &scratch,
        &path,
        "uint64_t OnKeyDown(struct Input *this, int32_t keycode)",
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let answer = typed(&scratch, &path);
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    assert!(
        text.contains("uint64_t OnKeyDown(struct Input *this, int32_t keycode) {"),
        "{text}"
    );
    assert!(text.contains("this->client"), "{text}");
    assert!(
        answer["types"]["signature"]["header_partial"].is_null(),
        "{answer}"
    );
    assert_eq!(answer["status"], "complete", "{answer}");
}
