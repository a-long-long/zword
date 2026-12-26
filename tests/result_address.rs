//! Which register each parameter has when the result goes through memory, in
//! a copy of a function made for its calls, and in Rust. The programs are our
//! own (`tests/fixtures/types/dwarf`) and are only read.

use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/types/dwarf/", $name)).as_slice()
    };
}

struct Image(fixtures::Scratch);

impl Image {
    fn new(bytes: &[u8]) -> Self {
        let scratch = fixtures::Scratch::new("result-address");
        std::fs::write(scratch.0.join("image"), bytes).unwrap();
        Self(scratch)
    }

    fn decompile(&self, function: &str) -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
        command
            .current_dir(&self.0.0)
            .env("ZWORD_STATE_DIR", self.0.0.join("state"))
            .args(["decompile", "image", function]);
        let output = command.answer().expect("running zword");
        assert!(output.status.success(), "{function}: {output:?}");
        serde_json::from_slice(&output.stdout).expect("JSON reply")
    }
}

fn text(reply: &Value) -> &str {
    reply["pseudocode"].as_str().expect("pseudocode")
}

/// The header, with the spelling both compilers agree on.
fn header(reply: &Value) -> String {
    let line = text(reply)
        .lines()
        .find(|line| line.ends_with('{') && !line.starts_with(' ') && line.contains('('))
        .expect("a header");
    line.replace("long long int", "long long")
        .replace("*const this", "*this")
}

fn open(reply: &Value) -> &str {
    let reason = &reply["types"]["signature"]["header_partial"];
    reason.as_str().unwrap_or_default()
}

const RESULTS: [(&str, &str); 15] = [
    (
        "make_vec3",
        "struct vec3 *make_vec3(struct vec3 *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    (
        "make_span2",
        "struct span2 make_span2(const struct vec3 *input, long long bonus) {",
    ),
    // A member that is not at a multiple of its size.
    (
        "make_tagged",
        "struct tagged *make_tagged(struct tagged *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    // Classes with a copy constructor or destructor of their own, one that
    // has such a member, one that cannot be copied, one with a table.
    (
        "make_token",
        "struct token *make_token(struct token *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    (
        "make_holder",
        "struct holder *make_holder(struct holder *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    (
        "make_fixed",
        "struct fixed *make_fixed(struct fixed *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    (
        "make_shape",
        "struct shape *make_shape(struct shape *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    (
        "make_quad",
        "struct quad *make_quad(struct quad *__return_storage_ptr__, const struct vec3 *input, long long bonus) {",
    ),
    // Declared, but as the compiler writes them.
    (
        "make_defaulted",
        "struct defaulted make_defaulted(const struct vec3 *input, long long bonus) {",
    ),
    (
        "make_loose",
        "struct loose make_loose(const struct vec3 *input, long long bonus) {",
    ),
    (
        "plain_sum",
        "long long plain_sum(const struct vec3 *input, long long bonus) {",
    ),
    // The address comes before the object.
    (
        "_ZNK3Box6scaledEx",
        "struct vec3 *Box::scaled(struct vec3 *__return_storage_ptr__, const struct Box *this, long long factor) {",
    ),
    (
        "_ZNK3Box7stampedEx",
        "struct token *Box::stamped(struct token *__return_storage_ptr__, const struct Box *this, long long factor) {",
    ),
    (
        "_ZNK3Box4bothEx",
        "struct span2 Box::both(const struct Box *this, long long factor) {",
    ),
    (
        "_ZNK3Box4areaEx",
        "long long Box::area(const struct Box *this, long long factor) {",
    ),
];

/// Earlier versions gave the address of the result the name of the first
/// parameter, the first parameter that of the second, and so on.
#[test]
fn the_address_of_a_result_comes_before_the_parameters() {
    for (compiler, bytes) in [
        ("GCC", fixture!("results_gcc_O0.elf")),
        ("Clang", fixture!("results_clang_O0.elf")),
    ] {
        let image = Image::new(bytes);
        for (function, expected) in RESULTS {
            let reply = image.decompile(function);
            assert_eq!(header(&reply), expected, "{compiler}: {reply}");
            // GCC does not say that `loose` has a constructor of two
            // parameters that is none of a copy, and the code of a function
            // of one register fits both answers.
            if (compiler, function) == ("GCC", "make_loose") {
                assert_eq!(reply["status"], "partial", "{reply}");
                assert!(open(&reply).contains("whether the address of the result"));
                assert!(text(&reply).contains("rdi"), "{reply}");
                continue;
            }
            assert_eq!(open(&reply), "", "{compiler} {function}");
            // Every register of the code has the name of its parameter.
            for line in text(&reply).lines().filter(|line| line.starts_with(' ')) {
                let code = line.split("/*").next().unwrap();
                let register = ["rdi", "rsi", "rdx"]
                    .iter()
                    .find(|name| code.contains(*name));
                assert_eq!(register, None, "{compiler}: {reply}");
            }
        }
    }
}

#[test]
fn optimized_code_names_the_members_of_a_result() {
    let image = Image::new(fixture!("results_gcc_O2.elf"));
    for (function, store, input) in [
        ("make_token", "__return_storage_ptr__->id = ", "input->x"),
        (
            "_ZNK3Box7stampedEx",
            "__return_storage_ptr__->id = ",
            "this->side",
        ),
    ] {
        let reply = image.decompile(function);
        assert_eq!(reply["status"], "complete", "{reply}");
        let text = text(&reply);
        assert!(text.contains(store) && text.contains(input), "{text}");
        assert!(text.contains("return __return_storage_ptr__;"), "{text}");
    }
}

/// GCC's copies of functions for the calls it has: `total` without its first
/// parameter, `weigh` without its second, `Table::stats` with a value in place
/// of its object. Earlier versions gave the registers the names in the order of
/// the source (`count` was `values`). The first two have the parameters they
/// get in their header, and the answer names the one they do not get.
#[test]
fn a_copy_of_a_function_has_the_names_its_registers_state() {
    let image = Image::new(fixture!("clones_gcc_O2.elf"));
    for (function, use_of_count, gone) in
        [("total", "* count", "root"), ("weigh", "+ count", "unused")]
    {
        let reply = image.decompile(function);
        let expected = format!("long long {function}(const long long *values, long long count) {{");
        assert_eq!(header(&reply), expected);
        let body = text(&reply).replace("(uint64_t)", "");
        assert!(body.contains(use_of_count), "{reply}");
        assert_eq!(reply["status"], "complete", "{reply}");
        let signature = &reply["types"]["signature"];
        let note = format!("the compiler does not pass {gone} to this copy of the function");
        let said = signature["application"].as_str().unwrap_or_default();
        assert!(said.ends_with(&note), "{reply}");
        let declared = signature["decl"].as_str().unwrap();
        assert!(declared.contains(gone), "{declared}");
    }
    let reply = image.decompile("0x1060");
    let header = header(&reply);
    assert!(header.contains("Table::stats"), "{header}");
    let parameters = "(struct s_1060_1 *rdi, uint64_t rsi, uint64_t first, uint64_t second) {";
    assert!(header.ends_with(parameters), "{header}");
    assert!(text(&reply).contains("second * rsi"), "{reply}");
    assert_eq!(reply["status"], "partial", "{reply}");
    assert!(open(&reply).contains("does not pass this function what its prototype says"));
}

/// Rust's own convention is not stated anywhere: a slice takes two registers.
#[test]
fn a_rust_function_has_only_the_names_its_debug_information_places() {
    let image = Image::new(fixture!("results_rust_O3.elf"));
    let sum = image.decompile("0x1080");
    assert_eq!(
        header(&sum),
        "uint64_t results::sum(uint64_t rdi, uint64_t rsi) {"
    );
    assert_eq!(sum["status"], "partial", "{sum}");
    assert!(open(&sum).contains("Rust states no calling convention"));
    let total = image.decompile("total");
    assert_eq!(
        header(&total),
        "i64 results::total(struct results::Vec3 *input, i64 *values, usize count) {"
    );
    assert_eq!(total["status"], "complete", "{total}");
}
