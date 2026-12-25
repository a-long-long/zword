use super::MAX_DECOMPILE_BYTES;
use serde_json::{Value, json};

#[path = "address_tests.rs"]
mod address_tests;

fn render(result: &Value, architecture: &str) -> anyhow::Result<String> {
    super::render(result, architecture, &[])
}

fn answer(text: &str) -> Value {
    let count = text.lines().count();
    json!({
        "status": "complete", "analysis_status": "complete",
        "decompilation": {
            "status": "complete", "ir_status": "complete", "ssa_status": "complete",
            "coverage": {"output_limited": false}, "line_count": count
        },
        "graph": {"status": "complete"},
        "offset": 0, "next_offset": null, "lines_returned": count,
        "complete_text": true, "pseudocode": text
    })
}

fn header(text: &str, architecture: &str) -> String {
    let c = render(&answer(text), architecture).unwrap();
    c.strip_suffix(text).unwrap().to_owned()
}

#[test]
fn complete_page_with_partial_analysis_keeps_the_exact_payload() {
    let text = "// assumes: sysv_amd64 at 1 call with inferred arguments\n\
                uint64_t sub_1000() {\n    return sub_2000(/* unknown arguments */);\n}\n";
    let mut result = answer(text);
    result["analysis_status"] = json!("partial");
    result["graph"]["status"] = json!("partial");
    result["function"]["name"] = json!("*/\n#include <other.h>");
    let c = render(&result, "x86_64").unwrap();
    let preamble = c.strip_suffix(text).unwrap();
    assert!(preamble.starts_with("/* Zword C export"));
    assert!(preamble.contains("status: complete   analysis_status: partial"));
    assert!(preamble.contains("inferred pseudocode"));
    assert!(preamble.contains("external state, calls, types and intrinsics"));
    assert!(!preamble.contains("other.h"));
    assert!(!preamble.contains("sub_2000"));
    assert!(
        preamble.ends_with("#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n\n")
    );
    result["status"] = json!("partial");
    assert!(
        render(&result, "x86_64")
            .unwrap()
            .contains("status: partial   analysis_status: partial")
    );
}

#[test]
fn no_truncation_ambiguity_or_unknown_status() {
    let good = answer("void f() {}\n");
    for (field, value) in [
        ("/complete_text", json!(false)),
        ("/complete_text", Value::Null),
        ("/offset", json!(1)),
        ("/next_offset", json!(1)),
        ("/lines_returned", json!(0)),
        ("/decompilation/line_count", json!(2)),
        ("/decompilation/coverage/output_limited", json!(true)),
        ("/status", json!("preparing")),
        ("/analysis_status", json!("failed")),
        ("/graph/status", json!("unsupported")),
        ("/decompilation/status", Value::Null),
        ("/decompilation/ir_status", json!("unknown")),
        ("/decompilation/ssa_status", json!("failed")),
        ("/analysis_status", json!("complete */")),
        ("/pseudocode", Value::Null),
    ] {
        let mut result = good.clone();
        *result.pointer_mut(field).unwrap() = value;
        assert!(render(&result, "x86_64").is_err(), "{field}");
    }
    assert!(render(&good, "x86_64 */").is_err());
    assert!(render(&good, "mipsel").is_err());
    assert!(render(&answer(&"x".repeat(MAX_DECOMPILE_BYTES + 1)), "arm").is_err());
}

#[test]
fn references_are_identifiers_outside_comments_and_escaped_literals() {
    let text = r##"// rsp flags_t #include <foo> _Pragma("test")
uint64_t f() {
    /* rbx #include "foo"
       %%: __pragma(x) */
    sink(L"r9 \" #include /* r10 */", '\'', "#pragma rsi", "λ");
    return r8_extra + plus_r8 + r80 + r8 + r8 + rax();
}
"##;
    let preamble = header(text, "x86_64");
    assert_eq!(
        preamble.split_once("#include <stddef.h>\n\n").unwrap().1,
        "extern uint64_t r8;\n\n"
    );
}

#[test]
fn state_names_do_not_collide_with_names_in_the_function() {
    let text = "typedef uint64_t flags_t;\n\
                typedef struct T { uint32_t v0; } T;\n\
                struct S { uint64_t v1; };\n\
                uint128_t sp(T *x0, uint64_t v1) {\n\
                extern uint32_t x1, x2;\n\
                uint64_t *v2, v3[2];\n\
                uint64_t (*v4)(int, int);\n\
                flags_t v5 = v1 + x0->v0 + x1 + x2;\n\
                if (x3 == 0) { return x4(); }\n\
                return (uint128_t) x3 + v3[1] + v4(v1, v2[0]) + v5;\n}\n";
    let preamble = header(text, "aarch64");
    assert_eq!(
        preamble.split_once("#include <stddef.h>\n\n").unwrap().1,
        "typedef unsigned __int128 uint128_t;\nextern uint64_t x3;\n\n"
    );
}

#[test]
fn no_guessing_declarations_for_dependencies_or_annotated_names() {
    let text = "MYTYPE f(MYTYPE rax) {\n\
                __opaque(\"unknown\", memory);\n\
                return helper(rsp, unknown_symbol, rax);\n}\n";
    let preamble = header(text, "x86_64");
    assert!(preamble.ends_with("extern uint64_t rsp;\n\n"));
    for name in [
        "MYTYPE",
        "rax",
        "__opaque",
        "memory",
        "helper",
        "unknown_symbol",
    ] {
        assert!(!preamble.contains(name));
    }
}

#[test]
fn reject_directives_extensions_splices_and_hidden_text() {
    for fragment in [
        "#include <file>",
        "%:include <file>",
        "??=include <file>",
        "__pragma(test);",
        "_Pragma(\"message\")",
        "_Pra\\\ngma(\"a\")",
        "// ??/\n",
        "// \\\t\r\n",
        "__asm__(\"ok\");",
        "__attribute__((constructor));",
        "__declspec(naked);",
        "[[gnu::unused]] int x;",
        "x = R\"(raw)\";",
        "x = 1'000;",
        "x = \"unterminated;",
        "x = 'unterminated;",
        "/* missing end",
        "x = '\\\n';",
        "// text\u{202e}",
        "// \0",
        "// \r#test",
    ] {
        let text = format!("void f() {{\n{fragment}\n}}\n");
        assert!(render(&answer(&text), "x86_64").is_err(), "{fragment:?}");
    }
}

#[test]
fn reject_empty_malformed_or_multiple_definitions_and_header_collisions() {
    for text in [
        "",
        "/* ... */",
        "void f()",
        "f() {}",
        "int f() {",
        "int f() { return 1 }",
        "int f() { return (1]; }",
        "int f() { void g() {} }",
        "int f() {} void g() {}",
        "void f() {} int x;",
        "int x; void f() {}",
        "void NULL() {}",
        "int f(int true) {}",
        "void f() { int SIZE_MAX; }",
        "typedef unsigned size_t; void f() {}",
        "int f(int uint64_t) {}",
        "int if() {}",
        "void f() { int bool; }",
    ] {
        assert!(render(&answer(text), "x86_64").is_err(), "{text}");
    }
    let deep = format!("void f() {{ {}0{}; }}", "(".repeat(4097), ")".repeat(4097));
    assert!(render(&answer(&deep), "arm").is_err());
}

#[test]
fn argument_labels_are_not_entry_state_but_their_values_can_be() {
    let text = "void f() {\n\
                uint64_t v1, v2;\n\
                sub_9000(5, 6, 7, /*?*/ x3, &x1=v1, &x3=v2);\n\
                __op(x2=1, x4=x4, &x5=v1);\n\
                next(x6 == 0, &x7 == 0);\n}\n";
    let preamble = header(text, "aarch64");
    assert_eq!(
        preamble.split_once("#include <stddef.h>\n\n").unwrap().1,
        "extern uint64_t x3;\nextern uint64_t x4;\nextern uint64_t x6;\nextern uint64_t x7;\n\n"
    );
}

/// C would assign to `x8`, which nothing declares or which is a parameter of
/// this function. The names that only such a value has need no declaration.
#[test]
fn a_register_a_call_gets_beside_its_arguments_becomes_a_comment() {
    let text = "uint64_t f(uint64_t x0, uint64_t *x9) {\n\
                uint64_t v1 = 0;\n\
                reads(x0, x8=(uint64_t)&v1) /* arguments inferred */;\n\
                reads(x8=x4);\n\
                reads(/* unknown arguments */ x8=(uint64_t)(x9 + 3 /* 0x18 bytes */));\n\
                reads(x0, x8=__op(x5, 2), x9=v1, &x1=v1);\n\
                reads(x8=v1, &x1=v1);\n\
                (*(code_ptr_t)x6)(x0, x9=v1);\n\
                __ZN1aC1Ev(x7, x8=__op(x2=1));\n\
                __op(x2=1, x8=x10);\n\
                if (x0 == 1) v1 = (uint64_t)(x0 = 2);\n\
                return v1;\n}\n";
    let c = render(&answer(text), "aarch64").unwrap();
    let (header, rest) = c.split_once("#include <stddef.h>\n\n").unwrap();
    assert!(
        header.contains("C cannot pass it, so the call here lacks it.\n */\n"),
        "{header}"
    );
    let (declared, body) = rest.split_once("\n\n").unwrap();
    for (name, needed) in [
        ("x4", false),
        ("x5", false),
        ("x6", true),
        ("x7", true),
        ("x8", false),
        ("x9", false),
        ("x10", true),
    ] {
        let line = format!("extern uint64_t {name};");
        assert_eq!(declared.lines().any(|at| at == line), needed, "{declared}");
    }
    assert_eq!(
        body,
        "uint64_t f(uint64_t x0, uint64_t *x9) {\n\
         uint64_t v1 = 0;\n\
         reads(x0 /* x8 = (uint64_t)&v1 */) /* arguments inferred */;\n\
         reads(/* x8 = x4 */);\n\
         reads(/* unknown arguments */ /* x8 = (uint64_t)(x9 + 3 [0x18 bytes]) */);\n\
         reads(x0 /* x8 = __op(x5, 2) */ /* x9 = v1 */, &x1=v1);\n\
         reads(/* x8 = v1 */ &x1=v1);\n\
         (*(code_ptr_t)x6)(x0 /* x9 = v1 */);\n\
         __ZN1aC1Ev(x7 /* x8 = __op(x2=1) */);\n\
         __op(x2=1, x8=x10);\n\
         if (x0 == 1) v1 = (uint64_t)(x0 = 2);\n\
         return v1;\n}\n"
    );
    assert!(
        !render(&answer("void f() { g(x0); }\n"), "aarch64")
            .unwrap()
            .contains("C cannot pass")
    );
}

#[test]
fn a_local_hides_entry_state_only_while_in_scope() {
    let text = "uint64_t f(uint64_t v4) {\n\
                uint64_t v3 = 1;\n\
                use(v2);\n\
                { uint64_t v1 = 1, v2, v3, v4; use(v1, v2, v3, v4); }\n\
                uint64_t v2 = 1;\n\
                return (uint64_t)v1 + v2 + v3 + v4;\n}\n";
    let preamble = header(text, "aarch64");
    assert_eq!(
        preamble.split_once("#include <stddef.h>\n\n").unwrap().1,
        "extern unsigned __int128 v1;\nextern unsigned __int128 v2;\n\n"
    );
}

#[test]
fn labels_do_not_hide_declarations_or_allow_a_top_level_statement() {
    let text = "uint128_t f(uint32_t x0) {\n\
                switch (x0) {\n\
                case 0: case 2: uint128_t v1 = v0; return v1;\n\
                case 3 ... 7: case 0xa ... 0xd: uint128_t v2 = v0; return v2;\n\
                default: L_1: L_2: uint128_t v3 = v0; return v3;\n\
                }\n}\n";
    let preamble = header(text, "aarch64");
    assert_eq!(
        preamble.split_once("#include <stddef.h>\n\n").unwrap().1,
        "typedef unsigned __int128 uint128_t;\nextern unsigned __int128 v0;\n\n"
    );
    for prefix in ["L_1:", "case 0: case 2:", "default:"] {
        assert!(render(&answer(&format!("{prefix} {text}")), "aarch64").is_err());
    }
}

#[test]
fn a_label_can_end_a_block_without_consuming_the_next_statement() {
    let text = "void f(void) { if (rax) { goto L_1; L_1: } use(rsp); }\n";
    let preamble = header(text, "x86_64");
    assert!(preamble.ends_with("extern uint64_t rax;\nextern uint64_t rsp;\n\n"));
    let unfinished = "void f(void) { if (rax) { L_1: use(rsp) } }";
    assert!(render(&answer(unfinished), "x86_64").is_err());
}

#[test]
fn only_the_printers_exact_packed_field_suffix_is_allowed() {
    let text = "struct s_1 { uint8_t pad_0[1]; uint32_t field_1 __attribute__((packed)); };\n\
                union s_2 { struct s_1 *field_5 __attribute__((packed)); };\n\
                void f(struct s_1 *x0) {}\n";
    assert!(header(text, "aarch64").ends_with("#include <stddef.h>\n\n"));
    let wide = "struct s_1 { uint128_t field_4 __attribute__((packed)); }; void f() {}\n";
    assert!(header(wide, "aarch64").ends_with("typedef unsigned __int128 uint128_t;\n\n"));
    for bad in [
        "uint32_t x __attribute__((aligned(8)));",
        "uint32_t x __attribute__((packed, unused));",
        "uint32_t x __attribute__((__packed__));",
        "uint32_t x __Attribute__((packed));",
        "uint32_t x __attribute__ ((packed));",
        "uint32_t x __attribute__((packed)) ;",
        "uint32_t x __attribute__((/*a*/packed));",
        "uint32_t x __attribute((packed));",
        "uint32_t __attribute__((packed)) x;",
        "uint32_t x = y __attribute__((packed));",
        "uint32_t true __attribute__((packed));",
        "uint32_t x __attribute__((packed)) __attribute__((packed));",
    ] {
        let text = format!("struct S {{ {bad} }}; void f() {{}}");
        assert!(render(&answer(&text), "x86_64").is_err(), "{bad}");
    }
    for bad in [
        "void f() { uint32_t x __attribute__((packed)); }",
        "struct S { int x; } __attribute__((packed)); void f() {}",
        "void f(uint32_t x __attribute__((packed))) {}",
        "void f() __attribute__((packed)) {}",
    ] {
        assert!(render(&answer(bad), "x86_64").is_err(), "{bad}");
    }
}

#[test]
fn nested_record_members_are_fields_only() {
    let text = "struct stat { struct { int64_t tv_sec; int64_t tv_nsec; } st_atim; };\n\
                uint64_t f(struct stat *s) { return s->st_atim.tv_sec; }\n";
    assert!(header(text, "x86_64").ends_with("#include <stddef.h>\n\n"));
    for bad in [
        "struct S { struct { int x; } NULL; }; void f() {}",
        "struct S { struct { int x; } field, extra; }; void f() {}",
        "struct { int x; } top; void f() {}",
    ] {
        assert!(render(&answer(bad), "x86_64").is_err(), "{bad}");
    }
}

#[test]
fn unresolved_typed_pointer_steps_would_change_the_byte_offsets_in_c() {
    let mut result = answer("uint32_t f(uint32_t *out, uint64_t n) { return *(out + n * 4); }\n");
    assert!(render(&result, "x86_64").is_ok());
    result["status"] = json!("partial");
    result["types"]["pointer_steps"]["unresolved"] = json!([]);
    assert!(render(&result, "x86_64").is_ok());
    result["types"]["pointer_steps"]["unresolved"] = json!([{"variable": "untrusted"}]);
    let error = render(&result, "x86_64").unwrap_err().to_string();
    assert!(error.contains("--no-types") && error.contains("scale byte offsets"));
    assert!(!error.contains("untrusted"));
}

#[test]
fn only_standard_integer_macro_families_are_reserved() {
    let text = "int INTERPOLATE_C(int INTERNAL_MAX) { return INTERNAL_MAX; }\n";
    assert!(header(text, "x86_64").ends_with("#include <stddef.h>\n\n"));
    for name in [
        "INT8_C",
        "UINTMAX_C",
        "INT_LEAST64_MIN",
        "UINT_FAST16_MAX",
        "INTPTR_WIDTH",
        "UINT32_MAX",
        "SIG_ATOMIC_MIN",
        "SIZE_MAX",
        "PTRDIFF_MAX",
        "WCHAR_MAX",
        "WINT_MAX",
    ] {
        let text = format!("void {name}() {{}}");
        assert!(render(&answer(&text), "x86_64").is_err(), "{name}");
    }
}
