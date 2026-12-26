use super::super::render;
use super::answer;
use zword::decompile::{
    SourceLine,
    origin::Basis,
    tokens::{EntityRef, Token, TokenKind},
};

// Each pair supplies a span and its entity independently. The same text
// with no tokens, a different address or a different kind stays unresolved.
fn line(text: &str, marks: &[(&str, u64)]) -> SourceLine {
    let mut at = 0;
    let mut tokens = Vec::new();
    for &(span, address) in marks {
        let start = at + text[at..].find(span).unwrap();
        at = start + span.len();
        let (kind, basis) = match span {
            "sink" | "__sink" | "UINT64_C" => (TokenKind::Function, Basis::Derived),
            "(" => (TokenKind::Punct, Basis::Assumed),
            "v1" => (TokenKind::Local, Basis::Derived),
            "__op" => (TokenKind::Intrinsic, Basis::Derived),
            _ => (TokenKind::Global, Basis::Assumed),
        };
        tokens.push(Token {
            start: start as u32,
            len: span.len() as u16,
            kind,
            basis,
            origin: 1,
            origin_truncated: false,
            assumption: None,
            entity: match kind {
                TokenKind::Punct => None,
                TokenKind::Local => Some(EntityRef::Variable { id: 1 }),
                _ => Some(EntityRef::Address { address }),
            },
        });
    }
    SourceLine {
        text: text.into(),
        source: None,
        tokens,
        call_sites: Vec::new(),
        stack_accesses: Vec::new(),
    }
}

fn header(line: &SourceLine, arch: &str) -> String {
    let text = format!("{}\n", line.text);
    let out = render(&answer(&text), arch, std::slice::from_ref(line)).unwrap();
    out.strip_suffix(&text).unwrap().to_owned()
}

fn unchanged(line: &SourceLine) {
    let raw = format!("{}\n", line.text);
    assert_eq!(
        header(line, "x86_64"),
        super::header(&raw, "x86_64"),
        "{raw}"
    );
}

#[test]
fn address_has_no_load_and_keeps_its_full_unsigned_width() {
    let row = line(
        "uint64_t f(void) { sink(&g_2000, &g_2000); return (uint64_t)&g_fffffffffffff000; }",
        &[
            ("sink", 0x1111),
            ("(", 0),
            ("&g_2000", 0x2000),
            ("&g_2000", 0x2000),
            ("(uint64_t)&g_fffffffffffff000", 0xffff_ffff_ffff_f000),
        ],
    );
    let h = header(&row, "x86_64");
    assert!(h.contains("_Static_assert(UINTPTR_MAX >= 0xfffffffffffff000ULL,"));
    assert!(h.ends_with(
        "#define g_2000 *((void *)(uintptr_t)0x2000ULL)\n\
         #define g_fffffffffffff000 *((void *)(uintptr_t)0xfffffffffffff000ULL)\n\n"
    ));
    assert_eq!(h.matches("#define ").count(), 2);
    assert!(!h.contains("extern "));
    let mut missing = row.clone();
    missing.tokens.remove(3);
    let h = header(&missing, "aarch64");
    assert!(!h.contains("g_2000"));
    assert!(h.contains("#define g_fffffffffffff000 "));
}

#[test]
fn direct_import_arguments_ignore_comments_literals_and_longer_names() {
    let text = "void f(int g_2abcb, int g_02abc, int g_2AbC) { \
                /* g_2abc */ sink(\"g_2abc\", (uint64_t)&g_2abc, &g_2abc); }";
    let mut row = line(
        text,
        &[
            ("sink", 0x1000),
            ("(", 0),
            ("(uint64_t)&g_2abc", 0x2abc),
            ("&g_2abc", 0x2abc),
        ],
    );
    row.tokens[0].kind = TokenKind::Import;
    assert!(
        header(&row, "aarch64").ends_with("#define g_2abc *((void *)(uintptr_t)0x2abcULL)\n\n")
    );
    let mut partial = row.clone();
    partial.tokens[0].start += 1;
    partial.tokens[0].len -= 1;
    unchanged(&partial);
    row.tokens[1].origin = 0;
    unchanged(&row);
}

#[test]
fn implicit_conversions_are_citations_without_spelling() {
    let text = "uint64_t f(int x) { sink(&g_2000, x); return (uint64_t)&g_3000; }";
    let mut row = line(
        text,
        &[
            ("sink", 0x1000),
            ("(", 0),
            ("&g_2000", 0x2000),
            ("(uint64_t)&g_3000", 0x3000),
        ],
    );
    let mut citation = row.tokens[1].clone();
    citation.kind = TokenKind::Type;
    citation.start = text.find("x);").unwrap() as u32;
    citation.len = 0;
    row.tokens.insert(3, citation);
    assert_eq!(header(&row, "x86_64").matches("#define ").count(), 2);
    row.tokens[3].kind = TokenKind::Global;
    unchanged(&row);
}

#[test]
fn local_assignment_requires_a_variable_token_next_to_the_cast() {
    let text = "uint64_t f(void) { uint64_t v1; v1 = (uint64_t)&g_2000; return v1; }";
    let address = ("(uint64_t)&g_2000", 0x2000);
    let row = line(text, &[("v1", 0), ("v1", 0), address]);
    assert!(header(&row, "x86_64").contains("#define g_2000 "));
    let mut partial = row.clone();
    partial.tokens[1].start += 1;
    partial.tokens[1].len -= 1;
    unchanged(&partial);
    unchanged(&line(text, &[address]));
    unchanged(&line(
        &text.replace("v1 =", "*v1 ="),
        &[("v1", 0), ("v1", 0), address],
    ));
}

#[test]
fn target_width_and_token_cast_must_match() {
    let row = line(
        "uint32_t f(void) { return (uint32_t)&g_f0000001; }",
        &[("(uint32_t)&g_f0000001", 0xf000_0001)],
    );
    unchanged(&row);
    let wide = line(
        "void f(void) { sink(&g_100000001); }",
        &[("sink", 1), ("(", 0), ("&g_100000001", 0x1_0000_0001)],
    );
    for arch in ["i386", "arm", "aarch64_ilp32"] {
        assert!(header(&row, arch).contains("#define g_f0000001 "));
        assert!(!header(&wide, arch).contains("#define "));
    }
    assert!(header(&wide, "aarch64").contains("#define g_100000001 "));
}

#[test]
fn no_guess_from_spelling_or_from_edited_or_ambiguous_evidence() {
    let text = "uint64_t f(void) { return (uint64_t)&g_2000; }";
    let span = "(uint64_t)&g_2000";
    unchanged(&line(text, &[]));
    unchanged(&line(text, &[(span, 0x2001)]));
    unchanged(&line(text, &[("&g_2000", 0x2000)]));
    for bad in ["g_0", "g_02000", "g_2ABC"] {
        let value = u64::from_str_radix(&bad[2..], 16).unwrap();
        unchanged(&line(
            &text.replace("g_2000", bad),
            &[(&span.replace("g_2000", bad), value)],
        ));
    }
    let original = line(text, &[(span, 0x2000)]);
    let mut bad = original.clone();
    bad.tokens.push(bad.tokens[0].clone());
    unchanged(&bad);
    for mutate in [
        (|t: &mut Token| t.entity = None) as fn(&mut Token),
        |t| t.kind = TokenKind::Local,
        |t| t.basis = Basis::Unknown,
        |t| t.origin = 0,
        |t| t.origin_truncated = true,
        |t| t.assumption = Some(1),
        |t| t.start = u32::MAX,
        |t| t.len -= 1,
    ] {
        let mut bad = original.clone();
        mutate(&mut bad.tokens[0]);
        unchanged(&bad);
    }
    let edited = format!("{}\n", text.replace("f(void)", "g(void)"));
    assert_eq!(
        render(&answer(&edited), "x86_64", &[original]).unwrap(),
        super::render(&answer(&edited), "x86_64").unwrap()
    );
}

#[test]
fn every_use_must_be_an_address_without_arithmetic_or_dereference() {
    let good = ("(uint64_t)&g_2000", 0x2000);
    for fragment in [
        "uint32_t g_2000;",
        "{ uint64_t g_2000; }",
        "extern uint8_t g_2000[];",
        "struct S { uint64_t g_2000; };",
        "obj.g_2000 = 1;",
        "g_2000();",
        "g_2000: next();",
        "goto g_2000;",
        "pass(&g_2000);",
        "store(g_2000);",
    ] {
        let text = format!("uint64_t f(void) {{ {fragment} return (uint64_t)&g_2000; }}");
        unchanged(&line(&text, &[good]));
    }
    let after = "uint64_t f(void) { return (uint64_t)&g_2000; g_2000: next(); }";
    unchanged(&line(after, &[good]));
    for fragment in [
        "*(uint64_t*)&g_2000 = 1;",
        "v = *(uint32_t*)&g_2000;",
        "v = (const char *)&g_2000;",
        "v = &g_2000 + 4;",
        "v = x &g_2000;",
        "v = (&g_2000);",
        "if (&g_2000) {}",
        "use(&g_2000);",
    ] {
        let text = format!("uint64_t f(void) {{ {fragment} return (uint64_t)&g_2000; }}");
        unchanged(&line(&text, &[("&g_2000", 0x2000), good]));
    }
    for value in ["(uint64_t)&g_2000 + 4", "4 + (uint64_t)&g_2000"] {
        let text = format!("uint64_t f(void) {{ return {value}; }}");
        unchanged(&line(&text, &[good]));
    }
    for fragment in [
        "sink(&g_2000 + 1)",
        "sink(&g_2000[0])",
        "sink(x &g_2000)",
        "sink(x ? y, &g_2000, z : t)",
        "UINT64_C(&g_2000)",
    ] {
        let text = format!("void f(void) {{ {fragment}; }}");
        let name = fragment.split_once('(').unwrap().0;
        unchanged(&line(&text, &[(name, 1), ("(", 0), ("&g_2000", 0x2000)]));
    }
}

#[test]
fn exceeding_either_address_budget_leaves_the_previous_header() {
    for (count, distinct) in [(64, true), (4096, false)] {
        let mut text = String::from("uint64_t f(void) { uint64_t v1; ");
        let mut marks = Vec::new();
        marks.push((String::from("v1"), 0));
        for i in 0..=count {
            let address = if distinct { 0x1000 + i } else { 0x1000 };
            let span = format!("(uint64_t)&g_{address:x}");
            text.push_str(&format!("v1 = {span}; "));
            marks.push((String::from("v1"), 0));
            marks.push((span, address));
            if i + 1 >= count {
                let source = format!("{text}return v1; }}");
                let marks: Vec<_> = marks.iter().map(|(s, a)| (s.as_str(), *a)).collect();
                let row = line(&source, &marks);
                if i < count {
                    assert!(header(&row, "x86_64").contains("#define g_1000 "));
                } else {
                    unchanged(&row);
                }
            }
        }
    }
}

/// The tokens tell an intrinsic from a function with two underscores. An
/// address in the comment neither needs the macro nor rules it out.
#[test]
fn an_address_in_the_comment_of_a_call_leaves_the_macro_alone() {
    let line = line(
        "void f() { __sink(&g_3000, x8=(uint64_t)&g_3000); __op(x2=1); }",
        &[
            ("__sink", 0x1000),
            ("(", 0),
            ("&g_3000", 0x3000),
            ("(uint64_t)&g_3000", 0x3000),
            ("__op", 0),
        ],
    );
    let text = format!("{}\n", line.text);
    let out = render(&answer(&text), "aarch64", std::slice::from_ref(&line)).unwrap();
    assert!(out.contains("#define g_3000 "), "{out}");
    assert!(
        out.ends_with("{ __sink(&g_3000 /* x8 = (uint64_t)&g_3000 */); __op(x2=1); }\n"),
        "{out}"
    );
}
