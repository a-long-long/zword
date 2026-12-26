//! `return <value>;` under a header that says `void`.
//!
//! The text without types shows what the code leaves in the register of a
//! result. Where a declaration of the function says that it has none, that
//! is no value the function gives back, and C refuses the statement. The
//! value goes; what it does stays, as a statement of its own.

use std::ops::Range;

use super::{
    present::{LineEdit, MAX_LISTED},
    values::matching,
};
use crate::decompile::{
    SourceLine,
    tokens::{EntityRef, Token, TokenKind},
};

/// The body of a function without a result.
pub(super) struct Body {
    /// The lines without the parts that go: spaces stand there.
    pub lines: Vec<SourceLine>,
    /// By the index of the line.
    pub edits: Vec<(usize, LineEdit)>,
    /// The returns that had a value.
    pub count: usize,
    /// Those whose value reads memory, which is still done.
    pub reads: Vec<String>,
    pub read_count: usize,
}

/// None where every return is without a value already.
pub(super) fn body(lines: &[SourceLine]) -> Option<Body> {
    let mut found: Option<Body> = None;
    for (index, line) in lines.iter().enumerate() {
        if line.text == "}" {
            // The exception routines behind the body return for themselves.
            break;
        }
        if !line.text.contains("return ") {
            continue;
        }
        let code = mask(&line.text);
        let mut from = 0;
        while let Some(one) = statement(line, &code, from) {
            from = one.end + 1;
            let last = one.at == 4
                && code[..one.at].iter().all(u8::is_ascii_whitespace)
                && code[from..].iter().all(u8::is_ascii_whitespace)
                && near(lines[index + 1..].iter()) == Some("}");
            let before = match code[..one.at].trim_ascii_end() {
                b"" => near(lines[..index].iter().rev()).map_or(Vec::new(), mask),
                before => before.to_vec(),
            };
            let before = before.trim_ascii_end();
            let braces = before.ends_with(b")") || before.ends_with(b"else");
            let body = found.get_or_insert_with(|| Body {
                lines: lines.to_vec(),
                edits: Vec::new(),
                count: 0,
                reads: Vec::new(),
                read_count: 0,
            });
            body.count += 1;
            if one.reads {
                body.read_count += 1;
                if body.reads.len() < MAX_LISTED {
                    body.reads.push(line.text[one.at..=one.end].to_owned());
                }
            }
            let shown = &mut body.lines[index];
            for (gone, text) in one.parts(braces && one.kept.is_some(), last) {
                let edit = LineEdit {
                    start: gone.start,
                    end: gone.end,
                    was: line.text[gone.clone()].to_owned(),
                    text,
                    kind: "void_return",
                    declared: None,
                };
                shown.tokens.retain(|token| {
                    let start = token.start as usize;
                    start < gone.start || start >= gone.end
                });
                // The semicolon still ends the statement.
                let blank = gone.start..gone.end.min(one.end);
                let spaces = " ".repeat(blank.len());
                shown.text.replace_range(blank, &spaces);
                if edit.text != edit.was {
                    body.edits.push((index, edit));
                }
            }
        }
    }
    found
}

/// The text of the first line that has one.
fn near<'a>(lines: impl Iterator<Item = &'a SourceLine>) -> Option<&'a str> {
    let mut texts = lines.map(|line| line.text.trim_end());
    texts.find(|text| !text.is_empty())
}

/// One `return <value>;` of a line.
struct Statement {
    at: usize,
    /// Its semicolon.
    end: usize,
    /// What stays of the value, and how: a call alone is a statement.
    kept: Option<(Range<usize>, Wrap)>,
    reads: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrap {
    None,
    Cast,
    Brackets,
}

impl Statement {
    /// The parts that go, with what stands there instead.
    fn parts(&self, braces: bool, last: bool) -> Vec<(Range<usize>, String)> {
        let Some((kept, wrap)) = &self.kept else {
            return vec![(self.at..self.end, "return".to_owned())];
        };
        let open = if braces { "{ " } else { "" };
        let (cast, close) = match wrap {
            Wrap::None => ("", ""),
            Wrap::Cast => ("(void)", ""),
            Wrap::Brackets => ("(void)(", ")"),
        };
        let after = match (last, braces) {
            (true, false) => "",
            (_, false) => " return;",
            (_, true) => " return; }",
        };
        vec![
            (self.at..kept.start, format!("{open}{cast}")),
            (kept.end..self.end + 1, format!("{close};{after}")),
        ]
    }
}

/// The first `return <value>;` behind `from`.
fn statement(line: &SourceLine, code: &[u8], from: usize) -> Option<Statement> {
    let word = b"return ";
    let mut at = from;
    loop {
        at += code
            .get(at..)?
            .windows(word.len())
            .position(|part| part == word)?;
        let before = at.checked_sub(1).map(|before| code[before]);
        let value = at + word.len();
        let end = value + end_of_statement(&code[value..])?;
        if !before.is_some_and(|byte| in_name(byte) || matches!(byte, b'.' | b'>'))
            && !code[value..end].trim_ascii().is_empty()
        {
            return Some(judge(line, code, at, value, end));
        }
        at = value;
    }
}

fn judge(line: &SourceLine, code: &[u8], at: usize, value: usize, end: usize) -> Statement {
    let start = value + code[value..end].len() - code[value..end].trim_ascii_start().len();
    let stop = start + line.text[start..end].trim_end().len();
    let whole = effects(line, code, start..stop);
    let reads = whole.reads;
    // One call, and nothing around it that does something or decides
    // whether it is made.
    if let [call] = whole.calls.as_slice()
        && !(whole.does || whole.reads || whole.decides)
    {
        let mut kept = call.clone();
        // `/* arguments inferred */` belongs to the call.
        let rest = &line.text[kept.end..stop];
        if rest.trim_start().starts_with("/*")
            && let Some(note) = rest.find("*/")
        {
            kept.end += note + 2;
        }
        return Statement {
            at,
            end,
            kept: Some((kept, Wrap::None)),
            reads,
        };
    }
    let does = whole.does || !whole.calls.is_empty();
    let wrap = match (does, whole.joined) {
        (true, false) => Wrap::None,
        (true, true) if whole.assigns => Wrap::None,
        (false, false) => Wrap::Cast,
        (_, true) => Wrap::Brackets,
    };
    Statement {
        at,
        end,
        kept: (does || reads).then_some((start..stop, wrap)),
        reads,
    }
}

#[derive(Default)]
pub(super) struct Effects {
    /// The calls of a function the text names, without those in their
    /// arguments.
    calls: Vec<Range<usize>>,
    /// A call through a pointer, a store, or a division that can fault.
    does: bool,
    /// The store is the whole value.
    assigns: bool,
    reads: bool,
    /// A part is only evaluated on a condition.
    decides: bool,
    /// Parts joined by an operator.
    joined: bool,
}

impl Effects {
    /// Leaving the value out changes nothing.
    pub fn nothing(&self) -> bool {
        self.calls.is_empty() && !self.does && !self.reads
    }
}

/// What the evaluation of `range` does.
pub(super) fn effects(line: &SourceLine, code: &[u8], range: Range<usize>) -> Effects {
    let mut found = Effects::default();
    let token_at = |at: usize| {
        let mut tokens = line.tokens.iter();
        tokens.find(|token| token.start as usize == at && token.len > 0)
    };
    let end_of = |token: &Token| token.start as usize + usize::from(token.len);
    let named = |at: usize| {
        line.tokens.iter().find(|token| {
            let function = matches!(
                token.kind,
                TokenKind::Function | TokenKind::Import | TokenKind::Intrinsic
            );
            function && end_of(token) == at && token.start as usize >= range.start
        })
    };
    let byte = |at: usize| code.get(at).copied().filter(|_| at < range.end);
    // The brackets that are open, and where the last one that closed began.
    let (mut open, mut group) = (Vec::new(), None);
    let mut at = range.start;
    while at < range.end {
        let before = (at > range.start).then(|| code[at - 1]);
        if let Some(token) = token_at(at) {
            let end = end_of(token);
            match (token.kind, token.entity) {
                // The stars and brackets of a type are no operators.
                (TokenKind::Type, _) if end <= range.end => {
                    at = end;
                    continue;
                }
                (TokenKind::Global, Some(EntityRef::Address { .. })) => {
                    let address = code[at] == b'&' || before == Some(b'&');
                    found.reads |= !address && byte(end) != Some(b'(');
                }
                _ => {}
            }
        }
        let next = byte(at + 1);
        match code[at] {
            b'(' => {
                let of_type = line.tokens.iter().any(|token| match token.kind {
                    // `*(uint32_t*)` is one token.
                    TokenKind::Type | TokenKind::Operator if end_of(token) == at => true,
                    TokenKind::Type => {
                        let stars = code.get(end_of(token)..at.saturating_sub(1));
                        group.is_some_and(|group| group + 1 == token.start as usize)
                            && stars.is_some_and(|s| s.iter().all(|c| matches!(c, b'*' | b' ')))
                    }
                    _ => false,
                });
                let called = before.is_some_and(|byte| {
                    in_name(byte) || matches!(byte, b'>' | b']' | b'}') || byte == b')' && !of_type
                });
                if called {
                    let end = matching(&line.text, at).filter(|end| *end <= range.end);
                    if let (Some(name), Some(end)) = (named(at), end) {
                        found.calls.push(name.start as usize..end);
                        at = end;
                        continue;
                    }
                    found.does = true;
                }
                open.push(at);
            }
            b'[' => {
                found.reads = true;
                open.push(at);
            }
            b')' | b']' => group = open.pop(),
            b'-' if next == Some(b'>') => {
                found.reads = true;
                at += 1;
            }
            b'+' | b'-' if next == Some(code[at]) => {
                found.does = true;
                at += 1;
            }
            b'=' if next == Some(b'=') => at += 1,
            b'=' => {
                // `<=` and `>=` compare, `<<=` and `>>=` store.
                let shift = at >= 2 && before == Some(code[at - 2]);
                let store = match before {
                    Some(b'!') => false,
                    Some(b'<' | b'>') => shift,
                    _ => true,
                };
                found.does |= store;
                found.assigns |= store && open.is_empty();
            }
            b'/' | b'%' => found.does |= !divides_safely(&code[at + 1..range.end]),
            // A product has spaces around its sign.
            b'*' if !matches!(next, None | Some(b' ' | b')' | b'*')) => found.reads = true,
            b'?' => found.decides = true,
            b'&' | b'|' if next == Some(code[at]) => {
                found.decides = true;
                at += 1;
            }
            b' ' if open.is_empty() => {
                found.joined |= !code[at..range.end].trim_ascii().is_empty();
            }
            _ => {}
        }
        at += 1;
    }
    found
}

/// Whether what follows the sign of a division is a number other than 0.
fn divides_safely(code: &[u8]) -> bool {
    let code = code.trim_ascii_start();
    let word = code.split(|byte| !in_name(*byte)).next().unwrap_or(&[]);
    word.first().is_some_and(u8::is_ascii_digit)
        && word.iter().any(|byte| matches!(byte, b'1'..=b'9'))
}

fn in_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || !byte.is_ascii()
}

/// Where the semicolon of a statement is.
fn end_of_statement(code: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    code.iter().position(|byte| {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        *byte == b';' && depth == 0
    })
}

/// The line without what its comments and strings say, at the same places.
pub(super) fn mask(text: &str) -> Vec<u8> {
    let mut code = text.as_bytes().to_vec();
    let mut at = 0;
    while at < code.len() {
        let rest = &code[at..];
        let (end, fill) = match rest {
            [b'/', b'/', ..] => (code.len(), b' '),
            [b'/', b'*', ..] => (
                text[at..].find("*/").map_or(code.len(), |n| at + n + 2),
                b' ',
            ),
            // An apostrophe alone may be a part of a name.
            [quote @ (b'"' | b'\''), after @ ..]
                if *quote == b'"' || after.iter().take(12).any(|byte| byte == quote) =>
            {
                let mut end = 1;
                while rest.get(end).is_some_and(|byte| byte != quote) {
                    end += if rest[end] == b'\\' { 2 } else { 1 };
                }
                ((at + end + 1).min(code.len()), b'_')
            }
            _ => {
                at += 1;
                continue;
            }
        };
        code[at..end].fill(fill);
        at = end;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::origin::Basis;

    fn line(text: &str) -> SourceLine {
        let mut tokens = Vec::new();
        for (part, kind) in [
            ("*(uint32_t*)", TokenKind::Operator),
            ("(uint32_t)", TokenKind::Type),
            ("struct item", TokenKind::Type),
            ("__rdtsc", TokenKind::Intrinsic),
            ("sub_10", TokenKind::Function),
            ("sub_20", TokenKind::Function),
            ("g_30", TokenKind::Global),
        ] {
            let named = matches!(kind, TokenKind::Function | TokenKind::Global);
            tokens.extend(text.match_indices(part).map(|(start, _)| Token {
                start: start as u32,
                len: part.len() as u16,
                kind,
                origin: 0,
                basis: Basis::Derived,
                origin_truncated: false,
                entity: named.then_some(EntityRef::Address { address: 0x30 }),
                assumption: None,
            }));
        }
        SourceLine {
            text: text.to_owned(),
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens,
        }
    }

    /// The lines with their edits, and the reads that stay.
    fn shown(texts: &[&str]) -> (Vec<String>, Vec<String>) {
        let lines: Vec<_> = texts.iter().map(|text| line(text)).collect();
        let mut shown: Vec<_> = texts.iter().map(|text| (*text).to_owned()).collect();
        let Some(body) = body(&lines) else {
            return (shown, Vec::new());
        };
        for (index, edit) in body.edits.iter().rev() {
            assert_eq!(shown[*index][edit.start..edit.end], edit.was);
            shown[*index].replace_range(edit.start..edit.end, &edit.text);
        }
        for (line, stored) in body.lines.iter().zip(&lines) {
            // What is left for the other edits is at its place.
            assert_eq!(line.text.len(), stored.text.len());
            let blank = |token: &Token| line.text[token.start as usize..].starts_with(' ');
            assert!(!line.tokens.iter().any(blank), "{}", line.text);
        }
        assert_eq!(body.read_count, body.reads.len());
        (shown, body.reads)
    }

    #[test]
    fn a_value_goes_and_what_it_does_stays() {
        for (stored, expected, reads) in [
            ("return v1;", "return;", false),
            ("return (uint32_t)v1 + 1;", "return;", false),
            ("return rsp - 0x10;", "return;", false),
            ("return \"a;b\";", "return;", false),
            ("return &g_30;", "return;", false),
            ("return v1; /* rax */", "return; /* rax */", false),
            // A call is a statement.
            (
                "return sub_10(v1, sub_20(v2));",
                "sub_10(v1, sub_20(v2)); return;",
                false,
            ),
            (
                "return (uint32_t)sub_10(v1) + 1;",
                "sub_10(v1); return;",
                false,
            ),
            ("return __rdtsc();", "__rdtsc(); return;", false),
            (
                "return sub_10(*(uint32_t*)(v1)) /* arguments inferred */;",
                "sub_10(*(uint32_t*)(v1)) /* arguments inferred */; return;",
                false,
            ),
            // Through a pointer, more than one, or not always.
            ("return (v3(v1));", "(v3(v1)); return;", false),
            (
                "return ((uint64_t (*)())v3)(v1);",
                "((uint64_t (*)())v3)(v1); return;",
                false,
            ),
            (
                "return sub_10(v1) + sub_20(v2);",
                "(void)(sub_10(v1) + sub_20(v2)); return;",
                false,
            ),
            (
                "return v1 != 0 ? sub_10(v1) : 0;",
                "(void)(v1 != 0 ? sub_10(v1) : 0); return;",
                false,
            ),
            // A store, and a division, which can fault.
            ("return v1 = v2;", "v1 = v2; return;", false),
            ("return v1 / v2;", "(void)(v1 / v2); return;", false),
            ("return v1 % 0;", "(void)(v1 % 0); return;", false),
            ("return v1 / 0x10 + v2 % 10;", "return;", false),
            // A read of memory.
            ("return g_30;", "(void)g_30; return;", true),
            ("return v1->field_8;", "(void)v1->field_8; return;", true),
            ("return v1[2] + 1;", "(void)(v1[2] + 1); return;", true),
            (
                "return *(uint32_t*)(v1 + 8);",
                "(void)*(uint32_t*)(v1 + 8); return;",
                true,
            ),
            (
                "return *(struct item *)(v1 + 8);",
                "(void)*(struct item *)(v1 + 8); return;",
                true,
            ),
        ] {
            let stored = format!("        {stored}");
            let (lines, kept) = shown(&["    if (v1 == 0) {", &stored, "    }"]);
            assert_eq!(lines[1].trim_start(), expected);
            assert_eq!(!kept.is_empty(), reads, "{stored}");
        }
    }

    #[test]
    fn nothing_else_is_taken_for_a_return() {
        let texts = [
            "    return;",
            "    sub_10(\"return 1;\");",
            "    v1 = v2; /* return 1; */",
            "    __return_to(v1);",
            "    v1->return = 3;",
        ];
        let lines: Vec<_> = texts.iter().map(|text| line(text)).collect();
        assert!(body(&lines).is_none());
    }

    #[test]
    fn a_statement_stays_where_the_return_was() {
        let (lines, _) = shown(&[
            "    if (v1 == 0) return 0;",
            "    if (v1 == 1) return sub_10(v1);",
            "    else return sub_20(v1);",
            "    if (v1 == 2)",
            "        return sub_20(v1);",
            "    loop_1: return sub_20(v1);",
            "    return sub_10(v1); /* tail call */",
            "}",
        ]);
        assert_eq!(
            lines,
            [
                "    if (v1 == 0) return;",
                "    if (v1 == 1) { sub_10(v1); return; }",
                "    else { sub_20(v1); return; }",
                "    if (v1 == 2)",
                "        { sub_20(v1); return; }",
                "    loop_1: sub_20(v1); return;",
                // The end of the function.
                "    sub_10(v1); /* tail call */",
                "}",
            ]
        );
    }

    #[test]
    fn an_exception_routine_returns_for_itself() {
        let routine = [
            "uint64_t exception_continuation_20() {",
            "    return 0x1040;",
            "}",
        ];
        let mut texts = vec!["void sub_10() {", "    return v1;", "}"];
        texts.extend(routine);
        let (lines, _) = shown(&texts);
        assert_eq!(lines[1], "    return;");
        assert_eq!(lines[3..], routine);
    }
}
