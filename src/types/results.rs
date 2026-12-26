//! What `return` gives under a header whose result is declared.
//!
//! The text without types returns the register: `return v1;` of a function
//! that is `uint32_t`, or `return /*double*/ v1;` for the low part of a
//! floating-point register, whose value is a whole number with those bits
//! (docs/pseudocode-semantics.md). Under `double f()` C converts that
//! number, so the text says `return zw_as_double(v1);`. Under a declaration
//! with more bits than the text returns (`long long f()` in 32-bit code
//! that shows one of its two registers) nothing brings the rest back, and
//! the answer says so.

use super::values::{Kind, matching};
use crate::decompile::{SourceLine, tokens::TokenKind};

const FEWER: &str =
    "the text returns fewer bits than the declared result has; the others are not shown";
const ELSEWHERE: &str = "the declared result is a floating-point number, and the text returns a register that is not known to hold it";
const NOTHING: &str = "the declaration has a result, and the text returns none";
const ENDS: &str = "the declaration has a result, and the text ends without returning one";
/// What the engine writes where no caller reads the value.
pub(super) const SAID: &str = "the return value is not shown";

/// The result of a function, by its declaration and by its code.
#[derive(Clone, Copy, Debug)]
pub(super) struct Results {
    pub declared: Kind,
    /// The type in the header of the code; None for `void`.
    pub stored: Option<Kind>,
    /// Whether the registers of whole numbers hold a floating-point result,
    /// where that is known.
    pub core: Option<bool>,
    /// The bits of such a register.
    pub register: u32,
    /// The text says itself that it leaves the value out.
    pub said: bool,
    /// The declared result has something in it, which an empty class of C++
    /// has not.
    pub members: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Returned {
    Same,
    /// The value has the bits of a floating-point number of this size.
    Bits(u32),
    /// The function called through a pointer gives a number of this size.
    Called(u32),
    Missing(&'static str),
}

/// One `return` of a line.
#[derive(Clone, Copy, Debug)]
pub(super) struct Return<'a> {
    /// The end of the word.
    pub word: usize,
    /// The start of the value, behind its note.
    pub start: usize,
    /// The semicolon.
    pub end: usize,
    /// The bits of a floating-point register the value is: 64 for
    /// `/*double*/`.
    note: Option<u32>,
    value: &'a str,
    /// A call and nothing else: it gives what the called function gives.
    call: bool,
    /// The result type in the cast of the pointer that a call goes through
    /// whose result is this one's: a tail call, where the called function
    /// returns for this one, or one with a note of the register it is in.
    pub through: Option<(usize, usize)>,
    /// No statement: the closing brace the code returns behind.
    pub closing: bool,
}

/// The returns of a line.
pub(super) fn returns(line: &SourceLine) -> Vec<Return<'_>> {
    let text = line.text.as_str();
    let mut found = Vec::new();
    // The printer leaves out a last `return;`; the brace then is a token
    // that has the place of the return.
    if text == "}" && !line.tokens.is_empty() {
        found.push(Return {
            word: 0,
            start: 0,
            end: 0,
            note: None,
            value: "",
            call: false,
            through: None,
            closing: true,
        });
        return found;
    }
    let mut from = 0;
    while let Some(at) = code(text, from, |rest| rest.starts_with(b"return")) {
        let word = at + "return".len();
        from = word;
        let in_name = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
        let bytes = text.as_bytes();
        if at > 0 && in_name(&bytes[at - 1]) || bytes.get(word).is_some_and(in_name) {
            continue;
        }
        let Some(end) = code(text, word, |rest| rest[0] == b';') else {
            break;
        };
        from = end;
        let mut value = text[word..end].trim_start();
        let mut note = None;
        if let Some((name, rest)) = value
            .strip_prefix("/*")
            .and_then(|rest| rest.split_once("*/"))
            && let Some(bits) = lane(name)
        {
            note = Some(bits);
            value = rest.trim_start();
        }
        let start = end - value.len();
        found.push(Return {
            word,
            start,
            end,
            note,
            value: value.trim_end(),
            call: call(line, start, value),
            through: (note.is_some() || text[end..].starts_with("; /* tail call"))
                .then(|| through(value.trim_end()))
                .flatten()
                .map(|(from, to)| (start + from, start + to)),
            closing: false,
        });
    }
    found
}

/// The bits a note on a value in a floating-point register stands for: of
/// `/*xmm0*/` and `/*v0*/` all, of `/*d0*/` and `/*s0*/` as many as it has.
fn lane(name: &str) -> Option<u32> {
    let register = |prefix: &str| {
        let number = name.strip_prefix(prefix)?;
        let number = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
        number.then_some(())
    };
    match name {
        "float" => Some(32),
        "double" => Some(64),
        _ if register("xmm").or(register("v")).is_some() => Some(128),
        _ if register("d").is_some() => Some(64),
        _ if register("s").is_some() => Some(32),
        _ => None,
    }
}

/// The first place from `at` on where `found` holds, outside of comments
/// and literals.
fn code(text: &str, mut at: usize, found: impl Fn(&[u8]) -> bool) -> Option<usize> {
    let bytes = text.as_bytes();
    while at < bytes.len() {
        let rest = &bytes[at..];
        if found(rest) {
            return Some(at);
        }
        at += match rest {
            [b'/', b'/', ..] => return None,
            [b'/', b'*', ..] => text[at..].find("*/")? + 2,
            // An apostrophe alone may be a part of a name.
            [quote @ (b'"' | b'\''), after @ ..]
                if *quote == b'"' || after.iter().take(12).any(|byte| byte == quote) =>
            {
                let mut end = 1;
                while *rest.get(end)? != *quote {
                    end += if rest[end] == b'\\' { 2 } else { 1 };
                }
                end + 1
            }
            _ => 1,
        };
    }
    None
}

/// Whether `value` at `start` is the call of a function by its name.
fn call(line: &SourceLine, start: usize, value: &str) -> bool {
    let named = line.tokens.iter().find(|token| {
        token.start as usize == start
            && matches!(token.kind, TokenKind::Function | TokenKind::Import)
    });
    let Some(open) = named.map(|token| usize::from(token.len)) else {
        return false;
    };
    if !value.get(open..).is_some_and(|rest| rest.starts_with('(')) {
        return false;
    }
    let after = matching(value, open).map(|end| value[end..].trim());
    after.is_some_and(|after| after.is_empty() || after.starts_with("/*") && after.ends_with("*/"))
}

/// The place of the type in `value`, `(((uint64_t (*)())x1)(x0))`.
fn through(value: &str) -> Option<(usize, usize)> {
    let (mut from, mut to) = (0, value.len());
    while value[from..to].starts_with("((") && matching(&value[from..to], 0) == Some(to - from) {
        (from, to) = (from + 1, to - 1);
    }
    let value = value[from..to].trim_end();
    let name = value.strip_prefix("((")?;
    let name = &name[..name.find(" (*)())")?];
    let pointer = matching(value, 0)?;
    let end = value[pointer..].starts_with('(').then_some(pointer)?;
    let after = value[matching(value, end)?..].trim();
    let alone = after.is_empty() || after.starts_with("/*") && after.ends_with("*/");
    let word =
        name.starts_with("uint") && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    (alone && word).then_some((from + 2, from + 2 + name.len()))
}

impl Results {
    pub(super) fn of(&self, one: &Return) -> Returned {
        if one.value.is_empty() {
            // A structure that comes back through an address is no declared
            // result here: its header has the address.
            let result = match self.declared {
                Kind::Unknown => false,
                Kind::Object => self.members,
                _ => true,
            };
            return match one.closing {
                _ if self.stored.is_some() || !result || self.said => Returned::Same,
                true => Returned::Missing(ENDS),
                false => Returned::Missing(NOTHING),
            };
        }
        if one.call {
            return Returned::Same;
        }
        if let Kind::Float(bits @ (32 | 64)) = self.declared
            && one.through.is_some()
            && one.note.is_none_or(|lane| lane >= bits)
        {
            return Returned::Called(bits);
        }
        let stored = match self.stored {
            Some(Kind::Int { bits, .. }) => Some(bits),
            Some(Kind::Pointer) => Some(self.register),
            _ => None,
        };
        match self.declared {
            Kind::Float(bits) => self.float(bits, stored, one),
            Kind::Int { bits, .. }
                if bits > self.register && stored.is_some_and(|stored| stored < bits) =>
            {
                Returned::Missing(FEWER)
            }
            _ => Returned::Same,
        }
    }

    fn float(&self, bits: u32, stored: Option<u32>, one: &Return) -> Returned {
        let has = match (one.note, self.stored) {
            (Some(lane), _) => lane,
            (None, Some(Kind::Float(stored))) if stored == bits => return Returned::Same,
            (None, _) => match stored {
                Some(stored) if self.core == Some(true) => stored,
                Some(stored) if self.core.is_none() && stored < bits => stored,
                _ => return Returned::Missing(ELSEWHERE),
            },
        };
        match bits {
            _ if has < bits => Returned::Missing(FEWER),
            // It has no bit set in either.
            _ if one.value == "0" => Returned::Same,
            32 | 64 => Returned::Bits(bits),
            _ => Returned::Missing(ELSEWHERE),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::origin::Basis;
    use crate::decompile::tokens::Token;

    fn token(start: usize, len: u16, kind: TokenKind) -> Token {
        Token {
            start: start as u32,
            len,
            kind,
            origin: 0,
            basis: Basis::Derived,
            origin_truncated: false,
            entity: None,
            assumption: None,
        }
    }

    fn line(text: &str) -> SourceLine {
        let mut tokens = Vec::new();
        if let Some(at) = text.find("sub_") {
            tokens.push(token(at, 8, TokenKind::Function));
        }
        SourceLine {
            text: text.to_owned(),
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens,
        }
    }

    fn whole(bits: u32) -> Kind {
        Kind::Int {
            bits,
            signed: Some(false),
        }
    }

    fn judged(results: &Results, text: &str) -> Vec<Returned> {
        let line = line(text);
        returns(&line).iter().map(|one| results.of(one)).collect()
    }

    #[test]
    fn a_return_is_found_outside_of_comments_and_strings() {
        let line = line("    if (a) return \"return b;\" /* c; */; return; /* return d; */");
        let found = returns(&line);
        let values: Vec<_> = found.iter().map(|one| one.value).collect();
        assert_eq!(values, ["\"return b;\" /* c; */", ""]);
        for text in ["    returned = 1;", "    v1 = p->returns;", "    return 'a"] {
            assert!(returns(&self::line(text)).is_empty(), "{text}");
        }
    }

    /// 64-bit code returns a `double` in a register of its own.
    #[test]
    fn a_floating_point_result_keeps_its_bits() {
        let mut results = Results {
            declared: Kind::Float(64),
            stored: Some(whole(64)),
            core: Some(false),
            register: 64,
            said: false,
            members: false,
        };
        for (text, expected) in [
            ("return /*double*/ v1;", Returned::Bits(64)),
            ("return /*xmm0*/ v1;", Returned::Bits(64)),
            ("return /*xmm0*/ 0;", Returned::Same),
            ("return /*float*/ v1;", Returned::Missing(FEWER)),
            (
                "return sub_2000(v1) /* arguments inferred */;",
                Returned::Same,
            ),
            ("return sub_2000(v1) + 1;", Returned::Missing(ELSEWHERE)),
            ("return /*?*/ v1;", Returned::Missing(ELSEWHERE)),
            ("return v1;", Returned::Missing(ELSEWHERE)),
            ("return 0;", Returned::Missing(ELSEWHERE)),
        ] {
            assert_eq!(judged(&results, text), [expected], "{text}");
        }
        // The text has the type itself.
        results.stored = Some(Kind::Float(64));
        assert_eq!(judged(&results, "return v1;"), [Returned::Same]);
        results.declared = Kind::Float(80);
        assert_eq!(
            judged(&results, "return /*xmm0*/ v1;"),
            [Returned::Missing(ELSEWHERE)]
        );
    }

    /// What a tail call goes to returns for this function.
    #[test]
    fn a_tail_call_through_a_pointer_has_the_declared_result() {
        let mut results = Results {
            declared: Kind::Float(64),
            stored: Some(whole(64)),
            core: Some(false),
            register: 64,
            said: false,
            members: false,
        };
        let called = Returned::Called(64);
        let missing = Returned::Missing(ELSEWHERE);
        for (text, expected) in [
            (
                "return (((uint64_t (*)())*(uint64_t*)(r->type + 0x30))(r->state)); /* tail call */",
                called,
            ),
            (
                "return (((uint64_t (*)())x1)(0) /* arguments inferred */); /* tail call */",
                called,
            ),
            (
                "return ((uint32_t (*)())r3)(arm_r0); /* tail call */",
                called,
            ),
            // The code reads its result in a floating-point register.
            (
                "return /*double*/ (((uint64_t (*)())rax)(rdi) /* arguments inferred */); /* tail call */",
                called,
            ),
            ("return /*double*/ ((uint64_t (*)())rax)(rdi);", called),
            (
                "return /*float*/ ((uint64_t (*)())rax)(rdi);",
                Returned::Missing(FEWER),
            ),
            (
                "return /*double*/ ((uint64_t (*)())rax)(rdi) + 1;",
                Returned::Bits(64),
            ),
            // It comes back here, and may leave whatever it wants.
            ("return ((uint64_t (*)())x1)(0);", missing),
            (
                "return ((uint64_t (*)())x1)(0) + 1; /* tail call */",
                missing,
            ),
            ("return ((struct s *(*)())x1)(0); /* tail call */", missing),
            ("return ((uint64_t (*)())x1); /* tail call */", missing),
            ("return ((uint64_t (*)())x1)(0; /* tail call */", missing),
        ] {
            assert_eq!(judged(&results, text), [expected], "{text}");
            if expected == called {
                let line = line(text);
                let (start, end) = returns(&line)[0].through.unwrap();
                assert!(line.text[start..end].starts_with("uint"), "{text}");
                assert!(line.text[end..].starts_with(" (*)())"), "{text}");
            }
        }
        // A whole number is one under each of these types.
        results.declared = whole(32);
        let text = "return ((uint64_t (*)())x1)(0); /* tail call */";
        assert_eq!(judged(&results, text), [Returned::Same]);
    }

    /// 32-bit ARM code: two registers for eight bytes.
    #[test]
    fn half_of_a_result_is_not_the_result() {
        let mut results = Results {
            declared: whole(64),
            stored: Some(whole(32)),
            core: Some(true),
            register: 32,
            said: false,
            members: false,
        };
        assert_eq!(judged(&results, "return v1;"), [Returned::Missing(FEWER)]);
        assert_eq!(judged(&results, "return sub_2000();"), [Returned::Same]);
        results.declared = Kind::Float(64);
        for core in [Some(true), None] {
            results.core = core;
            assert_eq!(judged(&results, "return v1;"), [Returned::Missing(FEWER)]);
        }
        results.declared = Kind::Float(32);
        assert_eq!(
            judged(&results, "return v1;"),
            [Returned::Missing(ELSEWHERE)]
        );
        results.core = Some(true);
        assert_eq!(judged(&results, "return v1;"), [Returned::Bits(32)]);
        results.declared = Kind::Float(64);
        results.stored = Some(whole(64));
        assert_eq!(judged(&results, "return v1;"), [Returned::Bits(64)]);
        // A result of one register.
        results.declared = Kind::Pointer;
        results.stored = Some(whole(32));
        assert_eq!(judged(&results, "return v1;"), [Returned::Same]);
    }

    /// The text that has both registers says so in its own header.
    #[test]
    fn a_result_of_two_registers_that_is_returned_whole_is_the_result() {
        let mut results = Results {
            declared: whole(64),
            stored: Some(whole(64)),
            core: Some(true),
            register: 32,
            said: false,
            members: false,
        };
        let text = "return v1 | (uint64_t)v2 << 0x20;";
        assert_eq!(judged(&results, text), [Returned::Same]);
        results.declared = Kind::Float(64);
        assert_eq!(judged(&results, text), [Returned::Bits(64)]);
        // `__int128` of 64-bit code.
        results = Results {
            declared: whole(128),
            stored: Some(whole(128)),
            core: Some(false),
            register: 64,
            said: false,
            members: false,
        };
        let text = "return zw_pair(rdi, rsi);";
        assert_eq!(judged(&results, text), [Returned::Same]);
        results.stored = Some(whole(64));
        let text = "return rdi;";
        assert_eq!(judged(&results, text), [Returned::Missing(FEWER)]);
    }

    #[test]
    fn a_result_that_is_not_returned_is_missing() {
        let mut results = Results {
            declared: whole(32),
            stored: None,
            core: Some(false),
            register: 64,
            said: false,
            members: false,
        };
        let text = "if (v1) return;";
        assert_eq!(judged(&results, text), [Returned::Missing(NOTHING)]);
        // The brace the code returns behind, and one it does not reach.
        let mut brace = line("}");
        assert!(returns(&brace).is_empty());
        brace.tokens.push(token(0, 1, TokenKind::Keyword));
        let at_end = |results: &Results| results.of(&returns(&brace)[0]);
        assert_eq!(at_end(&results), Returned::Missing(ENDS));
        results.said = true;
        assert_eq!(judged(&results, text), [Returned::Same]);
        assert_eq!(at_end(&results), Returned::Same);
        results.said = false;
        results.declared = Kind::Unknown;
        assert_eq!(judged(&results, text), [Returned::Same]);
        assert_eq!(at_end(&results), Returned::Same);
        // A structure in registers, and an empty class of C++.
        results.declared = Kind::Object;
        assert_eq!(judged(&results, text), [Returned::Same]);
        assert_eq!(at_end(&results), Returned::Same);
        results.members = true;
        assert_eq!(judged(&results, text), [Returned::Missing(NOTHING)]);
        assert_eq!(at_end(&results), Returned::Missing(ENDS));
        // Where the code returns a value of its own the header says so.
        results.stored = Some(whole(64));
        assert_eq!(judged(&results, text), [Returned::Same]);
    }
}
