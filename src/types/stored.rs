//! What the stored text of a function declares: the type of each name and
//! of the fields of its structures.
//!
//! The comparison of [`super::values`] needs the stored type of every place
//! it looks at. It is read from the declarations of the text itself, one
//! line after the other, so a long function can be given in pieces. A
//! declaration that is not read, or two that disagree, leave the name
//! without a type, and nothing is concluded for it.

use std::{cell::RefCell, collections::HashMap};

use super::{
    c::{self, Resolver},
    model::{Abi, DefKind, Encoding, MAX_NAME_BYTES, Ty},
};

/// Spellings of types that are kept with their result.
const MAX_SPELLINGS: usize = 4096;

#[derive(Debug, Default)]
pub(super) struct Declarations {
    /// By name, `tag.name` for a field, and `.name` for a field of any
    /// structure. None: two declarations disagree, or one was not read.
    types: HashMap<String, Option<Ty>>,
    header_read: bool,
    /// The structure whose definition the lines are in.
    inside: Option<String>,
}

/// The types a stored text writes, by their spelling.
#[derive(Default)]
pub(super) struct Spellings(RefCell<HashMap<String, Option<Ty>>>);

impl Spellings {
    pub(super) fn read(&self, text: &str, abi: &Abi, resolver: &dyn Resolver) -> Option<Ty> {
        if let Some(known) = self.0.borrow().get(text) {
            return known.clone();
        }
        let wide = |name: &str, signed| Ty::Base {
            name: name.to_owned(),
            size: 16,
            encoding: if signed {
                Encoding::Signed
            } else {
                Encoding::Unsigned
            },
        };
        // C has no such names, so its parser does not know them.
        let word = text.trim_end_matches(['*', ' ']);
        let ty = match word {
            "uint128_t" | "int128_t" => {
                let mut ty = wide(word, word == "int128_t");
                for _ in text[word.len()..].bytes().filter(|byte| *byte == b'*') {
                    ty = Ty::Pointer {
                        to: Box::new(ty),
                        size: abi.pointer_size,
                        reference: false,
                    };
                }
                Some(ty)
            }
            // The use-types layer's pointer to code.
            "code_ptr_t" if word == text => Some(Ty::Pointer {
                to: Box::new(Ty::Void),
                size: abi.pointer_size,
                reference: false,
            }),
            _ if text.len() > 4 * MAX_NAME_BYTES => None,
            _ => c::parse_type(text, abi, resolver).ok(),
        };
        let mut known = self.0.borrow_mut();
        if known.len() < MAX_SPELLINGS {
            known.insert(text.to_owned(), ty.clone());
        }
        ty
    }
}

impl Declarations {
    pub(super) fn name(&self, name: &str) -> Option<&Ty> {
        self.types.get(name)?.as_ref()
    }

    /// The type of a field of `struct tag`.
    pub(super) fn field(&self, tag: &str, name: &str) -> Option<&Ty> {
        self.name(&format!("{tag}.{name}"))
    }

    /// The type of a field `name`, where all structures that have one agree.
    pub(super) fn any_field(&self, name: &str) -> Option<&Ty> {
        self.field("", name)
    }

    /// Read the next line of the text.
    /// `read` gives the type of a spelling.
    pub(super) fn line(&mut self, text: &str, read: impl Fn(&str) -> Option<Ty>) {
        let line = without_comments(text);
        let line = line.trim();
        if let Some(rest) = line.strip_suffix('{') {
            let rest = rest.trim_end();
            let tag = rest.strip_prefix("typedef ").unwrap_or(rest);
            let tag = tag
                .strip_prefix("struct ")
                .or_else(|| tag.strip_prefix("union "))
                .filter(|tag| is_name(tag));
            if let Some(tag) = tag {
                self.inside = Some(tag.to_owned());
            } else if !self.header_read && !text.starts_with(' ') {
                self.header(rest, &read);
            }
            return;
        }
        if line.starts_with('}') {
            self.inside = None;
            return;
        }
        let Some(line) = line.strip_suffix(';') else {
            return;
        };
        let line = line.strip_prefix("extern ").unwrap_or(line);
        let Some((base, mut declarators)) = declaration(line) else {
            return;
        };
        // `return x;` and `goto L_1000;` are no declarations.
        let first = base.split(' ').next().unwrap_or("");
        if matches!(
            first,
            "return" | "goto" | "typedef" | "else" | "do" | "case"
        ) {
            return;
        }
        while let Some(part) = declarators {
            let (first, rest) = split_list(part);
            declarators = rest;
            self.declarator(base, first, &read);
        }
    }

    /// `T name(T a, T b)`.
    fn header(&mut self, text: &str, read: &impl Fn(&str) -> Option<Ty>) {
        let Some((_, list)) = text.strip_suffix(')').and_then(|text| text.split_once('(')) else {
            return;
        };
        self.header_read = true;
        let mut rest = Some(list);
        while let Some(part) = rest {
            let (first, more) = split_list(part);
            rest = more;
            if let Some((ty, name)) = split_name(first) {
                let ty = read(ty.trim());
                self.note(name, ty);
            }
        }
    }

    /// `*name`, `name[4]` or `name = x` behind the type `base`.
    fn declarator(&mut self, base: &str, text: &str, read: &impl Fn(&str) -> Option<Ty>) {
        let text = text.split_once(" = ").map_or(text, |(left, _)| left).trim();
        let name = text.trim_start_matches(['*', ' ']);
        let stars = text[..text.len() - name.len()].replace(' ', "");
        let (name, array) = match name.split_once('[') {
            Some((name, rest)) => (name, Some(rest)),
            None => (name, None),
        };
        if !is_name(name) {
            return;
        }
        let ty = if stars.is_empty() {
            read(base)
        } else {
            read(&format!("{base} {stars}"))
        };
        let ty = match array {
            None => ty,
            // The number of elements decides nothing here.
            Some(rest)
                if rest
                    .strip_suffix(']')
                    .is_some_and(|count| !count.contains(['[', ']'])) =>
            {
                ty.map(|of| Ty::Array {
                    of: Box::new(of),
                    count: None,
                })
            }
            Some(_) => None,
        };
        self.note(name, ty);
    }

    fn note(&mut self, name: &str, ty: Option<Ty>) {
        let mut put = |key: String| {
            self.types
                .entry(key)
                .and_modify(|known| {
                    if *known != ty {
                        *known = None;
                    }
                })
                .or_insert_with(|| ty.clone());
        };
        match &self.inside {
            Some(tag) => {
                put(format!("{tag}.{name}"));
                put(format!(".{name}"));
            }
            None => put(name.to_owned()),
        }
    }
}

/// The type words of a declaration and its declarators, when the text can
/// be one: two names in a row, or a name before a star and a name.
fn declaration(line: &str) -> Option<(&str, Option<&str>)> {
    let mut end = 0;
    for (index, word) in line.split(' ').enumerate() {
        let start = end + usize::from(index > 0);
        if !is_name(word) || line[start..].starts_with("= ") {
            break;
        }
        // The last name belongs to the declarator.
        let after = &line[start + word.len()..];
        if after.is_empty() || after.starts_with(" = ") {
            break;
        }
        end = start + word.len();
    }
    let rest = line.get(end..)?;
    let declarator = rest.strip_prefix(' ')?;
    (end > 0
        && declarator
            .trim_start_matches('*')
            .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
    .then_some((&line[..end], Some(declarator)))
}

/// The text before the last name, and that name.
fn split_name(text: &str) -> Option<(&str, &str)> {
    let start = text
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$')))
        .map_or(0, |at| at + 1);
    let name = &text[start..];
    (start > 0 && is_name(name)).then_some((&text[..start], name))
}

/// The first part of a list before a comma outside brackets, and the rest.
fn split_list(text: &str) -> (&str, Option<&str>) {
    let (mut depth, mut quoted, mut escaped) = (0i32, false, false);
    for (at, byte) in text.bytes().enumerate() {
        if quoted {
            quoted = escaped || byte != b'"';
            escaped = !escaped && byte == b'\\';
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b',' if depth == 0 => return (text[..at].trim(), Some(text[at + 1..].trim_start())),
            _ => {}
        }
    }
    (text.trim(), None)
}

fn is_name(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

/// The line without its comments. A string can hold what looks like one; a
/// declaration with an initial string is cut at the ` = ` before it.
fn without_comments(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("/*") && !text.contains("//") {
        return text.into();
    }
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    let mut quoted = false;
    while let Some(c) = rest.chars().next() {
        if quoted && c == '\\' {
            let skip = 1 + rest[1..].chars().next().map_or(0, char::len_utf8);
            out.push_str(&rest[..skip]);
            rest = &rest[skip..];
            continue;
        }
        if !quoted && rest.starts_with("//") {
            break;
        }
        if !quoted && rest.starts_with("/*") {
            rest = rest.find("*/").map_or("", |at| &rest[at + 2..]);
            continue;
        }
        quoted ^= c == '"';
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out.into()
}

/// The tag of a structure or union type.
pub(super) fn tag(ty: &Ty) -> Option<&str> {
    match ty {
        Ty::Named {
            kind: DefKind::Struct | DefKind::Union,
            name,
        } => Some(name),
        Ty::Qualified { ty, .. } => tag(ty),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::c::NoTypes;

    fn read(text: &str) -> Declarations {
        let spellings = Spellings::default();
        let mut found = Declarations::default();
        for line in text.lines() {
            found.line(line, |text| {
                spellings.read(text, &Abi::SYSV_X86_64, &NoTypes)
            });
        }
        found
    }

    fn shown(ty: Option<&Ty>) -> String {
        ty.map_or("-".to_owned(), |ty| c::render(ty, ""))
    }

    #[test]
    fn the_declarations_of_a_text_are_read() {
        let found = read(
            r#"// a note about uint8_t edi;
struct s_1000_1 {
    uint32_t field_0;
    uint8_t pad_4[4];
    struct s_1000_1 *field_8; /* inferred */
    double field_10;
};
uint32_t *sub_1000(struct s_1000_1 *rdi, uint32_t rsi, const char *rdx, /*?*/ uint64_t rcx) {
    extern uint32_t g_5000, g_5004;
    extern code_ptr_t g_6000;
    uint64_t local_28, local_30;
    uint8_t buf_418[0x400]; /* rsp - 0x418, inferred: ReadFile argument 1 */
    uint32_t v1 = f(rsi, 2) /* uint8_t v1 */;
    uint32_t *v2 = p + 1;
    const char *v3 = "a\", v4 = /* ;", *v8;
    uint128_t v5, *v9;
    v6 = v1;
    f(/*?*/ rcx, /*?*/ r8) /* arguments inferred */;
    if (v1 == 0) return v2;
    else return v2;
    goto L_1010;
    uint64_t v7 = 1; }
"#,
        );
        for (name, ty) in [
            ("rdi", "struct s_1000_1 *"),
            ("rsi", "uint32_t"),
            ("rdx", "const char *"),
            ("rcx", "uint64_t"),
            ("r8", "-"),
            ("g_5000", "uint32_t"),
            ("g_5004", "uint32_t"),
            ("g_6000", "void *"),
            ("local_28", "uint64_t"),
            ("local_30", "uint64_t"),
            ("buf_418", "uint8_t []"),
            ("v1", "uint32_t"),
            ("v2", "uint32_t *"),
            ("v3", "const char *"),
            ("v5", "uint128_t"),
            ("v9", "uint128_t *"),
            ("v8", "const char *"),
            ("v4", "-"),
            ("v6", "-"),
            ("L_1010", "-"),
            ("edi", "-"),
        ] {
            assert_eq!(shown(found.name(name)), ty, "{name}");
        }
        for (name, ty) in [
            ("field_0", "uint32_t"),
            ("field_8", "struct s_1000_1 *"),
            ("field_10", "double"),
            ("field_18", "-"),
        ] {
            assert_eq!(shown(found.field("s_1000_1", name)), ty, "{name}");
        }
        assert!(found.field("s_1000_2", "field_0").is_none());
        assert!(found.name("field_0").is_none());
    }

    #[test]
    fn two_declarations_that_disagree_leave_a_name_without_a_type() {
        let found = read(
            "void f(void) {\n    uint32_t v1;\n    uint64_t v1;\n    uint8_t v2;\n    uint8_t v2;\n}\n",
        );
        assert_eq!(shown(found.name("v1")), "-");
        assert_eq!(shown(found.name("v2")), "uint8_t");
        assert!(found.name("void").is_none());
    }

    /// Any bytes: no panic, and nothing is read that is not there.
    #[test]
    fn a_damaged_text_is_read_without_a_panic() {
        for text in [
            "",
            ";",
            " = ;",
            "{",
            "}",
            "(",
            ") {",
            "f() {",
            "a b(c",
            "a b(, , ) {",
            "uint32_t ;",
            "uint32_t *;",
            "uint32_t v1[;",
            "uint32_t v1[2][3];",
            "/*",
            "x /* y",
            "\"\\",
            "\"é\\é;",
            "struct  {",
            "uint32_t é = 1;",
            "uint32_t v1,;",
            "uint32_t , v1;",
            "const const;",
        ] {
            let found = read(text);
            assert!(
                found
                    .name("v1")
                    .is_none_or(|ty| shown(Some(ty)) == "uint32_t")
            );
        }
    }
}
