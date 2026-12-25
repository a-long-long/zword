//! Small, non-recursive scanner for the shapes the native printer emits.
//! Only the fixed vocabulary in state.rs can contribute declarations.
//! Every token, even a field or a label, can veto an address macro.
//! This does not check C expression syntax or try to infer types.

use std::collections::HashSet;
use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};

use super::{addresses::Addresses, state};

// The answer has its own 1 MiB limit. Also bound scratch space for a very
// long statement, very deep nesting or a stream of distinct identifiers.
const MAX_WORDS: usize = 65_536;
const MAX_DEPTH: usize = 4096;

fn identifier(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
}

fn token_len(text: &str) -> Result<usize> {
    let bytes = text.as_bytes();
    if matches!(bytes[0], b'"' | b'\'') {
        let mut i = 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'\n' | b'\r' => break,
                c if c == bytes[0] => {
                    ensure!(
                        i > 1 || c == b'"',
                        "--emit-c found an empty character literal"
                    );
                    return Ok(i + 1);
                }
                _ => i += 1,
            }
        }
        bail!("--emit-c found an unterminated literal");
    }
    if bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' {
        let len = bytes
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count();
        let word = &text[..len];
        ensure!(
            !matches!(word, "_Pragma" | "__pragma" | "asm" | "__asm" | "__asm__")
                && !matches!(word, "__declspec" | "_declspec")
                && !word.eq_ignore_ascii_case("__attribute")
                && !word.eq_ignore_ascii_case("__attribute__"),
            "--emit-c does not support compiler directives, attributes or assembly"
        );
        // GNU raw strings and digit separators would change which quotes
        // start a literal. Neither occurs in the printer's vocabulary.
        ensure!(
            !matches!(bytes.get(len), Some(b'"' | b'\'')) || matches!(word, "L" | "u" | "U" | "u8"),
            "--emit-c found an unsupported literal prefix"
        );
        return Ok(len);
    }
    ensure!(
        b"()[]{};.,+*/-%&|^~!<>=?:".contains(&bytes[0])
            && !matches!(
                bytes,
                [b'%', b':' | b'>', ..]
                    | [b'<', b'%' | b':', ..]
                    | [b':', b'>', ..]
                    | [b'?', b'?', ..]
            ),
        "--emit-c found a directive, alternate spelling or unsupported character"
    );
    Ok(if text.starts_with("->") { 2 } else { 1 })
}

// Translation-phase splicing happens even in comments and literals. The
// ??/ trigraph can also change whether the next quote ends a string.
fn check_lines(text: &str) -> Result<()> {
    ensure!(
        !text.contains("??/")
            && text.lines().all(|line| {
                !line.trim_end_matches([' ', '\t']).ends_with('\\')
                    && line
                        .chars()
                        .all(|c| c == '\t' || !zword::ident::hides_text(c))
            }),
        "--emit-c does not support line splicing or hidden characters"
    );
    Ok(())
}

fn header_name(name: &str) -> bool {
    if matches!(
        name,
        "bool" | "true" | "false" | "__bool_true_false_are_defined"
    ) || matches!(
        name,
        "size_t" | "wchar_t" | "ptrdiff_t" | "max_align_t" | "nullptr_t"
    ) || matches!(name, "NULL" | "offsetof" | "unreachable")
    {
        return true;
    }
    let fixed = |bits: &str| matches!(bits, "8" | "16" | "32" | "64");
    if let Some(ty) = name.strip_suffix("_t")
        && let Some(kind) = ty.strip_prefix("uint").or_else(|| ty.strip_prefix("int"))
    {
        return matches!(kind, "ptr" | "max")
            || fixed(kind)
            || kind.strip_prefix("_least").is_some_and(fixed)
            || kind.strip_prefix("_fast").is_some_and(fixed);
    }
    // stdint.h's limit, width and constant macros.
    let Some((family, suffix)) = name.rsplit_once('_') else {
        return false;
    };
    let unsigned = family.starts_with("UINT") || family == "SIZE";
    let limit = matches!(suffix, "MAX" | "WIDTH") || (suffix == "MIN" && !unsigned);
    let Some(kind) = family
        .strip_prefix("UINT")
        .or_else(|| family.strip_prefix("INT"))
    else {
        return limit && matches!(family, "SIG_ATOMIC" | "SIZE" | "PTRDIFF" | "WCHAR" | "WINT");
    };
    if suffix == "C" {
        return kind == "MAX" || fixed(kind);
    }
    limit
        && (matches!(kind, "PTR" | "MAX")
            || fixed(kind)
            || kind.strip_prefix("_LEAST").is_some_and(fixed)
            || kind.strip_prefix("_FAST").is_some_and(fixed))
}

fn control(word: &str) -> bool {
    matches!(
        word,
        "if" | "else" | "switch" | "case" | "default" | "for" | "do" | "while"
    ) || matches!(word, "continue" | "break" | "goto" | "return" | "sizeof")
}

fn reserved(word: &str) -> bool {
    control(word)
        || matches!(
            word,
            "auto" | "extern" | "register" | "static" | "typedef" | "inline"
        )
        || matches!(
            word,
            "char" | "double" | "float" | "int" | "long" | "short" | "void"
        )
        || matches!(word, "enum" | "struct" | "union" | "signed" | "unsigned")
        || matches!(
            word,
            "const" | "restrict" | "volatile" | "_Atomic" | "_Bool"
        )
        || matches!(
            word,
            "_Alignas" | "_Alignof" | "_Complex" | "_Generic" | "_Imaginary"
        )
        || matches!(word, "_Noreturn" | "_Static_assert" | "_Thread_local")
}

#[derive(Default)]
struct Names<'a> {
    used: HashSet<&'a str>,
    bound: HashSet<&'a str>,
    // Only the first binding needs undoing. A shadow in a deeper block
    // leaves the outer binding in place when we return to that depth.
    bindings: Vec<&'a str>,
    callees: HashSet<&'a str>,
}

impl<'a> Names<'a> {
    fn bind(&mut self, name: &'a str, field: bool) -> Result<()> {
        ensure!(
            identifier(name) && !reserved(name) && !header_name(name),
            "--emit-c found an invalid declaration or a name reserved by a standard header"
        );
        if !field && self.bound.insert(name) {
            self.bindings.push(name);
        }
        Ok(())
    }

    fn leave_block(&mut self, mark: usize) {
        for name in self.bindings.drain(mark..) {
            self.bound.remove(name);
        }
    }

    fn reference(&mut self, name: &'a str) {
        if !self.bound.contains(name) {
            self.used.insert(name);
        }
    }

    fn expression(&mut self, words: &[&'a str]) {
        let mut previous = "";
        for (index, &name) in words.iter().enumerate() {
            let next = words.get(index + 1).copied();
            if identifier(name)
                && !reserved(name)
                && !matches!(previous, "." | "->" | "goto" | "struct" | "union" | "enum")
            {
                // Intrinsic inputs and additional Go results use labels
                // like x0=value and &x1=v2. The RHS can itself use x1.
                let argument_label =
                    matches!(&words[..index], [.., "(" | ","] | [.., "(" | ",", "&"])
                        && next == Some("=")
                        && words.get(index + 2) != Some(&"=");
                if next == Some("(") {
                    if !self.bound.contains(name) {
                        self.callees.insert(name);
                    }
                } else if !argument_label && (!state::is_type(name) || previous == "(") {
                    self.reference(name);
                }
            }
            previous = name;
        }
    }

    fn types(&mut self, words: &[&'a str]) {
        let mut tag = false;
        for &name in words {
            if !tag && state::is_type(name) {
                self.reference(name);
            }
            tag = matches!(name, "struct" | "union" | "enum");
        }
    }

    // The printer spells declarations as "type name", "type *name",
    // "type name[N]" or "type a, b", sometimes with an initializer.
    // The parameter list repeats the type at each comma.
    fn declaration(&mut self, words: &[&'a str], field: bool) -> Result<bool> {
        let Some(&first) = words.first() else {
            return Ok(false);
        };
        if !identifier(first) || control(first) {
            return Ok(false);
        }
        for (index, part) in split_commas(words).enumerate() {
            let prefix = part
                .iter()
                .take_while(|&&w| identifier(w) || w == "*")
                .count();
            if matches!(&part[prefix..], ["(", "*", _, ")", "(", ..]) {
                self.types(&part[..prefix]);
                self.bind(part[prefix + 2], field)?;
                self.types(&part[prefix + 4..]);
                continue;
            }
            if index == 0 && prefix < 2 {
                return Ok(false);
            }
            ensure!(prefix > 0, "--emit-c found an incomplete declaration");
            self.types(&part[..prefix - 1]);
            self.bind(part[prefix - 1], field)?;
            self.expression(&part[prefix..]);
        }
        Ok(true)
    }

    fn signature(&mut self, words: &[&'a str]) -> Result<()> {
        let open = words
            .iter()
            .position(|&w| w == "(")
            .context("--emit-c expected a native function signature")?;
        ensure!(
            open >= 2
                && words.last() == Some(&")")
                && !control(words[0])
                && words[0] != "typedef"
                && identifier(words[0])
                && words[..open].iter().all(|&w| identifier(w) || w == "*"),
            "--emit-c requires a C function signature"
        );
        self.types(&words[..open - 1]);
        self.bind(words[open - 1], false)?;
        let params = &words[open + 1..words.len() - 1];
        if !matches!(params, [] | ["void"]) {
            for part in split_commas(params) {
                ensure!(
                    matches!(part, [".", ".", "."]) || self.declaration(part, false)?,
                    "--emit-c found an unsupported parameter declaration"
                );
            }
        }
        Ok(())
    }
}

fn split_commas<'w, 'a>(words: &'w [&'a str]) -> impl Iterator<Item = &'w [&'a str]> {
    let mut depth = 0;
    words.split(move |&word| {
        match word {
            "(" | "[" => depth += 1,
            ")" | "]" => depth -= 1,
            "," => return depth == 0,
            _ => {}
        }
        false
    })
}

/// What [`references`] finds in the text.
pub(super) struct Found<'a> {
    /// The names the function uses and does not declare.
    pub names: HashSet<&'a str>,
    pub inputs: Vec<Input>,
}

/// A register that a call shows by its name behind its arguments, as in
/// `f(x0, x8=v1)`. C reads that as an assignment, and has no way to pass it.
pub(super) struct Input {
    /// What the comment takes the place of: the comma in front as well, or
    /// the one behind where there is no argument in front.
    pub range: Range<usize>,
    pub name: Range<usize>,
    pub value: Range<usize>,
}

/// The delimiter that ends a group, and what stands in it.
struct Group {
    close: &'static str,
    /// The arguments of a call whose place in the text is known, where a
    /// global address can be a macro (`addresses`).
    call: bool,
    /// The arguments of any call, but not of an intrinsic.
    arguments: bool,
    /// Where the parenthesis or the last comma stands, in the text and among
    /// the words of the statement.
    at: usize,
    word: usize,
}

/// An input that is being read.
struct Open {
    depth: usize,
    /// How many words of the statement stand in front.
    words: usize,
    /// Whether an argument stands in front.
    behind: bool,
    from: usize,
    name: Range<usize>,
    value: usize,
}

enum Scope {
    Record { alias: bool },
    Block { mark: usize },
}

pub(super) fn references<'a>(
    mut text: &'a str,
    addresses: &mut Addresses,
    intrinsic: impl Fn(&str) -> bool,
) -> Result<Found<'a>> {
    check_lines(text)?;
    let bytes = text.len();
    let mut names = Names::default();
    let mut groups: Vec<Group> = Vec::new();
    let mut scopes = Vec::new();
    let mut words: Vec<&'a str> = Vec::new();
    let mut inputs = Vec::new();
    let mut open: Option<Open> = None;
    // The place of the token in front.
    let mut last = 0..0;
    let mut finished = false;
    while !text.is_empty() {
        text = text.trim_start_matches([' ', '\t', '\n', '\r']);
        if text.is_empty() {
            break;
        }
        if let Some(rest) = text.strip_prefix("//") {
            text = rest.split_once('\n').map_or("", |(_, tail)| tail);
            continue;
        }
        if let Some(rest) = text.strip_prefix("/*") {
            text = rest
                .split_once("*/")
                .context("--emit-c found an unterminated comment")?
                .1;
            continue;
        }
        ensure!(!finished, "--emit-c supports exactly one function");
        let start = bytes - text.len();
        let (word, rest) = text.split_at(token_len(text)?);
        text = rest;
        let previous = std::mem::replace(&mut last, start..bytes - text.len());
        if matches!(word, "," | ")")
            && let Some(input) = open.take_if(|input| input.depth == groups.len())
        {
            words.truncate(input.words);
            // With no argument in front, the comma behind goes.
            let alone = word == "," && !input.behind;
            inputs.push(Input {
                range: input.from..if alone { last.end } else { previous.end },
                name: input.name,
                value: input.value..previous.end,
            });
            if alone {
                continue;
            }
        }
        match word {
            "(" => {
                let call = addresses.call(start)
                    && words.last().is_some_and(|&name| {
                        identifier(name) && !reserved(name) && !header_name(name)
                    });
                let arguments = words.last().is_some_and(|&name| {
                    matches!(name, ")" | "]")
                        || (identifier(name) && !reserved(name) && !intrinsic(name))
                });
                groups.push(Group {
                    close: ")",
                    call,
                    arguments,
                    at: start,
                    word: words.len(),
                });
            }
            "[" => {
                ensure!(
                    words.last() != Some(&"["),
                    "--emit-c does not support attributes"
                );
                groups.push(Group {
                    close: "]",
                    call: false,
                    arguments: false,
                    at: start,
                    word: words.len(),
                });
            }
            ")" | "]" => ensure!(
                groups.pop().is_some_and(|group| group.close == word),
                "--emit-c found unmatched delimiters"
            ),
            "," => {
                if let Some(group) = groups.last_mut() {
                    group.at = start;
                    group.word = words.len();
                }
            }
            // The printer puts spaces around an assignment, and none here.
            "=" if open.is_none()
                && previous.end == start
                && !text.starts_with(['=', ' '])
                && let Some(group) = groups.last()
                && group.arguments
                && let [.., place, name] = words.as_slice()
                && group.word + 2 == words.len()
                && identifier(name) =>
            {
                let behind = *place == ",";
                open = Some(Open {
                    depth: groups.len(),
                    words: words.len() - if behind { 2 } else { 1 },
                    behind,
                    from: if behind { group.at } else { previous.start },
                    name: previous,
                    value: last.end,
                });
            }
            // A comma in the middle of a conditional need not separate
            // arguments. Do not classify further addresses at this level.
            "?" => {
                if let Some(group) = groups.last_mut() {
                    group.call = false;
                }
            }
            "{" | "}" => ensure!(groups.is_empty(), "--emit-c found an unexpected brace"),
            _ if word.starts_with("g_") => addresses.check(
                word,
                bytes - text.len(),
                &words,
                text,
                groups.last().is_some_and(|group| group.call),
                open.is_some(),
            ),
            _ => {}
        }
        ensure!(
            groups.len() + scopes.len() <= MAX_DEPTH,
            "--emit-c nesting exceeds {MAX_DEPTH}"
        );
        if !groups.is_empty() || !matches!(word, "{" | "}" | ";") {
            ensure!(
                words.len() < MAX_WORDS,
                "--emit-c statement exceeds {MAX_WORDS} tokens"
            );
            words.push(word);
            // struct_types::StructDef::definition emits this exact suffix
            // for unaligned fields. Leave the semicolon for the ordinary
            // declaration and name checks. All other attributes fail lexing.
            if matches!(scopes.last(), Some(Scope::Record { .. }))
                && groups.is_empty()
                && identifier(word)
                && matches!(
                    words.as_slice(),
                    ["uint16_t" | "uint32_t" | "uint64_t" | "uint128_t", _] | ["struct", _, "*", _]
                )
                && let Some(rest) = text.strip_prefix(" __attribute__((packed))")
                && rest.starts_with(';')
            {
                text = rest;
            }
            continue;
        }

        let mut statement = words.as_slice();
        // The printer can put several labels before one declaration,
        // including switch ranges such as "case 0: case 2 ... 5:".
        if matches!(scopes.last(), Some(Scope::Block { .. })) {
            let number = |word: &str| word.starts_with(|c: char| c.is_ascii_digit());
            loop {
                statement = match statement {
                    [label, ":", after @ ..] if identifier(label) => after,
                    ["case", n, ":", after @ ..] if number(n) => after,
                    ["case", lo, ".", ".", ".", hi, ":", after @ ..]
                        if number(lo) && number(hi) =>
                    {
                        after
                    }
                    _ => break,
                };
            }
        }
        let field = matches!(scopes.last(), Some(Scope::Record { .. }));
        match word {
            "{" => {
                let alias = statement.first() == Some(&"typedef");
                let head = &statement[usize::from(alias)..];
                if matches!(head, ["struct" | "union"] | ["struct" | "union", _]) {
                    if let [_, tag] = head {
                        ensure!(
                            identifier(tag) && !header_name(tag),
                            "--emit-c found an invalid type tag"
                        );
                    }
                    scopes.push(Scope::Record { alias });
                } else {
                    if scopes.is_empty() {
                        names.signature(statement)?;
                    } else {
                        ensure!(
                            !field && !statement.starts_with(&["enum"]),
                            "--emit-c found an unsupported record or enum"
                        );
                        ensure!(
                            statement.is_empty() || control(statement[0]),
                            "--emit-c found a nested definition or unsupported block"
                        );
                        names.expression(statement);
                    }
                    scopes.push(Scope::Block {
                        mark: names.bindings.len(),
                    });
                }
                words.clear();
            }
            "}" => {
                // A jump can target the end of a block. Only labels may
                // remain here when every following statement was silent.
                ensure!(
                    statement.is_empty(),
                    "--emit-c found an unfinished statement"
                );
                words.clear();
                match scopes.pop().context("--emit-c found an unmatched brace")? {
                    Scope::Block { mark } => {
                        names.leave_block(mark);
                        finished = scopes.is_empty();
                    }
                    // A named typedef ends in "} name;" or "} name[1];".
                    Scope::Record { alias } => words.push(if alias { "typedef" } else { "}" }),
                }
            }
            _ => {
                // Library definitions such as struct stat may have an
                // unnamed nested record followed by its member name.
                if field && let ["}", member] = statement {
                    names.bind(member, true)?;
                } else if statement != ["}"] {
                    ensure!(
                        !statement.starts_with(&["}"]),
                        "--emit-c found an unsupported record declaration"
                    );
                    let alias = statement.starts_with(&["typedef"]);
                    ensure!(
                        alias || !scopes.is_empty(),
                        "--emit-c found an additional top-level declaration"
                    );
                    if !names.declaration(statement, field)? {
                        ensure!(
                            !alias && !field,
                            "--emit-c found an incomplete type definition"
                        );
                        names.expression(statement);
                    }
                }
                words.clear();
            }
        }
        ensure!(
            names.used.len() + names.bound.len() + names.callees.len() <= MAX_WORDS,
            "--emit-c exceeds {MAX_WORDS} identifier entries"
        );
    }
    ensure!(finished, "--emit-c requires one whole native function");
    names.used.retain(|&name| !names.callees.contains(name));
    Ok(Found {
        names: names.used,
        inputs,
    })
}
