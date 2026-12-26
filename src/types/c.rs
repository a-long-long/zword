//! A small C declaration language: lexer, recursive-descent parser and
//! renderer.
//!
//! Agents and users describe types as C text (`define_types`, `apply_type`).
//! The parser accepts declarations only: struct, union and enum definitions,
//! typedefs, prototypes and variable declarations, with `#pragma pack` as the
//! only preprocessor line. Every bound is checked (input size, declarations,
//! nesting, members, identifier length, constant ranges); hostile input gives
//! diagnostics, never a panic. Layout is computed by [`crate::types::layout`]
//! for the ABI the caller gives.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::types::layout::{self, FieldAttr};
use crate::types::model::{
    Abi, DefKind, Encoding, Field, MAX_MEMBERS, MAX_NAME_BYTES, MAX_PROBLEMS, MAX_TYPE_DEPTH,
    Signature, Ty, TypeDef,
};

/// Bytes of C text accepted by one call.
pub const MAX_INPUT_BYTES: usize = 256 * 1024;
/// Types, prototypes and variables produced by one call.
pub const MAX_DECLARATIONS: usize = 4096;
/// Nesting of braces, declarator parentheses, parameter lists and
/// parenthesised constant expressions.
pub const MAX_NESTING: usize = 32;
/// Errors collected before parsing stops.
pub const MAX_ERRORS: usize = 32;
/// Fields or enumerators shown by [`render_def`] before the rest is cut.
pub const MAX_RENDER_MEMBERS: usize = 256;

/// Looks up an already-known definition (stored, then built-in) by kind and
/// name. For [`DefKind::Typedef`] the parser also uses it to know which
/// identifiers are type names.
pub trait Resolver {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef>;

    /// Size, alignment and `declaration_only` of a struct, union or enum,
    /// for layout. The default calls [`Resolver::lookup`]; resolvers that
    /// hold definitions override it to avoid cloning the fields.
    fn layout_of(&self, kind: DefKind, name: &str) -> Option<(Option<u64>, Option<u32>, bool)> {
        self.lookup(kind, name)
            .map(|d| (d.size, d.align, d.declaration_only))
    }
}

/// A resolver that knows no definitions.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTypes;

impl Resolver for NoTypes {
    fn lookup(&self, _kind: DefKind, _name: &str) -> Option<TypeDef> {
        None
    }
}

/// Options of one [`parse`] call.
#[derive(Debug, Default, Clone, Copy)]
pub struct ParseOptions {
    /// Default packing, like `#pragma pack(n)` at the top of the text.
    pub pack: Option<u32>,
}

/// What one text declares.
#[derive(Debug, Clone, Default)]
pub struct Parsed {
    /// Definitions in definition order (nested and anonymous definitions
    /// before the definition that contains them), laid out for the ABI.
    pub types: Vec<TypeDef>,
    /// Function prototypes: `int f(struct conn *c, int n);`.
    pub prototypes: Vec<(String, Signature)>,
    /// Variable declarations: `struct conn *g;`, `extern int x[4];`.
    pub variables: Vec<(String, Ty)>,
    pub warnings: Vec<Diagnostic>,
}

/// A problem at a place in the text (1-based line and column).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub line: u32,
    pub column: u32,
    pub message: String,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

fn diag(line: u32, column: u32, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        line,
        column,
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------
// Lexer

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackOp {
    /// `#pragma pack(n)`; `#pragma pack()` is `Set(None)`.
    Set(Option<u32>),
    Push(Option<u32>),
    Pop,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Int(i128),
    Str,
    Punct(&'static str),
    Pack(PackOp),
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    line: u32,
    col: u32,
}

const PUNCTS: &[&str] = &[
    "...", "<<", ">>", "->", "{", "}", "(", ")", "[", "]", ";", ",", "*", ":", "=", "+", "-", "/",
    "%", "|", "&", "^", "~", "!", "<", ">", "?", ".",
];

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

fn lex(text: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    let b = text.as_bytes();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut line_start = 0usize;
    let mut at_line_start = true;
    let mut out: Vec<Token> = Vec::new();
    let mut errs: Vec<Diagnostic> = Vec::new();
    let col_of =
        |i: usize, line_start: usize| -> u32 { (i - line_start + 1).min(u32::MAX as usize) as u32 };

    while i < b.len() {
        if errs.len() >= MAX_ERRORS {
            break;
        }
        let c = b[i];
        let col = col_of(i, line_start);
        match c {
            b'\n' => {
                i += 1;
                line = line.saturating_add(1);
                line_start = i;
                at_line_start = true;
                continue;
            }
            b' ' | b'\t' | b'\r' | 0x0b | 0x0c => {
                i += 1;
                continue;
            }
            b'\\' if b.get(i + 1) == Some(&b'\n') => {
                i += 2;
                line = line.saturating_add(1);
                line_start = i;
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let (sl, sc) = (line, col);
                let mut j = i + 2;
                let mut closed = false;
                while j < b.len() {
                    if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        closed = true;
                        j += 2;
                        break;
                    }
                    if b[j] == b'\n' {
                        line = line.saturating_add(1);
                        line_start = j + 1;
                    }
                    j += 1;
                }
                if !closed {
                    errs.push(diag(sl, sc, "unterminated comment: '/*' without '*/'"));
                    break;
                }
                i = j;
                continue;
            }
            b'#' => {
                // A preprocessor line runs to the end of the line, with
                // backslash-newline continuations.
                let mut j = i + 1;
                let mut bytes: Vec<u8> = Vec::new();
                let (pl, pc) = (line, col);
                while j < b.len() && b[j] != b'\n' {
                    if b[j] == b'\\' && b.get(j + 1) == Some(&b'\n') {
                        bytes.push(b' ');
                        j += 2;
                        line = line.saturating_add(1);
                        line_start = j;
                        continue;
                    }
                    bytes.push(b[j]);
                    j += 1;
                }
                let content = String::from_utf8_lossy(&bytes).into_owned();
                i = j;
                if !at_line_start {
                    errs.push(diag(
                        pl,
                        pc,
                        "'#' must start a line (only '#pragma pack' lines are accepted)",
                    ));
                    continue;
                }
                match parse_pragma(&content) {
                    Ok(op) => out.push(Token {
                        tok: Tok::Pack(op),
                        line: pl,
                        col: pc,
                    }),
                    Err(m) => errs.push(diag(pl, pc, m)),
                }
                continue;
            }
            _ => {}
        }
        at_line_start = false;
        if is_ident_start(c) {
            let s = i;
            while i < b.len() && is_ident_char(b[i]) {
                i += 1;
            }
            let word = &text[s..i];
            // Wide and Unicode literal prefixes.
            if matches!(word, "L" | "u" | "U" | "u8")
                && i < b.len()
                && (b[i] == b'\'' || b[i] == b'"')
            {
                let q = b[i];
                match lex_quoted(b, &mut i, q) {
                    Ok(v) => out.push(Token {
                        tok: if q == b'"' { Tok::Str } else { Tok::Int(v) },
                        line,
                        col,
                    }),
                    Err(m) => errs.push(diag(line, col, m)),
                }
                continue;
            }
            if word.len() > MAX_NAME_BYTES {
                errs.push(diag(
                    line,
                    col,
                    format!(
                        "identifier is {} bytes long; the limit is {}",
                        word.len(),
                        MAX_NAME_BYTES
                    ),
                ));
                continue;
            }
            out.push(Token {
                tok: Tok::Ident(word.to_string()),
                line,
                col,
            });
            continue;
        }
        if c.is_ascii_digit() {
            match lex_number(b, &mut i) {
                Ok(v) => out.push(Token {
                    tok: Tok::Int(v),
                    line,
                    col,
                }),
                Err(m) => errs.push(diag(line, col, m)),
            }
            continue;
        }
        if c == b'\'' || c == b'"' {
            match lex_quoted(b, &mut i, c) {
                Ok(v) => out.push(Token {
                    tok: if c == b'"' { Tok::Str } else { Tok::Int(v) },
                    line,
                    col,
                }),
                Err(m) => {
                    errs.push(diag(line, col, m));
                }
            }
            continue;
        }
        if let Some(p) = PUNCTS.iter().find(|p| b[i..].starts_with(p.as_bytes())) {
            i += p.len();
            out.push(Token {
                tok: Tok::Punct(p),
                line,
                col,
            });
            continue;
        }
        // Anything else: report it and skip the whole UTF-8 character.
        let msg = if c.is_ascii() {
            format!("unexpected character '{}'", c as char)
        } else {
            let ch = text[i..].chars().next().unwrap_or('?');
            format!(
                "unexpected character '{}' (only ASCII is accepted outside comments)",
                ch
            )
        };
        errs.push(diag(line, col, msg));
        i += 1;
        while i < b.len() && (b[i] & 0xC0) == 0x80 {
            i += 1;
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    out.push(Token {
        tok: Tok::Eof,
        line,
        col: col_of(b.len().max(line_start), line_start),
    });
    Ok(out)
}

fn lex_number(b: &[u8], i: &mut usize) -> Result<i128, String> {
    let start = *i;
    let (radix, mut j) = if b[start] == b'0' && matches!(b.get(start + 1), Some(b'x') | Some(b'X'))
    {
        (16u32, start + 2)
    } else if b[start] == b'0' {
        (8u32, start + 1)
    } else {
        (10u32, start)
    };
    let mut value: u128 = 0;
    let mut too_big = false;
    let mut digits = 0usize;
    let mut bad_digit = false;
    while j < b.len() {
        let d = match (b[j] as char).to_digit(16) {
            Some(d) if radix == 16 || b[j].is_ascii_digit() => d,
            _ => break,
        };
        if d >= radix {
            bad_digit = true;
        }
        digits += 1;
        match value
            .checked_mul(radix as u128)
            .and_then(|v| v.checked_add(d as u128))
        {
            Some(v) => value = v,
            None => too_big = true,
        }
        j += 1;
    }
    // Suffixes: u, l, ll in any order; MSVC i8..i64.
    while j < b.len() && matches!(b[j], b'u' | b'U' | b'l' | b'L') {
        j += 1;
    }
    if j < b.len() && (b[j] == b'i' || b[j] == b'I') {
        let mut k = j + 1;
        while k < b.len() && b[k].is_ascii_digit() {
            k += 1;
        }
        if k > j + 1 {
            j = k;
        }
    }
    let bad_tail = j < b.len() && (is_ident_char(b[j]) || b[j] == b'.');
    while j < b.len() && (is_ident_char(b[j]) || b[j] == b'.') {
        j += 1;
    }
    *i = j;
    if bad_tail {
        return Err("invalid number (only integer literals are accepted)".into());
    }
    if radix == 16 && digits == 0 {
        return Err("hexadecimal literal has no digits".into());
    }
    if bad_digit {
        return Err("invalid digit in octal literal".into());
    }
    if too_big || value > u64::MAX as u128 {
        return Err("integer literal is too large (more than 64 bits)".into());
    }
    Ok(value as i128)
}

/// A character or string literal starting at `b[*i] == q`. Returns the value
/// of a character literal (0 for strings).
fn lex_quoted(b: &[u8], i: &mut usize, q: u8) -> Result<i128, String> {
    let mut j = *i + 1;
    let mut values: Vec<u32> = Vec::new();
    loop {
        if j >= b.len() || b[j] == b'\n' {
            *i = j;
            return Err(if q == b'"' {
                "unterminated string literal".into()
            } else {
                "unterminated character literal".into()
            });
        }
        let c = b[j];
        if c == q {
            j += 1;
            break;
        }
        if c == b'\\' {
            j += 1;
            let Some(&e) = b.get(j) else {
                continue;
            };
            j += 1;
            let v = match e {
                b'n' => 10,
                b't' => 9,
                b'r' => 13,
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'v' => 11,
                b'\\' | b'\'' | b'"' | b'?' => e as u32,
                b'x' => {
                    let mut v: u32 = 0;
                    let mut n = 0;
                    while j < b.len() && b[j].is_ascii_hexdigit() && n < 8 {
                        v = v * 16 + (b[j] as char).to_digit(16).unwrap_or(0);
                        j += 1;
                        n += 1;
                    }
                    if n == 0 {
                        *i = j;
                        return Err("'\\x' escape has no digits".into());
                    }
                    v
                }
                b'0'..=b'7' => {
                    let mut v: u32 = (e - b'0') as u32;
                    let mut n = 1;
                    while j < b.len() && (b'0'..=b'7').contains(&b[j]) && n < 3 {
                        v = v * 8 + (b[j] - b'0') as u32;
                        j += 1;
                        n += 1;
                    }
                    v
                }
                _ => e as u32,
            };
            values.push(v);
            continue;
        }
        values.push(c as u32);
        j += 1;
    }
    *i = j;
    if q == b'\'' {
        if values.len() != 1 {
            return Err("a character literal must hold exactly one character".into());
        }
        return Ok(values[0] as i128);
    }
    Ok(0)
}

fn parse_pragma(content: &str) -> Result<PackOp, String> {
    let mut s = content;
    if let Some(k) = s.find("//") {
        s = &s[..k];
    }
    if let Some(k) = s.find("/*") {
        s = &s[..k];
    }
    let s = s.trim();
    let shown: String = s.chars().take(60).collect();
    let refuse = || {
        format!(
            "preprocessor line '#{shown}' is not supported; only '#pragma pack(...)' is accepted"
        )
    };
    let Some(rest) = s.strip_prefix("pragma") else {
        return Err(refuse());
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix("pack") else {
        return Err(refuse());
    };
    let rest = rest.trim();
    let usage = "expected '#pragma pack(n)', '#pragma pack(push, n)', '#pragma pack(pop)' or '#pragma pack()'";
    let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) else {
        return Err(usage.into());
    };
    let args: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .collect();
    let value = |a: &str| -> Result<u32, String> {
        let n = if let Some(h) = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")) {
            u32::from_str_radix(h, 16).ok()
        } else {
            a.parse::<u32>().ok()
        };
        match n {
            Some(n @ (1 | 2 | 4 | 8 | 16)) => Ok(n),
            _ => Err(format!("pack value '{a}' must be 1, 2, 4, 8 or 16")),
        }
    };
    let is_num = |a: &str| a.as_bytes().first().is_some_and(|c| c.is_ascii_digit());
    match args.as_slice() {
        [] => Ok(PackOp::Set(None)),
        ["push"] => Ok(PackOp::Push(None)),
        ["push", a] if is_num(a) => Ok(PackOp::Push(Some(value(a)?))),
        ["push", _ident] => Ok(PackOp::Push(None)),
        ["push", _ident, a] => Ok(PackOp::Push(Some(value(a)?))),
        ["pop"] | ["pop", _] => Ok(PackOp::Pop),
        [a] if is_num(a) => Ok(PackOp::Set(Some(value(a)?))),
        _ => Err(usage.into()),
    }
}

// ---------------------------------------------------------------------------
// Keywords

fn cc_keyword(s: &str) -> Option<&'static str> {
    Some(match s {
        "__stdcall" | "_stdcall" | "WINAPI" | "NTAPI" | "CALLBACK" | "APIENTRY" | "WSAAPI"
        | "STDMETHODCALLTYPE" | "PASCAL" => "stdcall",
        "__cdecl" | "_cdecl" | "WINAPIV" | "CDECL" => "cdecl",
        "__fastcall" | "_fastcall" => "fastcall",
        "__thiscall" => "thiscall",
        "__vectorcall" => "vectorcall",
        _ => return None,
    })
}

fn is_base_keyword(s: &str) -> bool {
    matches!(
        s,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "__signed"
            | "__signed__"
            | "unsigned"
            | "float"
            | "double"
            | "_Bool"
            | "bool"
            | "wchar_t"
            | "__wchar_t"
            | "__int8"
            | "__int16"
            | "__int32"
            | "__int64"
            | "__int128"
    )
}

fn is_const_kw(s: &str) -> bool {
    matches!(s, "const" | "__const" | "__const__")
}

fn is_volatile_kw(s: &str) -> bool {
    matches!(s, "volatile" | "__volatile" | "__volatile__")
}

/// Qualifiers and pointer modifiers that change nothing in the model, but
/// for `__ptr64` behind a `*`: a pointer of eight bytes, also in 32-bit code.
fn is_ignored_qualifier(s: &str) -> bool {
    matches!(
        s,
        "restrict"
            | "__restrict"
            | "__restrict__"
            | "__unaligned"
            | "__ptr32"
            | "__ptr64"
            | "__w64"
            | "__sptr"
            | "__uptr"
            | "_Nonnull"
            | "_Nullable"
            | "_Null_unspecified"
            | "__nonnull"
            | "__nullable"
    )
}

fn is_storage_kw(s: &str) -> bool {
    matches!(
        s,
        "extern"
            | "static"
            | "register"
            | "auto"
            | "inline"
            | "__inline"
            | "__inline__"
            | "__forceinline"
            | "_Noreturn"
            | "__extension__"
            | "_Thread_local"
            | "__thread"
            | "thread_local"
    )
}

fn is_keyword(s: &str) -> bool {
    is_base_keyword(s)
        || is_const_kw(s)
        || is_volatile_kw(s)
        || is_ignored_qualifier(s)
        || is_storage_kw(s)
        || matches!(
            s,
            "typedef"
                | "struct"
                | "union"
                | "enum"
                | "sizeof"
                | "__attribute__"
                | "__attribute"
                | "__declspec"
                | "_Alignas"
                | "alignas"
                | "_Alignof"
                | "alignof"
                | "__alignof"
                | "__alignof__"
                | "__unknown"
        )
}

/// Windows header macros and SAL annotations that expand to nothing a
/// declaration needs (accepted only where they are not type names).
fn is_ignored_macro(s: &str) -> bool {
    if matches!(
        s,
        "IN" | "OUT"
            | "OPTIONAL"
            | "NTSYSAPI"
            | "NTSYSCALLAPI"
            | "WINBASEAPI"
            | "WINUSERAPI"
            | "WINADVAPI"
            | "WINGDIAPI"
            | "DECLSPEC_IMPORT"
            | "DECLSPEC_NORETURN"
            | "FORCEINLINE"
            | "__in"
            | "__out"
            | "__inout"
            | "__in_opt"
            | "__out_opt"
            | "__inout_opt"
            | "__reserved"
            | "__checkReturn"
    ) {
        return true;
    }
    const SAL: &[&str] = &[
        "_In_",
        "_Out_",
        "_Inout_",
        "_Ret_",
        "_Outptr_",
        "_Field_",
        "_When_",
        "_Pre_",
        "_Post_",
        "_Deref_",
        "_Success_",
        "_Printf_format_string_",
        "_Frees_ptr_",
        "_Acquires_",
        "_Releases_",
        "_Requires_",
        "_Struct_size_bytes_",
        "_Interlocked_",
        "_Reserved_",
        "_Must_inspect_result_",
        "_Check_return_",
        "_Use_decl_annotations_",
        "_Analysis_",
    ];
    (s.starts_with("__drv_")) || (s.ends_with('_') && SAL.iter().any(|p| s.starts_with(p)))
}

/// `<stdint.h>` and related names, known on every platform as base types.
pub fn stdint_base(name: &str, abi: &Abi) -> Option<Ty> {
    use Encoding::{Signed, Unsigned};
    let p = abi.pointer_size;
    let (size, enc) = match name {
        "int8_t" => (1, Signed),
        "uint8_t" => (1, Unsigned),
        "int16_t" => (2, Signed),
        "uint16_t" => (2, Unsigned),
        "int32_t" => (4, Signed),
        "uint32_t" => (4, Unsigned),
        "int64_t" => (8, Signed),
        "uint64_t" => (8, Unsigned),
        "intmax_t" => (8, Signed),
        "uintmax_t" => (8, Unsigned),
        "intptr_t" | "ssize_t" | "ptrdiff_t" => (p, Signed),
        "uintptr_t" | "size_t" => (p, Unsigned),
        "char16_t" => (2, Unsigned),
        "char32_t" => (4, Unsigned),
        _ => return None,
    };
    Some(Ty::Base {
        name: name.to_string(),
        size,
        encoding: enc,
    })
}

fn base(name: &str, size: u32, encoding: Encoding) -> Ty {
    Ty::Base {
        name: name.to_string(),
        size,
        encoding,
    }
}

#[derive(Default, Debug, Clone, Copy)]
struct Words {
    void: u8,
    char: u8,
    short: u8,
    int: u8,
    long: u8,
    signed: u8,
    unsigned: u8,
    float: u8,
    double: u8,
    bool_: u8,
    wchar: u8,
    i8_: u8,
    i16: u8,
    i32: u8,
    i64: u8,
    i128: u8,
    any: bool,
}

impl Words {
    fn add(&mut self, w: &str) {
        self.any = true;
        let slot = match w {
            "void" => &mut self.void,
            "char" => &mut self.char,
            "short" => &mut self.short,
            "int" => &mut self.int,
            "long" => &mut self.long,
            "signed" | "__signed" | "__signed__" => &mut self.signed,
            "unsigned" => &mut self.unsigned,
            "float" => &mut self.float,
            "double" => &mut self.double,
            "_Bool" | "bool" => &mut self.bool_,
            "wchar_t" | "__wchar_t" => &mut self.wchar,
            "__int8" => &mut self.i8_,
            "__int16" => &mut self.i16,
            "__int32" => &mut self.i32,
            "__int64" => &mut self.i64,
            _ => &mut self.i128,
        };
        *slot = slot.saturating_add(1);
    }

    fn to_ty(self, abi: &Abi) -> Result<Ty, String> {
        use Encoding::*;
        let w = self;
        if w.signed > 0 && w.unsigned > 0 {
            return Err("both 'signed' and 'unsigned' in one type".into());
        }
        for (n, name) in [
            (w.void, "void"),
            (w.char, "char"),
            (w.short, "short"),
            (w.int, "int"),
            (w.signed, "signed"),
            (w.unsigned, "unsigned"),
            (w.float, "float"),
            (w.double, "double"),
            (w.bool_, "_Bool"),
            (w.wchar, "wchar_t"),
            (w.i8_, "__int8"),
            (w.i16, "__int16"),
            (w.i32, "__int32"),
            (w.i64, "__int64"),
            (w.i128, "__int128"),
        ] {
            if n > 1 {
                return Err(format!("'{name}' appears twice in one type"));
            }
        }
        if w.long > 2 {
            return Err("'long long long' is too long".into());
        }
        let sign = w.signed + w.unsigned;
        let main = w.void
            + w.char
            + w.float
            + w.double
            + w.bool_
            + w.wchar
            + w.i8_
            + w.i16
            + w.i32
            + w.i64
            + w.i128;
        if main > 1 {
            return Err("two base types in one type".into());
        }
        let others = w.short + w.long + w.int + sign;
        let only = |extra_ok: u8| others <= extra_ok;
        let u = w.unsigned > 0;
        if w.void > 0 {
            return if only(0) {
                Ok(Ty::Void)
            } else {
                Err("'void' cannot be combined with other type words".into())
            };
        }
        if w.bool_ > 0 {
            return if only(0) {
                Ok(base("_Bool", 1, Bool))
            } else {
                Err("'_Bool' cannot be combined with other type words".into())
            };
        }
        if w.float > 0 {
            return if only(0) {
                Ok(base("float", 4, Float))
            } else {
                Err("'float' cannot be combined with other type words".into())
            };
        }
        if w.double > 0 {
            if w.long == 1 && w.short + w.int + sign == 0 {
                return Ok(base("long double", abi.long_double.0, Float));
            }
            return if only(0) {
                Ok(base("double", 8, Float))
            } else {
                Err("'double' can only be combined with one 'long'".into())
            };
        }
        if w.wchar > 0 {
            if !only(0) {
                return Err("'wchar_t' cannot be combined with other type words".into());
            }
            let enc = if abi.wchar_size == 2 || abi.name.starts_with("aapcs") {
                Unsigned
            } else {
                Signed
            };
            return Ok(base("wchar_t", abi.wchar_size, enc));
        }
        let int_like = |name_s: &str, name_u: &str, size: u32| -> Ty {
            if u {
                base(name_u, size, Unsigned)
            } else {
                base(name_s, size, Signed)
            }
        };
        if w.char > 0 || w.i8_ > 0 {
            if w.short + w.long + w.int > 0 {
                return Err("'char' cannot be combined with 'short', 'long' or 'int'".into());
            }
            return Ok(if u {
                base("unsigned char", 1, UnsignedChar)
            } else if w.signed > 0 {
                base("signed char", 1, SignedChar)
            } else {
                let enc = if abi.name.starts_with("aapcs") {
                    UnsignedChar
                } else {
                    SignedChar
                };
                base("char", 1, enc)
            });
        }
        if w.i16 + w.i32 + w.i64 + w.i128 > 0 {
            if w.short + w.long + w.int > 0 {
                return Err("'__intN' cannot be combined with 'short', 'long' or 'int'".into());
            }
            return Ok(if w.i16 > 0 {
                int_like("short", "unsigned short", 2)
            } else if w.i32 > 0 {
                int_like("int", "unsigned int", 4)
            } else if w.i64 > 0 {
                int_like("long long", "unsigned long long", 8)
            } else {
                int_like("__int128", "unsigned __int128", 16)
            });
        }
        if w.short > 0 {
            if w.long > 0 {
                return Err("'short' and 'long' in one type".into());
            }
            return Ok(int_like("short", "unsigned short", 2));
        }
        if w.long == 2 {
            return Ok(int_like("long long", "unsigned long long", 8));
        }
        if w.long == 1 {
            return Ok(int_like("long", "unsigned long", abi.long_size));
        }
        Ok(int_like("int", "unsigned int", 4))
    }
}

// ---------------------------------------------------------------------------
// Parser

#[derive(Debug, Clone, Default)]
struct Attrs {
    packed: bool,
    align: Option<u32>,
    cc: Option<String>,
}

impl Attrs {
    fn merge(&mut self, o: Attrs) {
        self.packed |= o.packed;
        self.align = max_opt(self.align, o.align);
        if o.cc.is_some() {
            self.cc = o.cc;
        }
    }

    fn field(&self) -> FieldAttr {
        FieldAttr {
            align: self.align,
            packed: self.packed,
            align_capped: false,
        }
    }
}

fn max_opt(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

#[derive(Clone, Copy)]
struct Ctx {
    allow_typedef: bool,
    allow_define: bool,
}

impl Ctx {
    const TOP: Ctx = Ctx {
        allow_typedef: true,
        allow_define: true,
    };
    const MEMBER: Ctx = Ctx {
        allow_typedef: false,
        allow_define: true,
    };
    const NO_DEFINE: Ctx = Ctx {
        allow_typedef: false,
        allow_define: false,
    };
}

struct Specs {
    ty: Ty,
    is_typedef: bool,
    cc: Option<String>,
    attrs: Attrs,
    /// `struct S` with no body and nothing else but qualifiers.
    tag_ref: Option<(DefKind, String)>,
    /// A body was defined here: kind, name, anonymous.
    defined: Option<(DefKind, String, bool)>,
    line: u32,
    col: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Named,
    Abstract,
    Either,
}

enum Op {
    Ptr {
        c: bool,
        v: bool,
        /// `__ptr64`.
        wide: bool,
    },
    Array(Option<u64>),
    Func {
        params: Vec<(String, Ty)>,
        variadic: bool,
        cc: Option<String>,
    },
}

struct Decl {
    name: Option<(String, u32, u32)>,
    ops: Vec<Op>,
    /// A calling convention no function of this declarator claimed.
    cc: Option<String>,
    attrs: Attrs,
}

type PResult<T> = Result<T, Diagnostic>;

/// The definitions of this text first, then the caller's resolver.
struct Local<'b> {
    defs: &'b [TypeDef],
    index: &'b HashMap<(DefKind, String), usize>,
    in_progress: &'b [(DefKind, String)],
    outer: &'b dyn Resolver,
}

impl Resolver for Local<'_> {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        if let Some(&i) = self.index.get(&(kind, name.to_string())) {
            return self.defs.get(i).cloned();
        }
        if self
            .in_progress
            .iter()
            .any(|(k, n)| *k == kind && n == name)
        {
            let mut d = TypeDef::new(kind, name);
            d.declaration_only = true;
            return Some(d);
        }
        self.outer.lookup(kind, name)
    }

    fn layout_of(&self, kind: DefKind, name: &str) -> Option<(Option<u64>, Option<u32>, bool)> {
        if let Some(&i) = self.index.get(&(kind, name.to_string())) {
            return self
                .defs
                .get(i)
                .map(|d| (d.size, d.align, d.declaration_only));
        }
        if self
            .in_progress
            .iter()
            .any(|(k, n)| *k == kind && n == name)
        {
            return Some((None, None, true));
        }
        self.outer.layout_of(kind, name)
    }
}

struct Parser<'a> {
    toks: Vec<Token>,
    pos: usize,
    abi: &'a Abi,
    outer: &'a dyn Resolver,
    defs: Vec<TypeDef>,
    index: HashMap<(DefKind, String), usize>,
    first_line: HashMap<(DefKind, String), u32>,
    in_progress: Vec<(DefKind, String)>,
    enumerators: HashMap<String, i64>,
    outer_typedefs: HashMap<String, bool>,
    prototypes: Vec<(String, Signature)>,
    variables: Vec<(String, Ty)>,
    warnings: Vec<Diagnostic>,
    errors: Vec<Diagnostic>,
    pack: Option<u32>,
    pack_stack: Vec<Option<u32>>,
    depth: usize,
    anon_next: u64,
    items: usize,
}

impl<'a> Parser<'a> {
    fn new(toks: Vec<Token>, abi: &'a Abi, outer: &'a dyn Resolver) -> Self {
        Parser {
            toks,
            pos: 0,
            abi,
            outer,
            defs: Vec::new(),
            index: HashMap::new(),
            first_line: HashMap::new(),
            in_progress: Vec::new(),
            enumerators: HashMap::new(),
            outer_typedefs: HashMap::new(),
            prototypes: Vec::new(),
            variables: Vec::new(),
            warnings: Vec::new(),
            errors: Vec::new(),
            pack: None,
            pack_stack: Vec::new(),
            depth: 0,
            anon_next: 1,
            items: 0,
        }
    }

    fn local(&self) -> Local<'_> {
        Local {
            defs: &self.defs,
            index: &self.index,
            in_progress: &self.in_progress,
            outer: self.outer,
        }
    }

    // -- token helpers

    fn tok_at(&self, k: usize) -> &Token {
        let i = (self.pos + k).min(self.toks.len() - 1);
        &self.toks[i]
    }

    fn peek(&self) -> &Tok {
        &self.tok_at(0).tok
    }

    fn peek_ident(&self, k: usize) -> Option<&str> {
        match &self.tok_at(k).tok {
            Tok::Ident(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn bump(&mut self) {
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek(), Tok::Eof)
    }

    fn is_punct(&self, p: &str) -> bool {
        matches!(self.peek(), Tok::Punct(q) if *q == p)
    }

    fn is_punct_at(&self, k: usize, p: &str) -> bool {
        matches!(&self.tok_at(k).tok, Tok::Punct(q) if *q == p)
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn here(&self) -> (u32, u32) {
        let t = self.tok_at(0);
        (t.line, t.col)
    }

    fn err(&self, msg: impl Into<String>) -> Diagnostic {
        let (l, c) = self.here();
        diag(l, c, msg)
    }

    fn describe(&self) -> String {
        match self.peek() {
            Tok::Ident(s) => format!("'{s}'"),
            Tok::Int(v) => format!("number {v}"),
            Tok::Str => "a string literal".into(),
            Tok::Punct(p) => format!("'{p}'"),
            Tok::Pack(_) => "'#pragma pack'".into(),
            Tok::Eof => "end of input".into(),
        }
    }

    fn expect_punct(&mut self, p: &str) -> PResult<()> {
        if self.eat_punct(p) {
            Ok(())
        } else {
            Err(self.err(format!("expected '{p}' but found {}", self.describe())))
        }
    }

    fn warn(&mut self, line: u32, col: u32, msg: impl Into<String>) {
        if self.warnings.len() < MAX_PROBLEMS {
            self.warnings.push(diag(line, col, msg));
        }
    }

    fn warn_here(&mut self, msg: impl Into<String>) {
        let (l, c) = self.here();
        self.warn(l, c, msg);
    }

    fn enter(&mut self) -> PResult<()> {
        if self.depth >= MAX_NESTING {
            return Err(self.err(format!("nesting is deeper than {MAX_NESTING} levels")));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> PResult<T>) -> PResult<T> {
        self.enter()?;
        let r = f(self);
        self.leave();
        r
    }

    fn skip_balanced(&mut self) -> PResult<()> {
        let (l, c) = self.here();
        if !self.eat_punct("(") {
            return Ok(());
        }
        let mut depth = 1usize;
        loop {
            match self.peek() {
                Tok::Eof => return Err(diag(l, c, "unbalanced parentheses: '(' without ')'")),
                Tok::Punct("(") => depth += 1,
                Tok::Punct(")") => {
                    depth -= 1;
                    if depth == 0 {
                        self.bump();
                        return Ok(());
                    }
                }
                _ => {}
            }
            self.bump();
        }
    }

    // -- names

    fn is_local_typedef(&self, name: &str) -> bool {
        self.index
            .contains_key(&(DefKind::Typedef, name.to_string()))
    }

    fn is_outer_typedef(&mut self, name: &str) -> bool {
        if let Some(&b) = self.outer_typedefs.get(name) {
            return b;
        }
        let b = self.outer.lookup(DefKind::Typedef, name).is_some();
        if self.outer_typedefs.len() < 65536 {
            self.outer_typedefs.insert(name.to_string(), b);
        }
        b
    }

    /// The type an identifier names, if it is a type name.
    fn typedef_type(&mut self, name: &str) -> Option<Ty> {
        if self.is_local_typedef(name) {
            return Some(Ty::Named {
                kind: DefKind::Typedef,
                name: name.to_string(),
            });
        }
        if let Some(t) = stdint_base(name, self.abi) {
            return Some(t);
        }
        if self.is_outer_typedef(name) {
            return Some(Ty::Named {
                kind: DefKind::Typedef,
                name: name.to_string(),
            });
        }
        None
    }

    fn is_type_name(&mut self, name: &str) -> bool {
        self.is_local_typedef(name)
            || stdint_base(name, self.abi).is_some()
            || self.is_outer_typedef(name)
    }

    /// The next token starts a type name (for casts, sizeof, _Alignas).
    fn type_follows(&mut self, k: usize) -> bool {
        let Some(s) = self.peek_ident(k).map(str::to_string) else {
            return false;
        };
        is_base_keyword(&s)
            || is_const_kw(&s)
            || is_volatile_kw(&s)
            || matches!(s.as_str(), "struct" | "union" | "enum" | "__unknown")
            || self.is_type_name(&s)
    }

    fn anon_name(&mut self, kind: DefKind) -> String {
        loop {
            let cand = format!("__anon_{}_{}", kind.keyword(), self.anon_next);
            self.anon_next += 1;
            let key = (kind, cand.clone());
            if self.index.contains_key(&key) {
                continue;
            }
            // Probe the resolver so stored and built-in names are not reused;
            // give up probing after many collisions.
            if self.anon_next < 1_000_000 && self.outer.lookup(kind, &cand).is_some() {
                continue;
            }
            return cand;
        }
    }

    // -- definitions

    fn count_item(&mut self, line: u32, col: u32) -> PResult<()> {
        self.items += 1;
        if self.items > MAX_DECLARATIONS {
            return Err(diag(
                line,
                col,
                format!("too many declarations (more than {MAX_DECLARATIONS})"),
            ));
        }
        Ok(())
    }

    fn define(&mut self, def: TypeDef, line: u32, col: u32) -> PResult<()> {
        let key = (def.kind, def.name.clone());
        if def.kind != DefKind::Typedef {
            for other in [DefKind::Struct, DefKind::Union, DefKind::Enum] {
                if other != def.kind {
                    let ok = (other, def.name.clone());
                    if self.index.contains_key(&ok) {
                        let first = self.first_line.get(&ok).copied().unwrap_or(0);
                        return Err(diag(
                            line,
                            col,
                            format!(
                                "'{}' is already a {} tag (line {first}); one tag cannot name two kinds",
                                def.name,
                                other.keyword()
                            ),
                        ));
                    }
                }
            }
        }
        if let Some(&i) = self.index.get(&key) {
            let existing = &self.defs[i];
            if def.declaration_only {
                return Ok(());
            }
            if existing.declaration_only {
                self.defs.remove(i);
                self.index.clear();
                for (j, d) in self.defs.iter().enumerate() {
                    self.index.insert((d.kind, d.name.clone()), j);
                }
                self.items = self.items.saturating_sub(1);
            } else if def.kind == DefKind::Typedef && existing.target == def.target {
                return Ok(());
            } else {
                let first = self.first_line.get(&key).copied().unwrap_or(0);
                let shown = if def.kind == DefKind::Typedef {
                    format!("typedef '{}'", def.name)
                } else {
                    format!("'{} {}'", def.kind.keyword(), def.name)
                };
                return Err(diag(
                    line,
                    col,
                    format!("redefinition of {shown} (first defined on line {first})"),
                ));
            }
        }
        self.count_item(line, col)?;
        self.first_line.insert(key.clone(), line);
        self.index.insert(key, self.defs.len());
        self.defs.push(def);
        Ok(())
    }

    fn forward_declare(&mut self, kind: DefKind, name: String, line: u32, col: u32) -> PResult<()> {
        if self.index.contains_key(&(kind, name.clone()))
            || self.outer.lookup(kind, &name).is_some()
        {
            return Ok(());
        }
        let mut d = TypeDef::new(kind, name);
        d.declaration_only = true;
        self.define(d, line, col)
    }

    fn apply_pack(&mut self, op: PackOp) {
        match op {
            PackOp::Set(n) => self.pack = n,
            PackOp::Push(n) => {
                if self.pack_stack.len() >= 1024 {
                    self.warn_here("#pragma pack(push) nested more than 1024 deep; ignored");
                    return;
                }
                self.pack_stack.push(self.pack);
                if n.is_some() {
                    self.pack = n;
                }
            }
            PackOp::Pop => match self.pack_stack.pop() {
                Some(p) => self.pack = p,
                None => self.warn_here("#pragma pack(pop) without a matching push; ignored"),
            },
        }
    }

    // -- top level

    fn recover(&mut self, start: usize) {
        self.depth = 0;
        self.in_progress.clear();
        self.pos = start;
        let mut braces: i64 = 0;
        loop {
            match self.peek() {
                Tok::Eof => break,
                Tok::Punct("{") => braces += 1,
                Tok::Punct("}") => braces -= 1,
                Tok::Punct(";") if braces <= 0 => {
                    self.bump();
                    break;
                }
                _ => {}
            }
            self.bump();
        }
        if self.pos == start {
            self.bump();
        }
    }

    fn declaration(&mut self) -> PResult<()> {
        self.depth = 0;
        match self.peek().clone() {
            Tok::Pack(op) => {
                self.bump();
                self.apply_pack(op);
                return Ok(());
            }
            Tok::Punct(";") => {
                self.bump();
                return Ok(());
            }
            _ => {}
        }
        let specs = self.specifiers(Ctx::TOP)?;
        if self.is_punct(";") {
            if let Some((kind, name)) = specs.tag_ref.clone() {
                if !specs.is_typedef {
                    self.forward_declare(kind, name, specs.line, specs.col)?;
                }
            } else if specs.defined.is_none() {
                self.warn(specs.line, specs.col, "declaration declares nothing");
            }
            self.bump();
            return Ok(());
        }
        loop {
            let (dl, dc) = self.here();
            let d = self.declarator(Mode::Named, specs.cc.clone())?;
            let mut attrs = d.attrs.clone();
            self.attributes_opt(&mut attrs)?;
            if self.is_punct("=") {
                return Err(
                    self.err("initializers are not accepted; declare the variable without '= ...'")
                );
            }
            let Some((name, nl, nc)) = d.name.clone() else {
                return Err(diag(
                    dl,
                    dc,
                    format!(
                        "expected a name in this declaration but found {}",
                        self.describe()
                    ),
                ));
            };
            if d.cc.is_some() || attrs.cc.is_some() {
                self.warn(
                    nl,
                    nc,
                    format!("calling convention on '{name}', which is not a function, is ignored"),
                );
            }
            let ty = self.build(&specs.ty, d.ops, nl, nc)?;
            if specs.is_typedef {
                if attrs.align.is_some() || attrs.packed {
                    self.warn(
                        nl,
                        nc,
                        format!(
                            "alignment or packing attribute on typedef '{name}' is not recorded"
                        ),
                    );
                }
                let mut def = TypeDef::new(DefKind::Typedef, name);
                def.target = Some(ty);
                self.define(def, nl, nc)?;
            } else if let Ty::Function(sig) = ty {
                self.count_item(nl, nc)?;
                self.prototypes.push((name, *sig));
            } else {
                let check = match &ty {
                    Ty::Array { of, count: None } => {
                        layout::size_align_checked(of, self.abi, &self.local(), 0)
                    }
                    t => layout::size_align_checked(t, self.abi, &self.local(), 0),
                };
                if let Err(m) = check {
                    return Err(diag(
                        nl,
                        nc,
                        format!("variable '{name}' has an incomplete or invalid type: {m}"),
                    ));
                }
                self.count_item(nl, nc)?;
                self.variables.push((name, ty));
            }
            if self.eat_punct(",") {
                continue;
            }
            self.expect_punct(";")?;
            return Ok(());
        }
    }

    // -- specifiers

    fn specifiers(&mut self, ctx: Ctx) -> PResult<Specs> {
        let (line, col) = self.here();
        let mut w = Words::default();
        let mut ty: Option<Ty> = None;
        let (mut c, mut v) = (false, false);
        let mut s = Specs {
            ty: Ty::Void,
            is_typedef: false,
            cc: None,
            attrs: Attrs::default(),
            tag_ref: None,
            defined: None,
            line,
            col,
        };
        loop {
            let Some(id) = self.peek_ident(0).map(str::to_string) else {
                break;
            };
            let have = w.any || ty.is_some();
            let id = id.as_str();
            if id == "typedef" {
                if !ctx.allow_typedef {
                    return Err(self.err("'typedef' is not allowed here"));
                }
                s.is_typedef = true;
                self.bump();
                continue;
            }
            if is_storage_kw(id) || is_ignored_qualifier(id) {
                self.bump();
                continue;
            }
            if is_const_kw(id) {
                c = true;
                self.bump();
                continue;
            }
            if is_volatile_kw(id) {
                v = true;
                self.bump();
                continue;
            }
            match id {
                "struct" | "union" | "enum" => {
                    if have {
                        return Err(self.err(format!(
                            "two types in one declaration ('{id}' after a type)"
                        )));
                    }
                    let (t, tag_ref, defined) = self.tagged(ctx, &mut s.attrs)?;
                    ty = Some(t);
                    s.tag_ref = tag_ref;
                    s.defined = defined;
                    continue;
                }
                "__attribute__" | "__attribute" => {
                    self.attribute(&mut s.attrs)?;
                    continue;
                }
                "__declspec" => {
                    self.declspec(&mut s.attrs)?;
                    continue;
                }
                "_Alignas" | "alignas" => {
                    self.alignas(&mut s.attrs)?;
                    continue;
                }
                "__unknown" => {
                    if have {
                        return Err(
                            self.err("two types in one declaration ('__unknown' after a type)")
                        );
                    }
                    self.bump();
                    let mut size = None;
                    if self.is_punct("(") {
                        self.bump();
                        let n = self.const_expr()?;
                        if !(0..=u64::MAX as i128).contains(&n) {
                            return Err(self.err("__unknown size must be between 0 and 2^64-1"));
                        }
                        self.expect_punct(")")?;
                        size = Some(n as u64);
                    }
                    ty = Some(Ty::Unknown {
                        reason: "declared unknown".into(),
                        size,
                    });
                    continue;
                }
                "_Complex" | "_Imaginary" | "__complex__" => {
                    return Err(self.err("complex types are not supported"));
                }
                _ => {}
            }
            if is_base_keyword(id) {
                if ty.is_some() {
                    return Err(self.err(format!(
                        "two types in one declaration ('{id}' after a type)"
                    )));
                }
                w.add(id);
                self.bump();
                continue;
            }
            if let Some(cc) = cc_keyword(id)
                && !self.is_type_name(id)
            {
                s.cc = Some(cc.to_string());
                self.bump();
                continue;
            }
            if have {
                break;
            }
            if let Some(t) = self.typedef_type(id) {
                ty = Some(t);
                self.bump();
                continue;
            }
            if id == "CONST" {
                c = true;
                self.bump();
                continue;
            }
            if is_ignored_macro(id) {
                self.bump();
                if self.is_punct("(") {
                    self.skip_balanced()?;
                }
                continue;
            }
            let hint = id
                .strip_suffix("_t")
                .filter(|h| !h.is_empty())
                .unwrap_or(id);
            return Err(self.err(format!(
                "unknown type name '{id}'; define it first or write 'struct {hint}'"
            )));
        }
        if let Some(cc) = s.attrs.cc.take() {
            s.cc = Some(cc);
        }
        let base_ty = match (ty, w.any) {
            (Some(_), true) => return Err(diag(line, col, "two types in one declaration")),
            (Some(t), false) => t,
            (None, true) => w.to_ty(self.abi).map_err(|m| diag(line, col, m))?,
            (None, false) => {
                return Err(diag(
                    line,
                    col,
                    format!("expected a type but found {}", self.describe()),
                ));
            }
        };
        s.ty = if c || v {
            Ty::Qualified {
                ty: Box::new(base_ty),
                is_const: c,
                is_volatile: v,
            }
        } else {
            base_ty
        };
        Ok(s)
    }

    /// `struct`/`union`/`enum` with an optional tag and an optional body.
    #[allow(clippy::type_complexity)]
    fn tagged(
        &mut self,
        ctx: Ctx,
        pending: &mut Attrs,
    ) -> PResult<(
        Ty,
        Option<(DefKind, String)>,
        Option<(DefKind, String, bool)>,
    )> {
        let (line, col) = self.here();
        let kind = match self.peek_ident(0) {
            Some("struct") => DefKind::Struct,
            Some("union") => DefKind::Union,
            _ => DefKind::Enum,
        };
        self.bump();
        let mut attrs = Attrs::default();
        self.attributes_opt(&mut attrs)?;
        let mut tag = None;
        if let Some(id) = self.peek_ident(0).map(str::to_string) {
            let id = id.as_str();
            if is_keyword(id) && !matches!(id, "__attribute__" | "__attribute" | "__declspec") {
                return Err(self.err(format!(
                    "expected a tag name after '{}' but found '{id}'",
                    kind.keyword()
                )));
            }
            if !matches!(id, "__attribute__" | "__attribute" | "__declspec") {
                tag = Some(id.to_string());
                self.bump();
            }
        }
        self.attributes_opt(&mut attrs)?;
        let mut underlying = None;
        if kind == DefKind::Enum
            && self.is_punct(":")
            && (self.is_punct_at(1, "{") || self.peek_ident(1).is_some())
        {
            // `enum E : type` (C23, MSVC). Not to be confused with a bitfield
            // `enum E : 3`, which has a number after the colon.
            self.bump();
            let (ul, uc) = self.here();
            let t = self.type_name()?;
            if layout::int_size_align(&t, self.abi, &self.local()).is_none() {
                return Err(diag(
                    ul,
                    uc,
                    "the underlying type of an enum must be an integer type",
                ));
            }
            underlying = Some(t);
        }
        if self.is_punct("{") {
            if !ctx.allow_define {
                return Err(self.err(format!(
                    "a type expression cannot define a {}; define it with define_types first",
                    kind.keyword()
                )));
            }
            attrs.merge(std::mem::take(pending));
            let name = match &tag {
                Some(t) => t.clone(),
                None => self.anon_name(kind),
            };
            let anonymous = tag.is_none();
            let pushed = tag.is_some();
            if pushed {
                self.in_progress.push((kind, name.clone()));
            }
            let r = self.nested(|p| {
                if kind == DefKind::Enum {
                    p.enum_body(&name, anonymous, underlying, attrs, line, col)
                } else {
                    p.record_body(kind, &name, anonymous, attrs, line, col)
                }
            });
            if pushed {
                self.in_progress
                    .retain(|(k, n)| !(*k == kind && *n == name));
            }
            r?;
            let ty = Ty::Named {
                kind,
                name: name.clone(),
            };
            return Ok((ty, None, Some((kind, name, anonymous))));
        }
        let Some(tag) = tag else {
            return Err(self.err(format!(
                "expected a tag name or '{{' after '{}' but found {}",
                kind.keyword(),
                self.describe()
            )));
        };
        if underlying.is_some() {
            self.warn(
                line,
                col,
                "the underlying type of an enum declaration without a body is ignored",
            );
        }
        Ok((
            Ty::Named {
                kind,
                name: tag.clone(),
            },
            Some((kind, tag)),
            None,
        ))
    }

    fn record_body(
        &mut self,
        kind: DefKind,
        name: &str,
        anonymous: bool,
        mut attrs: Attrs,
        line: u32,
        col: u32,
    ) -> PResult<()> {
        self.expect_punct("{")?;
        let (fields, mut fattrs) = self.members()?;
        self.expect_punct("}")?;
        self.attributes_opt(&mut attrs)?;
        if let Some(n) = self.pack
            && !layout::is_windows(self.abi)
        {
            // GCC caps a member's `aligned` at the pack value, except on a
            // zero-width bitfield; MSVC's `__declspec(align)` wins over it.
            // A bitfield whose `aligned` was above the pack value still
            // aligns the struct to the pack value but is not moved for it.
            for (f, a) in fields.iter().zip(fattrs.iter_mut()) {
                if matches!(f.bits, Some((_, 0))) {
                    continue;
                }
                if let Some(x) = a.align
                    && x > n
                {
                    a.align = Some(n);
                    a.align_capped = true;
                }
            }
        }
        let pack = match (attrs.packed, self.pack) {
            // GCC: `packed` with a pack value in force packs the ordinary
            // members to 1 while bitfields keep min(natural, pack). The model
            // keeps one pack value, so a later re-layout sees pack(n) only.
            (true, Some(n)) if n > 1 && !layout::is_windows(self.abi) => {
                for (f, a) in fields.iter().zip(fattrs.iter_mut()) {
                    if f.bits.is_none() {
                        a.packed = true;
                    }
                }
                self.warn(
                    line,
                    col,
                    format!("{} {name}: '__attribute__((packed))' under '#pragma pack({n})' is recorded as pack({n}); the layout computed here is GCC's", kind.keyword()),
                );
                Some(n)
            }
            (true, _) => Some(1),
            (false, p) => p,
        };
        let mut def = TypeDef::new(kind, name);
        def.anonymous = anonymous;
        def.fields = fields;
        def.pack = pack;
        let r = layout::lay_out_ext(
            &mut def,
            self.abi,
            &self.local(),
            pack,
            &fattrs,
            attrs.align,
        );
        if let Err(m) = r {
            return Err(diag(line, col, format!("{} {}: {m}", kind.keyword(), name)));
        }
        self.define(def, line, col)
    }

    fn members(&mut self) -> PResult<(Vec<Field>, Vec<FieldAttr>)> {
        let mut fields: Vec<Field> = Vec::new();
        let mut fattrs: Vec<FieldAttr> = Vec::new();
        let mut names: HashSet<String> = HashSet::new();
        loop {
            match self.peek().clone() {
                Tok::Punct("}") => break,
                Tok::Eof => {
                    return Err(self.err(
                        "unterminated struct or union: expected '}' before the end of input",
                    ));
                }
                Tok::Punct(";") => {
                    self.bump();
                    continue;
                }
                Tok::Pack(op) => {
                    self.warn_here(
                        "#pragma pack inside a struct applies to later definitions only",
                    );
                    self.bump();
                    self.apply_pack(op);
                    continue;
                }
                _ => {}
            }
            let specs = self.specifiers(Ctx::MEMBER)?;
            if self.is_punct(";") {
                self.bump();
                match &specs.defined {
                    Some((k, _, true)) if *k != DefKind::Enum => {
                        fields.push(Field {
                            name: String::new(),
                            ty: specs.ty.clone(),
                            offset: 0,
                            bits: None,
                        });
                        fattrs.push(specs.attrs.field());
                    }
                    Some(_) => {}
                    None => {
                        return Err(diag(
                            specs.line,
                            specs.col,
                            "member declaration has no name",
                        ));
                    }
                }
                if fields.len() > MAX_MEMBERS {
                    return Err(self.err(format!("too many members (more than {MAX_MEMBERS})")));
                }
                continue;
            }
            loop {
                let (ml, mc) = self.here();
                let mut attrs = specs.attrs.clone();
                let (name, ty) = if self.is_punct(":") {
                    (String::new(), specs.ty.clone())
                } else {
                    let d = self.declarator(Mode::Named, specs.cc.clone())?;
                    let Some((n, _, _)) = d.name.clone() else {
                        return Err(diag(
                            ml,
                            mc,
                            format!("expected a member name but found {}", self.describe()),
                        ));
                    };
                    attrs.merge(d.attrs);
                    (n, self.build(&specs.ty, d.ops, ml, mc)?)
                };
                let bits = if self.eat_punct(":") {
                    let w = self.const_expr()?;
                    if !(0..=128).contains(&w) {
                        return Err(diag(ml, mc, format!("bitfield width {w} is out of range")));
                    }
                    Some((0u32, w as u32))
                } else {
                    None
                };
                self.attributes_opt(&mut attrs)?;
                let shown = if name.is_empty() {
                    "(unnamed)".to_string()
                } else {
                    name.clone()
                };
                match strip_qual(&ty) {
                    Ty::Function(_) => {
                        return Err(diag(
                            ml,
                            mc,
                            format!(
                                "member '{shown}' has a function type; did you mean a pointer '(*{shown})'?"
                            ),
                        ));
                    }
                    Ty::Void => {
                        return Err(diag(ml, mc, format!("member '{shown}' has type void")));
                    }
                    _ => {}
                }
                if !name.is_empty() && !names.insert(name.clone()) {
                    return Err(diag(ml, mc, format!("duplicate member '{name}'")));
                }
                fields.push(Field {
                    name,
                    ty,
                    offset: 0,
                    bits,
                });
                fattrs.push(attrs.field());
                if fields.len() > MAX_MEMBERS {
                    return Err(diag(
                        ml,
                        mc,
                        format!("too many members (more than {MAX_MEMBERS})"),
                    ));
                }
                if self.eat_punct(",") {
                    continue;
                }
                break;
            }
            self.expect_punct(";")?;
        }
        Ok((fields, fattrs))
    }

    fn enum_body(
        &mut self,
        name: &str,
        anonymous: bool,
        underlying: Option<Ty>,
        mut attrs: Attrs,
        line: u32,
        col: u32,
    ) -> PResult<()> {
        self.expect_punct("{")?;
        let mut list: Vec<(String, i64)> = Vec::new();
        let mut next: i128 = 0;
        loop {
            if self.is_punct("}") {
                break;
            }
            let (el, ec) = self.here();
            let Some(id) = self.peek_ident(0).map(str::to_string) else {
                return Err(self.err(format!(
                    "expected an enumerator name but found {}",
                    self.describe()
                )));
            };
            if is_keyword(&id) {
                return Err(self.err(format!("'{id}' is a keyword, not an enumerator name")));
            }
            self.bump();
            if self.enumerators.contains_key(&id) {
                return Err(diag(el, ec, format!("duplicate enumerator '{id}'")));
            }
            let value = if self.eat_punct("=") {
                self.const_expr()?
            } else {
                next
            };
            if value < i64::MIN as i128 || value > i64::MAX as i128 {
                return Err(diag(
                    el,
                    ec,
                    format!("value of enumerator '{id}' does not fit in a signed 64-bit integer"),
                ));
            }
            list.push((id.clone(), value as i64));
            self.enumerators.insert(id, value as i64);
            next = value + 1;
            if list.len() > MAX_MEMBERS {
                return Err(diag(
                    el,
                    ec,
                    format!("too many enumerators (more than {MAX_MEMBERS})"),
                ));
            }
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct("}")?;
        self.attributes_opt(&mut attrs)?;
        if list.is_empty() {
            return Err(diag(line, col, "an enum needs at least one enumerator"));
        }
        if attrs.packed {
            self.warn(
                line,
                col,
                "packed enums are not modelled; the enum keeps its normal size",
            );
        }
        let mut def = TypeDef::new(DefKind::Enum, name);
        def.anonymous = anonymous;
        def.enumerators = list;
        def.target = underlying;
        layout::lay_out(&mut def, self.abi, &self.local(), None).map_err(|m| diag(line, col, m))?;
        if layout::is_windows(self.abi) && def.target.is_none() {
            let fits = def
                .enumerators
                .iter()
                .all(|(_, v)| *v >= i32::MIN as i64 && *v <= u32::MAX as i64);
            if !fits {
                self.warn(line, col, format!("enum {name}: values beyond 32 bits are truncated by MSVC (the enum stays 4 bytes)"));
            }
        }
        self.define(def, line, col)
    }

    // -- attributes

    fn attributes_opt(&mut self, attrs: &mut Attrs) -> PResult<()> {
        loop {
            match self.peek_ident(0) {
                Some("__attribute__") | Some("__attribute") => self.attribute(attrs)?,
                Some("__declspec") => self.declspec(attrs)?,
                Some("_Alignas") | Some("alignas") => self.alignas(attrs)?,
                _ => return Ok(()),
            }
        }
    }

    fn alignment_value(&mut self) -> PResult<u32> {
        let (l, c) = self.here();
        let v = self.const_expr()?;
        if v <= 0 || v > (1 << 16) || (v & (v - 1)) != 0 {
            return Err(diag(
                l,
                c,
                format!("alignment {v} must be a power of two no larger than 65536"),
            ));
        }
        Ok(v as u32)
    }

    fn attribute(&mut self, attrs: &mut Attrs) -> PResult<()> {
        self.bump();
        self.expect_punct("(")?;
        self.expect_punct("(")?;
        loop {
            if self.eat_punct(")") {
                self.expect_punct(")")?;
                return Ok(());
            }
            if self.eat_punct(",") {
                continue;
            }
            let Some(id) = self.peek_ident(0).map(str::to_string) else {
                return Err(self.err(format!("unexpected {} in __attribute__", self.describe())));
            };
            self.bump();
            let core = id.trim_start_matches("__").trim_end_matches("__");
            match core {
                "packed" => attrs.packed = true,
                "aligned" => {
                    if self.eat_punct("(") {
                        let a = self.alignment_value()?;
                        self.expect_punct(")")?;
                        attrs.align = max_opt(attrs.align, Some(a));
                    } else {
                        attrs.align = max_opt(attrs.align, Some(16));
                    }
                }
                "stdcall" | "cdecl" | "fastcall" | "thiscall" | "vectorcall" => {
                    attrs.cc = Some(core.to_string())
                }
                "ms_abi" => attrs.cc = Some("win64".into()),
                "sysv_abi" => attrs.cc = Some("sysv".into()),
                _ => {
                    self.warn_here(format!("attribute '{id}' is ignored"));
                    if self.is_punct("(") {
                        self.skip_balanced()?;
                    }
                }
            }
        }
    }

    fn declspec(&mut self, attrs: &mut Attrs) -> PResult<()> {
        self.bump();
        self.expect_punct("(")?;
        loop {
            if self.eat_punct(")") {
                return Ok(());
            }
            let Some(id) = self.peek_ident(0).map(str::to_string) else {
                return Err(self.err(format!("unexpected {} in __declspec", self.describe())));
            };
            self.bump();
            match id.as_str() {
                "align" => {
                    self.expect_punct("(")?;
                    let a = self.alignment_value()?;
                    self.expect_punct(")")?;
                    attrs.align = max_opt(attrs.align, Some(a));
                }
                "dllimport" | "dllexport" | "noreturn" | "nothrow" | "novtable" | "selectany"
                | "thread" | "restrict" | "noalias" | "noinline" | "deprecated" => {
                    if self.is_punct("(") {
                        self.skip_balanced()?;
                    }
                }
                _ => {
                    self.warn_here(format!("__declspec({id}) is ignored"));
                    if self.is_punct("(") {
                        self.skip_balanced()?;
                    }
                }
            }
        }
    }

    fn alignas(&mut self, attrs: &mut Attrs) -> PResult<()> {
        self.bump();
        self.expect_punct("(")?;
        let a = if self.type_follows(0) {
            let (l, c) = self.here();
            let t = self.type_name()?;
            let (_, a) = layout::size_align_checked(&t, self.abi, &self.local(), 0)
                .map_err(|m| diag(l, c, m))?;
            a
        } else {
            self.alignment_value()?
        };
        self.expect_punct(")")?;
        attrs.align = max_opt(attrs.align, Some(a));
        Ok(())
    }

    // -- declarators

    fn declarator(&mut self, mode: Mode, inherited_cc: Option<String>) -> PResult<Decl> {
        self.nested(|p| p.declarator_inner(mode, inherited_cc))
    }

    fn nested_declarator_follows(&mut self, mode: Mode) -> bool {
        if !self.is_punct("(") {
            return false;
        }
        let next = self.tok_at(1).tok.clone();
        match next {
            Tok::Punct("*") | Tok::Punct("(") | Tok::Punct("^") => true,
            Tok::Ident(s) => {
                if cc_keyword(&s).is_some() && !self.is_type_name(&s) {
                    return true;
                }
                if matches!(s.as_str(), "__attribute__" | "__attribute" | "__declspec") {
                    return true;
                }
                if is_keyword(&s) || self.is_type_name(&s) || is_ignored_macro(&s) || s == "CONST" {
                    return false;
                }
                mode != Mode::Abstract
            }
            _ => false,
        }
    }

    fn declarator_inner(&mut self, mode: Mode, inherited_cc: Option<String>) -> PResult<Decl> {
        let mut ptrs: Vec<Op> = Vec::new();
        let mut own_cc = inherited_cc;
        let mut attrs = Attrs::default();
        loop {
            if self.eat_punct("*") {
                let (mut c, mut v, mut wide) = (false, false, false);
                loop {
                    let Some(id) = self.peek_ident(0).map(str::to_string) else {
                        break;
                    };
                    if is_const_kw(&id) {
                        c = true;
                    } else if is_volatile_kw(&id) {
                        v = true;
                    } else if is_ignored_qualifier(&id) {
                        wide |= id == "__ptr64";
                    } else if let Some(cc) = cc_keyword(&id).filter(|_| !self.is_type_name(&id)) {
                        own_cc = Some(cc.to_string());
                    } else if matches!(id.as_str(), "__attribute__" | "__attribute" | "__declspec")
                    {
                        self.attributes_opt(&mut attrs)?;
                        continue;
                    } else if id == "CONST" && !self.is_type_name(&id) {
                        c = true;
                    } else {
                        break;
                    }
                    self.bump();
                }
                ptrs.push(Op::Ptr { c, v, wide });
                if ptrs.len() > MAX_TYPE_DEPTH {
                    return Err(self.err(format!(
                        "type is nested more than {MAX_TYPE_DEPTH} levels deep"
                    )));
                }
                continue;
            }
            if let Some(id) = self.peek_ident(0).map(str::to_string) {
                if let Some(cc) = cc_keyword(&id).filter(|_| !self.is_type_name(&id)) {
                    own_cc = Some(cc.to_string());
                    self.bump();
                    continue;
                }
                if matches!(id.as_str(), "__attribute__" | "__attribute" | "__declspec") {
                    self.attributes_opt(&mut attrs)?;
                    continue;
                }
                if is_const_kw(&id) || is_volatile_kw(&id) || is_ignored_qualifier(&id) {
                    // `int const x`: qualifiers after the type words were
                    // consumed by the specifiers; here they are stray.
                    self.bump();
                    continue;
                }
            }
            break;
        }
        if let Some(cc) = attrs.cc.take() {
            own_cc = Some(cc);
        }
        let mut inner: Option<Decl> = None;
        let mut name = None;
        if self.nested_declarator_follows(mode) {
            self.bump();
            inner = Some(self.declarator(mode, None)?);
            self.expect_punct(")")?;
        } else if mode != Mode::Abstract
            && let Some(id) = self.peek_ident(0).map(str::to_string)
            && !is_keyword(&id)
        {
            let (l, c) = self.here();
            name = Some((id, l, c));
            self.bump();
        }
        let mut suffix: Vec<Op> = Vec::new();
        loop {
            if self.eat_punct("[") {
                while self.peek_ident(0).is_some_and(|id| {
                    id == "static"
                        || is_const_kw(id)
                        || is_volatile_kw(id)
                        || is_ignored_qualifier(id)
                }) {
                    self.bump();
                }
                if self.eat_punct("]") {
                    suffix.push(Op::Array(None));
                } else {
                    let (l, c) = self.here();
                    let n = self.const_expr()?;
                    if n < 0 {
                        return Err(diag(l, c, format!("array size {n} is negative")));
                    }
                    if n > u64::MAX as i128 {
                        return Err(diag(l, c, "array size does not fit in 64 bits"));
                    }
                    self.expect_punct("]")?;
                    suffix.push(Op::Array(Some(n as u64)));
                }
            } else if self.is_punct("(") {
                let (params, variadic) = self.params()?;
                suffix.push(Op::Func {
                    params,
                    variadic,
                    cc: None,
                });
            } else {
                break;
            }
            if suffix.len() + ptrs.len() > MAX_TYPE_DEPTH {
                return Err(self.err(format!(
                    "type is nested more than {MAX_TYPE_DEPTH} levels deep"
                )));
            }
        }
        let mut unclaimed = match inner.as_mut() {
            Some(d) => d.cc.take().or(own_cc),
            None => own_cc,
        };
        if let Some(Op::Func { cc, .. }) = suffix.iter_mut().find(|o| matches!(o, Op::Func { .. }))
        {
            *cc = unclaimed.take();
        }
        let mut ops = ptrs;
        ops.extend(suffix.into_iter().rev());
        if let Some(d) = inner {
            name = d.name;
            ops.extend(d.ops);
            attrs.merge(d.attrs);
        }
        if ops.len() > MAX_TYPE_DEPTH {
            return Err(self.err(format!(
                "type is nested more than {MAX_TYPE_DEPTH} levels deep"
            )));
        }
        Ok(Decl {
            name,
            ops,
            cc: unclaimed,
            attrs,
        })
    }

    fn params(&mut self) -> PResult<(Vec<(String, Ty)>, bool)> {
        self.nested(|p| p.params_inner())
    }

    fn params_inner(&mut self) -> PResult<(Vec<(String, Ty)>, bool)> {
        self.expect_punct("(")?;
        let mut params = Vec::new();
        if self.eat_punct(")") {
            return Ok((params, false));
        }
        if self.peek_ident(0) == Some("void") && self.is_punct_at(1, ")") {
            self.bump();
            self.bump();
            return Ok((params, false));
        }
        let mut variadic = false;
        loop {
            if self.eat_punct("...") {
                variadic = true;
                self.expect_punct(")")?;
                break;
            }
            let specs = self.specifiers(Ctx::NO_DEFINE)?;
            let (pl, pc) = self.here();
            let d = self.declarator(Mode::Either, specs.cc.clone())?;
            let mut attrs = Attrs::default();
            self.attributes_opt(&mut attrs)?;
            while let Some(id) = self.peek_ident(0).map(str::to_string) {
                if is_ignored_macro(&id) && !self.is_type_name(&id) {
                    self.bump();
                    if self.is_punct("(") {
                        self.skip_balanced()?;
                    }
                } else {
                    break;
                }
            }
            let name = d.name.as_ref().map(|n| n.0.clone()).unwrap_or_default();
            let ty = self.build(&specs.ty, d.ops, pl, pc)?;
            let ty = match ty {
                Ty::Array { of, .. } => Ty::Pointer {
                    to: of,
                    size: self.abi.pointer_size,
                    reference: false,
                },
                f @ Ty::Function(_) => Ty::Pointer {
                    to: Box::new(f),
                    size: self.abi.pointer_size,
                    reference: false,
                },
                t => t,
            };
            if matches!(strip_qual(&ty), Ty::Void) {
                return Err(diag(pl, pc, "'void' must be the only parameter"));
            }
            params.push((name, ty));
            if params.len() > MAX_MEMBERS {
                return Err(diag(
                    pl,
                    pc,
                    format!("too many parameters (more than {MAX_MEMBERS})"),
                ));
            }
            if self.eat_punct(",") {
                continue;
            }
            self.expect_punct(")")?;
            break;
        }
        Ok((params, variadic))
    }

    fn build(&self, base_ty: &Ty, ops: Vec<Op>, line: u32, col: u32) -> PResult<Ty> {
        let mut t = base_ty.clone();
        for op in ops {
            t = match op {
                Op::Ptr { c, v, wide } => {
                    let p = Ty::Pointer {
                        to: Box::new(t),
                        size: if wide { 8 } else { self.abi.pointer_size },
                        reference: false,
                    };
                    if c || v {
                        Ty::Qualified {
                            ty: Box::new(p),
                            is_const: c,
                            is_volatile: v,
                        }
                    } else {
                        p
                    }
                }
                Op::Array(n) => {
                    match strip_qual(&t) {
                        Ty::Function(_) => {
                            return Err(diag(
                                line,
                                col,
                                "array of functions; use an array of function pointers",
                            ));
                        }
                        Ty::Void => return Err(diag(line, col, "array of void")),
                        _ => {}
                    }
                    Ty::Array {
                        of: Box::new(t),
                        count: n,
                    }
                }
                Op::Func {
                    params,
                    variadic,
                    cc,
                } => {
                    match strip_qual(&t) {
                        Ty::Function(_) => {
                            return Err(diag(
                                line,
                                col,
                                "a function cannot return a function; return a pointer",
                            ));
                        }
                        Ty::Array { .. } => {
                            return Err(diag(line, col, "a function cannot return an array"));
                        }
                        _ => {}
                    }
                    let ret = if matches!(strip_qual(&t), Ty::Void) {
                        None
                    } else {
                        Some(t)
                    };
                    Ty::Function(Box::new(Signature {
                        ret,
                        params,
                        variadic,
                        calling_convention: cc,
                    }))
                }
            };
        }
        if ty_depth(&t, 0) > MAX_TYPE_DEPTH {
            return Err(diag(
                line,
                col,
                format!("type is nested more than {MAX_TYPE_DEPTH} levels deep"),
            ));
        }
        Ok(t)
    }

    /// A type name: specifiers and an abstract declarator, no definitions.
    fn type_name(&mut self) -> PResult<Ty> {
        let specs = self.specifiers(Ctx::NO_DEFINE)?;
        let (l, c) = self.here();
        let d = self.declarator(Mode::Abstract, specs.cc.clone())?;
        self.build(&specs.ty, d.ops, l, c)
    }

    // -- constant expressions

    fn const_expr(&mut self) -> PResult<i128> {
        self.nested(|p| p.conditional())
    }

    fn check_range(&self, v: Option<i128>, l: u32, c: u32) -> PResult<i128> {
        match v {
            Some(v) if v >= i64::MIN as i128 && v <= u64::MAX as i128 => Ok(v),
            _ => Err(diag(l, c, "constant expression overflows 64 bits")),
        }
    }

    fn conditional(&mut self) -> PResult<i128> {
        let cond = self.binary(0)?;
        if self.eat_punct("?") {
            let a = self.const_expr()?;
            self.expect_punct(":")?;
            let b = self.const_expr()?;
            return Ok(if cond != 0 { a } else { b });
        }
        Ok(cond)
    }

    fn binary(&mut self, level: usize) -> PResult<i128> {
        const LEVELS: [&[&str]; 6] = [
            &["|"],
            &["^"],
            &["&"],
            &["<<", ">>"],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        if level >= LEVELS.len() {
            return self.unary();
        }
        let mut l = self.binary(level + 1)?;
        loop {
            let op = match self.peek() {
                Tok::Punct(p) if LEVELS[level].contains(p) => *p,
                _ => return Ok(l),
            };
            let (ol, oc) = self.here();
            self.bump();
            let r = self.binary(level + 1)?;
            l = match op {
                "|" => l | r,
                "^" => l ^ r,
                "&" => l & r,
                "<<" | ">>" => {
                    if !(0..64).contains(&r) {
                        return Err(diag(
                            ol,
                            oc,
                            format!("shift count {r} is out of range 0..63"),
                        ));
                    }
                    if op == "<<" {
                        self.check_range(l.checked_mul(1i128 << r), ol, oc)?
                    } else {
                        l >> r
                    }
                }
                "+" => self.check_range(l.checked_add(r), ol, oc)?,
                "-" => self.check_range(l.checked_sub(r), ol, oc)?,
                "*" => self.check_range(l.checked_mul(r), ol, oc)?,
                _ => {
                    if r == 0 {
                        return Err(diag(ol, oc, "division by zero in a constant expression"));
                    }
                    let v = if op == "/" {
                        l.checked_div(r)
                    } else {
                        l.checked_rem(r)
                    };
                    self.check_range(v, ol, oc)?
                }
            };
        }
    }

    fn unary(&mut self) -> PResult<i128> {
        let (l, c) = self.here();
        match self.peek().clone() {
            Tok::Punct("-") => {
                self.bump();
                let v = self.nested(|p| p.unary())?;
                self.check_range(v.checked_neg(), l, c)
            }
            Tok::Punct("+") => {
                self.bump();
                self.nested(|p| p.unary())
            }
            Tok::Punct("~") => {
                self.bump();
                let v = self.nested(|p| p.unary())?;
                Ok(!v)
            }
            Tok::Punct("!") => {
                self.bump();
                let v = self.nested(|p| p.unary())?;
                Ok((v == 0) as i128)
            }
            Tok::Punct("(") => {
                if self.type_follows(1) {
                    // A cast: the value is kept as is.
                    self.bump();
                    self.nested(|p| p.type_name())?;
                    self.expect_punct(")")?;
                    return self.nested(|p| p.unary());
                }
                self.bump();
                let v = self.const_expr()?;
                self.expect_punct(")")?;
                Ok(v)
            }
            Tok::Int(v) => {
                self.bump();
                Ok(v)
            }
            Tok::Ident(id) => match id.as_str() {
                "sizeof" | "_Alignof" | "alignof" | "__alignof" | "__alignof__" => {
                    self.bump();
                    if !self.is_punct("(") || !self.type_follows(1) {
                        return Err(diag(
                            l,
                            c,
                            format!("'{id}' takes a type in parentheses here: {id}(type)"),
                        ));
                    }
                    self.bump();
                    let t = self.nested(|p| p.type_name())?;
                    self.expect_punct(")")?;
                    let (s, a) = layout::size_align_checked(&t, self.abi, &self.local(), 0)
                        .map_err(|m| diag(l, c, format!("{id}: {m}")))?;
                    Ok(if id == "sizeof" { s as i128 } else { a as i128 })
                }
                _ => {
                    if let Some(&v) = self.enumerators.get(&id) {
                        self.bump();
                        Ok(v as i128)
                    } else {
                        Err(diag(
                            l,
                            c,
                            format!(
                                "unknown constant '{id}'; only integer literals, enumerators defined earlier and sizeof(type) are allowed"
                            ),
                        ))
                    }
                }
            },
            _ => Err(diag(
                l,
                c,
                format!(
                    "expected a constant expression but found {}",
                    self.describe()
                ),
            )),
        }
    }
}

fn strip_qual(t: &Ty) -> &Ty {
    let mut t = t;
    let mut n = 0;
    while let Ty::Qualified { ty, .. } = t {
        t = ty;
        n += 1;
        if n > MAX_TYPE_DEPTH {
            break;
        }
    }
    t
}

/// Depth of a type expression, counting stops a little past the limit.
fn ty_depth(t: &Ty, d: usize) -> usize {
    if d > MAX_TYPE_DEPTH {
        return d;
    }
    match t {
        Ty::Pointer { to, .. } => ty_depth(to, d + 1),
        Ty::Array { of, .. } => ty_depth(of, d + 1),
        Ty::Qualified { ty, .. } => ty_depth(ty, d),
        Ty::Function(sig) => {
            let mut m = sig.ret.as_ref().map_or(d + 1, |r| ty_depth(r, d + 1));
            for (_, p) in &sig.params {
                m = m.max(ty_depth(p, d + 1));
                if m > MAX_TYPE_DEPTH {
                    break;
                }
            }
            m
        }
        _ => d + 1,
    }
}

// ---------------------------------------------------------------------------
// Entry points

fn check_size(text: &str) -> Result<(), Diagnostic> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(diag(
            1,
            1,
            format!(
                "input is {} bytes; the limit is {MAX_INPUT_BYTES}",
                text.len()
            ),
        ));
    }
    Ok(())
}

/// Parse C declarations and lay out what they define for `abi`.
pub fn parse(
    text: &str,
    abi: &Abi,
    resolver: &dyn Resolver,
    options: ParseOptions,
) -> Result<Parsed, Vec<Diagnostic>> {
    check_size(text).map_err(|d| vec![d])?;
    if let Some(p) = options.pack
        && !matches!(p, 1 | 2 | 4 | 8 | 16)
    {
        return Err(vec![diag(
            1,
            1,
            format!("pack {p} must be 1, 2, 4, 8 or 16"),
        )]);
    }
    let toks = lex(text)?;
    let mut p = Parser::new(toks, abi, resolver);
    p.pack = options.pack;
    while !p.at_eof() {
        let start = p.pos;
        if let Err(d) = p.declaration() {
            p.errors.push(d);
            if p.errors.len() >= MAX_ERRORS {
                break;
            }
            p.recover(start);
        }
    }
    if !p.errors.is_empty() {
        return Err(p.errors);
    }
    if !p.pack_stack.is_empty() {
        let (l, c) = p.here();
        p.warn(
            l,
            c,
            format!(
                "{} '#pragma pack(push)' without a matching pop",
                p.pack_stack.len()
            ),
        );
    }
    Ok(Parsed {
        types: p.defs,
        prototypes: p.prototypes,
        variables: p.variables,
        warnings: p.warnings,
    })
}

fn first_error(r: Result<Vec<Token>, Vec<Diagnostic>>) -> Result<Vec<Token>, Diagnostic> {
    r.map_err(|mut e| {
        if e.is_empty() {
            diag(1, 1, "invalid input")
        } else {
            e.swap_remove(0)
        }
    })
}

fn no_pragma(toks: &[Token]) -> Result<(), Diagnostic> {
    if let Some(t) = toks.iter().find(|t| matches!(t.tok, Tok::Pack(_))) {
        return Err(diag(
            t.line,
            t.col,
            "'#pragma pack' is not accepted in a type expression",
        ));
    }
    Ok(())
}

/// One type expression, as an agent writes it for a variable: `struct conn *`,
/// `const char *`, `int [4]`, `void (*)(int)`, `HANDLE`, `UNICODE_STRING *`.
/// An identifier in the declarator is accepted and ignored (`struct conn *c`).
pub fn parse_type(text: &str, abi: &Abi, resolver: &dyn Resolver) -> Result<Ty, Diagnostic> {
    check_size(text)?;
    let toks = first_error(lex(text))?;
    no_pragma(&toks)?;
    let mut p = Parser::new(toks, abi, resolver);
    let specs = p.specifiers(Ctx::NO_DEFINE)?;
    if specs.is_typedef {
        return Err(diag(
            specs.line,
            specs.col,
            "'typedef' is not allowed in a type expression",
        ));
    }
    let (l, c) = p.here();
    let d = p.declarator(Mode::Either, specs.cc.clone())?;
    let ty = p.build(&specs.ty, d.ops, l, c)?;
    p.eat_punct(";");
    if !p.at_eof() {
        return Err(p.err(format!("unexpected {} after the type", p.describe())));
    }
    Ok(ty)
}

/// A function prototype with or without a trailing `;`
/// (`NTSTATUS __stdcall NtClose(HANDLE Handle)`): its name and signature.
pub fn parse_prototype(
    text: &str,
    abi: &Abi,
    resolver: &dyn Resolver,
) -> Result<(String, Signature), Diagnostic> {
    check_size(text)?;
    let toks = first_error(lex(text))?;
    no_pragma(&toks)?;
    let mut p = Parser::new(toks, abi, resolver);
    let specs = p.specifiers(Ctx::NO_DEFINE)?;
    let (l, c) = p.here();
    let d = p.declarator(Mode::Named, specs.cc.clone())?;
    let mut attrs = Attrs::default();
    p.attributes_opt(&mut attrs)?;
    let Some((name, _, _)) = d.name.clone() else {
        return Err(diag(
            l,
            c,
            "a prototype needs a function name: 'int f(int x)'",
        ));
    };
    let ty = p.build(&specs.ty, d.ops, l, c)?;
    p.eat_punct(";");
    if !p.at_eof() {
        return Err(p.err(format!("unexpected {} after the prototype", p.describe())));
    }
    match ty {
        Ty::Function(mut sig) => {
            if sig.calling_convention.is_none() {
                sig.calling_convention = attrs.cc;
            }
            Ok((name, *sig))
        }
        _ => Err(diag(
            l,
            c,
            format!("'{name}' is not a function prototype; write 'ret {name}(params)'"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Rendering

fn named_text(kind: DefKind, name: &str) -> String {
    match kind {
        DefKind::Typedef => name.to_string(),
        k => format!("{} {}", k.keyword(), name),
    }
}

fn unknown_text(reason: &str, size: Option<u64>) -> String {
    let mut r: String = reason.chars().take(200).collect();
    r = r.replace("*/", "* /").replace(['\n', '\r'], " ");
    let head = match size {
        Some(n) => format!("__unknown({n})"),
        None => "__unknown".to_string(),
    };
    if r.is_empty() {
        head
    } else {
        format!("{head} /* {r} */")
    }
}

fn join(base_text: &str, d: &str) -> String {
    if d.is_empty() {
        base_text.to_string()
    } else {
        format!("{base_text} {d}")
    }
}

fn quals(c: bool, v: bool) -> &'static str {
    match (c, v) {
        (true, true) => "const volatile",
        (true, false) => "const",
        (false, true) => "volatile",
        (false, false) => "",
    }
}

fn cc_text(cc: &str) -> String {
    match cc {
        "stdcall" | "cdecl" | "fastcall" | "thiscall" | "vectorcall" => format!("__{cc}"),
        "win64" => "__attribute__((ms_abi))".into(),
        "sysv" => "__attribute__((sysv_abi))".into(),
        other => format!("/* {} */", other.replace("*/", "* /")),
    }
}

/// C spelling of a type with an optional declarator name:
/// `render(&ptr_to_fn, "cb") == "int (*cb)(int, char *)"`, arrays
/// `char name[16]`, unknown types `__unknown(8) /* reason */`.
pub fn render(ty: &Ty, declarator: &str) -> String {
    render_d(ty, declarator.to_string(), 0, false)
}

/// [`render`] for a program whose pointers have `pointer_size` bytes: in
/// 32-bit code a pointer of eight is `T *__ptr64 p`.
pub fn render_for(ty: &Ty, declarator: &str, pointer_size: u32) -> String {
    render_d(ty, declarator.to_string(), 0, pointer_size == 4)
}

fn star(reference: bool, wide: bool) -> &'static str {
    match (reference, wide) {
        (false, false) => "*",
        (false, true) => "*__ptr64",
        (true, false) => "&",
        (true, true) => "&__ptr64",
    }
}

fn render_d(ty: &Ty, d: String, depth: usize, narrow: bool) -> String {
    if depth > MAX_TYPE_DEPTH + 4 {
        return join("__unknown /* too deeply nested */", &d);
    }
    match ty {
        Ty::Void => join("void", &d),
        Ty::Base { name, .. } => join(name, &d),
        Ty::Named { kind, name } => join(&named_text(*kind, name), &d),
        Ty::Unknown { reason, size } => join(&unknown_text(reason, *size), &d),
        Ty::Pointer {
            to,
            reference,
            size,
        } => {
            let star = star(*reference, narrow && *size == 8);
            let d = if star.len() > 1 && !d.is_empty() {
                format!("{star} {d}")
            } else {
                format!("{star}{d}")
            };
            render_pointee(to, d, depth, narrow)
        }
        Ty::Qualified {
            ty: inner,
            is_const,
            is_volatile,
        } => {
            let q = quals(*is_const, *is_volatile);
            match inner.as_ref() {
                Ty::Pointer {
                    to,
                    reference,
                    size,
                } => {
                    let star = star(*reference, narrow && *size == 8);
                    let words = [star, q, d.as_str()];
                    // `*const p`, `*__ptr64 const p`
                    let mut d2 = star.to_owned();
                    for word in words[1..].iter().filter(|word| !word.is_empty()) {
                        if d2.len() > 1 {
                            d2.push(' ');
                        }
                        d2.push_str(word);
                    }
                    render_pointee(to, d2, depth, narrow)
                }
                Ty::Array { of, count } => {
                    // Qualifiers of an array apply to its elements.
                    let q_el = Ty::Qualified {
                        ty: of.clone(),
                        is_const: *is_const,
                        is_volatile: *is_volatile,
                    };
                    let d2 = format!("{d}[{}]", count.map(|n| n.to_string()).unwrap_or_default());
                    render_d(&q_el, d2, depth + 1, narrow)
                }
                Ty::Function(_) => render_d(inner, d, depth + 1, narrow),
                _ if q.is_empty() => render_d(inner, d, depth + 1, narrow),
                _ => format!("{q} {}", render_d(inner, d, depth + 1, narrow)),
            }
        }
        Ty::Array { of, count } => {
            let d2 = format!("{d}[{}]", count.map(|n| n.to_string()).unwrap_or_default());
            render_d(of, d2, depth + 1, narrow)
        }
        Ty::Function(sig) => {
            let mut d2 = d;
            if let Some(cc) = &sig.calling_convention
                && !d2.starts_with('(')
            {
                d2 = join(&cc_text(cc), &d2);
            }
            let params = render_params(sig, depth, narrow);
            match &sig.ret {
                Some(r) => render_d(r, format!("{d2}({params})"), depth + 1, narrow),
                None => join("void", &format!("{d2}({params})")),
            }
        }
    }
}

fn render_pointee(to: &Ty, d: String, depth: usize, narrow: bool) -> String {
    match to {
        Ty::Array { .. } => render_d(to, format!("({d})"), depth + 1, narrow),
        Ty::Function(sig) => {
            let cc = sig
                .calling_convention
                .as_deref()
                .map(|c| format!("{} ", cc_text(c)))
                .unwrap_or_default();
            render_d(to, format!("({cc}{d})"), depth + 1, narrow)
        }
        _ => render_d(to, d, depth + 1, narrow),
    }
}

fn render_params(sig: &Signature, depth: usize, narrow: bool) -> String {
    if sig.params.is_empty() {
        return if sig.variadic {
            "...".into()
        } else {
            "void".into()
        };
    }
    let mut parts: Vec<String> = sig
        .params
        .iter()
        .map(|(n, t)| render_d(t, n.clone(), depth + 1, narrow))
        .collect();
    if sig.variadic {
        parts.push("...".into());
    }
    parts.join(", ")
}

/// A prototype as C: `int f(struct conn *c, int n)`.
pub fn render_signature(name: &str, sig: &Signature) -> String {
    render(&Ty::Function(Box::new(sig.clone())), name)
}

/// [`render_signature`] for a program whose pointers have `pointer_size`
/// bytes, as in [`render_for`].
pub fn render_signature_for(name: &str, sig: &Signature, pointer_size: u32) -> String {
    render_for(&Ty::Function(Box::new(sig.clone())), name, pointer_size)
}

/// C text of a definition, with offsets as comments; bounded (members past
/// [`MAX_RENDER_MEMBERS`] are cut with `/* ... N more */`).
pub fn render_def(def: &TypeDef) -> String {
    render_def_for(def, 8)
}

/// [`render_def`] for a program whose pointers have `pointer_size` bytes, as
/// in [`render_for`].
pub fn render_def_for(def: &TypeDef, pointer_size: u32) -> String {
    let mut s = String::new();
    match def.kind {
        DefKind::Typedef => {
            let target = def.target.clone().unwrap_or(Ty::Unknown {
                reason: "no target".into(),
                size: None,
            });
            s.push_str("typedef ");
            s.push_str(&render_for(&target, &def.name, pointer_size));
            s.push(';');
        }
        DefKind::Enum => {
            if def.declaration_only {
                return format!("enum {};", def.name);
            }
            s.push_str("enum ");
            s.push_str(&def.name);
            if let Some(t) = &def.target {
                s.push_str(" : ");
                s.push_str(&render_for(t, "", pointer_size));
            }
            s.push_str(" {\n");
            for (n, v) in def.enumerators.iter().take(MAX_RENDER_MEMBERS) {
                s.push_str(&format!("    {n} = {v},\n"));
            }
            if def.enumerators.len() > MAX_RENDER_MEMBERS {
                s.push_str(&format!(
                    "    /* ... {} more */\n",
                    def.enumerators.len() - MAX_RENDER_MEMBERS
                ));
            }
            s.push_str("};");
            if let Some(size) = def.size {
                s.push_str(&format!(" // size 0x{size:x}"));
            }
        }
        DefKind::Struct | DefKind::Union => {
            let kw = def.kind.keyword();
            if def.declaration_only {
                return format!("{kw} {};", def.name);
            }
            if let Some(p) = def.pack {
                s.push_str(&format!("#pragma pack(push, {p})\n"));
            }
            s.push_str(&format!("{kw} {} {{\n", def.name));
            for f in def.fields.iter().take(MAX_RENDER_MEMBERS) {
                let decl = render_for(&f.ty, &f.name, pointer_size);
                match f.bits {
                    Some((_, 0)) => {
                        s.push_str(&format!("    {decl} : 0; // 0x{:x}\n", f.offset));
                    }
                    Some((b, w)) => {
                        s.push_str(&format!(
                            "    {decl} : {w}; // 0x{:x} bits {b}..{}\n",
                            f.offset,
                            b as u64 + w as u64 - 1
                        ));
                    }
                    None if f.name.is_empty() => {
                        s.push_str(&format!(
                            "    {decl}; // 0x{:x} (anonymous member)\n",
                            f.offset
                        ));
                    }
                    None => s.push_str(&format!("    {decl}; // 0x{:x}\n", f.offset)),
                }
            }
            if def.fields.len() > MAX_RENDER_MEMBERS {
                s.push_str(&format!(
                    "    /* ... {} more */\n",
                    def.fields.len() - MAX_RENDER_MEMBERS
                ));
            }
            s.push_str("};");
            match (def.size, def.align) {
                (Some(size), Some(a)) => s.push_str(&format!(" // size 0x{size:x}, align {a}")),
                (Some(size), None) => s.push_str(&format!(" // size 0x{size:x}")),
                _ => {}
            }
            if def.pack.is_some() {
                s.push_str("\n#pragma pack(pop)");
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::builtin::{Platform, builtin_resolver};

    const X64: Abi = Abi::SYSV_X86_64;

    fn ok(text: &str) -> Parsed {
        match parse(text, &X64, &NoTypes, ParseOptions::default()) {
            Ok(p) => p,
            Err(e) => panic!("{text}\n{e:?}"),
        }
    }

    fn errs(text: &str) -> Vec<Diagnostic> {
        match parse(text, &X64, &NoTypes, ParseOptions::default()) {
            Ok(p) => panic!("expected an error for {text}: {:?}", p.types),
            Err(e) => e,
        }
    }

    fn def<'a>(p: &'a Parsed, name: &str) -> &'a TypeDef {
        p.types
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("no {name}"))
    }

    fn ty(text: &str) -> Ty {
        parse_type(text, &X64, &NoTypes).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn struct_layout_and_render() {
        let p = ok(
            "struct conn {\n    int state;\n    char *name;\n    unsigned flags : 3;\n    struct conn *next;\n};",
        );
        let d = def(&p, "conn");
        assert_eq!((d.size, d.align), (Some(32), Some(8)));
        let offs: Vec<u64> = d.fields.iter().map(|f| f.offset).collect();
        assert_eq!(offs, vec![0, 8, 16, 24]);
        assert_eq!(d.fields[2].bits, Some((0, 3)));
        assert_eq!(
            render_def(d),
            "struct conn {\n    int state; // 0x0\n    char *name; // 0x8\n    unsigned int flags : 3; // 0x10 bits 0..2\n    struct conn *next; // 0x18\n}; // size 0x20, align 8"
        );
    }

    #[test]
    fn base_type_spellings() {
        let cases = [
            ("int", "int", 4),
            ("signed", "int", 4),
            ("unsigned", "unsigned int", 4),
            ("long unsigned int", "unsigned long", 8),
            ("int long signed", "long", 8),
            ("long long", "long long", 8),
            ("unsigned long long int", "unsigned long long", 8),
            ("short unsigned", "unsigned short", 2),
            ("signed char", "signed char", 1),
            ("char unsigned", "unsigned char", 1),
            ("_Bool", "_Bool", 1),
            ("bool", "_Bool", 1),
            ("long double", "long double", 16),
            ("double", "double", 8),
            ("float", "float", 4),
            ("wchar_t", "wchar_t", 4),
            ("__int64", "long long", 8),
            ("unsigned __int64", "unsigned long long", 8),
            ("__int32", "int", 4),
            ("__int16", "short", 2),
            ("__int8", "char", 1),
            ("__int128", "__int128", 16),
            ("uint32_t", "uint32_t", 4),
            ("size_t", "size_t", 8),
            ("ptrdiff_t", "ptrdiff_t", 8),
        ];
        for (text, name, size) in cases {
            match ty(text) {
                Ty::Base {
                    name: n, size: s, ..
                } => assert_eq!((n.as_str(), s), (name, size), "{text}"),
                t => panic!("{text}: {t:?}"),
            }
        }
        match parse_type("long", &Abi::WIN64, &NoTypes).unwrap() {
            Ty::Base { size, .. } => assert_eq!(size, 4),
            t => panic!("{t:?}"),
        }
        match parse_type("wchar_t", &Abi::WIN64, &NoTypes).unwrap() {
            Ty::Base { size, .. } => assert_eq!(size, 2),
            t => panic!("{t:?}"),
        }
        match parse_type("char", &Abi::AAPCS64, &NoTypes).unwrap() {
            Ty::Base { encoding, .. } => assert_eq!(encoding, Encoding::UnsignedChar),
            t => panic!("{t:?}"),
        }
        for bad in [
            "signed unsigned",
            "long short",
            "long long long",
            "int int",
            "double float",
            "unsigned float",
            "void int",
        ] {
            assert!(parse_type(bad, &X64, &NoTypes).is_err(), "{bad}");
        }
    }

    #[test]
    fn type_expressions_render_and_round_trip() {
        let cases = [
            ("struct conn *", "struct conn *"),
            ("const char *", "const char *"),
            ("char const *", "const char *"),
            ("char *const", "char *const"),
            ("int [4]", "int [4]"),
            ("int [2][3]", "int [2][3]"),
            ("void (*)(int)", "void (*)(int)"),
            ("int (*)(int, char *)", "int (*)(int, char *)"),
            ("int (*)[4]", "int (*)[4]"),
            ("char *[4]", "char *[4]"),
            ("void (*(*)(int))(void)", "void (*(*)(int))(void)"),
            ("int (*)(const char *, ...)", "int (*)(const char *, ...)"),
            ("void (__stdcall *)(int)", "void (__stdcall *)(int)"),
            ("volatile unsigned int *", "volatile unsigned int *"),
            ("struct conn *c", "struct conn *"),
            ("__unknown", "__unknown /* declared unknown */"),
            ("__unknown(8)", "__unknown(8) /* declared unknown */"),
            ("unsigned long long **", "unsigned long long **"),
        ];
        for (text, want) in cases {
            let t = ty(text);
            let shown = render(&t, "");
            assert_eq!(shown, want, "{text}");
            assert_eq!(ty(&shown), t, "round trip of {text}");
        }
        let fp = ty("int (*)(int, char *)");
        assert_eq!(render(&fp, "cb"), "int (*cb)(int, char *)");
        assert_eq!(render(&ty("char [16]"), "name"), "char name[16]");
        assert_eq!(render(&ty("char *const"), "p"), "char *const p");
        assert_eq!(render(&ty("int (*)[4]"), "p"), "int (*p)[4]");
        let unknown = Ty::Unknown {
            reason: "DW_TAG_ptr_to_member_type */ evil".into(),
            size: Some(8),
        };
        let shown = render(&unknown, "x");
        assert_eq!(
            shown,
            "__unknown(8) /* DW_TAG_ptr_to_member_type * / evil */ x"
        );
        assert_eq!(
            parse_type(&shown, &X64, &NoTypes).unwrap(),
            Ty::Unknown {
                reason: "declared unknown".into(),
                size: Some(8)
            }
        );
    }

    #[test]
    fn prototypes() {
        let win = builtin_resolver(Platform::Windows, &Abi::WIN64);
        let (name, sig) = parse_prototype(
            "NTSTATUS __stdcall NtClose(HANDLE Handle)",
            &Abi::WIN64,
            &win,
        )
        .unwrap();
        assert_eq!(name, "NtClose");
        assert_eq!(sig.calling_convention.as_deref(), Some("stdcall"));
        assert_eq!(sig.params.len(), 1);
        assert_eq!(sig.params[0].0, "Handle");
        assert_eq!(
            render_signature(&name, &sig),
            "NTSTATUS __stdcall NtClose(HANDLE Handle)"
        );
        let (n, s) = parse_prototype(
            "NTSYSAPI NTSTATUS NTAPI NtCreateFile(_Out_ PHANDLE FileHandle, _In_ ULONG DesiredAccess, _In_opt_ PVOID Ea OPTIONAL);",
            &Abi::WIN64,
            &win,
        )
        .unwrap();
        assert_eq!(n, "NtCreateFile");
        assert_eq!(s.params.len(), 3);
        assert_eq!(s.calling_convention.as_deref(), Some("stdcall"));
        let (n, s) = parse_prototype("int f(struct conn *c, int n)", &X64, &NoTypes).unwrap();
        assert_eq!(render_signature(&n, &s), "int f(struct conn *c, int n)");
        let (_, s) = parse_prototype("void g(void)", &X64, &NoTypes).unwrap();
        assert!(s.params.is_empty() && s.ret.is_none());
        let (_, s) = parse_prototype("int printf(const char *fmt, ...);", &X64, &NoTypes).unwrap();
        assert!(s.variadic);
        assert_eq!(
            render_signature("printf", &s),
            "int printf(const char *fmt, ...)"
        );
        // Array and function parameters are adjusted to pointers.
        let (_, s) = parse_prototype("void h(int a[], void cb(int))", &X64, &NoTypes).unwrap();
        assert!(matches!(s.params[0].1, Ty::Pointer { .. }));
        assert!(
            matches!(&s.params[1].1, Ty::Pointer { to, .. } if matches!(**to, Ty::Function(_)))
        );
        let (_, s) = parse_prototype("char *(*getter(int k))(void)", &X64, &NoTypes).unwrap();
        assert!(matches!(s.ret, Some(Ty::Pointer { .. })));
        assert!(parse_prototype("int x", &X64, &NoTypes).is_err());
        assert!(parse_prototype("int f(void, int)", &X64, &NoTypes).is_err());
        assert!(parse_prototype("int f(int) extra", &X64, &NoTypes).is_err());
        let (_, s) = parse_prototype("int __attribute__((ms_abi)) f(int)", &X64, &NoTypes).unwrap();
        assert_eq!(s.calling_convention.as_deref(), Some("win64"));
    }

    #[test]
    fn typedefs_and_function_pointers() {
        let p = ok(
            "typedef int (*cb_t)(void *, int);\ntypedef unsigned int DWORD, *PDWORD;\ntypedef struct node { struct node *next; cb_t cb; } node_t, *pnode_t;\ntypedef int arr_t[2][3];",
        );
        let names: Vec<&str> = p.types.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "cb_t", "DWORD", "PDWORD", "node", "node_t", "pnode_t", "arr_t"
            ]
        );
        assert_eq!(
            render_def(def(&p, "cb_t")),
            "typedef int (*cb_t)(void *, int);"
        );
        // Declarators share the specifiers: PDWORD is `unsigned int *`.
        assert_eq!(
            render_def(def(&p, "PDWORD")),
            "typedef unsigned int *PDWORD;"
        );
        assert_eq!(render_def(def(&p, "arr_t")), "typedef int arr_t[2][3];");
        assert_eq!(def(&p, "node").size, Some(16));
        assert_eq!(def(&p, "DWORD").size, None);
        let fp = ok("typedef BOOL (WINAPI *PFN)(int);"
            .replace("BOOL", "int")
            .as_str());
        match &fp.types[0].target {
            Some(Ty::Pointer { to, .. }) => match &**to {
                Ty::Function(sig) => assert_eq!(sig.calling_convention.as_deref(), Some("stdcall")),
                t => panic!("{t:?}"),
            },
            t => panic!("{t:?}"),
        }
        assert_eq!(
            render_def(&fp.types[0]),
            "typedef int (__stdcall *PFN)(int);"
        );
        // An identical typedef may be repeated (C11); a different one not.
        ok("typedef int A; typedef int A;");
        let e = errs("typedef int A;\ntypedef long A;");
        assert_eq!(e[0].line, 2);
        assert!(
            e[0].message
                .contains("redefinition of typedef 'A' (first defined on line 1)"),
            "{e:?}"
        );
    }

    #[test]
    fn anonymous_members_and_nesting_order() {
        let p = ok(
            "struct outer {\n    int kind;\n    union { int i; float f; };\n    struct inner { char c; } in;\n    struct { short a, b; } pair;\n};",
        );
        let names: Vec<(&str, bool)> = p
            .types
            .iter()
            .map(|d| (d.name.as_str(), d.anonymous))
            .collect();
        assert_eq!(
            names,
            vec![
                ("__anon_union_1", true),
                ("inner", false),
                ("__anon_struct_2", true),
                ("outer", false)
            ]
        );
        let o = def(&p, "outer");
        assert_eq!(o.fields[1].name, "");
        assert_eq!(
            o.fields[1].ty,
            Ty::Named {
                kind: DefKind::Union,
                name: "__anon_union_1".into()
            }
        );
        assert_eq!(
            o.fields.iter().map(|f| f.offset).collect::<Vec<_>>(),
            vec![0, 4, 8, 10]
        );
        assert_eq!(o.size, Some(16));
        // Anonymous names skip names the resolver already knows.
        struct Taken;
        impl Resolver for Taken {
            fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
                (name == "__anon_struct_1").then(|| TypeDef::new(kind, name))
            }
        }
        let p = parse(
            "struct s { struct { int x; } a; };",
            &X64,
            &Taken,
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(p.types[0].name, "__anon_struct_2");
    }

    #[test]
    fn enums_and_constant_expressions() {
        let p = ok(
            "enum color { RED, GREEN = 5, BLUE, MASK = (1 << 4) | 3, NEG = -2, CH = 'A', NL = '\\n', SZ = sizeof(long) * 2, LAST = BLUE + 1 };\nstruct s { int a[GREEN + 1]; char b[sizeof(struct s *)]; enum color c; };\nenum small : unsigned char { X = 0x7f };\nenum { ANON = 077 };",
        );
        let e = def(&p, "color");
        let vals: Vec<i64> = e.enumerators.iter().map(|x| x.1).collect();
        assert_eq!(vals, vec![0, 5, 6, 19, -2, 65, 10, 16, 7]);
        assert_eq!((e.size, e.align), (Some(4), Some(4)));
        assert_eq!(def(&p, "s").size, Some(24 + 8 + 4));
        let small = def(&p, "small");
        assert_eq!(small.size, Some(1));
        assert_eq!(
            render_def(small),
            "enum small : unsigned char {\n    X = 127,\n}; // size 0x1"
        );
        assert_eq!(p.types[3].enumerators[0].1, 63);
        assert!(p.types[3].anonymous);
        let big = ok("enum big { B = 0x100000000 };");
        assert_eq!(big.types[0].size, Some(8));
        let big = parse(
            "enum big { B = 0x100000000 };",
            &Abi::WIN64,
            &NoTypes,
            ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(big.types[0].size, Some(4));
        assert!(!big.warnings.is_empty());
        for (bad, what) in [
            ("enum e { A = 1 / 0 };", "division by zero"),
            ("enum e { A = 0xffffffffffffffff * 2 };", "overflows"),
            ("enum e { A = 1 << 64 };", "shift count"),
            ("enum e { A = 0xffffffffffffffff };", "does not fit"),
            ("enum e { A = B };", "unknown constant 'B'"),
            ("enum e { A, A };", "duplicate enumerator"),
            ("enum e { };", "at least one"),
            ("int x[99999999999999999999];", "too large"),
            ("int x[-1];", "negative"),
            ("enum e { A = sizeof(struct nope) };", "struct nope"),
        ] {
            let e = errs(bad);
            assert!(e[0].message.contains(what), "{bad}: {e:?}");
        }
    }

    #[test]
    fn pragma_pack_and_attributes() {
        let p = ok(
            "#pragma pack(push, 1)\nstruct a { char c; int i; };\n#pragma pack(pop)\nstruct b { char c; int i; };\n#pragma pack(2)\nstruct c { char c; int i; };\n#pragma pack()\nstruct d { char c; int i; } __attribute__((packed));\n__declspec(align(16)) struct e { int i; };\nstruct f { char c; _Alignas(8) int i; };",
        );
        let sz = |n| {
            let d = def(&p, n);
            (d.size.unwrap(), d.align.unwrap(), d.pack)
        };
        assert_eq!(sz("a"), (5, 1, Some(1)));
        assert_eq!(sz("b"), (8, 4, None));
        assert_eq!(sz("c"), (6, 2, Some(2)));
        assert_eq!(sz("d"), (5, 1, Some(1)));
        assert_eq!(sz("e"), (16, 16, None));
        assert_eq!(sz("f"), (16, 8, None));
        assert!(render_def(def(&p, "a")).starts_with("#pragma pack(push, 1)\nstruct a {"));
        let opts = ParseOptions { pack: Some(2) };
        let p = parse("struct g { char c; double d; };", &X64, &NoTypes, opts).unwrap();
        assert_eq!(p.types[0].size, Some(10));
        let w = ok("struct h { int x; } __attribute__((deprecated(\"old\"), unused));");
        assert!(w.warnings.iter().any(|d| d.message.contains("deprecated")));
        // Any other preprocessor line is an error naming its line.
        let e = errs("struct a { int x; };\n#include <stdio.h>\n#define X 1\n");
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].line, e[1].line), (2, 3));
        assert!(e[0].message.contains("#include <stdio.h>"));
        assert!(
            errs("#pragma pack(3)")
                .first()
                .unwrap()
                .message
                .contains("1, 2, 4, 8 or 16")
        );
        assert!(
            errs("#pragma once")
                .first()
                .unwrap()
                .message
                .contains("not supported")
        );
        assert!(
            errs("int x; # pragma pack(1)")
                .first()
                .unwrap()
                .message
                .contains("must start a line")
        );
        assert!(parse("", &X64, &NoTypes, ParseOptions { pack: Some(3) }).is_err());
    }

    #[test]
    fn errors_name_the_place() {
        let e = errs("struct a {\n    int x;\n    conn_t *c;\n};");
        assert_eq!((e[0].line, e[0].column), (3, 5));
        assert_eq!(
            e[0].message,
            "unknown type name 'conn_t'; define it first or write 'struct conn'"
        );
        assert_eq!(
            e[0].to_string(),
            "line 3, column 5: unknown type name 'conn_t'; define it first or write 'struct conn'"
        );
        let e = errs("struct s { struct conn c; };");
        assert!(
            e[0].message.contains("'struct conn' is not defined"),
            "{e:?}"
        );
        let e = errs("struct a { int x; };\nstruct a { int y; };");
        assert!(
            e[0].message
                .contains("redefinition of 'struct a' (first defined on line 1)"),
            "{e:?}"
        );
        let e = errs("struct a { int x; };\nunion a { int y; };");
        assert!(e[0].message.contains("already a struct tag"), "{e:?}");
        let e = errs("struct a { int x; int x; };");
        assert!(e[0].message.contains("duplicate member 'x'"));
        let e = errs("int x = 5;");
        assert!(e[0].message.contains("initializers"));
        let e = errs("struct a { int f(int); };");
        assert!(e[0].message.contains("function type"));
        let e = errs("extern struct nope g;");
        assert!(e[0].message.contains("struct nope"));
        // Several errors are collected, one per bad declaration.
        let e = errs("foo x;\nint ok1;\nbar y;\nint ok2;\nstruct { int } z;");
        assert_eq!(e.iter().map(|d| d.line).collect::<Vec<_>>(), vec![1, 3, 5]);
        // At most MAX_ERRORS.
        let many = "foo x;\n".repeat(100);
        assert_eq!(errs(&many).len(), MAX_ERRORS);
    }

    #[test]
    fn forward_declarations_and_shadowing() {
        let p = ok("struct a;\nstruct b { struct a *pa; };\nstruct a { struct b b; };\nstruct c;");
        let names: Vec<(&str, bool)> = p
            .types
            .iter()
            .map(|d| (d.name.as_str(), d.declaration_only))
            .collect();
        assert_eq!(names, vec![("b", false), ("a", false), ("c", true)]);
        assert_eq!(render_def(def(&p, "c")), "struct c;");
        // A text definition shadows the resolver's; known names resolve.
        let win = builtin_resolver(Platform::Windows, &Abi::WIN64);
        let p = parse(
            "typedef int DWORD;\nstruct s { DWORD d; UNICODE_STRING name; LIST_ENTRY links; GUID id; };",
            &Abi::WIN64,
            &win,
            ParseOptions::default(),
        )
        .unwrap();
        let s = def(&p, "s");
        assert_eq!(
            s.fields.iter().map(|f| f.offset).collect::<Vec<_>>(),
            vec![0, 8, 24, 40]
        );
        assert_eq!(s.size, Some(56));
        // A forward declaration of a name the resolver defines adds nothing.
        let p = parse(
            "struct _LIST_ENTRY;",
            &Abi::WIN64,
            &win,
            ParseOptions::default(),
        )
        .unwrap();
        assert!(p.types.is_empty());
    }

    #[test]
    fn variables_and_prototypes_in_text() {
        let p = ok(
            "struct conn { int fd; };\nstruct conn *g, conns[4];\nextern int x[];\nstatic const char *names[2];\nint f(struct conn *c, int n);\nvoid (*handler)(int);",
        );
        let vars: Vec<String> = p.variables.iter().map(|(n, t)| render(t, n)).collect();
        assert_eq!(
            vars,
            vec![
                "struct conn *g",
                "struct conn conns[4]",
                "int x[]",
                "const char *names[2]",
                "void (*handler)(int)"
            ]
        );
        assert_eq!(p.prototypes.len(), 1);
        assert_eq!(
            render_signature(&p.prototypes[0].0, &p.prototypes[0].1),
            "int f(struct conn *c, int n)"
        );
    }

    #[test]
    fn comments_literals_and_whitespace() {
        let p = ok(
            "/* header\n * comment */\nstruct s { // trailing\n  int a; /* inline */ char b[0x10]; long c[010]; unsigned long long d : 3ull;\n};\n",
        );
        let s = def(&p, "s");
        assert_eq!(
            s.fields.iter().map(|f| f.offset).collect::<Vec<_>>(),
            vec![0, 4, 24, 88]
        );
        let e = errs("struct s { int a; }; /* never closed");
        assert!(e[0].message.contains("unterminated comment"));
        assert!(errs("int x[1.5];")[0].message.contains("integer"));
        assert!(errs("int x[09];")[0].message.contains("octal"));
        assert!(
            errs("enum e { A = 'ab' };")[0]
                .message
                .contains("exactly one")
        );
        assert!(errs("int é;")[0].message.contains("ASCII"));
    }

    #[test]
    fn windows_builtins_resolve_in_prototypes() {
        let win32 = builtin_resolver(Platform::Windows, &Abi::WIN32_X86);
        let t = parse_type("UNICODE_STRING *", &Abi::WIN32_X86, &win32).unwrap();
        assert_eq!(render(&t, "us"), "UNICODE_STRING *us");
        let (_, s) = parse_prototype(
            "BOOL WINAPI CloseHandle(HANDLE hObject);",
            &Abi::WIN32_X86,
            &win32,
        )
        .unwrap();
        assert_eq!(s.calling_convention.as_deref(), Some("stdcall"));
        assert!(parse_type("HANDLE", &X64, &NoTypes).is_err());
    }

    /// `__ptr64` makes a pointer of 32-bit code eight bytes long, in a
    /// parameter as in a structure, and is printed there.
    #[test]
    fn a_ptr64_of_32_bit_code_is_read_and_printed() {
        let abi = &Abi::WIN32_X86;
        let text = "struct shared { int *__ptr64 own; int *low; };";
        let parsed = parse(text, abi, &NoTypes, ParseOptions::default()).unwrap();
        let fields = &parsed.types[0].fields;
        assert_eq!(fields[1].offset, 8);
        let shown = render_def_for(&parsed.types[0], 4);
        assert!(shown.contains("int *__ptr64 own;"), "{shown}");
        assert!(shown.contains("int *low;"), "{shown}");
        let prototype = "void f(int *__ptr64 a, int *const __ptr64 b, void **__ptr64, int c)";
        let (name, read) = parse_prototype(prototype, abi, &NoTypes).unwrap();
        assert_eq!(
            render_signature_for(&name, &read, 4),
            "void f(int *__ptr64 a, int *__ptr64 const b, void **__ptr64, int c)"
        );
        let (name, read) = parse_prototype(prototype, &X64, &NoTypes).unwrap();
        assert_eq!(
            render_signature_for(&name, &read, 8),
            "void f(int *a, int *const b, void **, int c)"
        );
    }

    // -- hostile input

    fn no_panic(text: &str) {
        let _ = parse(text, &X64, &NoTypes, ParseOptions::default());
        let _ = parse(
            text,
            &Abi::WIN32_X86,
            &NoTypes,
            ParseOptions { pack: Some(1) },
        );
        let _ = parse_type(text, &X64, &NoTypes);
        let _ = parse_prototype(text, &X64, &NoTypes);
    }

    #[test]
    fn deep_nesting_is_refused() {
        let ptrs = format!("int {}x;", "*".repeat(100));
        assert!(errs(&ptrs)[0].message.contains("nested"));
        let parens = format!("int {}x{};", "(".repeat(100), ")".repeat(100));
        assert!(errs(&parens)[0].message.contains("nest"));
        let mut s = String::new();
        for i in 0..100 {
            s.push_str(&format!("struct s{i} {{ "));
        }
        s.push_str("int x;");
        for _ in 0..100 {
            s.push_str(" } m;");
        }
        assert!(errs(&s)[0].message.contains("nest"));
        let expr = format!("int a[{}1{}];", "(".repeat(200), ")".repeat(200));
        assert!(errs(&expr)[0].message.contains("nest"));
        let neg = format!("int a[{}1];", "- ".repeat(200));
        assert!(!errs(&neg).is_empty());
        let arr = format!("int a{};", "[1]".repeat(100));
        assert!(errs(&arr)[0].message.contains("nested"));
        let fns = format!("typedef int {}f{};", "(*".repeat(40), ")(void)".repeat(40));
        assert!(!errs(&fns).is_empty());
        // 32 levels of struct nesting is the bound; 10 is fine.
        let mut s = String::new();
        for i in 0..10 {
            s.push_str(&format!("struct s{i} {{ "));
        }
        s.push_str("int x;");
        for _ in 0..10 {
            s.push_str(" } m;");
        }
        ok(&s);
    }

    #[test]
    fn limits_are_enforced() {
        let big = format!("int x; {}", " ".repeat(MAX_INPUT_BYTES));
        assert!(errs(&big)[0].message.contains("limit"));
        let long_name = format!("int {};", "a".repeat(MAX_NAME_BYTES + 1));
        assert!(errs(&long_name)[0].message.contains("identifier"));
        let mut many = String::new();
        for i in 0..(MAX_DECLARATIONS + 1) {
            many.push_str(&format!("typedef int t{i};"));
        }
        assert!(errs(&many)[0].message.contains("too many declarations"));
        let mut members = String::from("struct s {");
        for i in 0..(MAX_MEMBERS + 1) {
            members.push_str(&format!("char m{i};"));
        }
        members.push_str("};");
        assert!(errs(&members)[0].message.contains("too many members"));
        assert!(
            errs("int x[0xffffffffffffffff];")[0]
                .message
                .contains("4 GiB")
        );
        assert!(
            errs("struct s { char a[0xffffffff]; int b; };")[0]
                .message
                .contains("4 GiB")
        );
        assert!(errs("int x[1 << 63][4];")[0].message.contains("4 GiB"));
    }

    #[test]
    fn unterminated_input() {
        for t in [
            "struct s { int a;",
            "struct s { int a; ",
            "struct s {",
            "enum e { A,",
            "typedef int (*f)(int",
            "int x[4",
            "struct s { int a : ",
            "__attribute__((packed",
            "int f(",
            "'a",
            "\"abc",
        ] {
            assert!(
                parse(t, &X64, &NoTypes, ParseOptions::default()).is_err(),
                "{t}"
            );
            no_panic(t);
        }
    }

    const SAMPLE: &str = r#"#pragma pack(push, 4)
typedef unsigned int u32;
struct hdr { u32 magic; unsigned short ver : 4, flags : 12; char name[16]; };
#pragma pack(pop)
union val { long long q; double d; struct { int lo, hi; }; };
enum kind { K_A = 1, K_B = K_A << 2, K_C = sizeof(struct hdr) };
typedef int (__stdcall *cb_t)(const struct hdr *h, void *ctx, ...);
struct node { struct node *next, *prev; cb_t cb; union val v; enum kind k; int data[]; };
extern struct node *head;
int walk(struct node *n, int (*visit)(struct node *));
"#;

    #[test]
    fn sample_parses_everywhere() {
        for abi in [
            Abi::SYSV_X86_64,
            Abi::WIN64,
            Abi::AAPCS64,
            Abi::APPLE_ARM64,
            Abi::WIN32_X86,
            Abi::SYSV_I386,
            Abi::AAPCS32,
        ] {
            let p = parse(SAMPLE, &abi, &NoTypes, ParseOptions::default())
                .unwrap_or_else(|e| panic!("{}: {e:?}", abi.name));
            assert_eq!(p.prototypes.len(), 1);
            assert_eq!(p.variables.len(), 1);
            for d in &p.types {
                let text = render_def(d);
                assert!(!text.is_empty());
            }
        }
    }

    #[test]
    fn every_prefix_of_the_sample() {
        let mut cut = 0;
        while cut <= SAMPLE.len() {
            if SAMPLE.is_char_boundary(cut) {
                no_panic(&SAMPLE[..cut]);
            }
            cut += 1;
        }
    }

    #[test]
    fn random_mutations_do_not_panic() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        const ALPHABET: &[u8] = b"{}()[];,*:=+-/%|&^~!<>?.#'\"\\ \n\tabcxyz019_ structunionenumtypedef__attribute__((packed))0x7fffffffffffffff";
        let base = SAMPLE.as_bytes();
        for _ in 0..3000 {
            let mut bytes = base.to_vec();
            let edits = 1 + (next() % 8) as usize;
            for _ in 0..edits {
                let pos = (next() % (bytes.len() as u64 + 1)) as usize;
                let c = ALPHABET[(next() % ALPHABET.len() as u64) as usize];
                match next() % 3 {
                    0 if pos < bytes.len() => bytes[pos] = c,
                    1 => bytes.insert(pos, c),
                    _ if pos < bytes.len() => {
                        bytes.remove(pos);
                    }
                    _ => {}
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            no_panic(&text);
        }
        // Fully random ASCII.
        for _ in 0..1000 {
            let len = (next() % 200) as usize;
            let text: String = (0..len)
                .map(|_| (32 + (next() % 95) as u8) as char)
                .collect();
            no_panic(&text);
        }
    }

    #[test]
    fn large_inputs_parse_quickly() {
        // 2,000 fields, then 2,000 members of that type by value, then many
        // small definitions up to near the input limit.
        let mut text = String::from("struct big {");
        for i in 0..2000 {
            text.push_str(&format!("int f{i};"));
        }
        text.push_str("};\nstruct many {");
        for i in 0..2000 {
            text.push_str(&format!("struct big b{i};"));
        }
        text.push_str("};\n");
        let mut i = 0;
        while text.len() < MAX_INPUT_BYTES - 200 && i < 2000 {
            text.push_str(&format!(
                "typedef struct s{i} {{ int a; char *b; struct s{i} *n; }} t{i};\n"
            ));
            i += 1;
        }
        let start = std::time::Instant::now();
        let p = ok(&text);
        let took = start.elapsed();
        assert_eq!(def(&p, "many").size, Some(2000 * 8000));
        assert!(took.as_secs_f64() < 5.0, "took {took:?}");
        eprintln!(
            "large input ({} bytes, {} types) parsed in {took:?}",
            text.len(),
            p.types.len()
        );
    }

    #[test]
    fn render_def_is_bounded() {
        let mut d = TypeDef::new(DefKind::Struct, "big");
        for i in 0..1000 {
            d.fields.push(Field {
                name: format!("f{i}"),
                ty: Ty::Base {
                    name: "int".into(),
                    size: 4,
                    encoding: Encoding::Signed,
                },
                offset: i * 4,
                bits: None,
            });
        }
        d.size = Some(4000);
        d.align = Some(4);
        let s = render_def(&d);
        assert!(s.contains("/* ... 744 more */"));
        assert!(s.lines().count() < MAX_RENDER_MEMBERS + 5);
        // A deeply nested type from another producer renders bounded.
        let mut t = Ty::Void;
        for _ in 0..200 {
            t = Ty::Pointer {
                to: Box::new(t),
                size: 8,
                reference: false,
            };
        }
        assert!(render(&t, "p").contains("too deeply nested"));
    }
}
