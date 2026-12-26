//! Qualified names of Microsoft Visual C++ decorated symbols.
//!
//! A decorated name such as `?Release@CFoo@@UEAAKXZ` spells the qualified
//! name `CFoo::Release` followed by an encoding of the function's type. Only
//! the qualified name is decoded here, in the spirit of the `itanium_name_only`
//! scheme of [`crate::symbols::demangle`]: the type encoding after the name is
//! not read, and a name whose scope cannot be read without decoding types
//! (template arguments, nested decorated names) is left alone.
//! [`function_signature`] reads the type encoding of a function name as
//! well, for the prototype it states.
//!
//! The grammar followed is the one the LLVM MicrosoftDemangle implementation
//! and Microsoft's `undname` agree on for the parts read here:
//!
//! ```text
//! decorated   := '?' unqualified scope* '@' type-encoding
//! unqualified := special | fragment | back-reference
//! special     := '?' operator-code        (only as the first name)
//! fragment    := identifier '@'
//! scope       := fragment | back-reference | '?A' anonymous-namespace
//! back-ref    := digit                    (one of the first ten fragments)
//! ```
//!
//! The work is linear in the input and bounded: names longer than
//! [`MAX_INPUT_BYTES`] or with more than [`MAX_PARTS`] scope parts are not
//! decoded, and the output is built from at most that many borrowed parts.

use crate::types::model::{DefKind, Encoding, Signature, Ty};

/// Longest decorated name decoded.
pub const MAX_INPUT_BYTES: usize = 1024;
/// Most name parts (the name and its scopes) decoded.
pub const MAX_PARTS: usize = 32;

/// The scheme name reported with a decoded name.
pub const SCHEME: &str = "msvc_name_only";

/// What the first name of a decorated symbol is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Special {
    Constructor,
    Destructor,
    Named(&'static str),
}

/// The special names of `?<code>` and `?_<code>` that a function can carry.
fn special(code: &[u8]) -> Option<(Special, usize)> {
    let named = |name| Some((Special::Named(name), 0));
    let (value, length) = match code {
        [b'0', ..] => (Some((Special::Constructor, 0)), 1),
        [b'1', ..] => (Some((Special::Destructor, 0)), 1),
        [b'2', ..] => (named("operator_new"), 1),
        [b'3', ..] => (named("operator_delete"), 1),
        [b'4', ..] => (named("operator_assign"), 1),
        [b'5', ..] => (named("operator_shift_right"), 1),
        [b'6', ..] => (named("operator_shift_left"), 1),
        [b'7', ..] => (named("operator_not"), 1),
        [b'8', ..] => (named("operator_equal"), 1),
        [b'9', ..] => (named("operator_not_equal"), 1),
        [b'A', ..] => (named("operator_index"), 1),
        [b'B', ..] => (named("operator_cast"), 1),
        [b'C', ..] => (named("operator_arrow"), 1),
        [b'D', ..] => (named("operator_star"), 1),
        [b'E', ..] => (named("operator_increment"), 1),
        [b'F', ..] => (named("operator_decrement"), 1),
        [b'G', ..] => (named("operator_minus"), 1),
        [b'H', ..] => (named("operator_plus"), 1),
        [b'I', ..] => (named("operator_and"), 1),
        [b'J', ..] => (named("operator_arrow_star"), 1),
        [b'K', ..] => (named("operator_divide"), 1),
        [b'L', ..] => (named("operator_modulo"), 1),
        [b'M', ..] => (named("operator_less"), 1),
        [b'N', ..] => (named("operator_less_equal"), 1),
        [b'O', ..] => (named("operator_greater"), 1),
        [b'P', ..] => (named("operator_greater_equal"), 1),
        [b'Q', ..] => (named("operator_comma"), 1),
        [b'R', ..] => (named("operator_call"), 1),
        [b'S', ..] => (named("operator_complement"), 1),
        [b'T', ..] => (named("operator_xor"), 1),
        [b'U', ..] => (named("operator_or"), 1),
        [b'V', ..] => (named("operator_logical_and"), 1),
        [b'W', ..] => (named("operator_logical_or"), 1),
        [b'X', ..] => (named("operator_multiply_assign"), 1),
        [b'Y', ..] => (named("operator_plus_assign"), 1),
        [b'Z', ..] => (named("operator_minus_assign"), 1),
        [b'_', second, ..] => (
            match second {
                b'0' => named("operator_divide_assign"),
                b'1' => named("operator_modulo_assign"),
                b'2' => named("operator_shift_right_assign"),
                b'3' => named("operator_shift_left_assign"),
                b'4' => named("operator_and_assign"),
                b'5' => named("operator_or_assign"),
                b'6' => named("operator_xor_assign"),
                b'7' => named("vftable"),
                b'8' => named("vbtable"),
                b'9' => named("vcall"),
                b'D' => named("vbase_destructor"),
                b'E' => named("vector_deleting_destructor"),
                b'F' => named("default_constructor_closure"),
                b'G' => named("scalar_deleting_destructor"),
                b'H' => named("vector_constructor_iterator"),
                b'I' => named("vector_destructor_iterator"),
                b'J' => named("vector_vbase_constructor_iterator"),
                b'L' => named("eh_vector_constructor_iterator"),
                b'M' => named("eh_vector_destructor_iterator"),
                b'N' => named("eh_vector_vbase_constructor_iterator"),
                b'O' => named("copy_constructor_closure"),
                b'U' => named("operator_new_array"),
                b'V' => named("operator_delete_array"),
                _ => None,
            },
            2,
        ),
        _ => (None, 0),
    };
    value.map(|(special, _)| (special, length))
}

/// An identifier fragment: the bytes before the next `@`, which must be
/// characters of a C++ identifier.
fn fragment(input: &[u8]) -> Option<(&str, usize)> {
    let end = input.iter().position(|&byte| byte == b'@')?;
    let text = &input[..end];
    if text.is_empty()
        || text[0].is_ascii_digit()
        || !text
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
    {
        return None;
    }
    Some((std::str::from_utf8(text).ok()?, end + 1))
}

/// Record a simple name in the back-reference table: the first ten
/// distinct names, in order. A name already in the table takes no new slot
/// (LLVM `MicrosoftDemangle`'s `memorizeString`).
fn memorize<'a>(seen: &mut Vec<&'a str>, text: &'a str) {
    if seen.len() < 10 && !seen.contains(&text) {
        seen.push(text);
    }
}

/// A decorated name read up to its type encoding.
struct Parsed<'a> {
    first: Option<Special>,
    /// The name (unless special) and then the scopes from the innermost out.
    parts: Vec<&'a str>,
    /// The name back-reference table, which the type encoding shares.
    seen: Vec<&'a str>,
    /// Where the type encoding starts.
    at: usize,
}

impl Parsed<'_> {
    /// The unqualified name and its scopes, innermost first.
    fn leaf_and_scopes(&self) -> Option<(String, &[&str])> {
        let parts = &self.parts;
        Some(match self.first {
            None => (parts.first()?.to_string(), &parts[1..]),
            Some(Special::Constructor) => ((*parts.first()?).to_owned(), &parts[..]),
            Some(Special::Destructor) => (format!("~{}", parts.first()?), &parts[..]),
            Some(Special::Named(text)) => (text.to_owned(), &parts[..]),
        })
    }
}

/// The qualified name of a Microsoft decorated symbol, outermost scope
/// first and joined by `::`. `None` for anything that is not a decorated
/// name this module reads.
pub fn qualified_name(name: &str) -> Option<String> {
    let parsed = parse(name)?;
    let (leaf, scopes) = parsed.leaf_and_scopes()?;
    Some(join(scopes, &leaf))
}

/// `scopes` (innermost first) and `leaf` joined outermost first by `::`.
fn join(scopes: &[&str], leaf: &str) -> String {
    let mut out = String::new();
    for scope in scopes.iter().rev() {
        out.push_str(scope);
        out.push_str("::");
    }
    out.push_str(leaf);
    out
}

fn parse(name: &str) -> Option<Parsed<'_>> {
    let bytes = name.as_bytes();
    if bytes.len() > MAX_INPUT_BYTES || bytes.first() != Some(&b'?') {
        return None;
    }
    let mut at = 1;
    // Fragments seen so far, which a digit refers back to.
    let mut seen: Vec<&str> = Vec::new();
    let mut first: Option<Special> = None;
    let mut parts: Vec<&str> = Vec::new();
    if bytes.get(at) == Some(&b'?') {
        // `??$` is a template name and `??_C`/`??_R` are data. Neither is
        // read.
        let (kind, length) = special(bytes.get(at + 1..)?)?;
        first = Some(kind);
        at += 1 + length;
    } else {
        let (text, length) = fragment(&bytes[at..])?;
        memorize(&mut seen, text);
        parts.push(text);
        at += length;
    }
    loop {
        if parts.len() + usize::from(first.is_some()) > MAX_PARTS {
            return None;
        }
        match bytes.get(at)? {
            b'@' => {
                at += 1;
                break;
            }
            digit @ b'0'..=b'9' => {
                let text = seen.get(usize::from(digit - b'0'))?;
                parts.push(text);
                at += 1;
            }
            b'?' => {
                // An anonymous namespace `?A0x<hex>@` is the one nested form
                // read; templates and nested decorated names are not.
                let rest = &bytes[at + 1..];
                if rest.first() != Some(&b'A') {
                    return None;
                }
                let tag = &rest[1..];
                let end = tag.iter().position(|&byte| byte == b'@')?;
                if !tag[..end].iter().all(u8::is_ascii_alphanumeric) {
                    return None;
                }
                parts.push("anonymous_namespace");
                // The namespace's key takes a back-reference slot, as
                // every simple name does.
                memorize(&mut seen, std::str::from_utf8(&tag[..end]).ok()?);
                at += 2 + end + 1;
            }
            _ => {
                let (text, length) = fragment(&bytes[at..])?;
                memorize(&mut seen, text);
                parts.push(text);
                at += length;
            }
        }
    }
    // A name with no type encoding after it is not a decorated function or
    // object name.
    if at >= bytes.len() {
        return None;
    }
    Some(Parsed {
        first,
        parts,
        seen,
        at,
    })
}

/// Most parameters read from one decorated name.
pub const MAX_PARAMS: usize = 64;
/// Deepest nesting of pointers and function pointers read.
const MAX_TYPE_DEPTH: usize = 16;
/// Most type nodes one prototype is read into. A type back-reference
/// copies the whole type it names, and a function pointer's parameters can
/// each repeat the one before, so a short name can describe a tree many
/// times its length: every node counts, copies included, and a name's text
/// counts one node per [`NAME_BYTES_PER_NODE`] bytes as well.
pub const MAX_PROTOTYPE_NODES: usize = 4096;
/// Bytes of a class or enum name counted as one more node.
const NAME_BYTES_PER_NODE: usize = 32;

#[cfg(test)]
thread_local! {
    /// The nodes the last `function_signature` call on this thread made
    /// (tests only).
    static LAST_NODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The prototype a decorated function name states, as zword's type model
/// spells it: the parameter types (with `this` first for a non-static
/// member, typed as a pointer to its class), the return type and the
/// calling convention. Parameter names other than `this` are empty: the
/// decoration does not carry them.
///
/// `pointer_size` is the image's pointer width in bytes. `None` for a
/// name this module does not read in full: a data symbol, a template, a
/// thunk, a member pointer, an array, or any type code not listed in
/// [`Reader::ty`], or one whose types would take more than
/// [`MAX_PROTOTYPE_NODES`] nodes. A prototype is either read whole or not
/// at all, so a caller never shows a guessed parameter.
pub fn function_signature(name: &str, pointer_size: u32) -> Option<Signature> {
    let parsed = parse(name)?;
    let mut reader = Reader {
        bytes: name.as_bytes(),
        at: parsed.at,
        names: parsed.seen.clone(),
        types: Vec::new(),
        pointer_size,
        depth: 0,
        nodes: 0,
    };
    let signature = reader.signature(&parsed);
    #[cfg(test)]
    LAST_NODES.with(|nodes| nodes.set(reader.nodes));
    signature
}

/// What the decorated name of a function says of `this`: its type, or that
/// there is none. `None` for a name that does not tell. A virtual function
/// of a second base class is entered with a pointer into the object, and
/// the name does not say so: `this` of a virtual function is untyped.
pub fn receiver(name: &str, pointer_size: u32) -> Option<Option<Ty>> {
    let parsed = parse(name)?;
    let untyped = Ty::Pointer {
        to: Box::new(Ty::Void),
        size: pointer_size,
        reference: false,
    };
    Some(match name.as_bytes().get(parsed.at)? {
        b'A' | b'B' | b'I' | b'J' | b'Q' | b'R' => Some(
            function_signature(name, pointer_size)
                .and_then(|signature| signature.params.into_iter().next())
                .map_or(untyped, |(_, ty)| ty),
        ),
        b'E' | b'F' | b'M' | b'N' | b'U' | b'V' => Some(untyped),
        b'C' | b'D' | b'K' | b'L' | b'S' | b'T' | b'Y' | b'Z' => None,
        _ => return None,
    })
}

impl Reader<'_> {
    /// The function's kind, `this`, calling convention, return and
    /// parameter types, from the start of the type encoding to its end.
    fn signature(&mut self, parsed: &Parsed<'_>) -> Option<Signature> {
        let reader = self;
        let pointer_size = reader.pointer_size;
        let (_, scopes) = parsed.leaf_and_scopes()?;
        let class = (!scopes.is_empty()).then(|| join(&scopes[1..], scopes[0]));
        // The function's access and kind.
        let (member, _virtual) = match reader.next()? {
            b'A' | b'B' | b'I' | b'J' | b'Q' | b'R' => (true, false),
            b'E' | b'F' | b'M' | b'N' | b'U' | b'V' => (true, true),
            b'C' | b'D' | b'K' | b'L' | b'S' | b'T' => (false, false),
            b'Y' | b'Z' => (false, false),
            // Thunks (`G`, `H`, `O`, `P`, `W`, `X`, `$`) adjust `this` first.
            _ => return None,
        };
        if member && class.is_none() {
            return None;
        }
        let (mut this_const, mut this_volatile) = (false, false);
        if member {
            // `E` (__ptr64), `I` (__restrict), `F` (__unaligned), then the
            // qualifiers of `this`'s class: a `const`, `volatile` or
            // `const volatile` member function.
            while matches!(reader.peek()?, b'E' | b'I' | b'F') {
                reader.at += 1;
            }
            (this_const, this_volatile) = match reader.next()? {
                b'A' => (false, false),
                b'B' => (true, false),
                b'C' => (false, true),
                b'D' => (true, true),
                _ => return None,
            };
        }
        let calling_convention = reader.calling_convention()?;
        let special = matches!(
            parsed.first,
            Some(Special::Constructor | Special::Destructor)
        );
        let ret = if reader.peek()? == b'@' && special {
            reader.at += 1;
            None
        } else {
            match reader.return_type()? {
                Ty::Void => None,
                ty => Some(ty),
            }
        };
        let (params, variadic) = reader.params()?;
        // The exception specification: `Z` for none, the only one compilers
        // emit.
        if reader.next()? != b'Z' || reader.at != reader.bytes.len() {
            return None;
        }
        let mut signature = Signature {
            ret,
            params: params.into_iter().map(|ty| (String::new(), ty)).collect(),
            variadic,
            calling_convention: Some(calling_convention.to_owned()),
        };
        if member {
            // `this` and its class, counted like any other pointer and name.
            let name = class?;
            reader.spend(2 + name.len() / NAME_BYTES_PER_NODE)?;
            let class = Ty::Named {
                kind: DefKind::Struct,
                name,
            };
            let class = reader.qualify(class, this_const, this_volatile)?;
            signature.params.insert(
                0,
                (
                    "this".to_owned(),
                    Ty::Pointer {
                        to: Box::new(class),
                        size: pointer_size,
                        reference: false,
                    },
                ),
            );
        }
        Some(signature)
    }
}

/// A cursor over a type encoding, with the two back-reference tables.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    /// Simple names, shared with the symbol's own name.
    names: Vec<&'a str>,
    /// Parameter types longer than one character, the first ten, with the
    /// nodes each one took to read.
    types: Vec<(Ty, usize)>,
    pointer_size: u32,
    depth: usize,
    /// Type nodes made so far, copies included: at most
    /// [`MAX_PROTOTYPE_NODES`].
    nodes: usize,
}

fn base(name: &str, size: u32, encoding: Encoding) -> Ty {
    Ty::Base {
        name: name.to_owned(),
        size,
        encoding,
    }
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Count `nodes` more against the prototype's budget; `None` past it.
    fn spend(&mut self, nodes: usize) -> Option<()> {
        self.nodes = self
            .nodes
            .checked_add(nodes)
            .filter(|&total| total <= MAX_PROTOTYPE_NODES)?;
        Some(())
    }

    fn calling_convention(&mut self) -> Option<&'static str> {
        Some(match self.next()? {
            b'A' | b'B' => "cdecl",
            b'C' | b'D' => "pascal",
            b'E' | b'F' => "thiscall",
            b'G' | b'H' => "stdcall",
            b'I' | b'J' => "fastcall",
            b'Q' => "vectorcall",
            _ => return None,
        })
    }

    /// A return type: an optional `?A`/`?B` storage class (a class
    /// returned by value, `const` for `B`), then a type.
    fn return_type(&mut self) -> Option<Ty> {
        if self.peek()? == b'?' {
            self.at += 1;
            let is_const = match self.next()? {
                b'A' => false,
                b'B' => true,
                _ => return None,
            };
            let ty = self.top_ty()?;
            return self.qualify(ty, is_const, false);
        }
        self.top_ty()
    }

    /// The parameter list: `X` for none, else types up to `@` (or `Z` for
    /// a trailing `...`).
    fn params(&mut self) -> Option<(Vec<Ty>, bool)> {
        if self.peek()? == b'X' {
            self.at += 1;
            return Some((Vec::new(), false));
        }
        let mut params = Vec::new();
        loop {
            match self.peek()? {
                b'@' => {
                    self.at += 1;
                    return Some((params, false));
                }
                b'Z' => {
                    self.at += 1;
                    return Some((params, true));
                }
                digit @ b'0'..=b'9' => {
                    self.at += 1;
                    // A copy of the whole type, counted at its full size.
                    let index = usize::from(digit - b'0');
                    let nodes = self.types.get(index)?.1;
                    self.spend(nodes)?;
                    params.push(self.types[index].0.clone());
                }
                _ => {
                    let (start, before) = (self.at, self.nodes);
                    let ty = self.top_ty()?;
                    if self.at - start > 1 && self.types.len() < 10 {
                        // A copy for the table, at most one per parameter
                        // read: it holds what the reader counted once more.
                        self.types.push((ty.clone(), self.nodes - before));
                    }
                    params.push(ty);
                }
            }
            if params.len() > MAX_PARAMS {
                return None;
            }
        }
    }

    /// A type inside another one: a pointer's own `const` or `volatile`
    /// is kept.
    fn ty(&mut self) -> Option<Ty> {
        self.ty_at(false)
    }

    /// A parameter or return type. A `const` or `volatile` on a pointer
    /// parameter or return itself (`Q`, `R`, `S`) does not change the
    /// function's type in C++, so it is left out (`undname` prints it as
    /// written: `f(int *const)`).
    fn top_ty(&mut self) -> Option<Ty> {
        self.ty_at(true)
    }

    fn ty_at(&mut self, top: bool) -> Option<Ty> {
        self.depth += 1;
        if self.depth > MAX_TYPE_DEPTH {
            return None;
        }
        self.spend(1)?;
        let ty = self.ty_inner(top);
        self.depth -= 1;
        ty
    }

    fn ty_inner(&mut self, top: bool) -> Option<Ty> {
        use Encoding::*;
        Some(match self.next()? {
            b'X' => Ty::Void,
            b'C' => base("signed char", 1, SignedChar),
            b'D' => base("char", 1, SignedChar),
            b'E' => base("unsigned char", 1, UnsignedChar),
            b'F' => base("short", 2, Signed),
            b'G' => base("unsigned short", 2, Unsigned),
            b'H' => base("int", 4, Signed),
            b'I' => base("unsigned int", 4, Unsigned),
            b'J' => base("long", 4, Signed),
            b'K' => base("unsigned long", 4, Unsigned),
            b'M' => base("float", 4, Float),
            b'N' => base("double", 8, Float),
            // MSVC's long double is a double.
            b'O' => base("long double", 8, Float),
            b'_' => match self.next()? {
                b'D' => base("__int8", 1, Signed),
                b'E' => base("unsigned __int8", 1, Unsigned),
                b'F' => base("__int16", 2, Signed),
                b'G' => base("unsigned __int16", 2, Unsigned),
                b'H' => base("__int32", 4, Signed),
                b'I' => base("unsigned __int32", 4, Unsigned),
                b'J' => base("__int64", 8, Signed),
                b'K' => base("unsigned __int64", 8, Unsigned),
                b'L' => base("__int128", 16, Signed),
                b'M' => base("unsigned __int128", 16, Unsigned),
                b'N' => base("bool", 1, Bool),
                b'Q' => base("char8_t", 1, UnsignedChar),
                b'S' => base("char16_t", 2, Unsigned),
                b'U' => base("char32_t", 4, Unsigned),
                b'W' => base("wchar_t", 2, Unsigned),
                _ => return None,
            },
            b'T' => self.named(DefKind::Union)?,
            b'U' | b'V' => self.named(DefKind::Struct)?,
            b'W' => {
                // `W4`: an enum with an int underlying type, the only one
                // MSVC emits for a plain enum.
                if self.next()? != b'4' {
                    return None;
                }
                self.named(DefKind::Enum)?
            }
            code @ (b'P' | b'Q' | b'R' | b'S') => {
                let pointer = self.pointer(false)?;
                if top {
                    pointer
                } else {
                    // `Q`, `R` and `S`: a `const`, `volatile` or both on the
                    // pointer itself.
                    self.qualify(
                        pointer,
                        matches!(code, b'Q' | b'S'),
                        matches!(code, b'R' | b'S'),
                    )?
                }
            }
            b'A' => self.pointer(true)?,
            // `$$Q` and `$$R` are rvalue references, which zword's type
            // model does not tell from `&`, so a prototype with one is not
            // read rather than read as taking a `&`. The other `$` codes
            // (nullptr_t, template parameters, function types) are not read
            // either.
            b'$' => return None,
            _ => return None,
        })
    }

    /// A pointer or reference: `6` for a function pointer, else the
    /// `__ptr64` and other modifiers, the pointee's qualifiers and the
    /// pointee.
    fn pointer(&mut self, reference: bool) -> Option<Ty> {
        if self.peek()? == b'6' {
            self.at += 1;
            // The function type the pointer points to.
            self.spend(1)?;
            let calling_convention = self.calling_convention()?;
            let ret = match self.return_type()? {
                Ty::Void => None,
                ty => Some(ty),
            };
            let (params, variadic) = self.params()?;
            if self.next()? != b'Z' {
                return None;
            }
            let function = Signature {
                ret,
                params: params.into_iter().map(|ty| (String::new(), ty)).collect(),
                variadic,
                calling_convention: Some(calling_convention.to_owned()),
            };
            return Some(Ty::Pointer {
                to: Box::new(Ty::Function(Box::new(function))),
                size: self.pointer_size,
                reference,
            });
        }
        // `__ptr64` is eight bytes in 32-bit code too, where Windows' own
        // files have it for what the kernel shares with them.
        let mut size = self.pointer_size;
        while matches!(self.peek()?, b'E' | b'I' | b'F') {
            if self.next()? == b'E' {
                size = 8;
            }
        }
        let (is_const, is_volatile) = match self.next()? {
            b'A' => (false, false),
            b'B' => (true, false),
            b'C' => (false, true),
            b'D' => (true, true),
            _ => return None,
        };
        // An array pointee (`Y`) and member pointers are not read.
        if self.peek()? == b'Y' {
            return None;
        }
        let to = self.ty()?;
        let to = self.qualify(to, is_const, is_volatile)?;
        Some(Ty::Pointer {
            to: Box::new(to),
            size,
            reference,
        })
    }

    /// A class, struct, union or enum name: fragments and back-references
    /// up to `@`, joined outermost first.
    fn named(&mut self, kind: DefKind) -> Option<Ty> {
        let mut parts: Vec<&'a str> = Vec::new();
        loop {
            if parts.len() > MAX_PARTS {
                return None;
            }
            match self.peek()? {
                b'@' => {
                    self.at += 1;
                    break;
                }
                digit @ b'0'..=b'9' => {
                    self.at += 1;
                    parts.push(self.names.get(usize::from(digit - b'0'))?);
                }
                // Templates and anonymous namespaces in a type name are
                // not read.
                b'?' => return None,
                _ => {
                    let bytes: &'a [u8] = self.bytes;
                    let (text, length) = fragment(&bytes[self.at..])?;
                    memorize(&mut self.names, text);
                    parts.push(text);
                    self.at += length;
                }
            }
        }
        let (leaf, scopes) = parts.split_first()?;
        // Back-references can repeat a long name many times over.
        let length = scopes.iter().map(|scope| scope.len() + 2).sum::<usize>() + leaf.len();
        self.spend(length / NAME_BYTES_PER_NODE)?;
        Some(Ty::Named {
            kind,
            name: join(scopes, leaf),
        })
    }

    /// `ty` with `const` and `volatile` added when either is set, the
    /// wrapper counted as a node. Qualifiers on a type already qualified
    /// are merged into its wrapper.
    fn qualify(&mut self, ty: Ty, is_const: bool, is_volatile: bool) -> Option<Ty> {
        if !is_const && !is_volatile {
            return Some(ty);
        }
        if let Ty::Qualified {
            ty,
            is_const: was_const,
            is_volatile: was_volatile,
        } = ty
        {
            return Some(Ty::Qualified {
                ty,
                is_const: is_const || was_const,
                is_volatile: is_volatile || was_volatile,
            });
        }
        self.spend(1)?;
        Some(Ty::Qualified {
            ty: Box::new(ty),
            is_const,
            is_volatile,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values are the qualified names `undname` prints for these
    // decorations (the type part is the documented encoding: `YAXXZ` is a
    // `void __cdecl f(void)`, `UEAAKXZ` a public virtual `ULONG` member
    // without parameters).
    #[test]
    fn decodes_plain_member_and_namespace_names() {
        assert_eq!(qualified_name("?f@@YAXXZ").as_deref(), Some("f"));
        assert_eq!(
            qualified_name("?Release@CFoo@@UEAAKXZ").as_deref(),
            Some("CFoo::Release")
        );
        assert_eq!(
            qualified_name("?Get@Inner@Outer@ns@@QEAAHXZ").as_deref(),
            Some("ns::Outer::Inner::Get")
        );
    }

    #[test]
    fn decodes_constructors_destructors_and_operators() {
        assert_eq!(
            qualified_name("??0CFoo@@QEAA@XZ").as_deref(),
            Some("CFoo::CFoo")
        );
        assert_eq!(
            qualified_name("??1CFoo@@UEAA@XZ").as_deref(),
            Some("CFoo::~CFoo")
        );
        assert_eq!(
            qualified_name("??_GCFoo@@UEAAPEAXI@Z").as_deref(),
            Some("CFoo::scalar_deleting_destructor")
        );
        assert_eq!(
            qualified_name("??2@YAPEAX_K@Z").as_deref(),
            Some("operator_new")
        );
        assert_eq!(
            qualified_name("??4CFoo@@QEAAAEAV0@AEBV0@@Z").as_deref(),
            Some("CFoo::operator_assign")
        );
    }

    #[test]
    fn follows_back_references_and_anonymous_namespaces() {
        // `1` repeats the second fragment, `Outer`.
        assert_eq!(
            qualified_name("?a@Outer@1@@YAXXZ").as_deref(),
            Some("Outer::Outer::a")
        );
        assert_eq!(
            qualified_name("?Helper@?A0x1b2c3d4e@@YAXXZ").as_deref(),
            Some("anonymous_namespace::Helper")
        );
        // The anonymous namespace's key is back-reference 1, so `2` names
        // `Cls` (table: `f`, `0x1b2c3d4e`, `Cls`).
        assert_eq!(
            qualified_name("?f@?A0x1b2c3d4e@Cls@2@@YAXXZ").as_deref(),
            Some("Cls::Cls::anonymous_namespace::f")
        );
        // A repeated simple name takes no second slot: `Outer` is 1 and
        // `Inner` is 2.
        assert_eq!(
            qualified_name("?a@Outer@Outer@Inner@2@@YAXXZ").as_deref(),
            Some("Inner::Inner::Outer::Outer::a")
        );
    }

    #[test]
    fn leaves_what_it_does_not_read() {
        // Not decorated, templates, string literals, missing type encoding.
        assert_eq!(qualified_name("CreateFileW"), None);
        assert_eq!(qualified_name("??$Make@H@@YAXXZ"), None);
        assert_eq!(qualified_name("?Get@?$Box@H@@QEAAHXZ"), None);
        assert_eq!(qualified_name("??_C@_05ABCDEF@hello@"), None);
        assert_eq!(qualified_name("?f@@"), None);
        assert_eq!(qualified_name("?"), None);
        assert_eq!(qualified_name("?9bad@@YAXXZ"), None);
        // A back reference to a fragment that was never seen.
        assert_eq!(qualified_name("?a@5@@YAXXZ"), None);
    }

    #[test]
    fn hostile_input_is_bounded() {
        let deep = format!("?a@{}@YAXXZ", "b@".repeat(40));
        assert_eq!(qualified_name(&deep), None);
        let long = format!("?{}@@YAXXZ", "x".repeat(MAX_INPUT_BYTES));
        assert_eq!(qualified_name(&long), None);
        // Back references cannot grow the output beyond the part bound.
        let refs = format!("?a@b@{}@YAXXZ", "0".repeat(200));
        assert_eq!(qualified_name(&refs), None);
        assert!(qualified_name(&format!("?a@b@{}@YAXXZ", "0".repeat(20))).is_some());
    }

    fn int() -> Ty {
        base("int", 4, Encoding::Signed)
    }

    fn named(kind: DefKind, name: &str) -> Ty {
        Ty::Named {
            kind,
            name: name.to_owned(),
        }
    }

    fn pointer(to: Ty) -> Ty {
        Ty::Pointer {
            to: Box::new(to),
            size: 8,
            reference: false,
        }
    }

    fn types(signature: &Signature) -> Vec<&Ty> {
        signature.params.iter().map(|(_, ty)| ty).collect()
    }

    // Expected prototypes are what `undname` prints for these decorations,
    // e.g. `?AddDevice@DXGPROCESS@@QEAAXPEAVDXGDEVICE@@@Z` is
    // `public: void __cdecl DXGPROCESS::AddDevice(class DXGDEVICE * __ptr64) __ptr64`.
    #[test]
    fn reads_a_member_function_with_this_first() {
        let signature =
            function_signature("?AddDevice@DXGPROCESS@@QEAAXPEAVDXGDEVICE@@@Z", 8).unwrap();
        assert_eq!(signature.ret, None);
        assert_eq!(signature.calling_convention.as_deref(), Some("cdecl"));
        assert_eq!(signature.params[0].0, "this");
        assert_eq!(signature.params[1].0, "");
        assert_eq!(
            types(&signature),
            [
                &pointer(named(DefKind::Struct, "DXGPROCESS")),
                &pointer(named(DefKind::Struct, "DXGDEVICE")),
            ]
        );
    }

    #[test]
    fn reads_const_members_statics_and_globals() {
        // `public: unsigned long __cdecl CFoo::Count(void) const`
        let constant = function_signature("?Count@CFoo@@QEBAKXZ", 8).unwrap();
        assert_eq!(
            types(&constant),
            [&pointer(Ty::Qualified {
                ty: Box::new(named(DefKind::Struct, "CFoo")),
                is_const: true,
                is_volatile: false,
            })]
        );
        assert_eq!(
            constant.ret,
            Some(base("unsigned long", 4, Encoding::Unsigned))
        );
        // `public: static int __cdecl CFoo::Make(int, int)`: no `this`.
        let stat = function_signature("?Make@CFoo@@SAHHH@Z", 8).unwrap();
        assert_eq!(types(&stat), [&int(), &int()]);
        // `long __cdecl DxgkThing(struct _DEVICE_OBJECT * __ptr64, unsigned __int64)`
        let global = function_signature("?DxgkThing@@YAJPEAU_DEVICE_OBJECT@@_K@Z", 8).unwrap();
        assert_eq!(global.ret, Some(base("long", 4, Encoding::Signed)));
        assert_eq!(
            types(&global),
            [
                &pointer(named(DefKind::Struct, "_DEVICE_OBJECT")),
                &base("unsigned __int64", 8, Encoding::Unsigned),
            ]
        );
    }

    #[test]
    fn reads_constructors_destructors_and_operators() {
        let constructor = function_signature("??0CFoo@@QEAA@XZ", 8).unwrap();
        assert_eq!(constructor.ret, None);
        assert_eq!(
            types(&constructor),
            [&pointer(named(DefKind::Struct, "CFoo"))]
        );
        let destructor = function_signature("??1CFoo@@UEAA@XZ", 8).unwrap();
        assert_eq!(destructor.params.len(), 1);
        // `public: virtual void * __ptr64 __cdecl CFoo::`scalar deleting destructor'(unsigned int)`
        let deleting = function_signature("??_GCFoo@@UEAAPEAXI@Z", 8).unwrap();
        assert_eq!(deleting.ret, Some(pointer(Ty::Void)));
        assert_eq!(
            types(&deleting),
            [
                &pointer(named(DefKind::Struct, "CFoo")),
                &base("unsigned int", 4, Encoding::Unsigned),
            ]
        );
        // `public: class CFoo & __ptr64 __cdecl CFoo::operator=(class CFoo const & __ptr64)`:
        // `V0@` refers back to `CFoo`.
        let assign = function_signature("??4CFoo@@QEAAAEAV0@AEBV0@@Z", 8).unwrap();
        let reference = |to| Ty::Pointer {
            to: Box::new(to),
            size: 8,
            reference: true,
        };
        assert_eq!(assign.ret, Some(reference(named(DefKind::Struct, "CFoo"))));
        assert_eq!(
            types(&assign)[1],
            &reference(Ty::Qualified {
                ty: Box::new(named(DefKind::Struct, "CFoo")),
                is_const: true,
                is_volatile: false,
            })
        );
    }

    #[test]
    fn follows_type_back_references_enums_and_function_pointers() {
        // `void __cdecl f(struct S * __ptr64, struct S * __ptr64)`: `0`
        // repeats the first parameter type.
        let repeated = function_signature("?f@@YAXPEAUS@@0@Z", 8).unwrap();
        assert_eq!(repeated.params.len(), 2);
        assert_eq!(repeated.params[0].1, repeated.params[1].1);
        // `void __cdecl g(enum _POOL_TYPE, unsigned short const * __ptr64, ...)`
        let mixed = function_signature("?g@@YAXW4_POOL_TYPE@@PEBGZZ", 8).unwrap();
        assert!(mixed.variadic);
        assert_eq!(mixed.params[0].1, named(DefKind::Enum, "_POOL_TYPE"));
        // `void __cdecl h(long (__cdecl*)(void * __ptr64))`
        let callback = function_signature("?h@@YAXP6AJPEAX@Z@Z", 8).unwrap();
        let Ty::Pointer { to, .. } = &callback.params[0].1 else {
            panic!("{callback:?}");
        };
        let Ty::Function(inner) = &**to else {
            panic!("{to:?}");
        };
        assert_eq!(inner.ret, Some(base("long", 4, Encoding::Signed)));
        assert_eq!(inner.params.len(), 1);
        // 32-bit: no `E` modifier and four-byte pointers;
        // `void __thiscall C::m(int *)`.
        let x86 = function_signature("?m@C@@QAEXPAH@Z", 4).unwrap();
        assert_eq!(x86.calling_convention.as_deref(), Some("thiscall"));
        assert_eq!(
            x86.params[1].1,
            Ty::Pointer {
                to: Box::new(int()),
                size: 4,
                reference: false
            }
        );
    }

    /// `struct tagWND *__ptr64 __stdcall GetParentDialog(struct tagWND
    /// *__ptr64, int *)`, as the 32-bit user32.dll has them.
    #[test]
    fn a_ptr64_of_32_bit_code_has_eight_bytes() {
        let read = function_signature("?GetParentDialog@@YGPEAUtagWND@@PEAU1@PAH@Z", 4).unwrap();
        let size = |ty: &Ty| match ty {
            Ty::Pointer { size, .. } => *size,
            _ => panic!("{ty:?}"),
        };
        assert_eq!(size(read.ret.as_ref().unwrap()), 8);
        let sizes: Vec<u32> = read.params.iter().map(|(_, ty)| size(ty)).collect();
        assert_eq!(sizes, [8, 4]);
        let shown = crate::types::c::render_signature_for("GetParentDialog", &read, 4);
        assert_eq!(
            shown,
            "struct tagWND *__ptr64 __stdcall GetParentDialog(struct tagWND *__ptr64, int *)"
        );
        // In 64-bit code every pointer has eight, and nothing says so.
        let read = function_signature("?m@@YAXPEAH@Z", 8).unwrap();
        let shown = crate::types::c::render_signature_for("m", &read, 8);
        assert_eq!(shown, "void __cdecl m(int *)");
    }

    #[test]
    fn reads_nothing_it_cannot_read_in_full() {
        // C names, data, templates, thunks, member pointers, arrays,
        // truncated input and trailing bytes.
        for name in [
            "DxgkCreateAllocation",
            "?g_count@@3HA",
            "??$Make@H@@YAXXZ",
            "?f@@YAXV?$Box@H@@@Z",
            "?f@C@@WEAAXXZ",
            "?f@@YAXP8C@@EAAXXZ@Z",
            "?f@@YAXPEAY01H@Z",
            "?f@@YAXPEAU",
            "?f@@YAXXZZ",
            "?f@@YAX0@Z",
        ] {
            assert_eq!(function_signature(name, 8), None, "{name}");
        }
    }

    #[test]
    fn rvalue_references_give_no_prototype() {
        // `void __cdecl f(int &&)` and `void __cdecl C::m(class C &&)`:
        // the model has one kind of reference, so these are not read as
        // taking a `&`.
        assert_eq!(function_signature("?f@@YAX$$QEAH@Z", 8), None);
        assert_eq!(function_signature("?m@C@@QEAAX$$QEAV1@@Z", 8), None);
        assert_eq!(function_signature("?f@@YAX$$REAH@Z", 8), None);
        // `&` is still read.
        let lvalue = function_signature("?f@@YAXAEAH@Z", 8).unwrap();
        assert_eq!(
            lvalue.params[0].1,
            Ty::Pointer {
                to: Box::new(int()),
                size: 8,
                reference: true,
            }
        );
    }

    #[test]
    fn volatile_members_keep_volatile_on_this() {
        let this = |signature: &Signature| signature.params[0].1.clone();
        let qualified = |is_const, is_volatile| {
            pointer(Ty::Qualified {
                ty: Box::new(named(DefKind::Struct, "C")),
                is_const,
                is_volatile,
            })
        };
        // `void __cdecl C::f(void) volatile`
        let volatile = function_signature("?f@C@@QECAXXZ", 8).unwrap();
        assert_eq!(this(&volatile), qualified(false, true));
        // `void __cdecl C::f(void) const volatile`
        let both = function_signature("?f@C@@QEDAXXZ", 8).unwrap();
        assert_eq!(this(&both), qualified(true, true));
        // `void __cdecl C::f(void) const`, and a plain member.
        let constant = function_signature("?f@C@@QEBAXXZ", 8).unwrap();
        assert_eq!(this(&constant), qualified(true, false));
        let plain = function_signature("?f@C@@QEAAXXZ", 8).unwrap();
        assert_eq!(this(&plain), pointer(named(DefKind::Struct, "C")));
    }

    #[test]
    fn a_pointer_s_own_const_is_kept_inside_a_type() {
        // `void __cdecl f(int * const * __ptr64)`: the inner pointer is
        // const.
        let inner = function_signature("?f@@YAXPEAQEAH@Z", 8).unwrap();
        assert_eq!(
            inner.params[0].1,
            pointer(Ty::Qualified {
                ty: Box::new(pointer(int())),
                is_const: true,
                is_volatile: false,
            })
        );
        // `void __cdecl f(int * const)`: a const pointer parameter is an
        // `int *` in the function's type.
        let top = function_signature("?f@@YAXQEAH@Z", 8).unwrap();
        assert_eq!(top.params[0].1, pointer(int()));
        // `int volatile * volatile * const *`
        let both = function_signature("?f@@YAXPEAQEARECH@Z", 8).unwrap();
        let Ty::Pointer { to, .. } = &both.params[0].1 else {
            panic!("{both:?}");
        };
        let Ty::Qualified {
            ty, is_const: true, ..
        } = &**to
        else {
            panic!("{to:?}");
        };
        let Ty::Pointer { to, .. } = &**ty else {
            panic!("{ty:?}");
        };
        assert!(matches!(
            &**to,
            Ty::Qualified {
                is_volatile: true,
                ..
            }
        ));
    }

    #[test]
    fn hostile_types_are_bounded() {
        let deep = format!("?f@@YAX{}H@Z", "PEA".repeat(MAX_TYPE_DEPTH + 1));
        assert_eq!(function_signature(&deep, 8), None);
        let wide = format!("?f@@YAX{}@Z", "H".repeat(MAX_PARAMS + 1));
        assert_eq!(function_signature(&wide, 8), None);
        let fits = format!("?f@@YAX{}@Z", "H".repeat(MAX_PARAMS));
        assert_eq!(
            function_signature(&fits, 8).unwrap().params.len(),
            MAX_PARAMS
        );
    }

    /// The nodes a type holds, a name's text counted as the reader counts
    /// it: what a decoded prototype allocates, up to a constant.
    fn weight(ty: &Ty) -> usize {
        1 + match ty {
            Ty::Named { name, .. } => name.len() / NAME_BYTES_PER_NODE,
            Ty::Pointer { to, .. } => weight(to),
            Ty::Qualified { ty, .. } => weight(ty),
            Ty::Function(signature) => signature_weight(signature),
            _ => 0,
        }
    }

    fn signature_weight(signature: &Signature) -> usize {
        signature.ret.iter().map(weight).sum::<usize>()
            + signature
                .params
                .iter()
                .map(|(_, ty)| weight(ty))
                .sum::<usize>()
    }

    /// `function_signature`, checking that the nodes the reader made stay
    /// within the budget and bound what the prototype holds.
    fn bounded(name: &str, pointer_size: u32) -> Option<Signature> {
        let signature = function_signature(name, pointer_size);
        let nodes = LAST_NODES.with(std::cell::Cell::get);
        assert!(nodes <= MAX_PROTOTYPE_NODES, "{name}: {nodes} nodes");
        if let Some(signature) = &signature {
            assert!(signature_weight(signature) <= nodes, "{name}");
        }
        signature
    }

    /// `void f(void *, F0, F1, ...)` where `F0` takes `width` copies of
    /// `void *` and each next function pointer takes `width` copies of the
    /// one before, all through type back-references: about
    /// `width^levels` nodes in `13 + levels * (width + 6)` bytes.
    fn back_reference_bomb(levels: usize, width: usize) -> String {
        let mut name = String::from("?f@@YAXPEAX");
        for previous in 0..levels {
            name.push_str("P6AX");
            name.push_str(&previous.to_string().repeat(width));
            name.push_str("@Z");
        }
        name.push_str("@Z");
        name
    }

    #[test]
    fn chained_function_pointer_back_references_are_refused_within_the_budget() {
        // Review of #57: 20 copies a level describe 20^9 (5 * 10^11) nodes
        // in 247 bytes, within the PDB reader's 256-byte names, and
        // `function_signature` aborted on a failed allocation.
        let bomb = back_reference_bomb(9, 20);
        assert!(bomb.len() <= 256, "{}", bomb.len());
        let started = std::time::Instant::now();
        assert_eq!(bounded(&bomb, 8), None);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        // The same shape at the size real code has still reads.
        let small = bounded(&back_reference_bomb(3, 2), 8).unwrap();
        assert_eq!(small.params.len(), 4);
        // A back-reference is counted at the full size of the type it
        // copies: copies of a function pointer taking 60 `void *` read
        // until the budget is spent, well before the parameter limit, and
        // the last prototype read holds about that many nodes.
        let head = format!("?f@@YAXPEAXP6AX{}@Z", "0".repeat(60));
        let mut copies = 0;
        let mut last = None;
        while let Some(signature) = bounded(&format!("{head}{}@Z", "1".repeat(copies + 1)), 8) {
            copies += 1;
            last = Some(signature);
        }
        assert!((20..MAX_PARAMS - 2).contains(&copies), "{copies}");
        let weight = signature_weight(&last.unwrap());
        assert!(weight > MAX_PROTOTYPE_NODES - 300, "{weight}");
    }

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// Random decorated names, from type codes and mutations of real ones:
    /// none panics, each reads within the node budget (which bounds what it
    /// allocates, back-reference copies included), and all of them take
    /// little time.
    #[test]
    fn random_decorated_names_stay_within_time_and_node_bounds() {
        const TOKENS: &[&str] = &[
            "PEA", "PEB", "QEA", "REC", "SED", "AEA", "AEB", "PA", "P6A", "P6E", "P8", "$$Q",
            "$$R", "?A", "?B", "X", "H", "I", "K", "D", "_K", "_N", "_W", "UFoo@@", "VBar@N@@",
            "W4E@@", "TU@@", "V0@", "U1@", "0", "1", "2", "3", "9", "@", "Z", "@Z", "Y01",
        ];
        const SEEDS: &[&str] = &[
            "?AddDevice@DXGPROCESS@@QEAAXPEAVDXGDEVICE@@@Z",
            "??4CFoo@@QEAAAEAV0@AEBV0@@Z",
            "?g@@YAXW4_POOL_TYPE@@PEBGZZ",
            "?h@@YAXP6AJPEAX@Z@Z",
            "?m@C@@QAEXPAH@Z",
            "??_GCFoo@@UEAAPEAXI@Z",
            "?DxgkThing@@YAJPEAU_DEVICE_OBJECT@@_K@Z",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut read = 0;
        let started = std::time::Instant::now();
        for round in 0..40_000 {
            let r = xorshift(&mut state);
            let name = if round % 2 == 0 {
                // A prefix and kind, then random type codes.
                let mut name =
                    String::from(["?f@@Y", "?f@C@@Q", "?f@C@@U", "??0C@@Q"][r as usize % 4]);
                name.push_str(["A", "EAA", "EBA", "ECA", "AE", "EDA"][(r >> 2) as usize % 6]);
                for _ in 0..(r >> 8) % 48 {
                    name.push_str(TOKENS[xorshift(&mut state) as usize % TOKENS.len()]);
                }
                name
            } else {
                // A real name with bytes replaced, inserted, cut or
                // repeated.
                let mut bytes = SEEDS[r as usize % SEEDS.len()].as_bytes().to_vec();
                for _ in 0..1 + (r >> 8) % 6 {
                    let s = xorshift(&mut state);
                    let at = (s >> 8) as usize % (bytes.len() + 1);
                    match s % 4 {
                        0 if at < bytes.len() => {
                            bytes[at] = b"0123456789@ZXPAEQ6$?_"[(s >> 32) as usize % 21]
                        }
                        1 => bytes.insert(at, b"0123456789@ZPHX"[(s >> 32) as usize % 15]),
                        2 if at < bytes.len() => {
                            bytes.remove(at);
                        }
                        _ => {
                            let end = (at + 1 + (s >> 40) as usize % 24).min(bytes.len());
                            let piece = bytes[at.min(end)..end].to_vec();
                            for _ in 0..(s >> 50) % 8 {
                                bytes.splice(at..at, piece.iter().copied());
                            }
                        }
                    }
                }
                String::from_utf8_lossy(&bytes).into_owned()
            };
            if bounded(&name, if r & 1 == 0 { 8 } else { 4 }).is_some() {
                read += 1;
            }
        }
        // The bombs, at every width up to what fits a long name.
        for levels in 1..=9 {
            for width in 1..=MAX_PARAMS {
                let bomb = back_reference_bomb(levels, width);
                if bomb.len() <= MAX_INPUT_BYTES {
                    bounded(&bomb, 8);
                }
            }
        }
        assert!(read > 1000, "only {read} names read");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn the_name_says_whether_there_is_an_object() {
        let render = |name: &str, size: u32| {
            let this = receiver(name, size)?;
            Some(this.map(|ty| crate::types::c::render(&ty, "this")))
        };
        let object = |text: &str| Some(Some(text.to_owned()));
        for (name, expected) in [
            ("?area@Box@@QEBA_J_J@Z", object("const struct Box *this")),
            ("??0token@@QEAA@_J@Z", object("struct token *this")),
            ("?hide@Box@@AEAAXXZ", object("struct Box *this")),
            ("?second@Both@@UEAA_J_J@Z", object("void *this")),
            ("?twice@Box@@SA_J_J0@Z", Some(None)),
            ("?scale@ns@@YA_J_J0@Z", Some(None)),
            // A template, a thunk, data, and no decorated name.
            ("??$pick@H@Box@@QEBAHH@Z", None),
            ("?second@Both@@WBA@EAA_J_J@Z", None),
            ("?g_box@@3UBox@@A", None),
            ("copy_unused", None),
            ("", None),
        ] {
            assert_eq!(render(name, 8), expected, "{name}");
        }
        assert_eq!(
            render("?area@Box@@QBE_J_J@Z", 4),
            object("const struct Box *this")
        );
    }
}
