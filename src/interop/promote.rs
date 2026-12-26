//! Imported prototypes as saved types.
//!
//! An import keeps every prototype another tool states as text
//! ([`super::PROTOTYPE`]). This module also reads that text with zword's C
//! declaration parser and, when every type in it is known, writes a
//! `type.function_signature` entry with `source: "imported"`, so `decompile`
//! applies it at read time like a declared or debug-info signature, and says
//! where it came from.
//!
//! Nothing is guessed. A type name is known when the binary's saved types
//! or the built-in library define it, when it is one of Ghidra's own
//! fixed-size scalar names ([`ghidra_scalar`]), or when the import file
//! itself defines it (a Ghidra `TYPE_DEF`, or a structure or union, which
//! Ghidra prints without `struct`). Typedefs taken from the file are written
//! as `type.typedef` entries with the same source. A prototype with any other
//! type name, or one the parser does not accept, stays text and is counted.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashSet},
};

use serde_json::{Value, json};

use super::model::Format;
use crate::{
    annotations::AnnotationSet,
    types::{
        builtin::Platform,
        c::{self, Resolver},
        model::{Abi, DefKind, Signature, Ty, TypeDef},
        store::{self, Resolvers},
    },
};

/// Typedefs of one file kept for resolution.
pub const MAX_FILE_TYPEDEFS: usize = 65_536;
/// Typedefs resolved through each other.
const MAX_TYPEDEF_DEPTH: u32 = 16;

/// What an import file says about type names.
#[derive(Debug, Default)]
pub struct FileTypes {
    /// Typedef name to the target type as the file writes it. `None` when
    /// the file gives the name two different targets.
    pub typedefs: BTreeMap<String, Option<String>>,
    /// Structure and union names.
    pub aggregates: BTreeMap<String, DefKind>,
}

/// The image's ABI, as the types tools record it.
#[derive(Debug, Clone)]
pub struct Target {
    pub abi: Abi,
    pub platform: Platform,
    pub format: String,
    pub architecture: String,
}

/// Ghidra's built-in scalar names of fixed meaning, as the C type zword
/// lays out for them. `undefined` and `undefinedN` are Ghidra's placeholder
/// for N bytes of unknown type: the name is kept and the size is exact; the
/// unsigned integer is only how the bytes are stored here.
pub fn ghidra_scalar(name: &str) -> Option<&'static str> {
    Some(match name {
        "undefined" | "undefined1" | "byte" | "uchar" => "unsigned char",
        "undefined2" | "ushort" | "word" | "wchar16" => "unsigned short",
        "undefined4" | "uint" | "dword" | "wchar32" => "unsigned int",
        "undefined8" | "ulonglong" | "qword" => "unsigned long long",
        "sbyte" => "signed char",
        "sword" => "short",
        "sdword" => "int",
        "longlong" | "sqword" => "long long",
        "ulong" => "unsigned long",
        "float4" => "float",
        "float8" => "double",
        "pointer" => "void *",
        _ => return None,
    })
}

/// A Ghidra placeholder type name.
fn is_placeholder_name(name: &str) -> bool {
    name.strip_prefix("undefined")
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
}

/// The binary's saved types and the built-ins first, then what the import
/// file itself defines.
struct ImportResolver<'a> {
    base: Resolvers<'a>,
    abi: Abi,
    ghidra: bool,
    file: &'a FileTypes,
    tag_conflicts: Option<&'a HashSet<String>>,
    /// Definitions taken from the file for the prototype being read.
    touched: RefCell<BTreeMap<String, TypeDef>>,
    depth: Cell<u32>,
}

// Any alias can be omitted from a later file. Follow the same
// rules at the root and in a nested declaration. An inherited
// tag cannot resolve a conflict without new evidence.
struct Incoming<'r, 'a>(&'r ImportResolver<'a>);

impl Resolver for Incoming<'_, '_> {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        if self.trusted(kind, name) {
            return self.0.base.lookup(kind, name);
        }
        (kind == DefKind::Typedef
            && (self.stated(name) || self.0.base.stored.source(kind, name).is_some()))
        .then(|| TypeDef::new(kind, name))
    }
}

impl Incoming<'_, '_> {
    fn stated(&self, name: &str) -> bool {
        let file = self.0.file;
        file.typedefs.contains_key(name)
            || file.aggregates.contains_key(name)
            || ghidra_scalar(name).is_some()
    }

    fn trusted(&self, kind: DefKind, name: &str) -> bool {
        self.0
            .base
            .source(kind, name)
            .is_some_and(|source| source != store::IMPORTED)
    }

    fn target(&self, name: &str, depth: &mut u32) -> Option<Ty> {
        self.0.file_target(name, depth, |text, _| {
            c::parse_type(text, &self.0.abi, self).ok()
        })
    }

    // Compare one layer at a time. Expanding a whole callback tree first
    // would duplicate shared subtrees and lose the path-dependent depth.
    fn agrees(&self, first: &TypeDef, conflicts: &HashSet<String>) -> Option<()> {
        fn alias(ty: &Ty) -> Option<&str> {
            match ty {
                Ty::Named {
                    kind: DefKind::Typedef,
                    name,
                } => Some(name),
                _ => None,
            }
        }
        let mut depth = self.0.depth.get();
        let inherited = !self.stated(&first.name);
        let current = if inherited {
            if conflicts.contains(&first.name) {
                return None;
            }
            first.target.clone()?
        } else {
            self.target(&first.name, &mut depth)?
        };
        let mut pending = vec![(first.target.clone()?, current, depth, inherited)];
        let mut deepest = BTreeMap::new();
        let mut left = crate::types::model::MAX_MEMBERS;
        while let Some((mut old, mut new, mut depth, mut inherited)) = pending.pop() {
            if let (Some(a), Some(b)) = (alias(&old), alias(&new)) {
                let pair = (a.to_owned(), b.to_owned(), inherited);
                if deepest.get(&pair).is_some_and(|seen| *seen >= depth) {
                    continue;
                }
                deepest.insert(pair, depth);
            }
            // The candidate may be freshly parsed or loaded from storage.
            // Check both against the same independently read declaration.
            let mut remaining = MAX_TYPEDEF_DEPTH;
            while let Some(name) = alias(&old) {
                if self.trusted(DefKind::Typedef, name) {
                    break;
                }
                remaining = remaining.checked_sub(1)?;
                old = match self.0.touched.borrow().get(name) {
                    Some(def) => def.target.clone()?,
                    None => self.0.base.lookup(DefKind::Typedef, name)?.target?,
                };
            }
            while let Some(name) = alias(&new) {
                // An inherited edge spends a step like a stored one. A
                // current declaration spends its step in file_target.
                if inherited {
                    if depth >= MAX_TYPEDEF_DEPTH {
                        return None;
                    }
                    depth += 1;
                }
                if self.trusted(DefKind::Typedef, name) {
                    break;
                }
                inherited = !self.stated(name);
                new = if inherited {
                    if conflicts.contains(name) {
                        return None;
                    }
                    self.0.base.lookup(DefKind::Typedef, name)?.target?
                } else {
                    self.target(name, &mut depth)?
                };
            }
            // An old record can supply an unrelated dependency, but
            // cannot disambiguate its own tag, even below a wrapper.
            if inherited && self.0.disputed(&new, conflicts) {
                return None;
            }
            match (old, new) {
                (
                    Ty::Pointer {
                        to: a,
                        size: s,
                        reference: r,
                    },
                    Ty::Pointer {
                        to: b,
                        size: t,
                        reference: q,
                    },
                ) if s == t && r == q => pending.push((*a, *b, depth, inherited)),
                (Ty::Array { of: a, count: n }, Ty::Array { of: b, count: m }) if n == m => {
                    pending.push((*a, *b, depth, inherited));
                }
                (
                    Ty::Qualified {
                        ty: a,
                        is_const: c,
                        is_volatile: v,
                    },
                    Ty::Qualified {
                        ty: b,
                        is_const: d,
                        is_volatile: w,
                    },
                ) if c == d && v == w => pending.push((*a, *b, depth, inherited)),
                (Ty::Function(a), Ty::Function(b)) => {
                    if a.params.len() != b.params.len()
                        || a.variadic != b.variadic
                        || a.calling_convention != b.calling_convention
                    {
                        return None;
                    }
                    left = left.checked_sub(a.params.len() + 1)?;
                    pending.push((
                        a.ret.unwrap_or(Ty::Void),
                        b.ret.unwrap_or(Ty::Void),
                        depth,
                        inherited,
                    ));
                    for ((_, x), (_, y)) in a.params.into_iter().zip(b.params) {
                        pending.push((x, y, depth, inherited));
                    }
                }
                (a, b) if a == b => {}
                _ => return None,
            }
        }
        Some(())
    }
}

impl ImportResolver<'_> {
    fn disputed(&self, ty: &Ty, conflicts: &HashSet<String>) -> bool {
        matches!(
            ty,
            Ty::Named { kind, name }
                if matches!(kind, DefKind::Struct | DefKind::Union)
                    && (conflicts.contains(name)
                        || self.file.aggregates.get(name).is_some_and(|new| new != kind))
        )
    }

    fn leaf(mut ty: &Ty) -> &Ty {
        while let Ty::Qualified { ty: inner, .. }
        | Ty::Pointer { to: inner, .. }
        | Ty::Array { of: inner, .. } = ty
        {
            ty = inner;
        }
        ty
    }

    // A cache hit must fit at the current depth just as a fresh parse
    // would. Only callbacks need a work list. Bound the total number of
    // parameter and result positions across all branches of this lookup.
    // The bound counts work actually done: an alias met again at a greater
    // depth is walked and charged again, so near the cap the outcome can
    // depend on parameter order. It never depends on history or replay.
    fn check_alias(&self, first: &TypeDef, conflicts: &HashSet<String>) -> Option<()> {
        let mut pending = Vec::new();
        let mut left = crate::types::model::MAX_MEMBERS;
        let mut disputed =
            self.check_chain(first, self.depth.get(), conflicts, &mut pending, &mut left)?;
        let touched = self.touched.borrow();
        // One callback can refer to the same alias more than once.
        // Only a deeper path can make a previous successful step fail.
        let mut deepest = BTreeMap::new();
        while let Some((name, depth)) = pending.pop() {
            if deepest.get(&name).is_some_and(|seen| *seen >= depth) {
                continue;
            }
            let stored;
            let next = match touched.get(&name) {
                Some(alias) => alias,
                None => {
                    stored = self.base.lookup(DefKind::Typedef, &name)?;
                    &stored
                }
            };
            disputed |= self.check_chain(next, depth, conflicts, &mut pending, &mut left)?;
            deepest.insert(name, depth);
        }
        if disputed {
            Incoming(self).agrees(first, conflicts)?;
        }
        Some(())
    }

    fn check_chain(
        &self,
        first: &TypeDef,
        start: u32,
        conflicts: &HashSet<String>,
        pending: &mut Vec<(String, u32)>,
        left: &mut usize,
    ) -> Option<bool> {
        let touched = self.touched.borrow();
        let mut borrowed = Some(first);
        let mut stored = None;
        for depth in start..=MAX_TYPEDEF_DEPTH {
            let alias = borrowed.or(stored.as_ref())?;
            if !touched.contains_key(&alias.name)
                && self.base.source(DefKind::Typedef, &alias.name).as_deref()
                    != Some(store::IMPORTED)
            {
                return Some(false);
            }
            // A file typedef spends a parser step even if it ends in a
            // scalar. A synthesized tag, self alias or built-in spends none.
            if depth == MAX_TYPEDEF_DEPTH
                && ghidra_scalar(&alias.name).is_none()
                && self
                    .file
                    .typedefs
                    .get(&alias.name)
                    .and_then(Option::as_deref)
                    .is_some_and(|text| text != alias.name.as_str())
            {
                return None;
            }
            let target = alias.target.as_ref()?;
            let leaf = Self::leaf(target);
            if let Ty::Function(callback) = leaf {
                let mut disputed = false;
                let mut nested = Vec::new();
                let mut sig = callback.as_ref();
                loop {
                    *left = left.checked_sub(sig.params.len() + 1)?;
                    for ty in sig.ret.iter().chain(sig.params.iter().map(|(_, ty)| ty)) {
                        match Self::leaf(ty) {
                            Ty::Function(inner) => nested.push(inner.as_ref()),
                            Ty::Named {
                                kind: DefKind::Typedef,
                                name,
                            } => {
                                if depth == MAX_TYPEDEF_DEPTH {
                                    return None;
                                }
                                pending.push((name.clone(), depth + 1));
                            }
                            other => disputed |= self.disputed(other, conflicts),
                        }
                    }
                    let Some(inner) = nested.pop() else {
                        return Some(disputed);
                    };
                    sig = inner;
                }
            }
            let Ty::Named { kind, name } = leaf else {
                return Some(false);
            };
            if *kind == DefKind::Typedef {
                if depth == MAX_TYPEDEF_DEPTH {
                    return None;
                }
                borrowed = touched.get(name);
                if borrowed.is_none() {
                    stored = Some(self.base.lookup(*kind, name)?);
                }
                continue;
            }
            return Some(self.disputed(leaf, conflicts));
        }
        None
    }

    // Ordinary imports and the independent comparison use the same name
    // precedence and charge the same parser step for an explicit target.
    fn file_target(
        &self,
        name: &str,
        depth: &mut u32,
        parse: impl FnOnce(&str, u32) -> Option<Ty>,
    ) -> Option<Ty> {
        if self.ghidra
            && let Some(text) = ghidra_scalar(name)
        {
            return c::parse_type(text, &self.abi, &c::NoTypes).ok();
        }
        if let Some(target) = self.file.typedefs.get(name) {
            let text = target.as_deref()?;
            if text != name {
                if *depth >= MAX_TYPEDEF_DEPTH {
                    return None;
                }
                *depth += 1;
                return parse(text, *depth);
            }
        }
        let kind = *self.file.aggregates.get(name)?;
        matches!(kind, DefKind::Struct | DefKind::Union).then(|| Ty::Named {
            kind,
            name: name.to_owned(),
        })
    }

    fn from_file(&self, name: &str) -> Option<TypeDef> {
        let mut depth = self.depth.get();
        let target = self.file_target(name, &mut depth, |text, next| {
            let previous = self.depth.replace(next);
            let parsed = c::parse_type(text, &self.abi, self);
            self.depth.set(previous);
            parsed.ok()
        })?;
        let mut def = TypeDef::new(DefKind::Typedef, name);
        def.target = Some(target);
        Some(def)
    }
}

impl Resolver for ImportResolver<'_> {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        if let Some(found) = self.base.lookup(kind, name) {
            if self.ghidra
                && kind == DefKind::Typedef
                && let Some(conflicts) = self.tag_conflicts
            {
                self.check_alias(&found, conflicts)?;
            }
            return Some(found);
        }
        if kind != DefKind::Typedef {
            return None;
        }
        if let Some(found) = self.touched.borrow().get(name) {
            if self.ghidra
                && self.depth.get() > 0
                && let Some(conflicts) = self.tag_conflicts
            {
                self.check_alias(found, conflicts)?;
            }
            return Some(found.clone());
        }
        let found = self.from_file(name)?;
        self.touched
            .borrow_mut()
            .insert(name.to_owned(), found.clone());
        // Apply the same branching limit before saving a new callback.
        if self.ghidra
            && let Some(conflicts) = self.tag_conflicts
            && matches!(found.target.as_ref().map(Self::leaf), Some(Ty::Function(_)))
            && self.check_alias(&found, conflicts).is_none()
        {
            self.touched.borrow_mut().remove(name);
            return None;
        }
        Some(found)
    }

    fn layout_of(&self, kind: DefKind, name: &str) -> Option<(Option<u64>, Option<u32>, bool)> {
        self.base.layout_of(kind, name)
    }
}

/// Why a prototype stays text.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    /// `type_unknown`, `type_unparsed` or `type_placeholder`.
    pub reason: &'static str,
    pub message: String,
}

/// A prototype read as a signature.
#[derive(Debug, Clone)]
pub struct Promoted {
    /// The `type.function_signature` value.
    pub value: Value,
    /// `type.typedef` values of the file's definitions the signature uses.
    pub typedefs: Vec<(String, Value)>,
}

/// Reads the prototypes of one import against one annotation set.
pub struct Promoter<'a> {
    target: &'a Target,
    resolver: ImportResolver<'a>,
    from: &'static str,
    origin: Value,
}

/// A parameter name Ghidra made itself.
fn is_generated_parameter(name: &str) -> bool {
    name.strip_prefix("param_")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= crate::annotations::MAX_NAME_BYTES
        && name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Ghidra writes `return [convention] name(parameters)`, and its names need
/// not be C identifiers (`Class::method`, `Catch_All@14002756e`). The name
/// and the text with a plain identifier in its place.
fn split_ghidra_name(text: &str) -> Option<(&str, String)> {
    let open = text.find('(')?;
    let head = text[..open].trim_end();
    let start = head
        .rfind(|c: char| c.is_whitespace() || c == '*')
        .map_or(0, |at| at + 1);
    let name = &head[start..];
    if name.is_empty() {
        return None;
    }
    Some((name, format!("{}zw_f{}", &head[..start], &text[open..])))
}

fn placeholder(ty: &Ty) -> bool {
    matches!(ty, Ty::Named { kind: DefKind::Typedef, name } if is_placeholder_name(name))
}

impl<'a> Promoter<'a> {
    pub fn new(
        set: &'a AnnotationSet,
        target: &'a Target,
        file: &'a FileTypes,
        format: Format,
        file_sha256: &str,
    ) -> Self {
        Self {
            target,
            resolver: ImportResolver {
                base: Resolvers::new(set, &target.abi, target.platform),
                abi: target.abi,
                ghidra: format == Format::GhidraXml,
                file,
                tag_conflicts: None,
                touched: RefCell::new(BTreeMap::new()),
                depth: Cell::new(0),
            },
            from: format.id(),
            origin: json!({"format": format.id(), "file_sha256": file_sha256}),
        }
    }

    pub(super) fn with_tag_conflicts(mut self, conflicts: &'a HashSet<String>) -> Self {
        self.resolver.tag_conflicts = Some(conflicts);
        self
    }

    /// The origin every entry of this import carries.
    pub fn origin(&self) -> &Value {
        &self.origin
    }

    fn parse(&self, text: &str) -> Result<(Option<String>, Signature), Kept> {
        let text = text.trim().trim_end_matches(';').trim_end();
        let (stated_name, parse_text) = if self.resolver.ghidra {
            match split_ghidra_name(text) {
                Some((name, rebuilt)) => (Some(name.to_owned()), rebuilt),
                None => {
                    return Err(Kept {
                        reason: "type_unparsed",
                        message: "the text has no function name before '('".to_owned(),
                    });
                }
            }
        } else {
            (None, text.to_owned())
        };
        match c::parse_prototype(&parse_text, &self.target.abi, &self.resolver) {
            Ok((name, signature)) => Ok((Some(stated_name.unwrap_or(name)), signature)),
            Err(diagnostic) => Err(Kept {
                reason: if diagnostic.message.starts_with("unknown type name") {
                    "type_unknown"
                } else {
                    "type_unparsed"
                },
                message: diagnostic.message,
            }),
        }
    }

    /// Read one prototype. `Err` says why it stays text only.
    pub fn promote(&self, text: &str) -> Result<Promoted, Kept> {
        self.resolver.touched.borrow_mut().clear();
        let (name, mut signature) = self.parse(text)?;
        let stated: Vec<&Ty> = signature
            .ret
            .iter()
            .chain(signature.params.iter().map(|(_, ty)| ty))
            .collect();
        if stated.iter().any(|ty| placeholder(ty)) && stated.iter().all(|ty| placeholder(ty)) {
            return Err(Kept {
                reason: "type_placeholder",
                message: "every type is the other tool's placeholder for an unknown type"
                    .to_owned(),
            });
        }
        if self.resolver.ghidra {
            for (param, _) in &mut signature.params {
                if is_generated_parameter(param) {
                    param.clear();
                }
            }
        }
        let name = name.filter(|name| is_identifier(name) && !super::is_generated(name));
        let mut value = store::signature_to_json_for(
            name.as_deref(),
            &signature,
            store::IMPORTED,
            self.target.abi.pointer_size,
        );
        value["abi"] = json!(self.target.abi.name);
        value["from"] = json!(self.from);
        value["origin"] = self.origin.clone();
        value["stated"] = json!(text);
        let typedefs = self
            .resolver
            .touched
            .borrow()
            .iter()
            .map(|(name, def)| {
                let mut value = store::def_to_json(
                    def,
                    store::IMPORTED,
                    &self.target.abi,
                    &self.resolver,
                    None,
                );
                value["from"] = json!(self.from);
                value["origin"] = self.origin.clone();
                if is_placeholder_name(name) {
                    value["placeholder"] = json!(true);
                }
                (name.clone(), value)
            })
            .collect();
        Ok(Promoted { value, typedefs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(abi: Abi, platform: Platform) -> Target {
        Target {
            abi,
            platform,
            format: "ELF".to_owned(),
            architecture: "x86-64".to_owned(),
        }
    }

    fn file() -> FileTypes {
        let mut file = FileTypes::default();
        for (name, to) in [
            ("__mode_t", "uint"),
            ("stream_t", "_IO_FILE"),
            ("_IO_FILE", "_IO_FILE"),
            ("loop_a", "loop_b"),
            ("loop_b", "loop_a"),
        ] {
            file.typedefs.insert(name.to_owned(), Some(to.to_owned()));
        }
        file.typedefs.insert("twice".to_owned(), None);
        file.aggregates
            .insert("_IO_FILE".to_owned(), DefKind::Struct);
        file.aggregates.insert("conn".to_owned(), DefKind::Struct);
        file
    }

    #[test]
    fn ghidra_spellings_and_file_types_are_read_and_unknown_names_are_not_guessed() {
        let set = AnnotationSet::default();
        let target = target(Abi::SYSV_X86_64, Platform::Posix);
        let file = file();
        let promoter = Promoter::new(&set, &target, &file, Format::GhidraXml, &"ab".repeat(32));
        let done = promoter
            .promote("int __fastcall zw_fn_0(int count, char * text)")
            .unwrap();
        assert_eq!(done.value["source"], "imported");
        assert_eq!(done.value["from"], "ghidra_xml");
        assert_eq!(done.value["origin"]["format"], "ghidra_xml");
        assert_eq!(done.value["origin"]["file_sha256"], "ab".repeat(32));
        assert_eq!(done.value["name"], "zw_fn_0");
        assert_eq!(done.value["calling_convention"], "fastcall");
        assert_eq!(
            done.value["stated"],
            "int __fastcall zw_fn_0(int count, char * text)"
        );
        assert!(done.typedefs.is_empty());
        let signature = store::signature_from_json(&done.value).unwrap();
        assert_eq!(signature.params.len(), 2);
        assert_eq!(signature.params[0].0, "count");

        // Ghidra scalars, a file typedef and a struct printed bare become
        // typedefs of the same source; generated parameter names are dropped.
        let done = promoter
            .promote(
                "ulonglong open_all(conn * c, __mode_t __mode, undefined8 param_3, stream_t * out)",
            )
            .unwrap();
        let names: Vec<&str> = done
            .typedefs
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "_IO_FILE",
                "__mode_t",
                "conn",
                "stream_t",
                "uint",
                "ulonglong",
                "undefined8"
            ]
        );
        for (name, value) in &done.typedefs {
            assert_eq!(value["source"], "imported", "{name}");
            assert_eq!(value["origin"]["format"], "ghidra_xml", "{name}");
            assert_eq!(
                value["placeholder"] == true,
                name == "undefined8",
                "{name}: {value}"
            );
        }
        let signature = store::signature_from_json(&done.value).unwrap();
        assert_eq!(signature.params[2].0, "", "param_3 is Ghidra's own name");
        assert_eq!(signature.params[1].0, "__mode");
        assert_eq!(
            signature.params[0].1,
            Ty::Pointer {
                to: Box::new(Ty::Named {
                    kind: DefKind::Typedef,
                    name: "conn".to_owned()
                }),
                size: 8,
                reference: false,
            }
        );

        // A name that is not a C identifier still parses; it is not stored.
        let done = promoter
            .promote("undefined * __fastcall Catch_All@14002756e(int a)")
            .unwrap();
        assert_eq!(done.value["name"], Value::Null);

        for (text, reason) in [
            ("int f(HWND__ * window)", "type_unknown"),
            ("int f(twice value)", "type_unknown"),
            ("int f(loop_a value)", "type_unknown"),
            ("int f(vector<int> * items)", "type_unknown"),
            ("int f(int a,, int b)", "type_unparsed"),
            ("no parenthesis", "type_unparsed"),
            (
                "undefined __fastcall DelayLoad_X(undefined8 param_1, undefined8 param_2)",
                "type_placeholder",
            ),
            ("undefined _guard_dispatch_icall(void)", "type_placeholder"),
        ] {
            let kept = promoter.promote(text).unwrap_err();
            assert_eq!(kept.reason, reason, "{text}: {}", kept.message);
        }
        // Types the function has beside placeholders are kept, and a
        // prototype without placeholders is a statement.
        assert!(promoter.promote("int f(undefined8 param_1)").is_ok());
        assert!(promoter.promote("void f(void)").is_ok());
        assert!(promoter.promote("void f(undefined8 param_1)").is_err());
    }

    #[test]
    fn ambiguous_tags_preserve_explicit_saved_and_builtin_choices() {
        use crate::annotations::{Entry, Source};
        use crate::interop::{STRUCT, file_types, ghidra_xml, model::Parsed};

        let entry = |value| Entry {
            value,
            by: Source::User,
            author: None,
            time_ms: 0,
            revision: 1,
        };
        let mut set = AnnotationSet::default();
        set.insert_for_tests(STRUCT, "/old/Parcel", entry(json!({"kind": "union"})));
        set.insert_for_tests(
            store::TYPEDEF,
            "Saved",
            entry(json!({"source": "declared", "type": "struct Local"})),
        );
        let xml = br#"<PROGRAM><DATATYPES>
            <STRUCTURE NAME="Parcel" NAMESPACE="/new" SIZE="0x20"/>
            <TYPE_DEF NAME="Parcel" DATATYPE="Parcel"/>
            <STRUCTURE NAME="Saved" NAMESPACE="/new" SIZE="0x20"/>
            <UNION NAME="Saved" NAMESPACE="/wire" SIZE="0x8"/>
            <STRUCTURE NAME="HANDLE" NAMESPACE="/new" SIZE="0x20"/>
            <UNION NAME="HANDLE" NAMESPACE="/wire" SIZE="0x8"/>
            <STRUCTURE NAME="Peer" NAMESPACE="/new" SIZE="0x20"/>
            <STRUCTURE NAME="Peer" NAMESPACE="/copy" SIZE="0x20"/>
        </DATATYPES></PROGRAM>"#;
        let mut parsed = Parsed::default();
        ghidra_xml::read(xml.as_slice(), 4096, &mut parsed).unwrap();
        let (file, conflicts) = file_types(&parsed, &set, None);
        assert_eq!(file.aggregates.len(), 1);
        assert_eq!(file.aggregates.get("Peer"), Some(&DefKind::Struct));
        let target = target(Abi::WIN64, Platform::Windows);
        let promoter = Promoter::new(&set, &target, &file, Format::GhidraXml, &"cd".repeat(32))
            .with_tag_conflicts(&conflicts);
        let kept = promoter.promote("int f(Parcel *item)").unwrap_err();
        assert_eq!(kept.reason, "type_unknown");
        for tag in ["struct Parcel", "union Parcel"] {
            let text = format!("int f({tag} *item, Saved *s, HANDLE h)");
            let done = promoter.promote(&text).unwrap();
            assert!(done.typedefs.is_empty(), "{done:?}");
            assert_eq!(done.value["params"][0]["c"], format!("{tag} *"));
        }
    }

    #[test]
    fn saved_imports_share_the_typedef_budget_and_cycles_stop() {
        use crate::annotations::{Entry, Source};

        let mut set = AnnotationSet::default();
        let mut add = |name: &str, ty: Value| {
            set.insert_for_tests(
                store::TYPEDEF,
                name,
                Entry {
                    value: json!({"source": "imported", "type": ty}),
                    by: Source::User,
                    author: None,
                    time_ms: 0,
                    revision: 1,
                },
            );
        };
        for i in 0..MAX_TYPEDEF_DEPTH {
            add(&format!("Link{i}"), json!(format!("typedef Link{}", i + 1)));
        }
        add(&format!("Link{MAX_TYPEDEF_DEPTH}"), json!("struct Block"));
        add("TooFar", json!("typedef Link0"));
        add("Dangling", json!("typedef Missing"));
        add("CycleA", json!("typedef CycleB"));
        add("CycleB", json!("typedef CycleA"));
        add("Wrapped", json!({"ptr": "typedef CycleA", "size": 8}));
        let callback = |params: &[&str]| {
            let params: Vec<_> = params
                .iter()
                .map(|name| json!(["", format!("typedef {name}")]))
                .collect();
            json!({"ptr": {"fn": {"ret": "void", "params": params}}, "size": 8})
        };
        add("Nested", callback(&["Link1"]));
        add("Shared", callback(&["Nested", "Link1"]));
        add("Again", callback(&["Again"]));

        let mut file = FileTypes::default();
        file.aggregates.insert("Block".to_owned(), DefKind::Struct);
        for (name, link) in [("Fits", "Link1"), ("Exceeds", "Link0")] {
            file.typedefs.insert(name.to_owned(), Some(link.to_owned()));
        }
        let target = target(Abi::SYSV_X86_64, Platform::Posix);
        let conflicts = HashSet::new();
        let xml = Promoter::new(&set, &target, &file, Format::GhidraXml, &"ab".repeat(32))
            .with_tag_conflicts(&conflicts);
        let lookup = |name| xml.resolver.lookup(DefKind::Typedef, name);
        assert!(lookup("Link0").is_some());
        assert!(lookup("Fits").is_some());
        // Link1 is within budget on the direct path, then over it
        // when reached through Nested in the same lookup.
        assert!(lookup("Nested").is_some());
        assert!(lookup("Shared").is_none());
        assert!(lookup("Again").is_none());
        for name in ["TooFar", "Exceeds", "Dangling", "CycleA", "Wrapped"] {
            assert!(lookup(name).is_none(), "{name}");
            assert_eq!(xml.resolver.depth.get(), 0);
        }
        assert!(lookup("Link0").is_some());
        let idc = Promoter::new(&set, &target, &file, Format::Idc, &"cd".repeat(32))
            .with_tag_conflicts(&conflicts);
        assert!(idc.resolver.lookup(DefKind::Typedef, "TooFar").is_some());
    }

    #[test]
    fn repeated_callback_arguments_share_the_same_dependency_check() {
        let target = target(Abi::SYSV_X86_64, Platform::Posix);
        let mut file = FileTypes::default();
        for i in 0..=10 {
            let arg = if i == 0 {
                "int".to_owned()
            } else {
                format!("Visit{}", i - 1)
            };
            file.typedefs
                .insert(format!("Visit{i}"), Some(format!("int (*)({arg}, {arg})")));
        }
        let conflicts = HashSet::new();
        let set = AnnotationSet::default();
        let xml = Promoter::new(&set, &target, &file, Format::GhidraXml, &"ab".repeat(32))
            .with_tag_conflicts(&conflicts);
        let promoted = xml.promote("int inspect(Visit10 cb)").unwrap();
        assert_eq!(promoted.typedefs.len(), 11);
        let mut saved = AnnotationSet::default();
        for (name, value) in promoted.typedefs {
            saved.insert_for_tests(
                store::TYPEDEF,
                &name,
                crate::annotations::Entry {
                    value,
                    by: crate::annotations::Source::User,
                    author: None,
                    time_ms: 0,
                    revision: 1,
                },
            );
        }
        let xml = Promoter::new(&saved, &target, &file, Format::GhidraXml, &"ab".repeat(32))
            .with_tag_conflicts(&conflicts);
        let again = xml.promote("int inspect(Visit10 cb)").unwrap();
        assert_eq!(again.value, promoted.value);
        assert!(again.typedefs.is_empty());
    }

    #[test]
    fn other_formats_get_no_ghidra_spellings_and_saved_types_win() {
        let set = AnnotationSet::default();
        let target = target(Abi::WIN64, Platform::Windows);
        let file = FileTypes::default();
        let promoter = Promoter::new(&set, &target, &file, Format::Idc, &"cd".repeat(32));
        let done = promoter
            .promote("int __cdecl start_parser(HANDLE file, DWORD flags);")
            .unwrap();
        assert_eq!(done.value["name"], "start_parser");
        assert_eq!(done.value["from"], "idc");
        assert!(done.typedefs.is_empty(), "HANDLE and DWORD are built in");
        let kept = promoter.promote("uint f(uint a)").unwrap_err();
        assert_eq!(kept.reason, "type_unknown");
    }
}
