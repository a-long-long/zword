//! What a place that shows a declared type needs before it, so that the text
//! keeps its values.
//!
//! The stored text gives every value the type `uintN_t`, and a signed
//! reading has a cast (docs/pseudocode-semantics.md, "Values and types").
//! A declared type can give C another value in the same place: `p->n >> 4`
//! of an `int n` is an arithmetic shift where the code shifts zeros in,
//! `return p->d;` of a `double d` converts a number whose eight bytes the
//! code copies, and `p->next + 8` steps eight structures where the code
//! steps eight bytes.
//!
//! [`settle`] compares the stored type of each place with the declared one
//! and puts the stored type before it where they give C different values:
//! `(uint32_t)p->n`, `*(uint64_t *)&p->d`, `(char*)p->next + 8`. It
//! looks at what stands directly around the place, not at the whole
//! expression, so some casts stand where the result would be the same
//! without them; 64 bits that are handed on whole have none. Only for a
//! declared type that is narrower than the register it asks the whole
//! expression how many bits count ([`low_bits`]). Nothing is guessed: a place
//! whose stored type is not known is reported.

use std::ops::Range;

use super::{
    c::{self, Resolver},
    low_bits::{LowBits, low_bits},
    model::{DefKind, Encoding, Ty},
};

/// What C makes of a value of a type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// A whole number. The sign of an enum is the compiler's choice: None.
    Int {
        bits: u32,
        signed: Option<bool>,
    },
    Bool,
    Float(u32),
    Pointer,
    /// A class, an array or another object that is no single number.
    Object,
    Unknown,
}

impl Kind {
    pub(super) fn of(ty: &Ty, resolver: &dyn Resolver) -> Self {
        let whole = |size: u64, signed| match size {
            1..=16 => Kind::Int {
                bits: size as u32 * 8,
                signed,
            },
            _ => Kind::Unknown,
        };
        let mut ty = ty.clone();
        for _ in 0..32 {
            ty = match ty {
                Ty::Qualified { ty, .. } => *ty,
                Ty::Named {
                    kind: DefKind::Typedef,
                    name,
                } => match resolver
                    .lookup(DefKind::Typedef, &name)
                    .and_then(|def| def.target)
                {
                    Some(target) => target,
                    None => return Kind::Unknown,
                },
                Ty::Named {
                    kind: DefKind::Enum,
                    name,
                } => {
                    let Some(def) = resolver.lookup(DefKind::Enum, &name) else {
                        return Kind::Unknown;
                    };
                    return match def.target.map(|target| Kind::of(&target, &c::NoTypes)) {
                        Some(kind @ (Kind::Int { .. } | Kind::Bool)) => kind,
                        _ => whole(def.size.unwrap_or(0), None),
                    };
                }
                Ty::Named { .. } | Ty::Array { .. } => return Kind::Object,
                Ty::Pointer { .. } | Ty::Function(_) => return Kind::Pointer,
                Ty::Base { size, encoding, .. } => {
                    return match encoding {
                        Encoding::Signed | Encoding::SignedChar => {
                            whole(u64::from(size), Some(true))
                        }
                        Encoding::Unsigned | Encoding::UnsignedChar => {
                            whole(u64::from(size), Some(false))
                        }
                        Encoding::Bool => Kind::Bool,
                        Encoding::Float => Kind::Float(size.saturating_mul(8)),
                        Encoding::Other => Kind::Object,
                    };
                }
                Ty::Void | Ty::Unknown { .. } => return Kind::Unknown,
            };
        }
        Kind::Unknown
    }
}

/// What the text around a line declares.
pub(super) trait Scope {
    fn kind(&self, ty: &Ty) -> Kind;
    /// The type a cast of the stored text writes (`uint32_t`,
    /// `struct s_1000_1 *`).
    fn written(&self, text: &str) -> Option<Ty>;
    /// The type the stored text declares a name with.
    fn name(&self, name: &str) -> Option<Ty>;
    /// The type of a field of a structure of the text.
    fn field(&self, of: &Ty, name: &str) -> Option<Ty>;
    /// What a pointer or an array points to.
    fn pointee(&self, ty: &Ty) -> Option<Ty>;
    fn size(&self, ty: &Ty) -> Option<u64>;
    /// The type of the result in the header shown.
    fn result(&self) -> Option<Ty>;
    /// Whether a name is that of a parameter: in a register (`Some(true)`)
    /// or where the function keeps it.
    fn parameter(&self, name: &str) -> Option<bool>;
    /// The type the function called at the end of `head`, the text of a line
    /// up to the list, declares for one of its arguments.
    fn argument(&self, head: &str, index: usize) -> Option<Ty>;
}

/// An expression of the stored line that is shown under a declared type.
#[derive(Clone, Debug)]
pub(super) struct Declared {
    pub start: usize,
    pub end: usize,
    pub ty: Ty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    /// `(T)x`
    Cast,
    /// `*(T *)&x`, for an object of another class of values and for the
    /// left side of an assignment.
    Object,
    /// `zw_bits64(x)`: the bits of a floating-point number.
    Bits(u32),
    /// Nothing but the name: the number itself, of so many bits, is copied.
    Plain(u32),
}

/// What has to stand before an expression of the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Fix {
    pub start: usize,
    /// The expression that is read, up to its end.
    pub end: usize,
    /// The type, as C writes it.
    pub ty: String,
    pub form: Form,
    /// Something follows that binds closer than a cast (`((T *)p)[1]`).
    pub brackets: bool,
    /// How long the cast in front of it is that goes: `(uint64_t)xmm0`.
    pub cut: usize,
}

impl Fix {
    /// The text before the expression `shown` and after it. An expression
    /// that starts with `*` loses it when its object is read as another
    /// one: `*(T *)p` for `*p`.
    pub(super) fn around(&self, shown: &str) -> (String, bool, &'static str) {
        let ty = &self.ty;
        let star = self.form == Form::Object && shown.starts_with('*');
        let mut before = match self.form {
            Form::Bits(bits) => return (format!("zw_bits{bits}("), false, ")"),
            Form::Plain(_) => return (String::new(), false, ""),
            Form::Cast => format!("({ty})"),
            Form::Object if star => format!("*({ty})"),
            Form::Object => format!("*({ty})&"),
        };
        if self.brackets {
            before.insert(0, '(');
        }
        (before, star, if self.brackets { ")" } else { "" })
    }
}

/// What [`settle`] found for one line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Settled {
    pub fixes: Vec<Fix>,
    /// Places (by their start) whose stored value is wider than the declared
    /// type and whose upper part the line uses. No cast brings it back.
    pub wider: Vec<usize>,
    /// Places whose stored type is not known here.
    pub unknown: Vec<usize>,
    /// Places that are all of a result and have its declared floating-point
    /// type.
    pub returned: Vec<usize>,
}

/// What one stored line needs to keep its values when the expressions in
/// `declared` are shown under their declared types.
pub(super) fn settle(text: &str, declared: &[Declared], scope: &dyn Scope) -> Settled {
    let mut settled = Settled::default();
    let mut floats: Vec<(usize, usize, Kind)> = Vec::new();
    for one in declared {
        let place = Place::new(text, one, scope);
        match place
            .as_ref()
            .map_or(Need::Unknown, |place| place.need(scope))
        {
            Need::Nothing => {
                if let Some(place) = &place
                    && let Kind::Float(float) = place.new
                    && place.returned_as(float, scope)
                {
                    settled.returned.push(place.start);
                }
            }
            Need::Fix(fix) if matches!(fix.form, Form::Plain(_)) => {
                if let Some(place) = &place
                    && last_word(place.uncast().0) == "return"
                {
                    settled.returned.push(fix.start - fix.cut);
                }
                settled.fixes.push(fix);
            }
            Need::Wider => settled.wider.push(one.start),
            Need::Unknown => settled.unknown.push(one.start),
            Need::Fix(fix) => {
                if let Some(Place { old, new, .. }) = &place
                    && let (Kind::Int { bits, .. }, Kind::Float(float)) = (old, new)
                    && (bits == float || fix.form == Form::Bits(*float))
                    && matches!(float, 32 | 64)
                {
                    floats.push((fix.start - fix.cut, fix.end, *new));
                }
                settled.fixes.push(fix);
            }
        }
    }
    // A copy between two objects of one floating-point type keeps the bytes.
    if let [a, b] = floats[..]
        && a.2 == b.2
        && let Kind::Float(bits) = a.2
        && text[..a.0].trim().is_empty()
        && text
            .get(a.1..b.0)
            .is_some_and(|between| between.trim() == "=")
        && text[b.1..].trim_start().starts_with(';')
    {
        settled.fixes.retain_mut(|fix| {
            let copied = [a.0, b.0].contains(&(fix.start - fix.cut));
            if copied {
                fix.form = Form::Plain(bits);
            }
            !copied || fix.cut > 0
        });
    }
    settled
}

/// A step of a declared pointer whose result is an address.
pub(super) struct Step {
    /// The end of the pointer.
    pub end: usize,
    /// What C counts now.
    pub element: Ty,
    /// The bytes that one stands for in the stored text.
    pub unit: u64,
}

/// `p->next + 8`, `p->next - n` or `p->next += 8` for the pointer `one`.
pub(super) fn step(text: &str, one: &Declared, scope: &dyn Scope) -> Option<Step> {
    let place = Place::new(text, one, scope)?;
    let in_place = matches!(place.written(), Some("+=" | "-=")) && place.unary().is_none();
    if place.new != Kind::Pointer || !in_place && !place.byte_step() {
        return None;
    }
    let unit = match place.old {
        Kind::Int { .. } if scope.size(&place.stored) == scope.size(&place.declared) => 1,
        Kind::Pointer => scope.size(&scope.pointee(&place.stored)?)?,
        _ => return None,
    };
    Some(Step {
        end: place.end,
        element: scope.pointee(&place.declared)?,
        unit,
    })
}

/// Whether `place` of the line is 64 bits that go whole where nothing asks
/// for a sign ([`Place::whole`]).
pub(super) fn takes_every_bit(text: &str, place: Range<usize>, scope: &dyn Scope) -> bool {
    Place {
        text,
        start: place.start,
        end: place.end,
        stored: Ty::Void,
        declared: Ty::Void,
        old: Kind::Unknown,
        new: Kind::Unknown,
    }
    .whole(scope)
}

enum Need {
    Nothing,
    Fix(Fix),
    Wider,
    Unknown,
}

/// A place of the line with its two types.
struct Place<'a> {
    text: &'a str,
    start: usize,
    end: usize,
    stored: Ty,
    declared: Ty,
    old: Kind,
    new: Kind,
}

impl<'a> Place<'a> {
    fn new(text: &'a str, one: &Declared, scope: &dyn Scope) -> Option<Self> {
        let stored = stored(text.get(one.start..one.end)?, scope)?;
        let mut place = Self {
            text,
            start: one.start,
            end: one.end,
            old: scope.kind(&stored),
            new: scope.kind(&one.ty),
            stored,
            declared: one.ty.clone(),
        };
        if let Some((start, end, was, now)) = place.element(scope) {
            (place.start, place.end) = (start, end);
            (place.old, place.new) = (scope.kind(&was), scope.kind(&now));
            (place.stored, place.declared) = (was, now);
        }
        Some(place)
    }

    /// `p[1]` or `*p` of a declared pointer `p`: the element, with its stored
    /// and its declared type, when both are numbers of one size.
    fn element(&self, scope: &dyn Scope) -> Option<(usize, usize, Ty, Ty)> {
        let (was, now) = (scope.pointee(&self.stored)?, scope.pointee(&self.declared)?);
        let number = |ty: &Ty| {
            matches!(
                scope.kind(ty),
                Kind::Int { .. } | Kind::Bool | Kind::Float(_) | Kind::Pointer
            )
        };
        if !number(&was) || !number(&now) || scope.size(&was) != scope.size(&now) {
            return None;
        }
        if self.after().starts_with('[') {
            let open = self.end + (self.text[self.end..].len() - self.after().len());
            let close = matching(self.text, open)?;
            return Some((self.start, close, was, now));
        }
        (self.unary() == Some('*')).then(|| (self.start - 1, self.end, was, now))
    }

    /// The text before the place and the notes on it (`/*?*/ x`).
    fn before(&self) -> &'a str {
        without_notes(&self.text[..self.start])
    }

    fn part(&self) -> &'a str {
        &self.text[self.start..self.end]
    }

    fn after(&self) -> &'a str {
        behind(&self.text[self.end..])
    }

    /// The operator directly before the place: the text prints one between
    /// two operands with a space after it.
    fn unary(&self) -> Option<char> {
        let before = &self.text[..self.start];
        if before.ends_with("--") || before.ends_with("++") {
            return None;
        }
        before
            .chars()
            .next_back()
            .filter(|c| matches!(c, '*' | '&' | '-' | '~' | '!'))
    }

    /// Something follows that binds closer than what stands before it.
    fn postfix(&self) -> bool {
        let after = self.after();
        ["[", "(", ".", "->", "++", "--"]
            .iter()
            .any(|sign| after.starts_with(sign))
    }

    /// The operator that writes to the place.
    fn written(&self) -> Option<&'static str> {
        let after = self.after();
        if after.starts_with("==") {
            return None;
        }
        let before = &self.text[..self.start];
        [
            "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "++", "--",
        ]
        .into_iter()
        .find(|sign| after.starts_with(sign) || sign.len() == 2 && before.ends_with(sign))
        .filter(|sign| !sign.ends_with('=') || after.starts_with(sign))
    }

    /// The kind of the cast that stands directly before the place.
    fn cast(&self, scope: &dyn Scope) -> Option<Kind> {
        let before = self.text[..self.start].strip_suffix(')')?;
        if self.postfix() {
            return None;
        }
        let inner = &before[before.rfind('(')? + 1..];
        scope.written(inner).map(|ty| scope.kind(&ty))
    }

    /// What the place needs before it when the expression cuts the bits off
    /// that its declared type of `declared` bits does not have.
    fn cut_later(&self, bits: u32, declared: u32, scope: &dyn Scope) -> Option<Need> {
        let low = self.low(bits, declared, scope)?;
        let ty = if low.shifted {
            c::render(&self.stored, "")
        } else {
            format!("uint{declared}_t")
        };
        Some(Need::Fix(Fix {
            start: self.start,
            end: self.end,
            ty,
            form: Form::Cast,
            brackets: false,
            cut: 0,
        }))
    }

    /// `f((n & 0xffffffffffffff00) | 1)`: an instruction has written the low
    /// bytes of the register `n` came in, and nobody states how much of it
    /// the function takes. As in `f(n)`, what is above the declared type is
    /// what the caller left there, and no part of an argument.
    fn partly_written(&self, scope: &dyn Scope) -> bool {
        const KEPT: [&str; 2] = ["& 0xffffffffffffff00) | ", "& 0xffffffffffff0000) | "];
        let after = self.after();
        let written = KEPT.into_iter().find_map(|kept| after.strip_prefix(kept));
        let before = self.before().strip_suffix('(').map(str::trim_end);
        let (Some(before), Some(written)) = (before, written) else {
            return false;
        };
        let name = |c: char| c.is_ascii_alphanumeric() || c == '_';
        written.trim_start_matches(name).starts_with([',', ')'])
            && argument(before)
            && argument_list(before)
                .is_some_and(|(head, index)| scope.argument(head, index).is_none())
    }

    /// The value with zeros above its `declared` bits.
    fn zero_extended(&self, declared: u32, signed: Option<bool>) -> Need {
        if signed == Some(false) {
            return Need::Nothing;
        }
        Need::Fix(Fix {
            start: self.start,
            end: self.end,
            ty: format!("uint{declared}_t"),
            form: Form::Cast,
            brackets: false,
            cut: 0,
        })
    }

    /// The low bits the expression uses, if they are no more than `most`.
    fn low(&self, bits: u32, most: u32, scope: &dyn Scope) -> Option<LowBits> {
        let place = self.start..self.end;
        // What a called function declares is looked up where nothing else
        // decides.
        [false, true].into_iter().find_map(|callees| {
            low_bits(self.text, &place, bits, None, callees, scope).filter(|low| low.bits <= most)
        })
    }

    /// The text before a parameter and before the cast to a whole number of
    /// `float` bits that stands directly before it, and how long that is.
    fn uncast(&self) -> (&'a str, usize) {
        let before = &self.text[..self.start];
        let cast = ["(uint64_t)", "(uint32_t)"]
            .into_iter()
            .find(|cast| self.new == Kind::Float(cast[5..7].parse().unwrap_or(0)))
            .filter(|cast| before.ends_with(cast))
            .map_or(0, str::len);
        (without_notes(&before[..before.len() - cast]), cast)
    }

    /// A floating-point parameter of `float` bits, which the text reads as a
    /// whole number of `bits` bits: `x` where the number is an argument or
    /// the result, `zw_bits64(x)` where the text works with its bits.
    fn number(&self, bits: u32, float: u32, scope: &dyn Scope) -> Need {
        let (before, cut) = self.uncast();
        let need = |form: Form| {
            Need::Fix(Fix {
                start: self.start,
                end: self.end,
                ty: String::new(),
                form,
                brackets: false,
                cut,
            })
        };
        let lane = &self.text[before.len()..self.start - cut];
        let marked = lane.contains("/*double*/") || lane.contains("/*float*/");
        // The whole register is the number as well.
        let register = cut == 0 && scope.parameter(self.part()) == Some(true);
        let after = self.after();
        if last_word(before) == "return" {
            let number = scope.result().map(|ty| scope.kind(&ty)) == Some(Kind::Float(float));
            if number && after.starts_with(';') && (marked || register) {
                return need(Form::Plain(float));
            }
        } else if after.starts_with([',', ')']) && (marked || register && argument(before)) {
            return need(Form::Plain(float));
        }
        if cut > 0 || bits == float {
            return need(Form::Bits(float));
        }
        let place = self.start..self.end;
        match low_bits(self.text, &place, bits, Some(float), false, scope) {
            Some(low) if low.bits <= float && !low.shifted => need(Form::Bits(float)),
            _ => Need::Wider,
        }
    }

    /// `return /*double*/ x;` in a function whose header says `double`.
    fn returned_as(&self, float: u32, scope: &dyn Scope) -> bool {
        let note = match float {
            32 => "return /*float*/",
            64 => "return /*double*/",
            _ => return false,
        };
        self.text[..self.start].trim_end().ends_with(note)
            && self.after().starts_with(';')
            && scope.result().map(|ty| scope.kind(&ty)) == Some(Kind::Float(float))
    }

    /// The word or sign the value stands behind, when it is all of an
    /// argument, a returned or an assigned value, or a side of a comparison
    /// from its start.
    fn opens(&self) -> bool {
        let before = self.before();
        let before = match self.unary() {
            Some('!') => return true,
            Some(_) => return false,
            None => before,
        };
        if before.ends_with("<<") || before.ends_with(">>") || before.ends_with("->") {
            return false;
        }
        if let Some(head) = before.strip_suffix('(') {
            return called(head);
        }
        if let Some(head) = before.strip_suffix('=') {
            return !head.ends_with(['+', '-', '*', '/', '%', '&', '|', '^'])
                && !head.ends_with("<<")
                && !head.ends_with(">>");
        }
        before.is_empty()
            || before.ends_with([',', '<', '>', '?', ':', ';', '{', '}'])
            || before.ends_with("&&")
            || before.ends_with("||")
            || last_word(before) == "return"
    }

    /// Whether the value ends here: nothing takes it as an operand of
    /// arithmetic.
    fn closes(&self) -> bool {
        ends_value(self.after())
    }

    /// The whole value is assigned, returned or an argument.
    fn handed_on(&self) -> bool {
        let before = self.before();
        let opens = match before.strip_suffix('(') {
            Some(head) => {
                called(head) && !matches!(last_word(head.trim_end()), "if" | "while" | "switch")
            }
            None => {
                before.ends_with(',')
                    || last_word(before) == "return"
                    || before.ends_with('=')
                        && !before.ends_with("==")
                        && !before.ends_with("!=")
                        && !before.ends_with("<=")
                        && !before.ends_with(">=")
            }
        };
        opens && self.opens() && self.after().starts_with([';', ',', ')'])
    }

    /// Whether all 64 bits of the value go where nothing asks for its sign:
    /// to an argument, or to a place or a result of no more bits.
    fn whole(&self, scope: &dyn Scope) -> bool {
        if !self.handed_on() {
            return false;
        }
        let before = self.before();
        let taker = if last_word(before) == "return" {
            scope.result()
        } else if let Some(target) = before.strip_suffix('=') {
            let target = target.trim();
            // `uint64_t v1 = x`, and an assignment behind a condition.
            let name = last_word(target);
            let alone = target[..target.len() - name.len()].ends_with(' ');
            let named = || alone.then(|| scope.name(name)).flatten();
            stored(target, scope).or_else(named)
        } else {
            return argument(before);
        };
        taker.is_some_and(|ty| {
            matches!(
                scope.kind(&ty),
                Kind::Int { bits: ..=64, .. } | Kind::Pointer
            )
        })
    }

    /// The value is only tested for zero or compared for equality.
    fn same_or_not(&self) -> bool {
        let (before, after) = (self.before(), self.after());
        let test = |text: &str| text.starts_with("==") || text.starts_with("!=");
        let truth = |head: &str| matches!(last_word(head.trim_end()), "if" | "while");
        let opens = before.ends_with("==")
            || before.ends_with("!=")
            || self.unary() == Some('!')
            || test(after) && self.opens()
            || before.ends_with("&&")
            || before.ends_with("||")
            || before.strip_suffix('(').is_some_and(truth);
        opens
            && self.opens()
            && self.closes()
            && !after.starts_with(['<', '>'])
            && !after.starts_with('?')
    }

    /// The value is stepped by, or read through, as a pointer.
    fn stepped(&self) -> bool {
        self.unary() == Some('*')
            || self.postfix()
            || self.after().starts_with(['+', '-'])
            || self.unary().is_none() && self.before().ends_with(['+', '-'])
    }

    /// `x + 8` whose sum is an address or a value, not an operand of further
    /// arithmetic: it can be a step of bytes.
    fn byte_step(&self) -> bool {
        let after = self.after();
        if !(after.starts_with("+ ") || after.starts_with("- ")) {
            return false;
        }
        let Some(end) = sum(self.text, self.end) else {
            return false;
        };
        let last = self.text[end..].chars().next();
        match self.before().strip_suffix('(') {
            Some(head) if head.trim_end().ends_with("*)") => last == Some(')'),
            Some(head) => called(head),
            None => self.opens(),
        }
    }

    fn need(&self, scope: &dyn Scope) -> Need {
        let written = self.written();
        let pointer = |ty: Ty| Ty::Pointer {
            to: Box::new(ty),
            size: 8,
            reference: false,
        };
        let fix = |form: Form| {
            let ty = match form {
                Form::Cast => c::render(&self.stored, ""),
                Form::Object => c::render(&pointer(self.stored.clone()), ""),
                Form::Bits(_) | Form::Plain(_) => String::new(),
            };
            Need::Fix(Fix {
                start: self.start,
                end: self.end,
                ty,
                form,
                brackets: self.postfix(),
                cut: 0,
            })
        };
        let alike = || {
            // A step and an access mean the same bytes under both.
            match (scope.pointee(&self.stored), scope.pointee(&self.declared)) {
                (Some(a), Some(b)) => {
                    let number = |ty: &Ty| !matches!(scope.kind(ty), Kind::Object | Kind::Unknown);
                    a == b || number(&a) && number(&b) && scope.size(&a) == scope.size(&b)
                }
                _ => false,
            }
        };
        if self.unary() == Some('&') {
            // The address of the object is the same one.
            return if self.stepped() && self.old != self.new {
                fix(Form::Object)
            } else {
                Need::Nothing
            };
        }
        if matches!(self.old, Kind::Int { .. } | Kind::Bool | Kind::Float(_))
            && (self.unary() == Some('*') || self.after().starts_with(['[', '(']))
        {
            // The stored text reads through a number only to call it.
            return if self.after().trim_start_matches(')').starts_with('(') {
                Need::Nothing
            } else {
                Need::Unknown
            };
        }
        let size = |ty: &Ty| scope.size(ty);
        let address = |bits: u32| size(&self.stored) == Some(u64::from(bits) / 8);
        match (self.old, self.new) {
            (Kind::Unknown, _) => Need::Unknown,
            (
                Kind::Int { bits, signed },
                Kind::Int {
                    bits: declared,
                    signed: sign,
                },
            ) => {
                let cut = matches!(self.cast(scope), Some(Kind::Int { bits: cast, .. })
                    if cast <= bits.min(declared));
                match written {
                    _ if declared == bits && signed == sign => Need::Nothing,
                    // The low bits of the result are those of the operands.
                    Some("=") if declared >= bits => Need::Nothing,
                    Some("+=" | "-=" | "*=" | "&=" | "|=" | "^=" | "<<=" | "++" | "--")
                        if declared == bits =>
                    {
                        Need::Nothing
                    }
                    Some(_) if declared == bits => fix(Form::Object),
                    Some(_) => Need::Wider,
                    None if cut => Need::Nothing,
                    None if (bits, declared) == (64, 64) && self.whole(scope) => Need::Nothing,
                    None if declared >= bits => fix(Form::Cast),
                    None if self.handed_on() => Need::Nothing,
                    None => self
                        .cut_later(bits, declared, scope)
                        .or_else(|| {
                            let kept = self.partly_written(scope);
                            kept.then(|| self.zero_extended(declared, sign))
                        })
                        .unwrap_or(Need::Wider),
                }
            }
            (Kind::Float(a), Kind::Float(b)) if a == b => Need::Nothing,
            (Kind::Bool, Kind::Bool) => Need::Nothing,
            (Kind::Int { bits: 8, .. }, Kind::Bool) | (Kind::Bool, Kind::Int { bits: 8, .. }) => {
                match written {
                    None => Need::Nothing,
                    Some("=") if zero_or_one(&self.after()[1..]) => Need::Nothing,
                    Some(_) => fix(Form::Object),
                }
            }
            (Kind::Int { bits, .. }, Kind::Bool)
                if written.is_none()
                    && self.low(bits, 8, scope).is_some_and(|low| !low.shifted) =>
            {
                Need::Nothing
            }
            (Kind::Int { bits, .. }, Kind::Float(float))
                if bits == float && self.returned_as(float, scope) =>
            {
                Need::Nothing
            }
            (Kind::Int { bits, .. }, Kind::Float(float @ (32 | 64)))
                if bits >= float && written.is_none() && scope.parameter(self.part()).is_some() =>
            {
                self.number(bits, float, scope)
            }
            (Kind::Pointer, Kind::Pointer) => match written {
                _ if alike() => Need::Nothing,
                Some("=") => Need::Nothing,
                Some(_) => fix(Form::Object),
                None if self.stepped() => fix(Form::Cast),
                None => Need::Nothing,
            },
            (Kind::Int { bits, .. }, Kind::Pointer)
                if size(&self.declared) == Some(u64::from(bits) / 8) =>
            {
                match written {
                    Some("=") => Need::Nothing,
                    Some(_) => fix(Form::Object),
                    None if matches!(self.cast(scope), Some(Kind::Int { .. } | Kind::Pointer)) => {
                        Need::Nothing
                    }
                    None if self.opens() && self.closes() => Need::Nothing,
                    None if self.byte_step() => Need::Fix(Fix {
                        start: self.start,
                        end: self.end,
                        ty: "char*".to_owned(),
                        form: Form::Cast,
                        brackets: false,
                        cut: 0,
                    }),
                    None => fix(Form::Cast),
                }
            }
            (Kind::Pointer, Kind::Int { bits, .. }) if address(bits) => match written {
                Some("=") => Need::Nothing,
                Some(_) => fix(Form::Object),
                None if matches!(self.cast(scope), Some(Kind::Pointer)) => Need::Nothing,
                None if self.handed_on() || self.same_or_not() => Need::Nothing,
                None => fix(Form::Cast),
            },
            _ => match (size(&self.stored), size(&self.declared)) {
                (Some(stored), Some(declared)) if declared < stored => {
                    if self.handed_on() && written.is_none() {
                        Need::Nothing
                    } else {
                        Need::Wider
                    }
                }
                (Some(_), Some(_)) => fix(Form::Object),
                _ => Need::Unknown,
            },
        }
    }
}

/// The type the stored text gives the expression `part`: a name, a field, an
/// element, `*p` or `*(T*)p`.
pub(super) fn stored(part: &str, scope: &dyn Scope) -> Option<Ty> {
    if let Some(rest) = part.strip_prefix('*') {
        if let Some(rest) = rest.strip_prefix('(') {
            // `*(T *)p`; the type may end in more than one star.
            let ty = scope.written(&rest[..rest.find(')')?])?;
            return scope.pointee(&ty);
        }
        return scope.pointee(&stored(rest, scope)?);
    }
    let word = |text: &str| {
        text.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$')))
            .unwrap_or(text.len())
    };
    let end = word(part);
    let mut ty = scope.name(&part[..end])?;
    let mut rest = &part[end..];
    while !rest.is_empty() {
        if rest.starts_with('[') {
            ty = scope.pointee(&ty)?;
            rest = &rest[matching(rest, 0)?..];
            continue;
        }
        let field = match rest.strip_prefix("->") {
            Some(field) => {
                ty = scope.pointee(&ty)?;
                field
            }
            None => rest.strip_prefix('.')?,
        };
        let end = word(field);
        ty = scope.field(&ty, &field[..end])?;
        rest = &field[end..];
    }
    Some(ty)
}

/// `text` without the notes at its start: `/* , more arguments unknown */)`.
pub(super) fn behind(text: &str) -> &str {
    let mut text = text.trim_start();
    while let Some((_, rest)) = text
        .strip_prefix("/*")
        .and_then(|note| note.split_once("*/"))
    {
        text = rest.trim_start();
    }
    text
}

/// `text` without the notes at its end (`f(/*?*/`).
pub(super) fn without_notes(text: &str) -> &str {
    let mut text = text.trim_end();
    while let Some(note) = text.strip_suffix("*/").and_then(|text| text.rfind("/*")) {
        text = text[..note].trim_end();
    }
    text
}

/// The text up to the list, and the place in the list, of what begins at the
/// end of `text` behind a bracket or a comma.
fn argument_list(text: &str) -> Option<(&str, usize)> {
    if let Some(head) = text.strip_suffix('(') {
        return Some((head, 0));
    }
    if !text.ends_with(',') {
        return None;
    }
    let (mut depth, mut index) = (0usize, 0);
    for (at, c) in text.char_indices().rev() {
        match c {
            ')' | ']' => depth += 1,
            '(' | '[' if depth > 0 => depth -= 1,
            '(' => return Some((&text[..at], index)),
            '[' | ';' | '{' | '}' if depth == 0 => return None,
            ',' if depth == 0 => index += 1,
            _ => {}
        }
    }
    None
}

/// Whether an argument of a function begins at the end of `text`. The
/// instructions this program names itself are none: those take the bits.
fn argument(text: &str) -> bool {
    let head = argument_list(text).map(|(head, _)| head);
    let name = head.map_or("", last_word);
    let own = name.starts_with("__") || name.starts_with("zw_");
    name.is_empty() && head.is_some_and(through_pointer)
        || !name.is_empty() && name != "return" && !own
}

/// Whether `head` ends with a function in brackets: `(*v1)` or `((T *)v1)`,
/// where a cast has the name of a type.
pub(super) fn through_pointer(head: &str) -> bool {
    let mut depth = 0usize;
    let open = head.char_indices().rev().find(|(_, c)| {
        match c {
            ')' | ']' => depth += 1,
            '(' | '[' => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth == 0
    });
    head.ends_with(')') && open.is_some_and(|(at, _)| head[at + 1..].starts_with(['*', '(']))
}

fn last_word(text: &str) -> &str {
    text.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
}

/// Whether a `(` behind `head` opens arguments or a condition, so that its
/// `)` ends the value.
fn called(head: &str) -> bool {
    match last_word(head) {
        "" => {
            matches!(last_word(head.trim_end()), "if" | "while" | "switch") || through_pointer(head)
        }
        word => word != "return",
    }
}

/// Whether the text after a value ends it: what follows is no arithmetic.
fn ends_value(after: &str) -> bool {
    if after.starts_with("<<") || after.starts_with(">>") {
        return false;
    }
    after.is_empty()
        || after.starts_with([';', ',', ')', '<', '>', '?', ':', '='])
        || after.starts_with("!=")
        || after.starts_with("&&")
        || after.starts_with("||")
}

/// The end of the sum the operator at `at` continues, when nothing but
/// terms of the sum follow up to there.
fn sum(text: &str, mut at: usize) -> Option<usize> {
    loop {
        let rest = &text[at..];
        let next = rest.chars().next()?;
        if rest.starts_with("/*") {
            at += rest.find("*/")? + 2;
        } else if matches!(next, '(' | '[' | '"' | '\'') {
            at = matching(text, at)?;
        } else if rest.starts_with("->") {
            at += 2;
        } else if rest.starts_with("<<") || rest.starts_with(">>") {
            return None;
        } else if matches!(next, ')' | ']' | ',' | ';' | '?' | ':' | '<' | '>' | '=')
            || rest.starts_with("!=")
            || rest.starts_with("&&")
            || rest.starts_with("||")
        {
            return Some(at);
        } else if matches!(next, '&' | '^' | '|') {
            // `&x` is a term.
            if next != '&' || rest[1..].starts_with(' ') {
                return None;
            }
            at += 1;
        } else {
            at += next.len_utf8();
        }
    }
}

/// The end of the bracket or the quoted text that opens at `at`.
pub(super) fn matching(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let (mut at, mut depth) = (at, 0usize);
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'"' | b'\'' => {
                at += 1;
                while *bytes.get(at)? != byte {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        at += 1;
        if depth == 0 {
            return Some(at);
        }
    }
    None
}

/// The value assigned is written as 0 or 1.
fn zero_or_one(text: &str) -> bool {
    matches!(
        text.trim().trim_end_matches([';', '}', ' ']),
        "0" | "1" | "0x0" | "0x1"
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        model::{Abi, Field, TypeDef},
        stored::Spellings,
    };

    const ABI: Abi = Abi::SYSV_X86_64;

    struct Defs;

    impl Resolver for Defs {
        fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
            let mut def = TypeDef::new(kind, name);
            match (kind, name) {
                (DefKind::Struct, "s_1000_1") => {
                    for (offset, ty) in [(0, "uint64_t"), (8, "uint32_t"), (0x20, "uint8_t *")] {
                        def.fields.push(Field {
                            name: format!("field_{offset:x}"),
                            ty: ty_of(ty),
                            offset,
                            bits: None,
                        });
                    }
                    def.size = Some(0x28);
                }
                (DefKind::Struct, "rec") => def.size = Some(56),
                (DefKind::Enum, "mode") => def.size = Some(4),
                (DefKind::Enum, "sure") => {
                    def.size = Some(4);
                    def.target = Some(ty_of("unsigned int"));
                }
                (DefKind::Typedef, "DWORD") => def.target = Some(ty_of("unsigned int")),
                _ => return None,
            }
            Some(def)
        }
    }

    /// A type as the shown text writes it: C has no `uint128_t`.
    fn read(text: &str) -> Option<Ty> {
        Spellings::default().read(text, &ABI, &Defs)
    }

    fn ty_of(text: &str) -> Ty {
        read(text).unwrap_or_else(|| panic!("no type: {text}"))
    }

    struct Text;

    impl Scope for Text {
        fn kind(&self, ty: &Ty) -> Kind {
            Kind::of(ty, &Defs)
        }
        fn written(&self, text: &str) -> Option<Ty> {
            read(text)
        }
        fn name(&self, name: &str) -> Option<Ty> {
            Some(ty_of(match name {
                "rdi" | "rsi" | "v64" => "uint64_t",
                "edi" | "esi" | "v32" | "g_5000" => "uint32_t",
                "v8" => "uint8_t",
                "v1b" => "bool",
                "d1" => "double",
                "xmm0" | "xmm1" | "v128" => "uint128_t",
                "arm_d0" | "local_18" => "uint64_t",
                "v2" => "struct s_1000_1 *",
                "pi" => "uint32_t *",
                "p8" => "uint64_t *",
                _ => return None,
            }))
        }
        fn field(&self, of: &Ty, name: &str) -> Option<Ty> {
            let Ty::Named { kind, name: tag } = of else {
                return None;
            };
            let def = Defs.lookup(*kind, tag)?;
            let field = def.fields.into_iter().find(|field| field.name == name)?;
            Some(field.ty)
        }
        fn pointee(&self, ty: &Ty) -> Option<Ty> {
            match ty {
                Ty::Pointer { to, .. } => Some((**to).clone()),
                Ty::Array { of, .. } => Some((**of).clone()),
                Ty::Qualified { ty, .. } => self.pointee(ty),
                _ => None,
            }
        }
        fn size(&self, ty: &Ty) -> Option<u64> {
            crate::types::layout::size_align(ty, &ABI, &Defs).map(|(size, _)| size)
        }
        fn result(&self) -> Option<Ty> {
            Some(ty_of("double"))
        }
        fn argument(&self, head: &str, index: usize) -> Option<Ty> {
            let declared = ["int", "bool", "uint8_t", "uint64_t"].get(index)?;
            head.ends_with("known").then(|| ty_of(declared))
        }
        fn parameter(&self, name: &str) -> Option<bool> {
            match name {
                "xmm0" | "xmm1" | "arm_d0" => Some(true),
                "local_18" => Some(false),
                _ => None,
            }
        }
    }

    /// Show a stored line. A declared expression is written
    /// `{stored = shown : type}`.
    fn settled(marked: &str) -> (String, Settled) {
        let (mut text, mut rest) = (String::new(), marked);
        let (mut declared, mut shown) = (Vec::new(), Vec::new());
        while let (Some(at), Some(close)) = (rest.find('{'), rest.find('}')) {
            let (stored, other) = rest[at + 1..close].split_once(" = ").unwrap();
            let (name, ty) = other.split_once(" : ").unwrap();
            text.push_str(&rest[..at]);
            let start = text.len();
            text.push_str(stored);
            declared.push(Declared {
                start,
                end: text.len(),
                ty: ty_of(ty),
            });
            shown.push((start, text.len(), name));
            rest = &rest[close + 1..];
        }
        text.push_str(rest);
        let found = settle(&text, &declared, &Text);
        // Print the names, then the casts around what they are part of.
        let mut out = String::new();
        let mut at = 0;
        let print = |from: usize, to: usize| {
            let (mut out, mut at) = (String::new(), from);
            for &(start, end, name) in shown.iter().filter(|s| s.0 >= from && s.1 <= to) {
                out.push_str(&text[at..start]);
                out.push_str(name);
                at = end;
            }
            out + &text[at..to]
        };
        for fix in &found.fixes {
            // The cast before it goes where the number itself is shown.
            out.push_str(&print(at, fix.start - fix.cut));
            let shown = print(fix.start, fix.end);
            let (before, star, after) = fix.around(&shown);
            out += &(before + &shown[usize::from(star)..] + after);
            at = fix.end;
        }
        (out + &print(at, text.len()), found)
    }

    #[track_caller]
    fn check(marked: &str, wanted: &str) {
        let (line, found) = settled(marked);
        assert_eq!(line, wanted, "{marked}");
        assert!(
            found.wider.is_empty() && found.unknown.is_empty(),
            "{marked}: {found:?}"
        );
    }

    const N: &str = "{*(uint32_t*)(rdi + 8) = p->n : int}";
    const C: &str = "{*(uint8_t*)(rdi + 0x12) = p->c : char}";
    const D: &str = "{*(uint64_t*)rdi = p->d : double}";
    const L: &str = "{*(uint64_t*)(rdi + 0x28) = p->l : long long}";
    const LIST: &str = "{*(uint64_t*)(rdi + 0x18) = p->list : int *}";
    const NEXT: &str = "{*(uint64_t*)(rdi + 0x20) = p->next : struct rec *}";

    #[test]
    fn a_signed_number_is_read_as_the_text_stores_it() {
        for (line, wanted) in [
            (format!("return {N};"), "return (uint32_t)p->n;"),
            (format!("return {N} >> 4;"), "return (uint32_t)p->n >> 4;"),
            (format!("return {L} % 0xa;"), "return (uint64_t)p->l % 0xa;"),
            (
                format!("return {C} < 0x20;"),
                "return (uint8_t)p->c < 0x20;",
            ),
            (
                format!("if ({N} > 0x10) {{"),
                "if ((uint32_t)p->n > 0x10) {",
            ),
            (
                format!("return p8[{N}] == 0;"),
                "return p8[(uint32_t)p->n] == 0;",
            ),
            (
                "return {edi = n : int} < {esi = m : int};".into(),
                "return (uint32_t)n < (uint32_t)m;",
            ),
            (
                "return {edi = n : enum mode} >> 1;".into(),
                "return (uint32_t)n >> 1;",
            ),
            // A cast that takes no more bits than are stored.
            (format!("return (uint32_t){N};"), "return (uint32_t)p->n;"),
            (format!("return (int32_t){N};"), "return (int32_t)p->n;"),
            (format!("return (uint8_t){N};"), "return (uint8_t)p->n;"),
            (
                format!("return (uint64_t){N};"),
                "return (uint64_t)(uint32_t)p->n;",
            ),
            // The same type under another name.
            (
                "return {*(uint32_t*)rdi = p->w : DWORD} >> 4;".into(),
                "return p->w >> 4;",
            ),
            (
                "return {edi = n : enum sure} >> 1;".into(),
                "return n >> 1;",
            ),
            // A signed reading of the text's own.
            (
                "return {*(int32_t*)(rdi + 8) = p->n : int} >> 4;".into(),
                "return p->n >> 4;",
            ),
            (
                "return {*(int32_t*)rdi = p->u : unsigned int} >> 4;".into(),
                "return (int32_t)p->u >> 4;",
            ),
            // The declared type is wider than what the text reads.
            (
                "return {edi = n : long long} + rsi;".into(),
                "return (uint32_t)n + rsi;",
            ),
        ] {
            check(&line, wanted);
        }
    }

    /// The 64 bits are the same ones with and without a sign: only what works
    /// with the number, or makes more bits of it, asks for the stored type.
    #[test]
    fn a_whole_register_that_is_handed_on_has_no_cast() {
        for (before, after) in [
            ("sub_5(", ");"),
            ("v64 = f(rdi, ", ", 1);"),
            ("(*v64)(", ");"),
            ("v64 = ", ";"),
            ("    uint64_t v64 = ", ";"),
            ("if (rdi) v64 = ", ";"),
            ("*(uint64_t*)(rsi + 8) = ", ";"),
            ("p8[2] = ", ";"),
            ("pi = ", ";"),
        ] {
            check(
                &format!("{before}{L}{after}"),
                &format!("{before}p->l{after}"),
            );
        }
        for (before, after) in [
            ("v128 = ", ";"),
            ("uint128_t v128 = ", ";"),
            ("v128 = (uint128_t)", ";"),
            ("d1 = ", ";"),
            ("*(uint128_t*)rsi = ", ";"),
            ("if (rdi) *(uint128_t*)rsi = ", ";"),
            ("unknown = ", ";"),
            ("__x86_byteswap(", ");"),
            ("zw_as_double(", ");"),
            ("v64 = ", " >> 4;"),
            ("v64 = ", " / 3;"),
            ("v64 += ", ";"),
            ("sub_5(", " % 3);"),
            ("sub_5(rdi + ", ");"),
            ("if (", " > rsi) return 1;"),
            ("if (", ") return 1;"),
            ("return p8[", "];"),
            // The result is a `double`.
            ("return ", ";"),
        ] {
            check(
                &format!("{before}{L}{after}"),
                &format!("{before}(uint64_t)p->l{after}"),
            );
        }
        // Of fewer bits the register gets more than the number has.
        check(&format!("sub_5({N});"), "sub_5((uint32_t)p->n);");
        check(&format!("v32 = {N};"), "v32 = (uint32_t)p->n;");
    }

    #[test]
    fn what_is_written_keeps_its_bits() {
        for (line, wanted) in [
            (format!("{N} = v32;"), "p->n = v32;"),
            (format!("{N} += v32;"), "p->n += v32;"),
            (format!("{N} |= 0x80000000;"), "p->n |= 0x80000000;"),
            (format!("{N}++;"), "p->n++;"),
            (format!("{N} >>= 4;"), "*(uint32_t *)&p->n >>= 4;"),
            (format!("{N} /= v32;"), "*(uint32_t *)&p->n /= v32;"),
            (format!("{D} = v64;"), "*(uint64_t *)&p->d = v64;"),
            (format!("{NEXT} = v64;"), "p->next = v64;"),
            (format!("{NEXT} += 8;"), "*(uint64_t *)&p->next += 8;"),
            (format!("{NEXT}++;"), "(*(uint64_t *)&p->next)++;"),
        ] {
            check(&line, wanted);
        }
        let flag = "{*(uint8_t*)(rdi + 0x13) = p->b : _Bool}";
        for (line, wanted) in [
            (format!("{flag} = v8;"), "*(uint8_t *)&p->b = v8;"),
            (format!("{flag} = 1;"), "p->b = 1;"),
            (
                format!("if ({flag} != 0) return 1;"),
                "if (p->b != 0) return 1;",
            ),
        ] {
            check(&line, wanted);
        }
    }

    #[test]
    fn the_bytes_of_a_floating_point_number_are_not_converted() {
        for (line, wanted) in [
            (format!("return {D};"), "return *(uint64_t *)&p->d;"),
            (
                format!("if ({D} == 0) return 1;"),
                "if (*(uint64_t *)&p->d == 0) return 1;",
            ),
            // The bytes go from one double to another, but not to a float.
            (
                format!("{D} = {{v2->field_0 = q->d : double}};"),
                "p->d = q->d;",
            ),
            (
                "{*(uint32_t*)rdi = p->f : float} = {v2->field_8 = q->e : float};".into(),
                "p->f = q->e;",
            ),
            (
                format!("{D} = {{v2->field_0 = q->d : double}} + 1;"),
                "*(uint64_t *)&p->d = *(uint64_t *)&q->d + 1;",
            ),
            // The register of a double hands it on as it is.
            (
                format!("if (v8) return /*double*/ {D};"),
                "if (v8) return /*double*/ p->d;",
            ),
            (
                "return /*float*/ {*(uint32_t*)rdi = p->f : float};".into(),
                "return /*float*/ *(uint32_t *)&p->f;",
            ),
            (
                format!("return /*double*/ {D} ^ v64;"),
                "return /*double*/ *(uint64_t *)&p->d ^ v64;",
            ),
            // Read as the number it is.
            (
                "return {*(double*)rdi = p->d : double};".into(),
                "return p->d;",
            ),
            // A whole number read as a float.
            (
                "return {*(float*)(rdi + 8) = p->n : int};".into(),
                "return *(float *)&p->n;",
            ),
            (
                "return {*(uint32_t*)(rdi + 4) = *f : float};".into(),
                "return *(uint32_t *)f;",
            ),
            // A structure copied as one number.
            (
                "v64 = {*(uint64_t*)rdi = p->pair : struct rec};".into(),
                "v64 = *(uint64_t *)&p->pair;",
            ),
        ] {
            check(&line, wanted);
        }
    }

    /// The register holds more than the declared type; the line does not use
    /// it, or it does.
    #[test]
    fn the_upper_part_of_a_register_is_no_part_of_a_smaller_type() {
        for (line, wanted) in [
            ("return (uint32_t){rdi = n : int};", "return (uint32_t)n;"),
            (
                "if ((uint32_t)({rdi = n : int} + 6) > 8) return;",
                "if ((uint32_t)((uint32_t)n + 6) > 8) return;",
            ),
            (
                "v64 = (uint8_t)({rdi = n : int} - v64 * 2);",
                "v64 = (uint8_t)((uint32_t)n - v64 * 2);",
            ),
            ("f(1, /*?*/ {rdi = n : int});", "f(1, /*?*/ n);"),
            (
                "if ((uint8_t){rdi = b : _Bool} != 0) return;",
                "if ((uint8_t)b != 0) return;",
            ),
            ("v32 = {rdi = b : _Bool} & 0xff;", "v32 = b & 0xff;"),
            // The other operands do not bring the upper part back.
            (
                "return (uint32_t)((uint32_t)rsi * v32 + {rdi = n : int});",
                "return (uint32_t)((uint32_t)rsi * v32 + (uint32_t)n);",
            ),
            (
                "v32 = {rdi = n : int} - v64 + 0xffffff;",
                "v32 = (uint32_t)n - v64 + 0xffffff;",
            ),
            (
                "uint32_t v9 = v64 ? v64 : ~{rdi = n : int} * 8;",
                "uint32_t v9 = v64 ? v64 : ~(uint32_t)n * 8;",
            ),
            (
                "*(uint32_t*)(rsi + 8) = {rdi = n : int} + 1;",
                "*(uint32_t*)(rsi + 8) = (uint32_t)n + 1;",
            ),
            (
                "v2->field_8 |= {rdi = n : int} + 1;",
                "v2->field_8 |= (uint32_t)n + 1;",
            ),
            // AArch64 tests a bit of the whole register.
            (
                "if (rsi == 0 || ({rdi = n : int} >> 0x1f) & 1) {",
                "if (rsi == 0 || ((uint32_t)n >> 0x1f) & 1) {",
            ),
            (
                "if (!({rdi = n : int} & 1)) return 0;",
                "if (!((uint32_t)n & 1)) return 0;",
            ),
            (
                "v64 = f(1, {rdi = n : int} & 0x3f) /* arguments inferred */;",
                "v64 = f(1, (uint32_t)n & 0x3f) /* arguments inferred */;",
            ),
            (
                "v64 = v64 + (rsi | ({rdi = n : short} + 2) & 0xffff);",
                "v64 = v64 + (rsi | ((uint16_t)n + 2) & 0xffff);",
            ),
            // The shift needs the width of the register.
            (
                "v64 = (uint64_t)((int64_t)({rdi = n : int} << 0x20) >> 28);",
                "v64 = (uint64_t)((int64_t)((uint64_t)n << 0x20) >> 28);",
            ),
        ] {
            check(line, wanted);
        }
        for line in [
            // The bit above, a shift that keeps one, a shift by the value.
            "if (({rdi = n : int} >> 0x20) & 1) return 1;",
            "v64 = {rdi = n : int} << 0x1f;",
            "v64 = 1 << {rdi = n : int};",
            "v64 = ({rdi = n : int} & 0x1ffffffff) + 1;",
            "v64 = ({rdi = n : int} & rsi) + 1;",
            "v32 = ({rdi = n : int} + 1) / 3;",
            "v32 = f({rdi = n : int} + 1);",
            "v32 = v64 < {rdi = n : int} + 1;",
            "v32 = v64 ? 1 : p8[{rdi = n : int} + 1];",
            // `_Bool` and a floating-point number ask every bit.
            "v8 = (uint8_t)(_Bool){rdi = n : int};",
            "v32 = (uint32_t)(double){rdi = n : int};",
            "v32 = (uint32_t)(unknown_t){rdi = n : int};",
            // A place that is written gets no cast.
            "{rdi = n : int} += 1;",
            "{rdi = n : int} = v32 + 1;",
            // The next line may shift the sum to the right.
            "v32 = {rdi = n : int} + 1",
            "v64 = {rdi = n : int} + 6;",
            "v64 = (uint64_t)({rdi = n : int} + 6);",
            "v64 = (uint32_t)({rdi = n : int} >> 6);",
            "v64 = (uint32_t)({rdi = n : int} + 6 >> 2);",
            "v64 = (uint32_t){rdi = b : _Bool};",
            // Not the argument, and one that is declared to have 64 bits.
            "v64 = ({rdi = n : int} & 0xffffffffffffff00) | v8;",
            "f((({rdi = n : int} & 0xffffffffffffff00) | v8) + 1);",
            "f(({rdi = n : int} & 0xffffffffffffff00) | v8 << 4);",
            "f(({rdi = n : int} & 0xffffffff00000000) | v8);",
            "__popcnt64(({rdi = n : int} & 0xffffffffffffff00) | v8);",
            "known(1, 0, 2, ({rdi = n : int} & 0xffffffffffffff00) | v8);",
        ] {
            assert_eq!(settled(line).1.wider.len(), 1, "{line}");
        }
    }

    #[test]
    fn a_step_of_a_pointer_member_is_one_of_bytes() {
        for (line, wanted) in [
            (
                format!("return *(uint32_t*)({LIST} + 4);"),
                "return *(uint32_t*)((char*)p->list + 4);",
            ),
            (
                format!("v64 = {NEXT} + 0x38;"),
                "v64 = (char*)p->next + 0x38;",
            ),
            (
                format!("f({NEXT} + rsi * 8 /* a step */, v64);"),
                "f((char*)p->next + rsi * 8 /* a step */, v64);",
            ),
            (
                format!("return {NEXT} + 8 == v64;"),
                "return (char*)p->next + 8 == v64;",
            ),
            // More arithmetic than a step: it is a number.
            (
                format!("v64 = {NEXT} + 8 >> 3;"),
                "v64 = (uint64_t)p->next + 8 >> 3;",
            ),
            (
                format!("v64 = ({NEXT} + 8) * 3;"),
                "v64 = ((uint64_t)p->next + 8) * 3;",
            ),
            (
                format!("v64 = (uint32_t)({NEXT} + 8);"),
                "v64 = (uint32_t)((uint64_t)p->next + 8);",
            ),
            (format!("v64 = {NEXT} & 7;"), "v64 = (uint64_t)p->next & 7;"),
            (
                format!("v64 = rsi - {NEXT};"),
                "v64 = rsi - (uint64_t)p->next;",
            ),
            (format!("v64 = 8 + {NEXT};"), "v64 = 8 + (uint64_t)p->next;"),
            (format!("v64 = ~{NEXT};"), "v64 = ~(uint64_t)p->next;"),
            // Only its value is used.
            (format!("v64 = {NEXT};"), "v64 = p->next;"),
            (format!("return {NEXT};"), "return p->next;"),
            (format!("f(1, {NEXT});"), "f(1, p->next);"),
            (
                format!("if ({NEXT} == 0) return 1;"),
                "if (p->next == 0) return 1;",
            ),
            (format!("if (!{NEXT}) {{"), "if (!p->next) {"),
            (
                format!("if (v64 < {NEXT} && {NEXT}) {{"),
                "if (v64 < p->next && p->next) {",
            ),
            (
                format!("return *(uint32_t*){NEXT};"),
                "return *(uint32_t*)p->next;",
            ),
            (
                format!("v32 = (uint32_t){NEXT};"),
                "v32 = (uint32_t)p->next;",
            ),
        ] {
            check(&line, wanted);
        }
    }

    #[test]
    fn a_pointer_steps_by_the_elements_the_text_counts_in() {
        for (line, wanted) in [
            // Another structure than the text's own is read through it.
            (
                "return {v2 = p : struct rec *}->field_8;",
                "return ((struct s_1000_1 *)p)->field_8;",
            ),
            (
                "return {pi = p : struct rec *}[2];",
                "return ((uint32_t *)p)[2];",
            ),
            (
                "v64 = {pi = p : struct rec *} + 2;",
                "v64 = (uint32_t *)p + 2;",
            ),
            ("f({pi = p : struct rec *});", "f(p);"),
            ("{pi = p : struct rec *} = v64;", "p = v64;"),
            ("{pi = p : struct rec *}++;", "(*(uint32_t **)&p)++;"),
            // Elements of the same size: their value is read.
            ("v64 = {pi = a : int *} + 2;", "v64 = a + 2;"),
            ("return {pi = a : int *}[2];", "return (uint32_t)a[2];"),
            (
                "return {pi = a : int *}[rsi & 3] >> 1;",
                "return (uint32_t)a[rsi & 3] >> 1;",
            ),
            ("return *{pi = a : int *};", "return (uint32_t)*a;"),
            ("*{pi = a : int *} = v32;", "*a = v32;"),
            ("return *{pi = a : const unsigned int *};", "return *a;"),
            (
                "return {p8 = a : double *}[1];",
                "return *(uint64_t *)&a[1];",
            ),
            ("*{p8 = a : double *} = v64;", "*(uint64_t *)a = v64;"),
            (
                "return {p8 = a : struct rec * *}[1] + 8;",
                "return (char*)a[1] + 8;",
            ),
            // A number that the text reads through.
            (
                "return {pi = n : unsigned long long}[2];",
                "return ((uint32_t *)n)[2];",
            ),
            ("f({pi = n : long long});", "f(n);"),
            // Its address is the same.
            ("f(&{v2->field_8 = p->n : int});", "f(&p->n);"),
        ] {
            check(line, wanted);
        }
    }

    /// The code writes one byte of a register, and the function called takes
    /// no more: what is above is no part of the argument.
    #[test]
    fn an_argument_is_as_wide_as_the_function_declares_it() {
        for (line, shown) in [
            (
                "v32 = known(g(1, 2), ({rdi = n : int} & 0xffffffffffffff00) | 1);",
                "v32 = known(g(1, 2), ((uint32_t)n & 0xffffffffffffff00) | 1);",
            ),
            ("known(1, 0, {rdi = b : bool} | 2);", "known(1, 0, b | 2);"),
            // Nobody says what `f` takes: as in `f(n)`, no more than `n` has.
            (
                "f(({rdi = n : int} & 0xffffffffffffff00) | v8);",
                "f(((uint32_t)n & 0xffffffffffffff00) | v8);",
            ),
            (
                "v32 = f(g(1, 2), ({rdi = n : unsigned int} & 0xffffffffffff0000) | 1, v64);",
                "v32 = f(g(1, 2), (n & 0xffffffffffff0000) | 1, v64);",
            ),
            // The remark of a jump stands behind the statement.
            (
                "return g((uint32_t)({rdi = n : int} + 1)) /* arguments inferred */; /* tail call */",
                "return g((uint32_t)((uint32_t)n + 1)) /* arguments inferred */; /* tail call */",
            ),
        ] {
            check(line, shown);
        }
    }

    /// The upper half of a register is no part of an `int` in it.
    #[test]
    fn a_value_wider_than_its_declaration_is_told() {
        for (line, wider) in [
            ("return {rdi = n : int};", false),
            ("g(1, {rdi = n : int});", false),
            ("v64 = {rdi = n : int};", false),
            ("return (uint32_t){rdi = n : int};", false),
            ("return (uint8_t){rdi = n : int};", false),
            ("return (uint64_t){rdi = n : int};", true),
            ("return {rdi = n : int} >> 0x20;", true),
            ("if ({rdi = n : int} < rsi) return 1;", true),
            ("if ({rdi = n : int}) return 1;", true),
            ("v64 += {rdi = n : int};", true),
            ("{rdi = n : int} = v64;", true),
            ("return {pi = n : int}[2];", true),
            // A function behind a pointer is handed the register, a cast is
            // no function.
            ("v64 = (*v2)({rdi = n : int}, 1);", false),
            (
                "g(1, {rdi = n : int} /* , more arguments unknown */);",
                false,
            ),
            ("((code_ptr_t)v64)(1, {rdi = n : int});", false),
            ("v64 = (uint64_t)({rdi = n : int});", true),
            // What a function that is not known takes.
            ("g(1, {rdi = n : int} | 1);", true),
            ("known({rdi = n : int} >> 1);", true),
            ("known(g(1, 2), 1, 2, {rdi = n : int} | 1);", true),
        ] {
            let (shown, found) = settled(line);
            assert!(found.fixes.is_empty(), "{shown}");
            assert_eq!(!found.wider.is_empty(), wider, "{line}");
        }
    }

    const X: &str = "{xmm0 = x : double}";

    /// The number is shown where it is copied as one, its bits where the
    /// text works with them. Above them the register says nothing.
    #[test]
    fn a_number_in_a_register_is_shown_as_the_text_uses_it() {
        let packed = "v128 = __x86_packed_float_bits64_add__xmm0(xmm0=";
        for (line, wanted) in [
            (
                format!("return /*double*/ (uint64_t){X};"),
                "return /*double*/ x;",
            ),
            (format!("return {X};"), "return x;"),
            (
                format!("f(1, /*double*/ (uint64_t){X}, /*?*/ /*xmm1*/ {{xmm1 = y : double}});"),
                "f(1, /*double*/ x, /*?*/ /*xmm1*/ y);",
            ),
            (
                "f(/*double*/ {local_18 = x : double});".to_owned(),
                "f(/*double*/ x);",
            ),
            (
                format!("f(/*?*/ (uint64_t){X}, {{local_18 = y : double}});"),
                "f(/*?*/ zw_bits64(x), zw_bits64(y));",
            ),
            // The remark on the list says nothing of its last argument.
            (
                format!("f(1, /*xmm0*/ {X} /* , more arguments unknown */);"),
                "f(1, /*xmm0*/ x /* , more arguments unknown */);",
            ),
            (
                format!("f(/*double*/ (uint64_t)({X} ^ v128) /* , more arguments unknown */);"),
                "f(/*double*/ (uint64_t)(zw_bits64(x) ^ v128) /* , more arguments unknown */);",
            ),
            (format!("v64 = {X};"), "v64 = zw_bits64(x);"),
            (format!("v128 = {X};"), "v128 = zw_bits64(x);"),
            (format!("v32 = {X};"), "v32 = zw_bits64(x);"),
            (
                format!("uint128_t v9 = {X} & *(uint128_t*)&g_5000;"),
                "uint128_t v9 = zw_bits64(x) & *(uint128_t*)&g_5000;",
            ),
            (
                format!("*(uint128_t*)rsi = (uint128_t)(uint64_t){X} | (v128 << 0x40);"),
                "*(uint128_t*)rsi = (uint128_t)zw_bits64(x) | (v128 << 0x40);",
            ),
            (
                format!("v128 = __x86_float_bits64_add__xmm14(xmm14={X}, src=(uint64_t)v128);"),
                "v128 = __x86_float_bits64_add__xmm14(xmm14=zw_bits64(x), src=(uint64_t)v128);",
            ),
            (
                format!(
                    "v128 = __x86_float_bits64_add__xmm14(xmm14=v128, src=(uint64_t)({X} ^ v128));"
                ),
                "v128 = __x86_float_bits64_add__xmm14(xmm14=v128, src=(uint64_t)(zw_bits64(x) ^ v128));",
            ),
            (
                format!("if (__float_olt((uint64_t){X}, 0.0, fpcr)) {{"),
                "if (__float_olt(zw_bits64(x), 0.0, fpcr)) {",
            ),
            (
                "v32 = (uint32_t)({arm_d0 = x : double} >> 0x20);".to_owned(),
                "v32 = (uint32_t)(zw_bits64(x) >> 0x20);",
            ),
            ("f({arm_d0 = x : double});".to_owned(), "f(x);"),
            (
                "v32 = (uint32_t){xmm0 = x : float};".to_owned(),
                "v32 = zw_bits32(x);",
            ),
            // Two objects of one type keep the bytes without help.
            (format!("{D} = (uint64_t){X};"), "p->d = x;"),
            (format!("{D} = {X};"), "p->d = x;"),
            (
                format!("return /*double*/ (uint64_t)({X} ^ v128);"),
                "return /*double*/ (uint64_t)(zw_bits64(x) ^ v128);",
            ),
        ] {
            check(&line, wanted);
        }
        for line in [
            // The part above the number.
            format!("v64 = (uint64_t)({X} >> 0x40);"),
            format!("v64 = (uint64_t)({X} >> 8);"),
            format!("*(uint128_t*)rsi = {X};"),
            format!("{packed}{X}, src=v128);"),
            format!("v128 = __x86_float_bits32_add__xmm0(xmm0={X}, src=v32);"),
            format!("if ({X} == 0) return 0;"),
            "v64 = (uint64_t){xmm0 = x : float};".to_owned(),
            format!("v128 = {X} << 0x40;"),
        ] {
            let (_, found) = settled(&line);
            assert_eq!(found.wider.len(), 1, "{line}: {found:?}");
        }
    }

    /// `cvtss2sd xmm1, xmm1` reads the number and leaves the upper half of
    /// the register as it was, which says nothing of the parameter in it.
    #[test]
    fn an_upper_part_that_is_kept_is_no_use_of_the_register() {
        const F: &str = "{xmm1 = y : float}";
        let arm = "v128 = __aarch64_float_";
        for (line, wanted) in [
            (
                format!(
                    "uint128_t v9 = __x86_float_bits64_widen__xmm1(mxcsr=v32, xmm1={F}, src=(uint32_t){F});"
                ),
                "uint128_t v9 = __x86_float_bits64_widen__xmm1(mxcsr=v32, xmm1=zw_bits32(y), src=zw_bits32(y));",
            ),
            (
                format!("v128 = __x86_float_bits32_narrow__xmm0(xmm0={X}, src=(uint64_t){X});"),
                "v128 = __x86_float_bits32_narrow__xmm0(xmm0=zw_bits64(x), src=zw_bits64(x));",
            ),
            (
                format!("v128 = __x86_float_bits32_square_root__xmm0(xmm0={X}, src=v32);"),
                "v128 = __x86_float_bits32_square_root__xmm0(xmm0=zw_bits64(x), src=v32);",
            ),
            (
                format!(
                    "v128 = __x86_float_bits64_integer_bits32_from_signed__xmm1(xmm1={F}, src=v32);"
                ),
                "v128 = __x86_float_bits64_integer_bits32_from_signed__xmm1(xmm1=zw_bits32(y), src=v32);",
            ),
            (
                format!("{arm}bits64_convert__v1(fpcr=v64, v0={F}, v1={F});"),
                "v128 = __aarch64_float_bits64_convert__v1(fpcr=v64, v0=zw_bits32(y), v1=zw_bits32(y));",
            ),
            (
                format!("{arm}bits32_convert__v0(fpcr=v64, v0={X});"),
                "v128 = __aarch64_float_bits32_convert__v0(fpcr=v64, v0=zw_bits64(x));",
            ),
            (
                format!("{arm}bits32_abs__v0(fpcr=v64, v0={X}, v3=f(v128, 1));"),
                "v128 = __aarch64_float_bits32_abs__v0(fpcr=v64, v0=zw_bits64(x), v3=f(v128, 1));",
            ),
            (
                format!("{arm}fixed_bits64_from_i64_frac0_fpcr__v0(fpcr=v64, v0={F}, x0=v64);"),
                "v128 = __aarch64_float_fixed_bits64_from_i64_frac0_fpcr__v0(fpcr=v64, v0=zw_bits32(y), x0=v64);",
            ),
            (
                format!("v64 = __aarch64_float_fixed_bits64_to_u32_frac0_fpcr__x1(v0={X});"),
                "v64 = __aarch64_float_fixed_bits64_to_u32_frac0_fpcr__x1(v0=zw_bits64(x));",
            ),
        ] {
            check(&line, wanted);
        }
        for line in [
            // The number itself is read, and it is wider.
            format!("v128 = __x86_float_bits64_add__xmm1(xmm1={F}, src=v64);"),
            format!("v128 = __x86_float_bits32_narrow__xmm0(xmm0=v128, src=(uint64_t){F});"),
            format!("v128 = __x86_float_bits32_packed_narrow__xmm0(src={F});"),
            format!("{arm}bits32_convert__v0(fpcr=v64, v0={F});"),
            format!("{arm}bits64_abs__v0(fpcr=v64, v0=v128, v3={F});"),
            format!("{arm}bits64_abs__v0(fpcr=v64, v0={F});"),
            format!("{arm}bits64_abs__v0(fpcr=v64, v0=({F} & f(1, v3=v128)));"),
            format!("{arm}fixed_bits64_from_i64_frac0_fpcr__v0(fpcr=v64, v0={F});"),
        ] {
            let (_, found) = settled(&line);
            assert_eq!(found.wider.len(), 1, "{line}: {found:?}");
        }
    }

    #[test]
    fn a_place_without_a_known_type_is_reported() {
        for line in [
            "v64 = {w9 = n : int} + 1;",
            "v64 = {w9->field_8 = p->n : int} + 1;",
            "v64 = {v2->field_40 = p->n : int} + 1;",
            "v64 = {*(uint32_t = n : int} + 1;",
            "v64 = {rdi[ = n : int} + 1;",
            "v64 = {*(uint64_t*)rdi = p->x : struct unknown} + 1;",
        ] {
            let (_, found) = settled(line);
            assert!(found.fixes.is_empty(), "{line}: {found:?}");
            assert_eq!(found.unknown, [6], "{line}");
        }
    }

    /// Any text around a place: no panic, and no work that grows faster than
    /// the line.
    #[test]
    fn a_damaged_line_is_read_without_a_panic() {
        for (before, after) in [
            ("", ""),
            ("(", ")"),
            ("((", ""),
            (")", "("),
            ("*", "["),
            ("&", "[\""),
            ("--", " + \"\\"),
            ("é", "é"),
            ("=", " + é"),
            ("(é)", " + /* é"),
            ("f(", " + (((("),
            ("return ", " + )))]"),
            ("", ";"),
            ("(((", ";"),
            (")(", ") >> ;"),
            ("Ã© = ", " << ;"),
            ("= = ? ", " : ? ;"),
            ("f(\"", " + 1;"),
            ("/* (", " & 0xffffffffffffffffffffffffffffffffff;"),
            (
                "(uint32_t)(",
                " << 340282366920938463463374607431768211455);",
            ),
            ("if ((uint32_t)", ";"),
        ] {
            for place in [N, D, NEXT, X, "{pi = a : int *}", "{rdi = n : int}"] {
                settled(&format!("{before}{place}{after}"));
            }
        }
        let long = "(".repeat(50_000);
        settled(&format!("{long}{NEXT} + {long};"));
        let close = ")".repeat(50_000);
        settled(&format!("v32 = {long}{{rdi = n : int}}{close};"));
    }
}
