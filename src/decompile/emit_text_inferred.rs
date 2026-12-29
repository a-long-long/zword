//! The printing half of the inferred-types layer (semantic profiles with
//! `PassSet::INFERRED_TYPES`, the twin at id offset 0x2000000 over the
//! readable-text layer; docs/pseudocode-semantics.md "Inferred types").
//!
//! Every rule here prints the same value as the profile below it, by C's
//! own conversions, with fewer casts:
//!
//! - **Low bits.** Where only the low M bits of a value are read (it is
//!   assigned to an M-bit unsigned variable, stored at M bits, converted by
//!   `(intM_t)`, or cut to M bits), a cut to M bits or more inside it, an
//!   unsigned extension of an M-bit or narrower value, and the result cast
//!   of an 8- or 16-bit operation are not printed: the low M bits of an
//!   addition, subtraction, multiplication, bitwise operation, complement,
//!   negation or left shift depend only on the low M bits of its operands.
//!   An operation is printed so only when C computes it in an unsigned type
//!   at least M bits wide (no signed overflow is possible), or it is a
//!   bitwise operation of values that are never negative.
//! - **Exact cuts.** `(uint32_t)((uint64_t)v1 + 1)` is `v1 + 1` when C's
//!   type of the latter is `uint32_t` itself.
//! - **Comparisons.** An unsigned comparison reads the whole value of each
//!   side: an unsigned extension is printed as the value it extends (C's
//!   conversions give the same number), and a mask by a constant that fits
//!   the width needs no cut before or after it (`(v24 & 0x40) == 0` for
//!   `(uint8_t)(v24 & 0x40) == 0`).
//!
//! - **Usual arithmetic conversions.** An extension of a narrower value as
//!   an operand of a 32- or 64-bit operation whose other operand has the
//!   operation's unsigned type is the narrower value (or its `(intN_t)`
//!   cast); an unsigned extension of an unsigned extension is one.
//! - **Declarations** (`super::super::inferred_types`): narrower integers,
//!   `bool`, `int32_t` and typed pointers, with `*p`, `p[k]` and steps in
//!   elements; a typed pointer read as an integer is converted where it
//!   stands, `(uint64_t)p` (`Printer::pointer_ok`).
//!
//! What is no longer printed is still cited by an empty token.

use super::*;
use crate::decompile::inferred_types::{Decl, Step};

/// One operand of an operation with two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Left,
    Right,
}

/// The C type of a printed expression, as far as the layer needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CTy {
    /// An unsigned integer type of this width.
    U(u16),
    /// A signed integer type of this width (`int` after promotion, a
    /// literal) whose value is never negative where the layer uses it.
    S(u16),
    /// A signed integer type of this width whose value may be negative: a
    /// variable the layer declares `int32_t`. Only signed comparisons and
    /// sign extensions read it without a cast.
    I(u16),
    /// Anything else: a pointer, a library type, a helper's result.
    Other,
}

impl CTy {
    /// An integer type whose values, where the layer uses them, are the
    /// unsigned number the value stands for.
    pub(super) fn exact(self) -> bool {
        matches!(self, CTy::U(_) | CTy::S(_))
    }
}

/// How the layer prints the low bits of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Low {
    /// As the profile below prints it.
    Plain,
    /// A constant cut to the low bits: its literal.
    Literal(u128),
    /// An unsigned extension of a value no wider than the low bits: the
    /// value itself.
    Zext(ValueId),
    /// A cut, or an extension of a wider value: the low bits of the value.
    Trunc(ValueId),
    /// The operation itself, its operands at the low bits, with no cast.
    Op,
    /// The use-types layer: a double negation, the value negated
    /// (`Printer::double_negation`).
    Negated(ValueId, ValueId),
}

/// How an operand of an unsigned comparison is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whole {
    /// An unsigned extension: the value it extends (`via` is a cut of the
    /// extension that the value fits, also not printed).
    Zext { via: Option<ValueId>, v: ValueId },
    /// A mask by a constant that fits the width: `low(a) & c` (`via` is a
    /// cut of the mask, not printed).
    Mask {
        via: Option<ValueId>,
        and: ValueId,
        a: ValueId,
        c: ValueId,
        /// The width whose low bits the mask keeps.
        width: u16,
    },
}

/// The type C gives a hexadecimal (or small decimal) literal without a
/// suffix on LP64 and LLP64 alike.
fn literal_type(constant: u128) -> CTy {
    if constant <= 0x7fff_ffff {
        CTy::S(32)
    } else if constant <= 0xffff_ffff {
        CTy::U(32)
    } else if constant <= 0x7fff_ffff_ffff_ffff {
        CTy::S(64)
    } else if constant <= u128::from(u64::MAX) {
        CTy::U(64)
    } else {
        CTy::Other
    }
}

/// The type of an integer of `bits` bits printed as `uintN_t` (`bool`, as
/// the `int` it promotes to, for one bit). C promotes the narrower ones to
/// `int` where they are operands ([`usual`]).
fn promoted(bits: u16) -> CTy {
    match bits {
        1 => CTy::S(32),
        8 | 16 | 32 | 64 | 128 => CTy::U(bits),
        _ => CTy::Other,
    }
}

/// C's usual arithmetic conversions of two (promoted) integer types.
fn usual(a: CTy, b: CTy) -> CTy {
    let promote = |ty: CTy| match ty {
        CTy::U(bits) | CTy::S(bits) if bits < 32 => CTy::S(32),
        other => other,
    };
    match (promote(a), promote(b)) {
        (CTy::Other | CTy::I(_), _) | (_, CTy::Other | CTy::I(_)) => CTy::Other,
        (CTy::U(x), CTy::U(y)) => CTy::U(x.max(y)),
        (CTy::S(x), CTy::S(y)) => CTy::S(x.max(y)),
        (CTy::U(u), CTy::S(s)) | (CTy::S(s), CTy::U(u)) => {
            if u >= s {
                CTy::U(u)
            } else {
                CTy::S(s)
            }
        }
    }
}

impl Printer<'_> {
    /// Whether `id` prints in the unsigned type of all its bits.
    pub(super) fn whole_register(&self, id: ValueId) -> bool {
        self.printed_type(id, false) == CTy::U(self.bits(id))
    }

    /// Whether the profile prints the layer.
    pub(super) fn inferred(&self) -> bool {
        self.inferred_types
    }

    /// Whether C computes `side / other` in the unsigned type of `bits` bits
    /// as both print at their low bits, or, without `other`, whether `side`
    /// is converted to that type beside an operand already of it.
    pub(super) fn computes_unsigned(
        &self,
        side: ValueId,
        other: Option<ValueId>,
        bits: u16,
    ) -> bool {
        let ty = self.low(side, bits, false).1;
        let other = other.map_or(CTy::U(bits), |other| self.low(other, bits, false).1);
        usual(ty, other) == CTy::U(bits)
    }

    /// Whether the profile below prints `id`'s operation as an infix
    /// operator (`binary`), rather than as a helper.
    fn infix_binary(&self, id: ValueId) -> bool {
        let Op::Bin(op, _, b) = self.function.value(id).op else {
            return false;
        };
        let bits = self.bits(id);
        let count = self.constant(b);
        let x86_count = count.map(|count| count & if bits == 64 { 63 } else { 31 });
        let form = match op {
            BinaryOp::Add | BinaryOp::Subtract | BinaryOp::And | BinaryOp::Or | BinaryOp::Xor => {
                true
            }
            BinaryOp::Multiply => bits >= 32,
            BinaryOp::ShiftLeft | BinaryOp::ShiftRight => {
                count.is_some_and(|count| count < u128::from(bits))
            }
            BinaryOp::X86ShiftLeft | BinaryOp::X86ShiftRight => {
                x86_count.is_some_and(|count| count < u128::from(bits))
            }
            _ => false,
        };
        form && (is_standard(bits) || bits == 128)
    }

    /// Whether the readable-text layer prints `id` as one of its idioms.
    pub(super) fn readable_idiom(&self, id: ValueId) -> bool {
        if !self.readable_text {
            return false;
        }
        if self.frame_address(id) {
            return true;
        }
        let tree = self.tree;
        if super::super::readable_text::sign_extension(self.function, id, |v| tree.var(v).is_some())
            .is_some()
        {
            return true;
        }
        matches!(self.function.value(id).op, Op::Insert { into, .. }
            if self.constant(into).is_some() && self.tree.var(into).is_none())
    }

    /// The C type of `id` as the profile below prints it: as an operand,
    /// or (`operation`) as its own operation.
    pub(super) fn printed_type(&self, id: ValueId, operation: bool) -> CTy {
        let value = self.function.value(id);
        let bits = value.bits;
        if value.class != Class::Int {
            return CTy::Other;
        }
        if !operation && let Some(var) = self.tree.var(id) {
            return self.variable_type(var, bits);
        }
        match value.op {
            Op::Const(_) => {
                if self.calls.constants.get(id).is_some() {
                    CTy::Other
                } else {
                    self.constant(id).map_or(CTy::Other, literal_type)
                }
            }
            Op::LiveIn(var) => {
                if let Some(width) = self.types.and_then(|types| types.param_signed(var)) {
                    CTy::I(width)
                } else if self.exact_casts
                    && self.types.and_then(|types| types.param_unsigned(var)) == Some(bits)
                {
                    promoted(bits)
                } else if self.types.and_then(|types| types.param_type(var)).is_some() {
                    CTy::Other
                } else if let Some(Decl::Uint(width)) = self.decls.param(var) {
                    promoted(width)
                } else if let Some(Decl::Int32) = self.decls.param(var) {
                    // The use-types layer: a parameter read as a signed
                    // number.
                    CTy::I(32)
                } else if let Some(Decl::Int64) = self.decls.param(var) {
                    CTy::I(64)
                } else if let Some(
                    Decl::Pointer(_) | Decl::VoidPointer | Decl::StringSlot | Decl::Struct(_),
                ) = self.decls.param(var)
                {
                    CTy::Other
                } else {
                    promoted(bits)
                }
            }
            _ if self.decls.step(id).is_some() => CTy::Other,
            _ if self.readable_idiom(id) => {
                if self.frame_address(id) {
                    CTy::Other
                } else {
                    promoted(bits)
                }
            }
            // The use-types layer: a double negation prints as the value
            // negated, of that value's type.
            Op::Bin(..) | Op::Neg(_) if self.double_negation(id).is_some() => self
                .double_negation(id)
                .map_or(CTy::Other, |(_, x)| self.printed_type(x, false)),
            Op::Bin(..) if self.infix_binary(id) => promoted(bits),
            Op::Cmp { pred, a, .. } => {
                let width = self.bits(a);
                let signed = matches!(pred, Pred::Slt | Pred::Sle | Pred::Sgt | Pred::Sge);
                let equality = matches!(pred, Pred::Eq | Pred::Ne);
                let exact = if signed {
                    is_standard(width)
                } else {
                    equality || is_standard(width) || width == 128
                };
                if exact { CTy::S(32) } else { CTy::Other }
            }
            Op::Not(_) if bits == 1 => CTy::S(32),
            Op::Not(_) | Op::Neg(_) if is_standard(bits) || bits == 128 => promoted(bits),
            Op::Ext { signed, v } => {
                let from = self.bits(v);
                let wide = is_standard(bits) || bits == 128;
                if wide && (is_standard(from) || (!signed && from == 1)) {
                    promoted(bits)
                } else {
                    CTy::Other
                }
            }
            Op::Extract { lo: 0, v } => {
                let from = self.bits(v);
                if is_standard(bits) && (is_standard(from) || from == 128) {
                    promoted(bits)
                } else {
                    CTy::Other
                }
            }
            // The use-types layer: a bit field printed `(uintN_t)(v >> lo)`
            // is of that unsigned type.
            Op::Extract { lo, v } if self.use_types && lo > 0 && is_standard(bits) => {
                let from = self.bits(v);
                if (is_standard(from) || from == 128) && from >= 32 {
                    promoted(bits)
                } else {
                    CTy::Other
                }
            }
            // The use-types layer: an arithmetic right shift by a constant
            // printed `(uintN_t)((intN_t)a >> c)` is of that unsigned type.
            Op::Bin(
                op @ (BinaryOp::ShiftArithmeticRight | BinaryOp::X86ShiftArithmeticRight),
                _,
                b,
            ) if self.use_types && self.readable_structure && matches!(bits, 32 | 64) => {
                let count = self.constant(b).map(|count| {
                    if op == BinaryOp::X86ShiftArithmeticRight {
                        count & u128::from(bits - 1)
                    } else {
                        count
                    }
                });
                if count.is_some_and(|count| count < u128::from(bits)) {
                    promoted(bits)
                } else {
                    CTy::Other
                }
            }
            // The slot-types layer: a slot declared a library pointer.
            Op::Load { .. } if self.slot_types && self.library_load(id).is_some() => CTy::Other,
            // The use-types layer: a global declared `int32_t`.
            Op::Load { .. } if self.use_types && self.named_slot_load(id) == Some(Decl::Int32) => {
                CTy::I(32)
            }
            Op::Load { addr, .. } => {
                // The argument-slots layer: a stack argument of its own
                // type.
                if let Some((slot, false)) = self.decls.argument_access(addr, bits) {
                    return match slot.decl {
                        None => promoted(bits),
                        Some(Decl::Uint(width)) => promoted(width),
                        Some(_) => CTy::Other,
                    };
                }
                let field = self.library_field(addr, bits).is_some();
                if field
                    || !is_standard(bits)
                    || (bits > 8 && emit::big_endian_memory(self.summary.convention))
                {
                    CTy::Other
                } else {
                    promoted(bits)
                }
            }
            _ => CTy::Other,
        }
    }

    /// The C type a value of `bits` bits prints in as the variable `var`.
    fn variable_type(&self, var: VarIx, bits: u16) -> CTy {
        // A signed library type (named-types layer) is read as the
        // signed number its bits stand for, as `int32_t` is.
        if let Some(width) = self.types.and_then(|types| types.var_signed(var)) {
            return CTy::I(width);
        }
        // The exact-casts layer: an unsigned library type of the
        // value's width reads as that `uintN_t`.
        if self.exact_casts && self.types.and_then(|types| types.var_unsigned(var)) == Some(bits) {
            return promoted(bits);
        }
        if self.types.and_then(|types| types.var_type(var)).is_some() {
            return CTy::Other;
        }
        // A call folded into its reader, or a value printed in place of
        // the variable, is printed as its own expression.
        let substituted = self.folded.iter().any(|&(folded, ..)| folded == var)
            || self
                .substitute
                .is_some_and(|returned| returned.var() == var);
        if substituted {
            return promoted(bits);
        }
        match self.decls.var(var) {
            Some(Decl::Uint(width)) => promoted(width),
            Some(Decl::Bool) => CTy::S(32),
            Some(
                Decl::Pointer(_)
                | Decl::VoidPointer
                | Decl::StringSlot
                | Decl::Struct(_)
                | Decl::String,
            ) => CTy::Other,
            Some(Decl::Int32) => CTy::I(32),
            Some(Decl::Int64) => CTy::I(64),
            None => promoted(bits),
        }
    }

    /// Which arm of `v = c ? a : b;` needs a cast to the 64-bit type of `v`,
    /// where the two statements `v = a;` and `v = b;` need none. C first
    /// converts both arms to one type: a signed arm of up to 32 bits beside a
    /// `uint32_t` becomes a `uint32_t`, and a negative value a large positive
    /// one. Cast is the unsigned arm; the signed one is then extended as its
    /// own assignment extends it.
    pub(super) fn unlike_arms(&self, var: VarIx, yes: &Stmt, no: &Stmt) -> (bool, bool) {
        if !self.outputs_027 || self.var_dest(var) != Dest::Unsigned(64) {
            return (false, false);
        }
        let types = (self.set_type(yes, 64), self.set_type(no, 64));
        let cut = |unsigned: CTy, signed: CTy| {
            unsigned == CTy::U(32) && matches!(signed, CTy::I(width) if width <= 32)
        };
        (cut(types.0, types.1), cut(types.1, types.0))
    }

    /// The C type of what `statement` gives the variable of `m` bits it sets,
    /// as it prints it.
    fn set_type(&self, statement: &Stmt, m: u16) -> CTy {
        match *statement {
            Stmt::Assign { value, .. } => match self.held_swap(value) {
                Some(inner) => self.given_type(inner, m, false),
                None => self.given_type(value, m, true),
            },
            Stmt::Copy { source, .. } => self.given_type(source, m, false),
            Stmt::Move { src, .. } => self.variable_type(src, self.tree.vars[src as usize].bits),
            _ => CTy::Other,
        }
    }

    /// The C type of `id` (`top`: of its own operation) given to an unsigned
    /// destination of `m` bits (`Printer::give`): an extended signed value is
    /// given in its narrower signed type.
    fn given_type(&self, id: ValueId, m: u16, top: bool) -> CTy {
        if top && self.word_pointer_load(id) {
            return CTy::U(32);
        }
        if self.bits(id) < m {
            return self.printed_type(id, top);
        }
        let extended = self.exact_casts.then(|| self.signed_source(id, m, top));
        match extended.flatten() {
            Some((_, from)) => CTy::I(from),
            None => match self.given_idiom(id, m, top) {
                Some((_, from)) => CTy::I(from),
                None => self.low(id, m, top).1,
            },
        }
    }

    /// The use-types layer: whether `id` is a cut printed in place whose
    /// low `bits` bits print, without a cast, as a signed integer of
    /// exactly that width (`CTy::I`): a parameter declared `int32_t`.
    pub(super) fn signed_cut(&self, id: ValueId, bits: u16) -> bool {
        self.use_types
            && self.tree.var(id).is_none()
            && matches!(self.function.value(id).op, Op::Extract { lo: 0, .. })
            && matches!(self.low(id, bits, false), (Low::Trunc(_), CTy::I(width)) if width == bits)
    }

    /// Whether `id` is printed in place (no variable, not a leaf) or is
    /// printed as its own operation (`top`).
    fn in_place(&self, id: ValueId, top: bool) -> bool {
        top || (self.tree.var(id).is_none() && !self.function.value(id).op.is_leaf())
    }

    /// How the low `m` bits of `id` are printed, and the C type of what is
    /// printed. `top` prints `id`'s own operation rather than its variable.
    pub(super) fn low(&self, id: ValueId, m: u16, top: bool) -> (Low, CTy) {
        let function = self.function;
        let value = function.value(id);
        let plain = (Low::Plain, self.printed_type(id, top));
        if value.class != Class::Int || value.bits < m {
            return plain;
        }
        if let Op::Const(_) = value.op
            && self.tree.var(id).is_none()
            && self.calls.constants.get(id).is_none()
            && let Some(constant) = self.constant(id)
        {
            let cut = constant & mask(m);
            return (Low::Literal(cut), literal_type(cut));
        }
        // The cast-types layer: an insertion into zero is the field
        // zero-extended.
        if self.casts()
            && self.in_place(id, top)
            && let Some((_, v)) = self.zero_insert(id)
        {
            if self.bits(v) > m {
                let (_, ty) = self.low(v, m, false);
                return if ty == CTy::Other {
                    plain
                } else {
                    (Low::Trunc(v), ty)
                };
            }
            return match self.zext_root(id) {
                Some(root) => (Low::Zext(root), self.printed_type(root, false)),
                None => plain,
            };
        }
        if !self.in_place(id, top) || self.readable_idiom(id) {
            return plain;
        }
        // The exact-casts layer: the address of a named frame slot and a
        // step of a typed pointer print as themselves.
        if self.exact_casts
            && (self.decls.taken_slot(id).is_some() || self.decls.step(id).is_some())
        {
            return plain;
        }
        if let Some((inner, x)) = self.double_negation(id) {
            let (_, ty) = self.low(x, m, false);
            return if ty == CTy::Other {
                plain
            } else {
                (Low::Negated(inner, x), ty)
            };
        }
        match value.op {
            Op::Ext { signed: false, v } => {
                let from = self.bits(v);
                if !(is_standard(from) || from == 1) {
                    return plain;
                }
                if from > m {
                    // The low bits of the extension are the low bits of v.
                    let (_, ty) = self.low(v, m, false);
                    return if ty == CTy::Other {
                        plain
                    } else {
                        (Low::Trunc(v), ty)
                    };
                }
                // A constant cut to a width it already fits.
                if self.tree.var(v).is_none()
                    && let Op::Extract { lo: 0, v: source } = function.value(v).op
                    && self.tree.var(source).is_none()
                    && self.calls.constants.get(source).is_none()
                    && let Some(constant) = self.constant(source)
                {
                    let cut = constant & mask(from);
                    return (Low::Literal(cut), literal_type(cut));
                }
                // The cast-types layer: the innermost exact value of a
                // chain of unsigned extensions.
                if self.casts() {
                    return match self.zext_root(id) {
                        Some(root) => (Low::Zext(root), self.printed_type(root, false)),
                        None => plain,
                    };
                }
                match self.printed_type(v, false) {
                    ty if ty.exact() => (Low::Zext(v), ty),
                    _ => plain,
                }
            }
            Op::Extract { lo: 0, v } => {
                let from = self.bits(v);
                if !(is_standard(from) || from == 128) || !is_standard(value.bits) {
                    return plain;
                }
                let (_, ty) = self.low(v, m, false);
                if ty == CTy::Other {
                    plain
                } else {
                    (Low::Trunc(v), ty)
                }
            }
            Op::Bin(op, a, b) if self.infix_binary(id) => {
                let bits = value.bits;
                match op {
                    BinaryOp::Add
                    | BinaryOp::Subtract
                    | BinaryOp::Multiply
                    | BinaryOp::And
                    | BinaryOp::Or
                    | BinaryOp::Xor => {
                        let ta = self.low(a, m, false).1;
                        let mut tb = self.low(b, m, false).1;
                        if op == BinaryOp::Add
                            && let Some(negated) = self.negated_addend(a, b, m)
                        {
                            tb = literal_type(negated);
                        }
                        let ty = usual(ta, tb);
                        let arithmetic =
                            matches!(op, BinaryOp::Add | BinaryOp::Subtract | BinaryOp::Multiply);
                        // The cast-types layer: a bitwise operation of values
                        // narrower than M sets no bit above their width.
                        let narrow = self.casts() && !arithmetic;
                        let fits = match ty {
                            CTy::U(width) => (width >= m || narrow) && (!arithmetic || width >= 32),
                            CTy::S(_) => !arithmetic,
                            CTy::I(_) | CTy::Other => false,
                        };
                        if fits { (Low::Op, ty) } else { plain }
                    }
                    BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft => {
                        let Some(count) = self.constant(b) else {
                            return plain;
                        };
                        let count = if op == BinaryOp::X86ShiftLeft {
                            count & u128::from(bits - 1)
                        } else {
                            count
                        };
                        match self.low(a, m, false).1 {
                            CTy::U(width) if width >= m && width >= 32 && count < u128::from(m) => {
                                (Low::Op, CTy::U(width))
                            }
                            _ => plain,
                        }
                    }
                    _ => plain,
                }
            }
            Op::Not(v) | Op::Neg(v) if is_standard(value.bits) => match self.low(v, m, false).1 {
                CTy::U(width) if width >= m && width >= 32 => (Low::Op, CTy::U(width)),
                _ => plain,
            },
            _ => plain,
        }
    }

    /// The magnitude to subtract when `a + b` with a constant `b` reads
    /// better as `a - magnitude` at the low `m` bits: the constant is in the
    /// upper half of `m` bits and `a` is printed unsigned and at least `m`
    /// bits wide, so the subtraction is computed in `a`'s type.
    fn negated_addend(&self, a: ValueId, b: ValueId, m: u16) -> Option<u128> {
        if self.tree.var(b).is_some() || self.calls.constants.get(b).is_some() || m < 8 {
            return None;
        }
        let constant = self.constant(b)? & mask(m);
        if constant < 1u128 << (m - 1) {
            return None;
        }
        match self.low(a, m, false).1 {
            CTy::U(width) if width >= m && width >= 32 => Some((mask(m) - constant + 1) & mask(m)),
            _ => None,
        }
    }

    /// The low `m` bits of `id`, as [`Printer::low`] decides.
    pub(super) fn print_low(&mut self, line: &mut Line, id: ValueId, m: u16, min: u8, top: bool) {
        let (shape, _) = self.low(id, m, top);
        match shape {
            Low::Plain => {
                if top {
                    self.operation(line, id, min);
                } else {
                    if m <= 32 {
                        self.number_of(id);
                    }
                    self.operand(line, id, min);
                }
            }
            Low::Literal(constant) => {
                let value = self.function.value(id);
                // A cut of a constant cites the cut and the constant.
                if let Op::Ext { v, .. } = value.op {
                    self.cite(line, v);
                    if let Op::Extract { v: source, .. } = self.function.value(v).op {
                        self.cite(line, source);
                    }
                }
                self.token(
                    line,
                    &literal(constant),
                    TokenKind::Literal,
                    value.origin,
                    value.basis,
                );
            }
            Low::Zext(v) => {
                if self.casts() {
                    self.print_zext_chain(line, id, v, min);
                } else {
                    self.cite(line, id);
                    self.operand(line, v, min);
                }
            }
            Low::Trunc(v) => {
                self.cite(line, id);
                self.print_low(line, v, m, min, false);
            }
            Low::Op => self.low_operation(line, id, m, min),
            Low::Negated(inner, x) => {
                self.cite_negation_on(line, id);
                self.cite_negation_on(line, inner);
                self.print_low(line, x, m, min, false);
            }
        }
    }

    /// An operation [`Printer::low`] prints at the low `m` bits.
    fn low_operation(&mut self, line: &mut Line, id: ValueId, m: u16, min: u8) {
        let function = self.function;
        let value = function.value(id);
        match value.op {
            Op::Bin(op, a, b) => {
                let (symbol, precedence, left, right) = match op {
                    BinaryOp::Add => ("+", ADD, ADD, MULTIPLY),
                    BinaryOp::Subtract => ("-", ADD, ADD, MULTIPLY),
                    BinaryOp::Multiply => ("*", MULTIPLY, MULTIPLY, UNARY),
                    BinaryOp::And => ("&", AND, self.low_chain(op, a, m, AND), UNARY),
                    BinaryOp::Or => ("|", OR, self.low_chain(op, a, m, OR), UNARY),
                    BinaryOp::Xor => ("^", XOR, self.low_chain(op, a, m, XOR), UNARY),
                    _ => ("<<", SHIFT, UNARY, UNARY),
                };
                let parens = precedence < min;
                if parens {
                    line.text.push('(');
                }
                let negated = if op == BinaryOp::Add {
                    self.negated_addend(a, b, m)
                } else {
                    None
                };
                // Beside the constant of a difference the other operand alone
                // gives the type.
                let numbers = if negated.is_none() {
                    self.converted_sides(id, a, b, |printer, side| {
                        matches!(printer.low(side, m, false).1, CTy::U(width) if width >= m)
                    })
                } else {
                    (false, false)
                };
                if numbers.0 {
                    self.number_of(a);
                }
                self.print_low(line, a, m, left, false);
                line.text.push(' ');
                let shift = matches!(op, BinaryOp::ShiftLeft | BinaryOp::X86ShiftLeft);
                let symbol = if negated.is_some() { "-" } else { symbol };
                self.token(line, symbol, TokenKind::Operator, value.origin, value.basis);
                line.text.push(' ');
                if let Some(magnitude) = negated {
                    let constant = function.value(b);
                    self.token(
                        line,
                        &literal(magnitude),
                        TokenKind::Literal,
                        constant.origin,
                        constant.basis,
                    );
                } else if shift {
                    let bits = value.bits;
                    let count = self.constant(b).unwrap_or(0);
                    let count = if op == BinaryOp::X86ShiftLeft {
                        count & u128::from(bits - 1)
                    } else {
                        count
                    };
                    let constant = function.value(b);
                    self.token(
                        line,
                        &literal(count),
                        TokenKind::Literal,
                        constant.origin,
                        constant.basis,
                    );
                } else {
                    if numbers.1 {
                        self.number_of(b);
                    }
                    self.print_low(line, b, m, right, false);
                }
                if parens {
                    line.text.push(')');
                }
            }
            Op::Not(v) | Op::Neg(v) => {
                let symbol = if matches!(value.op, Op::Not(_)) {
                    "~"
                } else {
                    "-"
                };
                let parens = UNARY < min;
                if parens {
                    line.text.push('(');
                }
                self.token(line, symbol, TokenKind::Operator, value.origin, value.basis);
                self.print_low(line, v, m, UNARY, false);
                if parens {
                    line.text.push(')');
                }
            }
            _ => self.operation(line, id, min),
        }
    }

    /// The least precedence of the left operand of a bitwise operator
    /// printed at the low bits: its own when that operand is printed as the
    /// same operator, unary otherwise.
    fn low_chain(&self, op: BinaryOp, left: ValueId, m: u16, precedence: u8) -> u8 {
        let continues = self.low(left, m, false).0 == Low::Op
            && matches!(self.function.value(left).op, Op::Bin(inner, ..) if inner == op);
        if continues { precedence } else { UNARY }
    }

    /// An extract of the low bits of `v`, printed without its cast when the
    /// C type of the low bits as printed is the cut's own type; otherwise
    /// with its cast and the low bits inside it. False when the profile
    /// below's form is kept.
    pub(super) fn inferred_cut(&mut self, line: &mut Line, id: ValueId, min: u8) -> bool {
        let value = self.function.value(id);
        let Op::Extract { lo: 0, v } = value.op else {
            return false;
        };
        let bits = value.bits;
        let from = self.bits(v);
        if !is_standard(bits) || !(is_standard(from) || from == 128) {
            return false;
        }
        let (shape, ty) = self.low(v, bits, false);
        // A variable or parameter the layer declares at the cut's width is
        // the cut itself.
        if shape == Low::Plain && ty != CTy::U(bits) {
            return false;
        }
        if ty == CTy::U(bits) {
            self.cite(line, id);
            self.print_low(line, v, bits, min, false);
        } else {
            self.cast(line, id, &type_name(bits));
            self.print_low(line, v, bits, UNARY, false);
        }
        true
    }

    /// The element width of the pointer `id` prints as, when the layer types
    /// it: a variable or a parameter declared `uintN_t *`.
    pub(super) fn typed_pointer(&self, id: ValueId) -> Option<u16> {
        match self.pointer_decl(id) {
            Some(Decl::Pointer(bits)) => Some(bits),
            _ => None,
        }
    }

    /// The structure the pointer `id` points to, when the struct-types
    /// layer declares it a pointer to one.
    pub(super) fn struct_pointer(&self, id: ValueId) -> Option<u16> {
        match self.pointer_decl(id) {
            Some(Decl::Struct(index)) => Some(index),
            _ => None,
        }
    }

    /// The argument-slots layer: whether `id` loads a stack argument or a
    /// frame slot declared a pointer, in code with 32-bit addresses.
    pub(super) fn word_pointer_load(&self, id: ValueId) -> bool {
        if !self.decls.word32 {
            return false;
        }
        let value = self.function.value(id);
        let Op::Load { addr, .. } = value.op else {
            return false;
        };
        let decl = match self.decls.argument_access(addr, value.bits) {
            Some((slot, low)) => slot.decl.filter(|_| !low),
            None => self.named_slot_load(id),
        };
        matches!(decl, Some(Decl::Pointer(_)))
    }

    /// The declaration of the variable or parameter `id` prints as, unless
    /// it is printed as its own expression instead.
    fn pointer_decl(&self, id: ValueId) -> Option<Decl> {
        match self.tree.var(id) {
            Some(var) => {
                let substituted = self.folded.iter().any(|&(folded, ..)| folded == var)
                    || self
                        .substitute
                        .is_some_and(|returned| returned.var() == var);
                if substituted {
                    return None;
                }
                self.decls.var(var)
            }
            None => match self.function.value(id).op {
                Op::LiveIn(register) => self.decls.param(register),
                // The cast-types layer: a load of a slot declared a pointer.
                Op::Load { .. } => {
                    if let Some(&entry) = self.decls.forwarded.get(&id)
                        && let Op::LiveIn(register) = self.function.value(entry).op
                        && let Some(
                            decl @ (Decl::Pointer(_) | Decl::VoidPointer | Decl::StringSlot),
                        ) = self.decls.param(register)
                    {
                        return Some(decl);
                    }
                    // The argument-slots layer: a stack argument.
                    if let Op::Load { addr, .. } = self.function.value(id).op
                        && let Some((slot, false)) = self
                            .decls
                            .argument_access(addr, self.function.value(id).bits)
                    {
                        return slot.decl;
                    }
                    self.named_slot_load(id)
                }
                _ => None,
            },
        }
    }

    /// The structure a field access of `bits` at `address` points to, when
    /// it prints as a field (`p->field_8`) declared a pointer to one.
    pub(super) fn pointer_field(&self, address: ValueId, bits: u16) -> Option<u16> {
        if !self.inferred() {
            return None;
        }
        let (base, index, field) = self.decls.struct_field(address, bits)?;
        (self.struct_pointer(base) == Some(index as u16))
            .then_some(field.pointee)
            .flatten()
    }

    /// The structure a load prints as a pointer to, when it is a load of a
    /// field declared a pointer to one.
    pub(super) fn pointer_field_load(&self, id: ValueId) -> Option<u16> {
        let value = self.function.value(id);
        match value.op {
            Op::Load { addr, .. } => self.pointer_field(addr, value.bits),
            _ => None,
        }
    }

    /// The exact-casts layer: a sign extension of a narrower value given
    /// to an `m`-bit unsigned destination (a variable, a store, a return,
    /// a call argument), which C converts from the narrower signed type by
    /// the same sign extension: `(int32_t)v` for `(uint64_t)(int32_t)v`.
    /// False when `id` (printed in place, or `top`) is no such extension.
    pub(super) fn sign_extended(
        &mut self,
        line: &mut Line,
        id: ValueId,
        m: u16,
        top: bool,
    ) -> bool {
        let Some((v, from)) = self.signed_source(id, m, top) else {
            return false;
        };
        self.cite(line, id);
        if self.signed_already(v, from) {
            self.signed_operand(line, v, from);
        } else {
            self.cast(line, id, &format!("int{from}_t"));
            self.operand(line, v, UNARY);
        }
        true
    }

    /// The value [`Self::sign_extended`] prints for `id`, with its width.
    fn signed_source(&self, id: ValueId, m: u16, top: bool) -> Option<(ValueId, u16)> {
        if !self.in_place(id, top) || self.readable_idiom(id) || self.bits(id) < m {
            return None;
        }
        let Op::Ext { signed: true, v } = self.function.value(id).op else {
            return None;
        };
        let from = self.bits(v);
        (is_standard(from) && from < m).then_some((v, from))
    }

    /// The exact-casts layer: an access of `bits` through a variable or
    /// parameter a library type declares a pointer to an integer of that
    /// width (`int *v3`), printed `*v3`. A store converts its value to the
    /// pointee's type by the same bits. A load is printed so only where
    /// every reader reads the same bits whatever the pointee's signedness:
    /// an assignment to a variable of that width, a store of that width,
    /// a cut to fewer bits, or an equality with a constant below
    /// 2^(bits-1). False when the access is none of these.
    pub(super) fn library_dereference(
        &mut self,
        line: &mut Line,
        id: ValueId,
        bits: u16,
        address: ValueId,
    ) -> bool {
        let Some(types) = self.types else {
            return false;
        };
        let pointee = match self.tree.var(address) {
            Some(var) => {
                // A call printed in place of the variable is no pointer
                // expression the text declares.
                let substituted = self.folded.iter().any(|&(folded, ..)| folded == var)
                    || self
                        .substitute
                        .is_some_and(|returned| returned.var() == var);
                if substituted {
                    return false;
                }
                types.var_pointee_bits(var)
            }
            None => match self.function.value(address).op {
                Op::LiveIn(register) => types.param_pointee_bits(register),
                _ => None,
            },
        };
        if pointee != Some(bits) {
            return false;
        }
        let store = matches!(self.function.value(id).op, Op::Store { .. });
        if !store && !self.reads_bits_alike(id, bits) {
            return false;
        }
        // The slot-types layer: nothing is assigned through `const char *`.
        if store && self.pointer_values {
            let spelling = match (self.tree.var(address), &self.function.value(address).op) {
                (Some(var), _) => types.var_type(var),
                (None, &Op::LiveIn(register)) => types.param_type(register),
                _ => None,
            };
            if spelling.is_some_and(|ty| ty.starts_with("const ") && !ty.ends_with("**")) {
                return false;
            }
        }
        let value = self.function.value(id);
        self.token(line, "*", TokenKind::Operator, value.origin, value.basis);
        if self.slot_types {
            self.pointer_ok = Some(address);
        }
        self.operand(line, address, UNARY);
        true
    }

    /// Whether every reader of the load `id` of `bits` reads its bits
    /// alike as a signed or an unsigned number (`library_dereference`).
    fn reads_bits_alike(&self, id: ValueId, bits: u16) -> bool {
        let function = self.function;
        if let Some(var) = self.tree.var(id) {
            return self.tree.vars[var as usize].bits == bits
                && self.var_dest(var) == Dest::Unsigned(bits);
        }
        let mut read = false;
        for value in function.values.iter() {
            let mut uses = false;
            value.op.for_each_operand(|operand| uses |= operand == id);
            if let Op::Phi { inputs, .. } = &value.op {
                uses |= inputs.iter().any(|&(_, input)| input == id);
            }
            if !uses {
                continue;
            }
            read = true;
            let fine = match value.op {
                Op::Cmp {
                    pred: Pred::Eq | Pred::Ne,
                    a,
                    b,
                } => {
                    let other = if a == id { b } else { a };
                    a != b
                        && self.literal_operand(other)
                        && self
                            .constant(other)
                            .is_some_and(|constant| constant < 1u128 << (bits - 1))
                }
                Op::Extract { lo: 0, v } => v == id && value.bits < bits,
                Op::Store { addr, v, .. } => v == id && addr != id,
                _ => false,
            };
            if !fine {
                return false;
            }
        }
        for block in &function.blocks {
            let mut uses = false;
            block.term.for_each_operand(|operand| uses |= operand == id);
            if uses {
                return false;
            }
        }
        // A call argument or a register set for a call is read whole.
        let passed = self.calls.calls.iter().any(|call| {
            call.args.iter().any(|arg| arg.value == id)
                || call.carried.is_some_and(|arg| arg.value == id)
                || call.inputs.iter().any(|arg| arg.value == id)
        });
        read && !passed
    }

    /// Whether `id` is a step of a typed pointer printed in its elements.
    pub(super) fn pointer_step_of(&self, id: ValueId) -> bool {
        self.decls
            .step(id)
            .is_some_and(|(base, _)| self.typed_pointer(base).is_some())
    }

    /// Whether `id` prints as a typed pointer: a variable or parameter the
    /// layer declares a pointer, or a step of one printed in its elements.
    /// Whether `id` is read from a variable the propagated-types layer
    /// declares `const char *`.
    pub(super) fn string_var(&self, id: ValueId) -> bool {
        self.tree
            .var(id)
            .is_some_and(|var| self.decls.var(var) == Some(Decl::String))
    }

    /// The propagated-types layer: a choice between two strings, printed
    /// as the strings (`c ? "a" : "b"`). False when `id` is no such choice.
    pub(super) fn string_choice(
        &mut self,
        line: &mut Line,
        id: ValueId,
        min: u8,
        top: bool,
    ) -> bool {
        if !self.propagated_types {
            return false;
        }
        let Some((c, t, f)) = crate::decompile::inferred_types::string_choice(
            self.calls,
            self.function,
            self.tree,
            id,
            top,
        ) else {
            return false;
        };
        let value = self.function.value(id);
        let parens = TERNARY < min;
        if parens {
            line.text.push('(');
        }
        self.operand(line, c, TERNARY + 1);
        line.text.push(' ');
        self.token(line, "?", TokenKind::Operator, value.origin, value.basis);
        line.text.push(' ');
        self.give(line, t, Dest::Pointer, TERNARY + 1, false);
        line.text.push_str(" : ");
        self.give(line, f, Dest::Pointer, TERNARY + 1, false);
        if parens {
            line.text.push(')');
        }
        true
    }

    pub(super) fn pointer_expression(&self, id: ValueId) -> bool {
        if matches!(
            self.pointer_decl(id),
            Some(Decl::Pointer(_) | Decl::Struct(_) | Decl::VoidPointer | Decl::StringSlot)
        ) || self.decls.taken_slot(id).is_some()
            || self.object_address(id).is_some()
            || self.string_var(id)
            || self.library_pointer(id).is_some()
        {
            return true;
        }
        self.tree.var(id).is_none()
            && self
                .decls
                .step(id)
                .is_some_and(|(base, _)| self.typed_pointer(base).is_some())
    }

    pub(super) fn string_slot(&self, address: ValueId, bits: u16) -> bool {
        self.decls.string_slots
            && bits == 64
            && self.pointer_decl(address) == Some(Decl::StringSlot)
    }

    /// An access of `bits` at `address` through a typed pointer: `*p` at
    /// the pointer, `p[k]` at a step of whole elements, `p[x]` at a byte
    /// pointer plus an integer. False when the address is no such pointer.
    pub(super) fn typed_dereference(
        &mut self,
        line: &mut Line,
        id: ValueId,
        bits: u16,
        address: ValueId,
    ) -> bool {
        let value = self.function.value(id);
        let slot = self.string_slot(address, bits);
        if slot || self.typed_pointer(address) == Some(bits) {
            // A plain word load needs the same unsigned bits even when
            // the C lvalue is now a char pointer. A load used as a typed
            // pointer already has its own explicit dereference cast.
            if slot && matches!(value.op, Op::Load { .. }) {
                self.cast(line, id, "uint64_t");
            }
            self.token(line, "*", TokenKind::Operator, value.origin, value.basis);
            self.pointer_ok = Some(address);
            self.operand(line, address, UNARY);
            return true;
        }
        if self.tree.var(address).is_some() {
            return false;
        }
        let Some((base, step)) = self.decls.step(address) else {
            return false;
        };
        if self.typed_pointer(base) != Some(bits) {
            return false;
        }
        self.cite(line, address);
        self.pointer_ok = Some(base);
        self.operand(line, base, PRIMARY);
        line.text.push('[');
        match step {
            Step::Elements(elements) => {
                let shown = self.function.value(address);
                let text = if elements < 0 {
                    ShortText::formatted(format_args!(
                        "-{}",
                        literal(u128::from(elements.unsigned_abs()))
                    ))
                } else {
                    literal(elements as u128)
                };
                self.token(line, &text, TokenKind::Literal, shown.origin, shown.basis);
            }
            Step::Bytes(index) => {
                self.number_of(index);
                self.operand(line, index, TOP);
            }
            Step::Index(index) => {
                self.cite_scale(line, address, base);
                self.number_of(index);
                self.operand(line, index, TOP);
            }
        }
        self.token(line, "]", TokenKind::Operator, value.origin, value.basis);
        true
    }

    /// The array-types layer: the scaling of an index C makes by itself
    /// (`p[i]` for `p + i * 4`) stays cited.
    fn cite_scale(&mut self, line: &mut Line, address: ValueId, base: ValueId) {
        if let Op::Bin(_, a, b) = self.function.value(address).op {
            self.cite(line, if a == base { b } else { a });
        }
    }

    /// A step of a typed pointer, in its elements: `p + k`, `p - k`, or a
    /// byte pointer plus an integer, `p + x`. False when `id` is none.
    pub(super) fn pointer_step(&mut self, line: &mut Line, id: ValueId, min: u8) -> bool {
        let Some((base, step)) = self.decls.step(id) else {
            return false;
        };
        if self.typed_pointer(base).is_none() {
            return false;
        }
        let value = self.function.value(id);
        match step {
            Step::Elements(0) => {
                self.cite(line, id);
                self.pointer_ok = Some(base);
                self.operand(line, base, min);
            }
            Step::Elements(elements) => {
                let parens = ADD < min;
                if parens {
                    line.text.push('(');
                }
                self.pointer_ok = Some(base);
                self.operand(line, base, ADD);
                line.text.push(' ');
                let symbol = if elements < 0 { "-" } else { "+" };
                self.token(line, symbol, TokenKind::Operator, value.origin, value.basis);
                line.text.push(' ');
                self.token(
                    line,
                    &literal(u128::from(elements.unsigned_abs())),
                    TokenKind::Literal,
                    value.origin,
                    value.basis,
                );
                // The bytes the elements make, which the instructions show.
                if let Some(width) = self.typed_pointer(base).filter(|&width| width > 8) {
                    let bytes = elements.unsigned_abs() * u64::from(width / 8);
                    let _ = write!(line.text, " /* {} bytes */", literal(u128::from(bytes)));
                }
                if parens {
                    line.text.push(')');
                }
            }
            Step::Index(index) => {
                let parens = ADD < min;
                if parens {
                    line.text.push('(');
                }
                self.pointer_ok = Some(base);
                self.operand(line, base, ADD);
                line.text.push(' ');
                self.token(line, "+", TokenKind::Operator, value.origin, value.basis);
                line.text.push(' ');
                self.cite_scale(line, id, base);
                self.number_of(index);
                self.operand(line, index, ADD + 1);
                if parens {
                    line.text.push(')');
                }
            }
            Step::Bytes(index) => {
                let parens = ADD < min;
                if parens {
                    line.text.push('(');
                }
                self.pointer_ok = Some(base);
                self.operand(line, base, ADD);
                line.text.push(' ');
                self.token(line, "+", TokenKind::Operator, value.origin, value.basis);
                line.text.push(' ');
                self.number_of(index);
                self.operand(line, index, MULTIPLY);
                if parens {
                    line.text.push(')');
                }
            }
        }
        true
    }

    /// An extension of a narrower value that C's usual arithmetic
    /// conversions make by themselves: `id` (inline, of `bits`) extends
    /// `v` without (`signed` false) or with its sign.
    fn widened(&self, id: ValueId, bits: u16) -> Option<(ValueId, bool)> {
        // The cast-types layer: an insertion into zero is the field
        // zero-extended.
        if self.casts()
            && self.in_place(id, false)
            && self.bits(id) == bits
            && let Some((_, v)) = self.zero_insert(id)
        {
            return self.printed_type(v, false).exact().then_some((v, false));
        }
        if !self.in_place(id, false) || self.readable_idiom(id) || self.bits(id) != bits {
            return None;
        }
        let Op::Ext { signed, v } = self.function.value(id).op else {
            return None;
        };
        let from = self.bits(v);
        if signed {
            (is_standard(from) && from < bits).then_some((v, true))
        } else {
            ((is_standard(from) || from == 1) && from < bits && self.printed_type(v, false).exact())
                .then_some((v, false))
        }
    }

    /// An addition, subtraction, multiplication or bitwise operation of 32
    /// or 64 bits one operand of which is an extension of a narrower value
    /// and the other is printed as the operation's own unsigned type: C
    /// converts the narrower one to that type by the same extension (zero
    /// for an unsigned value or a non-negative `int`, sign for a signed
    /// one), so the extension is printed as the narrower value, or under
    /// its `(intN_t)` cast. False when the operation is not one.
    pub(super) fn widening(
        &mut self,
        line: &mut Line,
        id: ValueId,
        symbol: &str,
        left: (ValueId, u8),
        right: (ValueId, u8),
    ) -> bool {
        let bits = self.bits(id);
        let Op::Bin(op, ..) = self.function.value(id).op else {
            return false;
        };
        if !matches!(bits, 32 | 64)
            || !matches!(
                op,
                BinaryOp::Add
                    | BinaryOp::Subtract
                    | BinaryOp::Multiply
                    | BinaryOp::And
                    | BinaryOp::Or
                    | BinaryOp::Xor
            )
        {
            return false;
        }
        let whole = |side: ValueId| self.printed_type(side, false) == CTy::U(bits);
        // One side only: `x * x` has the same operand on both, and without a
        // cast C computes it in the narrower type. Text from before 0.2.5 has
        // none there.
        let both = !self.outputs_025 && left.0 == right.0;
        let (dropped, inner) = match (self.widened(left.0, bits), self.widened(right.0, bits)) {
            (Some(inner), _) if whole(right.0) && !self.pointer_expression(right.0) => {
                (Side::Left, inner)
            }
            (_, Some(inner)) if whole(left.0) && !self.pointer_expression(left.0) => {
                (Side::Right, inner)
            }
            _ => return false,
        };
        let value = self.function.value(id);
        let side = |this: &mut Self, line: &mut Line, at: Side| {
            let (operand, min) = match at {
                Side::Left => left,
                Side::Right => right,
            };
            if at == dropped || both {
                let (inner, signed) = inner;
                this.cite(line, operand);
                if let Some((into, _)) = this.zero_insert(operand).filter(|_| this.casts()) {
                    this.cite(line, into);
                }
                if signed {
                    let from = this.bits(inner);
                    if this.signed_already(inner, from) {
                        this.signed_operand(line, inner, from);
                    } else {
                        this.cast(line, operand, &format!("int{from}_t"));
                        this.operand(line, inner, UNARY);
                    }
                } else {
                    this.operand(line, inner, min);
                }
            } else {
                this.operand(line, operand, min);
            }
        };
        side(self, line, Side::Left);
        line.text.push(' ');
        self.token(line, symbol, TokenKind::Operator, value.origin, value.basis);
        line.text.push(' ');
        side(self, line, Side::Right);
        true
    }

    /// Whether `id`, read as a signed number of `bits` (`(intN_t)id`), is
    /// printed by [`Printer::signed_operand`] in a signed type of exactly
    /// that width: a variable the layer declares `int32_t`, or an `int`
    /// expression whose low 32 bits are the value's, which C reads as the
    /// signed number those bits stand for. The cast is then not printed.
    pub(super) fn signed_already(&self, id: ValueId, bits: u16) -> bool {
        if self.signed_member(id) == Some(bits) {
            return true;
        }
        match self.low(id, bits, false).1 {
            CTy::I(width) => width == bits,
            CTy::S(width) => width == bits && bits == 32,
            _ => false,
        }
    }

    /// A value given to a variable the layer declares `bool`: every value
    /// given to it is 0 or 1 (`inferred_types`), so a comparison or one-bit
    /// value under unsigned extensions and cuts is given as it is.
    pub(super) fn print_bool(&mut self, line: &mut Line, id: ValueId, min: u8, top: bool) {
        let function = self.function;
        let mut shown = id;
        let mut layers = Vec::new();
        loop {
            if !self.in_place(shown, top && shown == id) {
                break;
            }
            match function.value(shown).op {
                Op::Ext { signed: false, v } | Op::Extract { lo: 0, v } => {
                    layers.push(shown);
                    shown = v;
                }
                _ => break,
            }
        }
        let bare = shown != id
            && (self.bits(shown) == 1
                || (self.in_place(shown, false)
                    && matches!(function.value(shown).op, Op::Cmp { .. })));
        if !bare {
            if top {
                self.operation(line, id, min);
            } else {
                self.operand(line, id, min);
            }
            return;
        }
        for layer in layers {
            self.cite(line, layer);
        }
        self.operand(line, shown, min);
    }

    /// How an operand of an unsigned comparison prints its whole value
    /// with fewer casts, when it can.
    fn whole(&self, id: ValueId) -> Option<Whole> {
        let function = self.function;
        // The cast-types layer: an insertion into zero is the field
        // zero-extended.
        if self.casts()
            && self.in_place(id, false)
            && let Some((_, v)) = self.zero_insert(id)
        {
            return self
                .printed_type(v, false)
                .exact()
                .then_some(Whole::Zext { via: None, v });
        }
        if !self.in_place(id, false) || self.readable_idiom(id) {
            return None;
        }
        let value = function.value(id);
        let bits = value.bits;
        let mask_of = |and: ValueId, width: u16, cut: bool| -> Option<(ValueId, ValueId)> {
            if !self.in_place(and, false) || self.readable_idiom(and) {
                return None;
            }
            let Op::Bin(BinaryOp::And, x, y) = function.value(and).op else {
                return None;
            };
            let (a, c) = match (self.literal_operand(x), self.literal_operand(y)) {
                (false, true) => (x, y),
                (true, false) => (y, x),
                _ => return None,
            };
            let constant = self.constant(c)?;
            // A cut of the mask keeps the constant's low bits.
            if (!cut && constant > mask(width)) || self.low(a, width, false).1 == CTy::Other {
                return None;
            }
            Some((a, c))
        };
        match value.op {
            Op::Ext { signed: false, v } => {
                let from = self.bits(v);
                ((is_standard(from) || from == 1) && self.printed_type(v, false).exact())
                    .then_some(Whole::Zext { via: None, v })
            }
            Op::Bin(BinaryOp::And, ..) if is_standard(bits) => {
                let (a, c) = mask_of(id, bits, false)?;
                Some(Whole::Mask {
                    via: None,
                    and: id,
                    a,
                    c,
                    width: bits,
                })
            }
            Op::Extract { lo: 0, v } if is_standard(bits) => {
                let from = self.bits(v);
                if !is_standard(from) || !self.in_place(v, false) || self.readable_idiom(v) {
                    return None;
                }
                match function.value(v).op {
                    Op::Bin(BinaryOp::And, ..) => {
                        let (a, c) = mask_of(v, bits, true)?;
                        Some(Whole::Mask {
                            via: Some(id),
                            and: v,
                            a,
                            c,
                            width: bits,
                        })
                    }
                    Op::Ext {
                        signed: false,
                        v: inner,
                    } => {
                        let width = self.bits(inner);
                        ((is_standard(width) || width == 1)
                            && width <= bits
                            && self.printed_type(inner, false).exact())
                        .then_some(Whole::Zext {
                            via: Some(id),
                            v: inner,
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Whether `id` is a constant printed as a plain literal.
    fn literal_operand(&self, id: ValueId) -> bool {
        self.tree.var(id).is_none()
            && self.calls.constants.get(id).is_none()
            && matches!(self.function.value(id).op, Op::Const(_))
    }

    /// An operand of an unsigned comparison.
    pub(super) fn compared(&mut self, line: &mut Line, id: ValueId, min: u8) {
        match self.whole(id) {
            Some(Whole::Zext { via, v }) => {
                if let Some(via) = via {
                    self.cite(line, via);
                }
                self.cite(line, if via.is_some() { self.inner(id) } else { id });
                if via.is_none()
                    && let Some((into, _)) = self.zero_insert(id).filter(|_| self.casts())
                {
                    self.cite(line, into);
                }
                self.compared(line, v, min);
            }
            Some(Whole::Mask {
                via,
                and,
                a,
                c,
                width,
            }) => {
                if let Some(via) = via {
                    self.cite(line, via);
                }
                let value = self.function.value(and);
                let parens = AND < min;
                if parens {
                    line.text.push('(');
                }
                self.print_low(line, a, width, UNARY, false);
                line.text.push(' ');
                self.token(line, "&", TokenKind::Operator, value.origin, value.basis);
                line.text.push(' ');
                let constant = self.constant(c).unwrap_or(0) & mask(width);
                let shown = self.function.value(c);
                self.token(
                    line,
                    &literal(constant),
                    TokenKind::Literal,
                    shown.origin,
                    shown.basis,
                );
                if parens {
                    line.text.push(')');
                }
            }
            None => {
                self.number_of(id);
                self.operand(line, id, min);
            }
        }
    }

    /// The operand of a one-operand operation.
    fn inner(&self, id: ValueId) -> ValueId {
        match self.function.value(id).op {
            Op::Extract { v, .. } | Op::Ext { v, .. } => v,
            _ => id,
        }
    }
}
