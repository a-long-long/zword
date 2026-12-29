//! The printing half of the cast-types layer (`PassSet::CAST_TYPES`,
//! profile bit 34, over the array-types layer; docs/pseudocode-semantics.md
//! "Cast types"). The typing half is `inferred_types` (`Decl::Int64`).
//!
//! Every rule prints the same value as the profile below it, by C's own
//! conversions, with fewer casts:
//!
//! - **Zero extensions an idiom spells.** An insertion of a field at bit 0
//!   into zero (`(0 & m) | field`, printed `(uint64_t)field`) is the field
//!   zero-extended, so it reads as any unsigned extension does: where the
//!   low bits are read, as an operand of an unsigned comparison or of an
//!   operation C widens by itself. A chain of unsigned extensions is the
//!   innermost value whose printed type is exact: C converts it to the
//!   wider type by the same zero extension.
//! - **Sign extensions given to unsigned destinations.** The readable
//!   sign-extension idiom (`(uint64_t)(int32_t)x`) given to a variable,
//!   store, return or argument of its unsigned width is `(int32_t)x`: C
//!   converts the signed value to the destination by the same sign
//!   extension. Its `(int32_t)` is not printed when the value is already
//!   that signed type.
//! - **Promoted operands of signed comparisons.** An operand whose low bits
//!   print as an unsigned value narrower than `int` (or a non-negative
//!   `int` in a 64-bit comparison) needs no `(intN_t)` cast: C promotes it
//!   to a non-negative `int`, which is the signed number its zero-extended
//!   bits stand for.
//! - **Bitwise operations of narrower values.** The low M bits of an AND,
//!   OR or XOR of two values printed as unsigned (or non-negative) types
//!   narrower than M are the operation computed in that type: no bit above
//!   its width is set.
//!
//! What is no longer printed is still cited by an empty token.

use super::inferred::CTy;
use super::*;
use crate::decompile::inferred_types::Decl;

impl Printer<'_> {
    /// Whether the profile prints the layer.
    pub(super) fn casts(&self) -> bool {
        self.cast_types
    }

    /// The difference of two byte pointers given to a 64-bit unsigned
    /// destination: `p - q`, the bytes between them, which C converts to
    /// the destination by the same bits. False when `id` (printed in place,
    /// or `top`) is no such difference.
    pub(super) fn pointer_difference(
        &mut self,
        line: &mut Line,
        id: ValueId,
        m: u16,
        min: u8,
        top: bool,
    ) -> bool {
        if !self.cast_types || m != 64 || self.bits(id) != 64 {
            return false;
        }
        let value = self.function.value(id);
        let in_place = top || (self.tree.var(id).is_none() && !value.op.is_leaf());
        let Op::Bin(BinaryOp::Subtract, a, b) = value.op else {
            return false;
        };
        let bytes = |id: ValueId| self.typed_pointer(id) == Some(8);
        if !in_place || !(bytes(a) && bytes(b) || self.library_bytes(a, b)) {
            return false;
        }
        let parens = ADD < min;
        if parens {
            line.text.push('(');
        }
        self.pointer_ok = Some(a);
        self.operand(line, a, ADD);
        line.text.push(' ');
        self.token(line, "-", TokenKind::Operator, value.origin, value.basis);
        line.text.push(' ');
        self.pointer_ok = Some(b);
        self.operand(line, b, MULTIPLY);
        self.pointer_ok = None;
        if parens {
            line.text.push(')');
        }
        true
    }

    /// The pointer declaration of the slot or global `id` loads, when the
    /// layer declares it one (`inferred_types::Inferred::named_decls`).
    pub(super) fn named_slot_load(&self, id: ValueId) -> Option<Decl> {
        if !self.cast_types {
            return None;
        }
        let value = self.function.value(id);
        let Op::Load { addr, .. } = value.op else {
            return None;
        };
        let (index, _) = self.decls.named_access(addr, value.bits)?;
        self.decls.named_decls.get(&index).copied()
    }

    /// An insertion at bit 0 into a constant that keeps no bit outside the
    /// field, which the readable-text layer prints as the field converted
    /// (`(uint64_t)field`): the constant and the field. None for a constant
    /// field, which it prints as a literal.
    pub(super) fn zero_insert(&self, id: ValueId) -> Option<(ValueId, ValueId)> {
        if !self.readable_text {
            return None;
        }
        let value = self.function.value(id);
        let Op::Insert { lo: 0, into, v } = value.op else {
            return None;
        };
        if !matches!(value.bits, 32 | 64) || self.tree.var(into).is_some() {
            return None;
        }
        let base = self.constant(into)?;
        let width = self.bits(v);
        if !((is_standard(width) || width == 1) && width < value.bits) {
            return None;
        }
        let keep = mask(value.bits) & !mask(width);
        if base & keep != 0 || self.constant(v).is_some() {
            return None;
        }
        // A buffer address is printed as one, never as an insertion.
        if self.frame_address(id) {
            return None;
        }
        Some((into, v))
    }

    /// The value `id` extends without its sign, when it is an unsigned
    /// extension of a standard width (or one bit) or an insertion into
    /// zero ([`Printer::zero_insert`]).
    fn zext_link(&self, id: ValueId) -> Option<ValueId> {
        match self.function.value(id).op {
            Op::Ext { signed: false, v } => {
                let from = self.bits(v);
                ((is_standard(from) || from == 1) && !self.frame_address(id)).then_some(v)
            }
            Op::Insert { .. } => self.zero_insert(id).map(|(_, v)| v),
            Op::Extract { lo: 0, .. } => self.cut_of_extension(id),
            _ => None,
        }
    }

    /// The use-types layer: a cut, printed in place, of an extension
    /// printed in place back to the width of the value extended
    /// (`(uint32_t)(uint64_t)v` of a 32-bit `v`) is that value: the value
    /// extended. None for anything else.
    pub(super) fn cut_of_extension(&self, id: ValueId) -> Option<ValueId> {
        if !self.use_types {
            return None;
        }
        let Op::Extract { lo: 0, v } = self.function.value(id).op else {
            return None;
        };
        if self.tree.var(v).is_some() || self.frame_address(v) {
            return None;
        }
        let Op::Ext { v: x, .. } = self.function.value(v).op else {
            return None;
        };
        let bits = self.bits(id);
        (is_standard(bits) && self.bits(x) == bits).then_some(x)
    }

    /// The innermost value of the chain of unsigned extensions printed in
    /// place below `id` (itself printed as its operation) whose printed type
    /// is exact: C converts it by the same zero extension, so it is the
    /// number `id` stands for. None when no link has an exact type.
    pub(super) fn zext_root(&self, id: ValueId) -> Option<ValueId> {
        let mut link = self.zext_link(id)?;
        let mut root = None;
        loop {
            if self.printed_type(link, false).exact() {
                root = Some(link);
            }
            if self.tree.var(link).is_some() || self.function.value(link).op.is_leaf() {
                break;
            }
            match self.zext_link(link) {
                Some(next) => link = next,
                None => break,
            }
        }
        root
    }

    /// The value an inserted field `v` prints as without the field's
    /// widening cast: the innermost exact value of its chain of unsigned
    /// extensions, or `v` itself when its printed type is exact.
    pub(super) fn field_root(&self, v: ValueId) -> Option<ValueId> {
        if !self.cast_types {
            return None;
        }
        let in_place = self.tree.var(v).is_none() && !self.function.value(v).op.is_leaf();
        if in_place && let Some(root) = self.zext_root(v) {
            return Some(root);
        }
        self.printed_type(v, false).exact().then_some(v)
    }

    /// The links of the chain from `id` down to `root` are cited, the
    /// constant of an insertion with them; then `root` is printed.
    pub(super) fn print_zext_chain(
        &mut self,
        line: &mut Line,
        id: ValueId,
        root: ValueId,
        min: u8,
    ) {
        let mut link = id;
        while link != root {
            self.cite(line, link);
            if let Some((into, _)) = self.zero_insert(link) {
                self.cite(line, into);
            }
            if self.cut_of_extension(link).is_some()
                && let Op::Extract { v, .. } = self.function.value(link).op
            {
                self.cite(line, v);
            }
            match self.zext_link(link) {
                Some(next) => link = next,
                None => break,
            }
        }
        self.operand(line, root, min);
    }

    /// A signed comparison at `bits` reads `id` (`(intN_t)id`) as the
    /// value it prints at those low bits without the cast: an unsigned
    /// value narrower than `int` and than the comparison, which C promotes
    /// to a non-negative `int`; at 64 bits a non-negative `int` too.
    pub(super) fn promoted_nonnegative(&self, id: ValueId, bits: u16) -> bool {
        if !self.cast_types {
            return false;
        }
        match self.low(id, bits, false).1 {
            // Narrower than the comparison too: `(int8_t)` of a `uint8_t`
            // reads its top bit as the sign.
            CTy::U(width) => width < 32 && width < bits,
            CTy::S(width) => width == 32 && bits == 64,
            CTy::I(_) | CTy::Other => false,
        }
    }

    /// The readable sign-extension idiom given to an `m`-bit unsigned
    /// destination: `(int32_t)x` for `(uint64_t)(int32_t)x`. False when `id`
    /// (printed in place, or `top`) is no such idiom.
    pub(super) fn given_sign_extension(
        &mut self,
        line: &mut Line,
        id: ValueId,
        m: u16,
        top: bool,
    ) -> bool {
        let Some((extended, from)) = self.given_idiom(id, m, top) else {
            return false;
        };
        self.sign_extension_text(line, id, extended, from, false);
        true
    }

    /// The value [`Self::given_sign_extension`] prints for `id`, with the
    /// width it is extended from.
    pub(super) fn given_idiom(&self, id: ValueId, m: u16, top: bool) -> Option<(ValueId, u16)> {
        if !self.cast_types || !self.readable_text {
            return None;
        }
        let in_place =
            top || (self.tree.var(id).is_none() && !self.function.value(id).op.is_leaf());
        if !in_place || self.bits(id) < m || self.frame_address(id) {
            return None;
        }
        let tree = self.tree;
        super::super::readable_text::sign_extension(self.function, id, |v| tree.var(v).is_some())
            .filter(|&(_, from)| from < m)
    }

    /// `(uintN_t)(intM_t)x` for the readable sign-extension idiom `id` of
    /// `extended` from `from` bits; without the first cast (cited) unless
    /// `outer`. The first cast cites the operation, the second the one
    /// inside it, and the values in between are cited where they are no
    /// longer printed. Under the layer, `(intM_t)` is cited instead where
    /// `x` already prints as that signed type.
    pub(super) fn sign_extension_text(
        &mut self,
        line: &mut Line,
        id: ValueId,
        extended: ValueId,
        from: u16,
        outer: bool,
    ) {
        let function = self.function;
        let value = function.value(id);
        let inner = match value.op {
            Op::Bin(_, inner, _) => inner,
            _ => id,
        };
        // `(intM_t)` reads the low M bits itself: a cut to them or an
        // unsigned extension of a value at least that wide in between
        // needs no cast of its own.
        let mut skipped = Vec::new();
        let mut shown = extended;
        loop {
            let next = match function.value(shown).op {
                Op::Extract { lo: 0, v } | Op::Ext { signed: false, v } => v,
                _ => break,
            };
            let width = self.bits(next);
            if self.tree.var(shown).is_some() || !is_standard(width) || width < from {
                break;
            }
            skipped.push(shown);
            shown = next;
        }
        if outer {
            self.cast(line, id, &type_name(value.bits));
        } else {
            self.cite(line, id);
        }
        let signed = !outer && self.cast_types && self.signed_already(shown, from);
        if signed {
            self.cite(line, inner);
        } else {
            self.cast(line, inner, &format!("int{from}_t"));
        }
        if let Op::Bin(_, a, b) = function.value(inner).op {
            for operand in [a, b] {
                if operand != extended && self.tree.var(operand).is_none() {
                    self.cite(line, operand);
                }
            }
        }
        for link in skipped {
            self.cite(line, link);
        }
        if signed {
            self.signed_operand(line, shown, from);
        } else {
            self.operand(line, shown, UNARY);
        }
    }

    /// The use-types layer: a constant printed as the address of a named
    /// datum, given to a typed pointer, is that address as it is: `&name`,
    /// without the integer cast a value read needs. False when `id` is no
    /// such constant.
    pub(super) fn data_address_pointer(
        &mut self,
        line: &mut Line,
        id: ValueId,
        operation: bool,
    ) -> bool {
        if !self.use_types || (!operation && self.tree.var(id).is_some()) {
            return false;
        }
        let value = self.function.value(id);
        if !matches!(value.op, Op::Const(_)) {
            return false;
        }
        let Some(shown) = self.calls.constants.get(id) else {
            return false;
        };
        if shown.shape != super::super::literals::Shape::Name {
            return false;
        }
        let Some(bare) =
            crate::decompile::inferred_types::bare_data_address(&shown.text, value.bits)
        else {
            return false;
        };
        let bare = bare.to_owned();
        let comment = shown.comment.clone();
        let (kind, entity) = super::super::literals::token_of(shown);
        self.token_with(
            line,
            &bare,
            kind,
            value.origin,
            value.basis.weakest(Basis::Assumed),
            entity,
            None,
        );
        line.text.push_str(&comment);
        true
    }

    /// The operand of a negation (`-x`, or `0 - x` with a literal 0).
    fn negated(&self, id: ValueId) -> Option<ValueId> {
        match self.function.value(id).op {
            Op::Neg(x) => Some(x),
            Op::Bin(BinaryOp::Subtract, zero, x)
                if zero != x
                    && self.tree.var(zero).is_none()
                    && self.calls.constants.get(zero).is_none()
                    && self.constant(zero) == Some(0) =>
            {
                Some(x)
            }
            _ => None,
        }
    }

    /// The use-types layer: a negation of a negation printed in place
    /// (`0 - (0 - x)`, `-(-x)`) is `x` modulo 2^N: the inner negation and
    /// the value negated.
    pub(super) fn double_negation(&self, id: ValueId) -> Option<(ValueId, ValueId)> {
        if !self.use_types {
            return None;
        }
        let value = self.function.value(id);
        if value.class != Class::Int || self.readable_idiom(id) {
            return None;
        }
        let inner = self.negated(id)?;
        if self.tree.var(inner).is_some() || self.function.value(inner).op.is_leaf() {
            return None;
        }
        let x = self.negated(inner)?;
        (self.bits(inner) == value.bits && self.bits(x) == value.bits).then_some((inner, x))
    }

    /// Cite a negation `double_negation` does not print: the operation and
    /// its literal 0.
    pub(super) fn cite_negation_on(&mut self, line: &mut Line, id: ValueId) {
        self.cite(line, id);
        if let Op::Bin(BinaryOp::Subtract, zero, _) = self.function.value(id).op {
            self.cite(line, zero);
        }
    }

    /// The folds of the use-types layer, printed in place of the
    /// operation `id`: a double negation as the value negated. False when
    /// none applies.
    pub(super) fn folded_operation(&mut self, line: &mut Line, id: ValueId, min: u8) -> bool {
        let Some((inner, x)) = self.double_negation(id) else {
            return false;
        };
        self.cite_negation_on(line, id);
        self.cite_negation_on(line, inner);
        self.operand(line, x, min);
        true
    }

    /// The use-types layer: a lane of a constant repeated across a value
    /// (`__repeat_lane_lane_bits64_128(0)`) is the constant it makes, when
    /// that fits a literal. False when `id` is no such repetition.
    pub(super) fn repeated_constant(&mut self, line: &mut Line, id: ValueId) -> bool {
        if !self.use_types {
            return false;
        }
        let function = self.function;
        let value = function.value(id);
        let Op::Intrinsic { name, args } = &value.op else {
            return false;
        };
        let Some(IntrinsicDef::Value {
            op: crate::decompile::hir::ValueOp::RepeatLane { lane_bits },
        }) = function.intrinsics.get(*name as usize)
        else {
            return false;
        };
        let [lane] = args.as_ref() else {
            return false;
        };
        let lane_bits = *lane_bits;
        if lane_bits == 0
            || lane_bits > value.bits
            || value.bits % lane_bits != 0
            || self.tree.var(*lane).is_some()
            || self.calls.constants.get(*lane).is_some()
        {
            return false;
        }
        let Some(constant) = self.constant(*lane) else {
            return false;
        };
        let part = constant & mask(lane_bits);
        let mut whole = 0u128;
        for index in 0..value.bits / lane_bits {
            whole |= part << (index * lane_bits);
        }
        if whole > u128::from(u64::MAX) {
            return false;
        }
        self.cite(line, *lane);
        self.token(
            line,
            &literal(whole),
            TokenKind::Literal,
            value.origin,
            value.basis,
        );
        true
    }

    /// The use-types layer: a 64-bit literal (no name, no variable) printed
    /// with the `ull` suffix, which makes it an unsigned 64-bit number as
    /// `(uint64_t)` does. False when `id` is none or `bits` is not 64.
    pub(super) fn unsigned_literal(&mut self, line: &mut Line, id: ValueId, bits: u16) -> bool {
        if !self.use_types
            || bits != 64
            || self.tree.var(id).is_some()
            || self.calls.constants.get(id).is_some()
        {
            return false;
        }
        let Some(constant) = self.constant(id) else {
            return false;
        };
        let value = self.function.value(id);
        let text = format!("{}ull", literal(constant));
        self.token(line, &text, TokenKind::Literal, value.origin, value.basis);
        true
    }

    /// The use-types layer: the count of a shift masked to the width
    /// (`(n & 0x3f)`) needs only its low bits, so an unsigned extension of
    /// an integer printed in place is the value extended (cited). Returns
    /// what to print as the count.
    pub(super) fn masked_count(&mut self, line: &mut Line, count: ValueId) -> ValueId {
        if !self.use_types || self.tree.var(count).is_some() {
            return count;
        }
        let Op::Ext { signed: false, v } = self.function.value(count).op else {
            return count;
        };
        let integer = matches!(
            self.printed_type(v, false),
            CTy::U(_) | CTy::S(_) | CTy::I(_)
        );
        if !is_standard(self.bits(v)) || !integer || self.readable_idiom(count) {
            return count;
        }
        self.cite(line, count);
        v
    }
}
