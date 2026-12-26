//! The printing half of the named-objects layer (semantic profiles with
//! `PassSet::NAMED_OBJECTS`, bit 115; docs/pseudocode-semantics.md): a frame
//! object of a type a library's prototypes name (`library_types::
//! named_objects`).
//!
//! - The type is defined first in the function's body, whole and the same in every
//!   function (`objects::Object::definition`). The object is declared once,
//!   `struct stat64 var_a0;`, and its address is `&var_a0` (`var_d8` for a
//!   `va_list`, an array in C), or `&var_a0.m` where a member starts.
//! - An access of a whole scalar member is `var_a0.st_mode`, and a read of
//!   its low part is that member cut. A store of 0 to several whole members
//!   is a store of 0 to each. A signed member read as an unsigned number
//!   keeps a cast to its own width, and one that is a pointer is converted
//!   each way.
//! - Any other access states its offset:
//!   `*(uint64_t*)((uint8_t*)&var_a0 + 8)`. Nothing invents a member the
//!   tables do not hold.

use super::*;
use crate::decompile::library_types::objects::{Kind as MemberKind, Member, Object};

/// The members one store of 0 is printed as a store to each of.
const MAX_CLEARED: usize = 8;

impl Printer<'_> {
    /// The named object the frame address `id`, printed where it is read,
    /// lies in: its place among the declared ones and the offset in it.
    pub(super) fn object_address(&self, id: ValueId) -> Option<(usize, &'static Object, u32)> {
        if self.objects.is_empty() || self.tree.var(id).is_some() {
            return None;
        }
        self.types?.object(id)
    }

    /// Whether `id` prints as the name of a stack buffer or of a named
    /// object, or an address in one.
    pub(super) fn frame_address(&self, id: ValueId) -> bool {
        self.types.and_then(|types| types.buffer(id)).is_some() || self.object_address(id).is_some()
    }

    /// The scalar member of a named object that an access of `bits` at
    /// `address` reads or writes whole.
    pub(super) fn object_member(&self, address: ValueId, bits: u16) -> Option<&'static Member> {
        let (_, object, offset) = self.object_address(address)?;
        Some(object.member(offset, bits)?.0)
    }

    /// The width of the signed member `id`, printed where it is read,
    /// loads.
    pub(super) fn signed_member(&self, id: ValueId) -> Option<u16> {
        if self.objects.is_empty() || self.tree.var(id).is_some() {
            return None;
        }
        let value = self.function.value(id);
        let Op::Load { addr, .. } = value.op else {
            return None;
        };
        (self.object_member(addr, value.bits)?.kind == MemberKind::Signed).then_some(value.bits)
    }

    /// Whether a store of `bits` at `address` gives a pointer its value.
    pub(super) fn pointer_member(&self, address: ValueId, bits: u16) -> bool {
        self.object_member(address, bits)
            .is_some_and(|member| member.kind == MemberKind::Pointer)
    }

    fn object_name(&mut self, line: &mut Line, id: ValueId, place: usize) {
        let value = self.function.value(id);
        let objects = self.objects;
        self.token_with(
            line,
            &objects[place].0,
            TokenKind::Local,
            value.origin,
            Basis::Assumed,
            None,
            None,
        );
    }

    /// `.st_mode`, `.c_cc[2]`, `->gp_offset`.
    fn member_name(
        &mut self,
        line: &mut Line,
        id: ValueId,
        object: &Object,
        member: &Member,
        element: Option<u32>,
    ) {
        self.field_name(line, id, object, member.name);
        if let Some(element) = element {
            let _ = write!(line.text, "[{element}]");
        }
    }

    fn field_name(&mut self, line: &mut Line, id: ValueId, object: &Object, name: &str) {
        let value = self.function.value(id);
        line.text.push_str(if object.array { "->" } else { "." });
        self.token(line, name, TokenKind::Field, value.origin, Basis::Assumed);
    }

    /// The integer members a store of 0 of `bits` at `offset` writes whole,
    /// when it writes two or more and no other byte.
    fn cleared_members(
        &self,
        store: ValueId,
        object: &'static Object,
        offset: u32,
        bits: u16,
    ) -> Vec<(&'static Member, u32)> {
        // One store that orders the others is not shown as several.
        let zero = self.function.memory_order(store).is_none()
            && matches!(self.function.value(store).op, Op::Store { v, .. }
            if self.tree.var(v).is_none()
                && matches!(self.function.value(v).op, Op::Const(c) if c.get() == 0));
        let mut members = Vec::new();
        let end = offset + u32::from(bits / 8);
        let mut at = offset;
        while zero && at < end && members.len() < MAX_CLEARED {
            let Some((member, element)) = object.starts(at).filter(|(member, _)| {
                matches!(member.kind, MemberKind::Unsigned | MemberKind::Signed)
                    && at + member.bytes <= end
            }) else {
                break;
            };
            members.push((member, element));
            at += member.bytes;
        }
        if at != end || members.len() < 2 {
            members.clear();
        }
        members
    }

    /// An address in a named object.
    pub(super) fn print_object_address(&mut self, line: &mut Line, id: ValueId, min: u8) -> bool {
        let Some((place, object, offset)) = self.object_address(id) else {
            return false;
        };
        if offset == 0 {
            if !object.array {
                line.text.push('&');
            }
            self.object_name(line, id, place);
            return true;
        }
        if let Some((member, element)) = object.starts(offset) {
            // An array's name is the address of its first element.
            let decays = member.count > 1 && element == 0;
            if !decays {
                line.text.push('&');
            }
            self.object_name(line, id, place);
            let index = (member.count > 1 && !decays).then_some(element);
            // The start of a structure inside it is that structure
            // (`&local_88.rcPaint`), but for the times, whose seconds are
            // what `localtime` and its like take.
            let outer = member
                .name
                .rsplit_once('.')
                .filter(|(outer, inner)| {
                    !inner.starts_with("tv_") && object.begins(outer) == Some(offset)
                })
                .map(|(outer, _)| outer);
            match outer {
                Some(outer) => self.field_name(line, id, object, outer),
                None => self.member_name(line, id, object, member, index),
            }
            return true;
        }
        let parens = ADD < min;
        if parens {
            line.text.push('(');
        }
        self.object_bytes(line, id, place, object, offset);
        if parens {
            line.text.push(')');
        }
        true
    }

    /// `(uint8_t*)&var_a0 + 0x19`.
    fn object_bytes(
        &mut self,
        line: &mut Line,
        id: ValueId,
        place: usize,
        object: &Object,
        offset: u32,
    ) {
        self.cast(line, id, "uint8_t*");
        if !object.array {
            line.text.push('&');
        }
        self.object_name(line, id, place);
        line.text.push_str(" + ");
        let value = self.function.value(id);
        self.token(
            line,
            &literal(u128::from(offset)),
            TokenKind::Literal,
            value.origin,
            value.basis,
        );
    }

    /// The load or store `id` of `bits` in a named object. False when
    /// `address` is in none.
    pub(super) fn object_dereference(
        &mut self,
        line: &mut Line,
        id: ValueId,
        bits: u16,
        address: ValueId,
    ) -> bool {
        let Some((place, object, offset)) = self.object_address(address) else {
            return false;
        };
        let load = matches!(self.function.value(id).op, Op::Load { .. });
        let bare = self.bare_member.take() == Some(id);
        // A pointer kept in a typed variable.
        let pointer = self.decls.pointer_loads.get(&id).copied();
        if let Some((member, element)) = object.member(offset, bits) {
            if let Some(width) = pointer {
                let name = ShortText::formatted(format_args!("uint{width}_t *"));
                self.cast(line, id, &name);
            } else if load
                && (member.kind == MemberKind::Pointer
                    || (member.kind == MemberKind::Signed && !bare))
            {
                self.cast(line, id, &type_name(bits));
            }
            self.object_name(line, address, place);
            let element = (member.count > 1).then_some(element);
            self.member_name(line, id, object, member, element);
            return true;
        }
        if load
            && pointer.is_none()
            && let Some((member, element)) = object.starts(offset).filter(|(member, _)| {
                matches!(member.kind, MemberKind::Unsigned | MemberKind::Signed)
                    && member.bytes * 8 > u32::from(bits)
                    && is_standard(bits)
            })
        {
            self.cast(line, id, &type_name(bits));
            self.object_name(line, address, place);
            let element = (member.count > 1).then_some(element);
            self.member_name(line, id, object, member, element);
            return true;
        }
        let cleared = self.cleared_members(id, object, offset, bits);
        if !cleared.is_empty() {
            for (index, (member, element)) in cleared.into_iter().enumerate() {
                if index > 0 {
                    line.text.push_str(" = ");
                }
                self.object_name(line, address, place);
                let element = (member.count > 1).then_some(element);
                self.member_name(line, id, object, member, element);
            }
            return true;
        }
        let value = self.function.value(id);
        let text = match pointer {
            Some(width) => ShortText::formatted(format_args!("*(uint{width}_t **)")),
            None => ShortText::formatted(format_args!("*({}*)", type_name(bits))),
        };
        self.token(line, &text, TokenKind::Operator, value.origin, value.basis);
        if offset == 0 {
            if !object.array {
                line.text.push('&');
            }
            self.object_name(line, address, place);
        } else {
            line.text.push('(');
            self.object_bytes(line, address, place, object, offset);
            line.text.push(')');
        }
        true
    }

    /// The value a store gives to a pointer member, as a pointer.
    pub(super) fn give_pointer_member(&mut self, line: &mut Line, v: ValueId) {
        let null = self.tree.var(v).is_none()
            && matches!(self.function.value(v).op, Op::Const(c) if c.get() == 0);
        if null {
            self.operand(line, v, TERNARY);
            return;
        }
        self.cast(line, v, "void*");
        if !self.code_designator(line, v) {
            self.pointer_ok = Some(v);
            self.operand(line, v, UNARY);
            self.pointer_ok = None;
        }
    }

    /// The declarations of the named objects, one to a line.
    pub(super) fn object_declarations(&mut self, lines: &mut Vec<Line>) {
        let objects = self.objects;
        for (name, spelling) in objects {
            let mut line = self.line(1);
            self.token(
                &mut line,
                spelling,
                TokenKind::Type,
                EMPTY_ORIGIN,
                Basis::Assumed,
            );
            line.text.push(' ');
            self.token(
                &mut line,
                name,
                TokenKind::Local,
                EMPTY_ORIGIN,
                Basis::Assumed,
            );
            line.text.push(';');
            lines.push(line);
        }
    }
}

/// The names and types of the named objects as the text declares them.
/// `frame_pointer` displays displacements from the frame pointer, as for
/// the other slots of the frame.
pub(super) fn named_objects(
    types: Option<&crate::decompile::library_types::Rendered<'_>>,
    frame_pointer: bool,
) -> Vec<(String, String)> {
    let Some(types) = types else {
        return Vec::new();
    };
    types
        .objects()
        .map(|object| {
            let name = if frame_pointer && object.offset < -8 {
                format!("var_{:x}", (object.offset + 8).unsigned_abs())
            } else {
                format!("local_{:x}", object.offset.unsigned_abs())
            };
            (name, object.object.spelling())
        })
        .collect()
}
