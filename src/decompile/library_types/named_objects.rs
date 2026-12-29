//! Semantic bit 115 (`PassSet::NAMED_OBJECTS`): a frame object declared with
//! the structure that known prototypes say its address points to
//! (`struct stat64 var_a0; stat64(rdi, &var_a0);`), with the members the
//! target's tables know (`objects`).
//!
//! The type is an inference from the calls: a callee whose prototype takes
//! `struct stat64 *` is given the address of one. It is applied when
//!
//! - at least one call with a known prototype names the structure at the
//!   object's first byte, and no known prototype names another type there,
//!   but for a pointer to its first member (`localtime(&tv.tv_sec)`). A
//!   `void *` or `char *` parameter says nothing, nor does a type callers
//!   cast to (`struct sockaddr *`) or a pointer to the first of an array
//!   (`poll`);
//! - the structure's size is known and the object lies below the return
//!   address. A type that states its size (`STARTUPINFOW.cb`) needs a store
//!   of that size and no other;
//! - every load and store that touches the object's bytes lies inside it and
//!   can be one of the structure: whole members, a copy or clear of several,
//!   or a read inside one. Nothing straddles its ends;
//! - every other address inside it that is used as a value is where a member
//!   starts, and its addresses are only accessed, passed, kept, compared or,
//!   at an array member, indexed.
//!
//! Anything else leaves the object as the layers below print it.

use std::collections::BTreeMap;

use super::super::calls::RecoveredCall;
use super::super::emit::terminator_operands;
use super::super::hir::{IntrinsicDef, Op, Target as CallTarget, ValueId};
use super::super::protos::{self, DataModel, TypeKind, TypeRef};
use super::super::readable_text::StackBuffer;
use super::objects::{self, Object, Target, VA_LIST};
use super::{CallSig, K, Mapping, Pass, To, TyClass};
use crate::ir::{BinaryOp, CallConvention};

/// The objects one function may declare.
const MAX_OBJECTS: usize = 64;

/// A frame object and its type.
#[derive(Debug, Clone)]
pub struct NamedObject {
    /// Bytes from the entry stack pointer (negative).
    pub offset: i64,
    pub object: &'static Object,
    pub target: Target,
    /// The callees that name it, in call order.
    pub via: Vec<String>,
    /// The argument of the first of them.
    pub role: String,
    /// Every frame address inside it, with its offset in it.
    pub values: Vec<(ValueId, i64)>,
}

impl NamedObject {
    pub fn end(&self) -> i64 {
        self.offset + i64::from(self.object.size)
    }
}

/// What one parameter says about the object its argument points to.
enum Says {
    Nothing,
    /// The structure or union with this tag.
    Object(&'static str),
    /// A number of this many bytes, which may be the first member
    /// (`localtime(&tv.tv_sec)`).
    Number(u8),
    /// Another type.
    Other,
}

/// What every call says about the frame object at one offset.
struct Claim {
    tag: &'static str,
    via: Vec<String>,
    role: String,
}

/// The claims on one offset.
#[derive(Default)]
struct Claims {
    object: Option<Claim>,
    numbers: Vec<u8>,
    /// Two prototypes disagree.
    conflict: bool,
}

/// What a declared parameter type says.
fn declared(ty: TypeRef, model: DataModel) -> Says {
    let resolved = ty.resolved();
    if matches!(resolved.kind(), TypeKind::VaList) {
        return Says::Object(VA_LIST);
    }
    let TypeKind::Pointer { pointee, .. } = resolved.kind() else {
        // An array parameter is the first of several.
        return Says::Nothing;
    };
    match pointee.resolved().kind() {
        TypeKind::Struct(tag) | TypeKind::Union(tag) if objects::is_generic(tag) => Says::Nothing,
        TypeKind::Struct(tag) | TypeKind::Union(tag) => Says::Object(tag),
        TypeKind::Void => Says::Nothing,
        TypeKind::Int(kind) => match kind.bytes(model) {
            // `char *`: text or any bytes.
            1 => Says::Nothing,
            bytes => Says::Number(bytes),
        },
        _ => Says::Other,
    }
}

/// What a parameter of the hand-written tables says.
fn known(ty: &K) -> Says {
    match ty {
        K::P(_, To::Struct(layout)) => Says::Object(layout.tag),
        K::P(_, To::Opaque("")) => Says::Nothing,
        _ => Says::Other,
    }
}

impl Pass<'_> {
    /// The prototype of a call and how its arguments line up. Call recovery
    /// asks for none on 32-bit x86, whose calls take their count from the
    /// import's declaration or from code, so a call of an import there is
    /// looked up by the import's name, and must pass the arguments its
    /// declaration has.
    fn object_signature(&self, call: &RecoveredCall) -> Option<(CallSig, Mapping)> {
        if let Some((signature, mapping, _)) = self.signature(call) {
            return Some((signature, mapping));
        }
        if !matches!(call.convention, Some(CallConvention::I386(_))) {
            return None;
        }
        let (library, name) = match (call.import, call.target) {
            (Some(import), _) => {
                let target = &self.function.imports.get(import as usize)?.target;
                (
                    target.library.text.clone(),
                    target.name.as_ref()?.text.clone(),
                )
            }
            (None, Some(address)) => {
                let thunk = self.callees.pe32_import_thunk(address)?;
                (thunk.library, thunk.name?)
            }
            _ => return None,
        };
        let row = protos::lookup(self.family?, Some(&library), &name)?.prototype;
        let count = row.param_count();
        let passed = call.args.len();
        (!row.is_unprototyped() && (passed == count || row.is_variadic() && passed > count))
            .then_some((CallSig::Proto(row), Mapping::ByIndex))
    }

    /// The frame objects known prototypes name, in frame order, without the
    /// `buffers` they replace.
    pub(super) fn named_objects(
        &self,
        target: Target,
        calls: &[(&RecoveredCall, Option<ValueId>)],
        buffers: &mut Vec<StackBuffer>,
    ) -> Vec<NamedObject> {
        let mut found = self.claimed_objects(target, calls);
        if found.is_empty() {
            return found;
        }
        if target == Target::LinuxX64 && self.callees.prototype(&super::C_LIBRARY_QUERY).is_some() {
            return Vec::new();
        }
        // An array a call gives a constant size (`memset(&st, 0, n)`) is the
        // object or part of it; a larger one is something else.
        let overlaps = |buffer: &StackBuffer, object: &NamedObject| {
            buffer.offset < object.end() && object.offset < buffer.offset + buffer.size as i64
        };
        found.retain(|object| {
            buffers.iter().all(|buffer| {
                !overlaps(buffer, object)
                    || buffer.offset >= object.offset
                        && buffer.offset + buffer.size as i64 <= object.end()
            })
        });
        self.check_objects(&mut found);
        // One inside another is a member of it (`&sa.sa_mask`); two that
        // only overlap are neither.
        let extents: Vec<(i64, i64)> = found
            .iter()
            .map(|object| (object.offset, object.end()))
            .collect();
        let mut index = 0;
        found.retain(|_| {
            let (start, end) = extents[index];
            let kept = extents.iter().enumerate().all(|(other, &(from, to))| {
                other == index || end <= from || to <= start || (start < from && to <= end)
            });
            index += 1;
            kept
        });
        found.truncate(MAX_OBJECTS);
        buffers.retain(|buffer| !found.iter().any(|object| overlaps(buffer, object)));
        found
    }

    /// The offsets every known prototype gives one structure of a known
    /// size.
    fn claimed_objects(
        &self,
        target: Target,
        calls: &[(&RecoveredCall, Option<ValueId>)],
    ) -> Vec<NamedObject> {
        let mut claims: BTreeMap<i64, Claims> = BTreeMap::new();
        for &(call, _) in calls {
            if !call
                .args
                .iter()
                .any(|arg| self.stack_offset(arg.value).is_some())
            {
                continue;
            }
            let Some((signature, mapping)) = self.object_signature(call) else {
                self.body_objects(call, &mut claims);
                continue;
            };
            let types = self.declared_parameters(signature);
            let (symbol, says): (&str, Vec<Says>) = match signature {
                CallSig::Proto(row) => (
                    row.symbol(),
                    row.params()
                        .map(|param| declared(param.ty, self.model))
                        .collect(),
                ),
                CallSig::Known(row) => (
                    row.name,
                    row.params.iter().map(|(_, ty)| known(ty)).collect(),
                ),
            };
            for (index, (says, (name, ty))) in says.into_iter().zip(&types).enumerate() {
                // A floating-point parameter takes no integer location: the
                // later ones are not where their index says.
                if mapping == Mapping::ByPlace
                    && matches!(ty.class, TyClass::Other)
                    && !matches!(says, Says::Object(VA_LIST))
                {
                    break;
                }
                let Some(offset) = self
                    .argument(call, mapping, index)
                    .and_then(|value| self.stack_offset(value))
                else {
                    continue;
                };
                if objects::takes_array(symbol, index) {
                    continue;
                }
                let tag = match says {
                    Says::Nothing => continue,
                    Says::Object(tag) => objects::library_tag(symbol, tag),
                    Says::Number(bytes) => {
                        claims.entry(offset).or_default().numbers.push(bytes);
                        continue;
                    }
                    Says::Other => {
                        claims.entry(offset).or_default().conflict = true;
                        continue;
                    }
                };
                let here = claims.entry(offset).or_default();
                let claim = here.object.get_or_insert_with(|| Claim {
                    tag,
                    via: Vec::new(),
                    role: match name {
                        Some(name) => format!("argument {index} ({name})"),
                        None => format!("argument {index}"),
                    },
                });
                here.conflict |= claim.tag != tag;
                if !claim.via.iter().any(|known| known == symbol) {
                    claim.via.push(symbol.to_owned());
                }
            }
        }
        claims
            .into_iter()
            .filter(|(_, claims)| !claims.conflict)
            .filter_map(|(offset, claims)| {
                let claim = claims.object?;
                let object = target.lookup(claim.tag)?;
                // A pointer to a number is one to the first member.
                let first = |&bytes: &u8| object.member(0, u16::from(bytes) * 8).is_some();
                if !claims.numbers.iter().all(first) {
                    return None;
                }
                (offset < 0 && offset + i64::from(object.size) <= 0).then(|| NamedObject {
                    offset,
                    object,
                    target,
                    via: claim.via,
                    role: claim.role,
                    values: Vec::new(),
                })
            })
            .collect()
    }

    /// The wrapper-pointer layer: the claims of a call no prototype types
    /// whose callee's own text reads a built-in structure pointer in an
    /// argument register (`library_types::BodySignature`), where the call
    /// passes a frame address.
    fn body_objects(&self, call: &RecoveredCall, claims: &mut BTreeMap<i64, Claims>) {
        if !self.wrapper_structs {
            return;
        }
        let Some(body) = self.body_of(call) else {
            return;
        };
        for (index, ty) in body.params.iter().enumerate() {
            let Some(tag) = ty.as_ref().and_then(|ty| ty.struct_tag()) else {
                continue;
            };
            let Some(offset) = self
                .argument(call, Mapping::ByPlace, index)
                .and_then(|value| self.stack_offset(value))
            else {
                continue;
            };
            let here = claims.entry(offset).or_default();
            let claim = here.object.get_or_insert_with(|| Claim {
                tag,
                via: Vec::new(),
                role: format!("argument {index}"),
            });
            here.conflict |= claim.tag != tag;
            if !claim.via.iter().any(|known| *known == body.name) {
                claim.via.push(body.name.clone());
            }
        }
    }

    /// Keep the objects every use of whose bytes and addresses agrees with
    /// the type, and collect their addresses.
    fn check_objects(&self, found: &mut Vec<NamedObject>) {
        let mut valid = vec![true; found.len()];
        // Whether a store states the size a sized type has.
        let mut stated: Vec<bool> = found.iter().map(|object| !object.object.sized).collect();
        for &id in &self.live {
            let value = self.value(id);
            let access = match value.op {
                Op::Load { addr, .. } => Some((addr, value.bits, None)),
                Op::Store { addr, v, .. } => Some((addr, self.value(v).bits, Some(v))),
                _ => None,
            };
            if let Some((address, bits, stored)) = access
                && let Some(start) = self.stack_offset(address)
            {
                let end = start + i64::from(bits.div_ceil(8));
                for (index, object) in found.iter().enumerate() {
                    if end <= object.offset || object.end() <= start {
                        continue;
                    }
                    if start < object.offset
                        || end > object.end()
                        || !object.object.admits(
                            (start - object.offset) as u32,
                            bits,
                            stored.is_some(),
                        )
                    {
                        valid[index] = false;
                    }
                    if object.object.sized
                        && start == object.offset
                        && let Some(stored) = stored
                    {
                        match self.value(stored).op {
                            Op::Const(constant) if constant.get() as u32 == object.object.size => {
                                stated[index] = true;
                            }
                            // The clear before the size is stored.
                            Op::Const(constant) if constant.get() == 0 => {}
                            _ => valid[index] = false,
                        }
                    }
                }
            }
            let Some(at) = self.stack_offset(id) else {
                continue;
            };
            for (index, object) in found.iter_mut().enumerate() {
                if at < object.offset || at >= object.end() || !valid[index] {
                    continue;
                }
                let within = at - object.offset;
                valid[index] = matches!(value.op, Op::Bin(..))
                    && self.object_address_uses(id, object.object, within as u32);
                object.values.push((id, within));
            }
        }
        // A frame address a block's end returns or hands on. What it only
        // records of the registers it leaves is not printed.
        let mut operands = Vec::new();
        for block in 0..self.function.blocks.len() {
            terminator_operands(self.function, self.table, block as u32, &mut operands);
            for operand in &operands {
                for (index, object) in found.iter().enumerate() {
                    if object.values.iter().any(|(value, _)| value == operand) {
                        valid[index] = false;
                    }
                }
            }
        }
        let mut index = 0;
        found.retain(|_| {
            let kept = valid[index] && stated[index];
            index += 1;
            kept
        });
    }

    /// Whether every reader of the frame address `id`, `within` bytes into
    /// an object, is one an address of that type has.
    fn object_address_uses(&self, id: ValueId, object: &Object, within: u32) -> bool {
        let starts = object.starts(within);
        // An address used as a value is the object's or a member's.
        let named = within == 0 || starts.is_some();
        self.users()
            .of(id)
            .iter()
            .all(|&user| match &self.value(user).op {
                Op::Load { addr, .. } => *addr == id,
                Op::Store { addr, v, .. } => (*addr == id && *v != id) || named,
                Op::Call(site) => {
                    named && !matches!(site.target, CallTarget::Indirect { value } if value == id)
                }
                Op::Cmp { .. } | Op::Flags { .. } | Op::Phi { .. } => named,
                Op::Intrinsic { name, .. } => {
                    named
                        && matches!(
                            self.function.intrinsics.get(*name as usize),
                            Some(IntrinsicDef::Effect { .. })
                        )
                }
                Op::Bin(BinaryOp::Add | BinaryOp::Subtract, ..) => {
                    self.stack_offset(user).is_some()
                        || object.members.is_empty()
                        || starts.is_some_and(|(member, _)| member.count > 1)
                }
                _ => false,
            })
    }
}
