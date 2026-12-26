//! Operands of AArch64 and ARM32 operations printed by their role.
//!
//! An effect intrinsic's inputs are the registers its instruction reads,
//! kept as a set in register-name order (`ssa_build::effect_access`). The
//! set alone does not say which register is the first operand, whether one
//! register is read as two operands, or that an operand is a constant.
//! Only the IR effect's own operands do, in the instruction's order; the
//! printers here read them from it.

use super::*;

impl Printer<'_> {
    /// The value an operation reads for `operand`, a whole or low part of
    /// a register among `reads`, with the bits the operand has.
    fn role_register(
        &self,
        operand: &IrValue,
        reads: &[crate::decompile::hir::VarId],
        args: &[ValueId],
    ) -> Option<(crate::decompile::hir::VarId, ValueId, u16)> {
        let IrValue::Read { location } = operand else {
            return None;
        };
        let Location::Register { slice } = location.as_ref() else {
            return None;
        };
        if slice.low_bit != 0 {
            return None;
        }
        reads
            .iter()
            .zip(args.iter())
            .find(|&(&var, _)| self.function.var_is(var, &slice.root))
            .map(|(&var, &arg)| (var, arg, u16::from(slice.bits)))
    }

    /// Print the low `bits` bits of `arg`, the part of its register an
    /// operand reads: the value itself when it is no wider.
    fn role_value(&mut self, line: &mut Line, arg: ValueId, bits: u16) {
        if self.bits(arg) > bits && is_standard(bits) {
            self.cast(line, arg, &type_name(bits));
            self.operand(line, arg, UNARY);
        } else {
            self.operand(line, arg, TERNARY + 1);
        }
    }

    /// `__float_<pred>(a, b, fpcr)` for the AArch64 comparison `compare`:
    /// the first operand, then the second or `0.0` for the compare with
    /// zero, each as the bits of its precision, then the FPCR. Printing
    /// the register set printed `fcmp d0, d1` and `fcmp d1, d0` alike, and
    /// `fcmp d0, #0.0` as `fcmp d0, d0`. An operand a register holds twice
    /// is printed twice; no call is folded inside these brackets
    /// (`condense`), so nothing runs twice.
    ///
    /// `false`, with nothing printed, when `compare` is not such a
    /// comparison; the caller then prints the inputs it lists.
    pub(super) fn float_compare_by_role(
        &mut self,
        line: &mut Line,
        id: ValueId,
        name: &str,
        compare: ValueId,
    ) -> bool {
        let function = self.function;
        let Op::Intrinsic { name: def, args } = &function.value(compare).op else {
            return false;
        };
        let Some(IntrinsicDef::Effect { effect, reads, .. }) =
            function.intrinsics.get(*def as usize)
        else {
            return false;
        };
        let Effect::Aarch64Float { op, operands, .. } = effect.as_ref() else {
            return false;
        };
        let [left, right] = operands.as_slice() else {
            return false;
        };
        if !op.is_unconditional_comparison() {
            return false;
        }
        let Some(left) = self.role_register(left, reads, args) else {
            return false;
        };
        let right = match right {
            IrValue::Constant { value: 0, .. } => None,
            register => match self.role_register(register, reads, args) {
                Some(right) => Some(right),
                None => return false,
            },
        };
        let value = function.value(id);
        self.token(line, name, TokenKind::Intrinsic, value.origin, value.basis);
        line.text.push('(');
        self.role_value(line, left.1, left.2);
        line.text.push_str(", ");
        match right {
            Some((_, arg, bits)) => self.role_value(line, arg, bits),
            None => self.token(line, "0.0", TokenKind::Literal, value.origin, value.basis),
        }
        // What the comparison reads besides its operands: the FPCR.
        for (&var, &arg) in reads.iter().zip(args.iter()) {
            if function.value(arg).class == Class::Mem
                || var == left.0
                || right.is_some_and(|(right, ..)| var == right)
            {
                continue;
            }
            line.text.push_str(", ");
            self.operand(line, arg, TERNARY + 1);
        }
        line.text.push(')');
        true
    }

    /// Print the inputs of an ARM effect whose operands have roles the
    /// register set does not show: each operand as `src1=`, `src2=`... in
    /// the instruction's order (`value=` and `address=` for an exclusive
    /// store), a constant operand as its literal, then whatever else the
    /// effect reads by register name (`fpcr=`, `nzcv=`). Each operand is
    /// the whole register it is a part of; the intrinsic's name gives the
    /// width read. A register two operands read is printed for both.
    ///
    /// Naming the registers read printed `fdiv d0, d1, d2` and
    /// `fdiv d0, d2, d1` alike, `ccmp x0, #5, ...` like `ccmp x0, #7, ...`,
    /// and `stxr w2, x0, [x1]` like `stxr w2, x1, [x0]`.
    ///
    /// `false`, with nothing printed, when the effect has no such operands
    /// or one of them is not a register or a constant; the caller then
    /// prints the registers read.
    pub(super) fn effect_operands_by_role(
        &mut self,
        line: &mut Line,
        id: ValueId,
        effect: &Effect,
        reads: &[crate::decompile::hir::VarId],
        args: &[ValueId],
        hidden: &dyn Fn(crate::decompile::hir::VarId) -> bool,
    ) -> bool {
        enum Shown {
            Register(crate::decompile::hir::VarId, ValueId),
            Literal(String),
        }
        let Some(roles) = effect_roles(effect) else {
            return false;
        };
        let function = self.function;
        let mut shown = Vec::with_capacity(roles.len());
        for (key, operand, float) in roles {
            let owned;
            let operand = match operand {
                Role::Value(value) => value,
                Role::Slice(slice) => {
                    owned = IrValue::Read {
                        location: Box::new(Location::Register {
                            slice: slice.clone(),
                        }),
                    };
                    &owned
                }
            };
            let text = match operand {
                IrValue::Constant { value: 0, .. } if float => Shown::Literal("0.0".to_owned()),
                IrValue::Constant { value, .. } if *value < 10 => Shown::Literal(value.to_string()),
                IrValue::Constant { value, .. } => Shown::Literal(format!("{value:#x}")),
                register => match self.role_register(register, reads, args) {
                    Some((var, arg, _)) => Shown::Register(var, arg),
                    None => return false,
                },
            };
            shown.push((key, text));
        }
        let value = function.value(id);
        let mut first = true;
        for (key, text) in &shown {
            if !std::mem::replace(&mut first, false) {
                line.text.push_str(", ");
            }
            let _ = write!(line.text, "{key}=");
            match text {
                Shown::Register(_, arg) => self.operand(line, *arg, TERNARY + 1),
                Shown::Literal(text) => {
                    self.token(line, text, TokenKind::Literal, value.origin, value.basis)
                }
            }
        }
        for (&var, &arg) in reads.iter().zip(args.iter()) {
            if function.value(arg).class == Class::Mem
                || hidden(var)
                || shown
                    .iter()
                    .any(|(_, text)| matches!(text, Shown::Register(role, _) if *role == var))
            {
                continue;
            }
            line.text.push_str(", ");
            self.operand_label(line, &function.var_name(var));
            self.operand(line, arg, TERNARY + 1);
        }
        true
    }
}

/// An operand of an effect, as its IR gives it.
enum Role<'a> {
    Value(&'a IrValue),
    Slice(&'a RegisterSlice),
}

const SOURCES: [&str; 4] = ["src1", "src2", "src3", "src4"];

/// The operands of `effect` in the instruction's order, each with the key
/// it prints under and whether it is a floating-point operand, for the ARM
/// effects that read two or more operands in different roles. `None` for
/// every other effect, and for an address that is not one base register.
///
/// The lane-wise floating-point effects (`Effect::Aarch64VectorFloat`)
/// keep their register list: their operations of two operands are an
/// addition and a multiplication, and FMLA's accumulator is the register
/// the result's name gives.
fn effect_roles(effect: &Effect) -> Option<Vec<(&'static str, Role<'_>, bool)>> {
    fn base(address: &crate::ir::EffectiveAddress) -> Option<&RegisterSlice> {
        let parts: &crate::ir::EffectiveAddressParts = address;
        (parts.segment.is_none() && parts.index.is_none() && parts.displacement == 0)
            .then_some(parts.base.as_ref())
            .flatten()
    }
    match effect {
        Effect::Aarch64Float { operands, .. } if (2..=SOURCES.len()).contains(&operands.len()) => {
            Some(
                SOURCES
                    .iter()
                    .zip(operands)
                    .map(|(&key, operand)| (key, Role::Value(operand), true))
                    .collect(),
            )
        }
        Effect::Aarch64ConditionalCompare { left, right, .. } => Some(vec![
            ("src1", Role::Value(left), false),
            ("src2", Role::Value(right), false),
        ]),
        Effect::Aarch64Divide {
            dividend, divisor, ..
        } => Some(vec![
            ("src1", Role::Value(dividend), false),
            ("src2", Role::Value(divisor), false),
        ]),
        Effect::Aarch64StoreExclusive { value, address, .. } => Some(vec![
            ("value", Role::Value(value), false),
            ("address", Role::Slice(base(address)?), false),
        ]),
        Effect::StoreMemoryLanes {
            address, values, ..
        } if (2..=SOURCES.len()).contains(&values.len()) => {
            let mut roles: Vec<_> = SOURCES
                .iter()
                .zip(values)
                .map(|(&key, operand)| (key, Role::Value(operand), false))
                .collect();
            roles.push(("address", Role::Slice(base(address)?), false));
            Some(roles)
        }
        _ => None,
    }
}
