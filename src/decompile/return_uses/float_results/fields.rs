//! The floating-point registers an instruction names, for the CPUs whose
//! floating-point arithmetic the lift leaves out: an `add.d` is an instruction
//! that may do anything there, and its own fields say what it writes.

use crate::{mips64, power, sparc};

/// A CPU whose text never shows the floating-point result register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cpu {
    Mips(mips64::Variant),
    Power(power::Variant),
    Sparc,
}

/// Whether an instruction reads the first floating-point result register, and
/// whether it writes it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Named {
    pub reads: bool,
    pub writes: bool,
}

impl Cpu {
    pub fn of(architecture: &str) -> Option<Self> {
        mips64::Variant::for_architecture(architecture)
            .map(Self::Mips)
            .or_else(|| power::Variant::for_architecture(architecture).map(Self::Power))
            .or_else(|| (architecture == sparc::SPARC64_ARCHITECTURE).then_some(Self::Sparc))
    }

    /// What the instruction does with the register: `None` for one that names
    /// no floating-point register at all.
    pub fn named(self, address: u64, bytes: &[u8]) -> Option<Named> {
        match self {
            Self::Mips(variant) => mips(&mips64::decode(variant, address, bytes)?),
            Self::Power(variant) => power(&power::decode(variant, address, bytes).0?),
            Self::Sparc => sparc64(&sparc::decode(sparc::Variant::Sparc64, address, bytes)?),
        }
    }
}

/// The registers among `operands`, each with whether it is the first result
/// register, and `target` among them the one that is written.
fn named(operands: impl Iterator<Item = Option<bool>>, target: Option<usize>) -> Option<Named> {
    let mut any = false;
    let mut found = Named::default();
    for (at, operand) in operands.enumerate() {
        let Some(own) = operand else {
            continue;
        };
        any = true;
        if Some(at) == target {
            found.writes |= own;
        } else {
            found.reads |= own;
        }
    }
    any.then_some(found)
}

fn mips(insn: &mips64::Insn) -> Option<Named> {
    use mips64::Op;
    let register = |op: &Op| match op {
        Op::Fpr(number) => Some(*number == 0),
        _ => None,
    };
    let memory = matches!(insn.ops[1], Op::Mem { .. } | Op::Index { .. });
    let target = match insn.name {
        "mtc1" | "dmtc1" | "mthc1" => Some(1),
        "mfc1" | "dmfc1" | "mfhc1" => None,
        // A comparison writes a condition, which is no register here.
        name => {
            let stores = memory && name.starts_with('s');
            (!stores && register(&insn.ops[0]).is_some()).then_some(0)
        }
    };
    named(insn.ops.iter().map(register), target)
}

fn power(insn: &power::Insn) -> Option<Named> {
    use power::Op;
    // The first 32 vector-scalar registers hold the floating-point ones.
    let register = |op: &Op| match op {
        Op::F(number) | Op::Vs(number) => Some(*number == 1),
        _ => None,
    };
    let operands = insn.operands();
    let stores = ["st", "pst", "psq_st"]
        .iter()
        .any(|name| insn.mnemonic.starts_with(name));
    let first = operands.first().and_then(register);
    let target = (!stores && first.is_some()).then_some(0);
    named(operands.iter().map(register), target)
}

fn sparc64(insn: &sparc::Insn) -> Option<Named> {
    use sparc::decode::Op;
    let register = |op: &Op| match op {
        Op::F(number) => Some(*number == 0),
        _ => None,
    };
    let operands = insn.operands();
    let last = operands.len().checked_sub(1)?;
    let compares = insn.mnemonic.starts_with("fcmp");
    let target = (!compares && register(&operands[last]).is_some()).then_some(last);
    named(operands.iter().map(register), target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fields_of_an_instruction_say_which_registers_it_writes() {
        const READS: Option<Named> = Some(Named {
            reads: true,
            writes: false,
        });
        const WRITES: Option<Named> = Some(Named {
            reads: false,
            writes: true,
        });
        const BOTH: Option<Named> = Some(Named {
            reads: true,
            writes: true,
        });
        const OTHER: Option<Named> = Some(Named {
            reads: false,
            writes: false,
        });
        let rows = [
            ("mips32", 0x462c_6000, "add.d $f0, $f12, $f12", WRITES),
            ("mips32", 0x4620_0000, "add.d $f0, $f0, $f0", BOTH),
            ("mips32", 0x462c_6500, "add.d $f20, $f12, $f12", OTHER),
            ("mips32", 0xd480_0008, "ldc1 $f0, 8($a0)", WRITES),
            ("mips32", 0xf480_0008, "sdc1 $f0, 8($a0)", READS),
            ("mips32", 0x4480_0000, "mtc1 $zero, $f0", WRITES),
            ("mips32", 0x4402_0000, "mfc1 $v0, $f0", READS),
            ("mips32", 0x4620_603c, "c.lt.d $f12, $f0", READS),
            ("mips32", 0x2442_0001, "addiu $v0, $v0, 1", None),
            ("ppc64", 0xfc21_082a, "fadd f1, f1, f1", BOTH),
            ("ppc64", 0xfc20_1090, "fmr f1, f2", WRITES),
            ("ppc64", 0xc823_0008, "lfd f1, 8(r3)", WRITES),
            ("ppc64", 0xd823_0008, "stfd f1, 8(r3)", READS),
            (
                "ppc_espresso",
                0xe024_dff8,
                "psq_l f1, -8(r4), 1, 5",
                WRITES,
            ),
            (
                "ppc_espresso",
                0xf024_dff8,
                "psq_st f1, -8(r4), 1, 5",
                READS,
            ),
            (
                "ppc_espresso",
                0xf424_dff8,
                "psq_stu f1, -8(r4), 1, 5",
                READS,
            ),
            (
                "ppc_espresso",
                0x1024_2d8e,
                "psq_stx f1, r4, r5, 1, 3",
                READS,
            ),
            (
                "ppc_espresso",
                0x1024_2dce,
                "psq_stux f1, r4, r5, 1, 3",
                READS,
            ),
            ("ppc64", 0xfc01_1000, "fcmpu cr0, f1, f2", READS),
            ("ppc64", 0x7c23_0066, "mfvsrd r3, vs1", READS),
            ("ppc64", 0x7c23_0166, "mtvsrd vs1, r3", WRITES),
            ("ppc64", 0x3863_0001, "addi r3, r3, 1", None),
            ("sparcv9", 0x81a0_0840, "faddd %f0, %f0, %f0", BOTH),
            ("sparcv9", 0x81a0_0042, "fmovd %f2, %f0", WRITES),
            ("sparcv9", 0xc11a_2008, "ldd [%o0+8], %f0", WRITES),
            ("sparcv9", 0xc13a_2008, "std %f0, [%o0+8]", READS),
            ("sparcv9", 0x81a8_0a42, "fcmpd %fcc0, %f0, %f2", READS),
            ("sparcv9", 0x9002_2001, "add %o0, 1, %o0", None),
        ];
        for (architecture, word, text, wanted) in rows {
            let cpu = Cpu::of(architecture).expect(architecture);
            let word: u32 = word;
            assert_eq!(cpu.named(0x1000, &word.to_be_bytes()), wanted, "{text}");
        }
        for architecture in ["x86_64", "aarch64", "arm", "mipsel", "sparc", "riscv64"] {
            assert_eq!(Cpu::of(architecture), None, "{architecture}");
        }
    }
}
