//! A32 encodings the instruction decoder rejects as a whole class, read
//! far enough to know their length and flow (`DecodeProfile::System`):
//!
//! - the coprocessor instructions with a condition (Arm ARM A5.6): `MCR`,
//!   `MRC`, `MCRR`, `MRRC`, `CDP`, `LDC` and `STC` on coprocessors other
//!   than 10 and 11 (the floating-point and SIMD encodings, read elsewhere).
//!   None of them changes the PC; the coprocessor state they read and write
//!   (CP15 system control, caches, TLBs) is outside the registers the
//!   analysis tracks. `MRC` to R15 writes the APSR flags.
//! - `SVC #imm24`: an exception, as the decoder gives the T32 form.
//! - a return with a condition (`BXcc LR`, `POPcc {..., pc}`,
//!   `LDRcc PC, [SP], #4`, `MOVcc PC, LR`): a conditional branch whose
//!   taken path returns. The analysis gives that path the address of the
//!   same return without the condition, whose execution is the same return
//!   (`Decoded::a32_return_word`).
//! - `MOV` and `MVN` of a register shifted by a register (`LSL`, `LSR`,
//!   `ASR`, `ROR Rd, Rm, Rs`; the decoder takes the data-processing class
//!   with a register shift except these two), which write Rd and continue.
//! - the barriers `DMB`, `DSB` and `ISB` (unconditional), which continue.
//! - `CPS` and `CLREX` (unconditional), which continue; under
//!   `DecodeProfile::RawFrames` and `DecodeProfile::RawHints` only. `CPS` may
//!   change the mode, and with it which SP and LR the registers are.
//! - the media instructions (Arm ARM A5.4): parallel add and subtract,
//!   packing, unpacking, saturation, reversal, signed multiplies and
//!   divides, `USAD8`, and the bitfield instructions. Each writes general
//!   registers and continues; one that names the PC as a destination is
//!   unpredictable and keeps no flow. `UDF` is an exception.
//!
//! Everything else in these classes stays rejected.

use iced_x86::FlowControl;

use super::{Extension, condition_suffix, core_register};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `MCR`, `MRC`, `MCRR`, `MRRC`, `CDP`, `LDC` or `STC`.
    Coprocessor(Coprocessor),
    SupervisorCall,
    Media(&'static str),
    Undefined,
    /// A return with a condition; the decoder's own text names it.
    ConditionalReturn,
    /// `MOV` (`invert` false) or `MVN` of a register shifted by a register.
    RegisterShift {
        invert: bool,
    },
    /// `DSB`, `DMB` or `ISB` with its option.
    Barrier(&'static str),
    /// `CPS`, `CPSIE` or `CPSID`, with or without a mode.
    ProcessorState,
    ClearExclusive,
    /// The `NOP` hint with the condition always (`arm32::A32_NOP`), under
    /// `DecodeProfile::Frames` only.
    Nop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coprocessor {
    Mcr,
    Mrc,
    Mcrr,
    Mrrc,
    Cdp,
    Ldc,
    Stc,
}

const PC: u32 = 15;

pub(super) fn decode(word: u32) -> Option<Extension> {
    let condition = word >> 28;
    if condition == 15 {
        return barrier(word)
            .map(|name| Extension::A32System(Kind::Barrier(name), word, FlowControl::Next));
    }
    let next = |kind| Some(Extension::A32System(kind, word, FlowControl::Next));
    let unpredictable = Some(Extension::Unsupported);
    if condition != 14 && conditional_return(word) {
        return Some(Extension::A32System(
            Kind::ConditionalReturn,
            word,
            FlowControl::ConditionalBranch,
        ));
    }
    // MOV and MVN (register-shifted register): cond 000 11x1 S 0000 Rd Rs
    // 0 type 1 Rm.
    if word & 0x0fa0_0090 == 0x01a0_0010 {
        let registers = [(word >> 12) & 15, (word >> 8) & 15, word & 15];
        if (word >> 16) & 15 != 0 || registers.contains(&PC) {
            return unpredictable;
        }
        return next(Kind::RegisterShift {
            invert: word & 0x0040_0000 != 0,
        });
    }
    match (word >> 25) & 7 {
        0b011 if word & 0x10 != 0 => {
            let (name, destinations) = media(word)?;
            if name == "udf" {
                return (condition == 14).then_some(Extension::A32System(
                    Kind::Undefined,
                    word,
                    FlowControl::Exception,
                ));
            }
            if destinations.iter().any(|&rd| rd == PC) {
                return unpredictable;
            }
            next(Kind::Media(name))
        }
        0b111 if word & 0x0100_0000 != 0 => (condition == 14).then_some(Extension::A32System(
            Kind::SupervisorCall,
            word,
            FlowControl::Exception,
        )),
        0b110 | 0b111 => {
            let coprocessor = (word >> 8) & 15;
            if coprocessor & 0b1110 == 0b1010 {
                return None;
            }
            let op1 = (word >> 20) & 0x3f;
            let rt = (word >> 12) & 15;
            let rt2 = (word >> 16) & 15;
            let kind = match op1 {
                0b00_0100 | 0b00_0101 => {
                    if rt == PC || rt2 == PC || (op1 & 1 == 1 && rt == rt2) {
                        return unpredictable;
                    }
                    if op1 & 1 == 0 {
                        Coprocessor::Mcrr
                    } else {
                        Coprocessor::Mrrc
                    }
                }
                0b00_0000 | 0b00_0001 => return None,
                _ if op1 & 0b10_0000 == 0 => {
                    // LDC and STC: P, U, D, W and L in op1; P=0 U=0 W=0 is
                    // the MCRR/MRRC space above or undefined.
                    if op1 & 1 == 0 {
                        Coprocessor::Stc
                    } else {
                        Coprocessor::Ldc
                    }
                }
                _ if word & 0x10 == 0 => Coprocessor::Cdp,
                _ if op1 & 1 == 0 => {
                    if rt == PC {
                        return unpredictable;
                    }
                    Coprocessor::Mcr
                }
                _ => Coprocessor::Mrc,
            };
            // A write back to the PC base is unpredictable.
            if matches!(kind, Coprocessor::Ldc | Coprocessor::Stc)
                && rt2 == PC
                && op1 & 0b00_0010 != 0
            {
                return unpredictable;
            }
            next(Kind::Coprocessor(kind))
        }
        _ => None,
    }
}

/// `CPS` (1111 0001 0000 imod M 0 0000000 AIF 0 mode) and `CLREX`. The forms
/// of `CPS` the architecture calls unpredictable keep no flow.
pub(super) fn processor_state(word: u32) -> Option<Extension> {
    let next = |kind| Some(Extension::A32System(kind, word, FlowControl::Next));
    if word == 0xf57f_f01f {
        return next(Kind::ClearExclusive);
    }
    if word & 0xfff1_fe20 != 0xf100_0000 {
        return None;
    }
    let (imod, changes_mode) = ((word >> 18) & 3, word & 0x2_0000 != 0);
    let (masks, mode) = ((word >> 6) & 7, word & 31);
    let defined = match imod {
        0 => changes_mode && masks == 0,
        1 => false,
        _ => masks != 0,
    };
    if !defined || !changes_mode && mode != 0 {
        return Some(Extension::Unsupported);
    }
    next(Kind::ProcessorState)
}

/// `DSB`, `DMB` or `ISB` (1111 0101 0111 1111 1111 0000 01op option).
pub(super) fn barrier(word: u32) -> Option<&'static str> {
    if word & 0xffff_ffc0 != 0xf57f_f040 {
        return None;
    }
    match (word >> 4) & 3 {
        0 => Some("dsb"),
        1 => Some("dmb"),
        2 => Some("isb"),
        _ => None,
    }
}

/// `BX LR`, `POP {..., pc}` (`LDMIA SP!` with the PC and without SP or
/// LR), `LDR PC, [SP], #4` or `MOV PC, LR`, whatever the condition field.
pub(super) fn conditional_return(word: u32) -> bool {
    let word = word & 0x0fff_ffff;
    word == 0x012f_ff1e
        || word == 0x049d_f004
        || word == 0x01a0_f00e
        || (word & 0x0fff_8000 == 0x08bd_8000 && word & 0x6000 == 0)
}

/// The mnemonic of a media instruction and the registers it writes.
fn media(word: u32) -> Option<(&'static str, [u32; 2])> {
    let op1 = (word >> 20) & 0x1f;
    let op2 = (word >> 5) & 7;
    let rd = (word >> 12) & 15;
    let high = (word >> 16) & 15;
    let rn = word & 15;
    let one = |name| Some((name, [rd, rd]));
    match op1 {
        // Parallel addition and subtraction, signed and unsigned.
        0b0_0001..=0b0_0011 | 0b0_0101..=0b0_0111 => {
            const NAMES: [[&str; 6]; 8] = [
                ["", "", "", "", "", ""],
                ["sadd16", "sasx", "ssax", "ssub16", "sadd8", "ssub8"],
                ["qadd16", "qasx", "qsax", "qsub16", "qadd8", "qsub8"],
                ["shadd16", "shasx", "shsax", "shsub16", "shadd8", "shsub8"],
                ["", "", "", "", "", ""],
                ["uadd16", "uasx", "usax", "usub16", "uadd8", "usub8"],
                ["uqadd16", "uqasx", "uqsax", "uqsub16", "uqadd8", "uqsub8"],
                ["uhadd16", "uhasx", "uhsax", "uhsub16", "uhadd8", "uhsub8"],
            ];
            let column = match op2 {
                0..=4 => op2,
                7 => 5,
                _ => return None,
            };
            one(NAMES[(op1 & 7) as usize][column as usize])
        }
        // Packing, unpacking, saturation and reversal.
        0b0_1000..=0b0_1111 => {
            let a = op1 & 7;
            let name = match (a, op2) {
                (0, 0 | 2 | 4 | 6) => "pkh",
                (_, 0 | 2 | 4 | 6) if a & 2 == 2 => {
                    if a & 4 == 0 {
                        "ssat"
                    } else {
                        "usat"
                    }
                }
                (0, 3) => extend("sxtab16", "sxtb16", high),
                (0, 5) => "sel",
                (2, 1) => "ssat16",
                (2, 3) => extend("sxtab", "sxtb", high),
                (3, 1) => "rev",
                (3, 3) => extend("sxtah", "sxth", high),
                (3, 5) => "rev16",
                (4, 3) => extend("uxtab16", "uxtb16", high),
                (6, 1) => "usat16",
                (6, 3) => extend("uxtab", "uxtb", high),
                (7, 1) => "rbit",
                (7, 3) => extend("uxtah", "uxth", high),
                (7, 5) => "revsh",
                _ => return None,
            };
            one(name)
        }
        // Signed multiplies and the divides.
        0b1_0000 | 0b1_0001 | 0b1_0011 | 0b1_0100 | 0b1_0101 => {
            let name = match (op1, op2 >> 1) {
                (0b1_0000, 0) => "smlad",
                (0b1_0000, 1) => "smlsd",
                (0b1_0001, 0) if op2 == 0 => "sdiv",
                (0b1_0011, 0) if op2 == 0 => "udiv",
                (0b1_0100, 0) => "smlald",
                (0b1_0100, 1) => "smlsld",
                (0b1_0101, 0) => "smmla",
                (0b1_0101, 3) => "smmls",
                _ => return None,
            };
            let long = op1 == 0b1_0100;
            Some((name, [high, if long { rd } else { high }]))
        }
        0b1_1000 if op2 == 0 => Some(("usad8", [high, high])),
        0b1_1010 | 0b1_1011 if op2 & 3 == 2 => one("sbfx"),
        0b1_1100 | 0b1_1101 if op2 & 3 == 0 => one(if rn == PC { "bfc" } else { "bfi" }),
        0b1_1110 | 0b1_1111 if op2 & 3 == 2 => one("ubfx"),
        0b1_1111 if op2 == 7 => Some(("udf", [0, 0])),
        _ => None,
    }
}

fn extend(adding: &'static str, plain: &'static str, rn: u32) -> &'static str {
    if rn == PC { plain } else { adding }
}

impl Kind {
    pub(super) fn text(self, word: u32) -> Option<String> {
        if self == Self::ConditionalReturn {
            return None;
        }
        Some(self.text_of(word))
    }

    fn text_of(self, word: u32) -> String {
        // The barriers have no condition field (1111).
        let suffix = condition_suffix(Some(((word >> 28) as u8).min(14)));
        let rd = core_register(((word >> 12) & 15) as u8);
        let rn = core_register(((word >> 16) & 15) as u8);
        let rm = core_register((word & 15) as u8);
        let coprocessor = (word >> 8) & 15;
        match self {
            Self::Coprocessor(Coprocessor::Mcr | Coprocessor::Mrc) => {
                let mnemonic = if word & 0x0010_0000 == 0 {
                    "mcr"
                } else {
                    "mrc"
                };
                let rt = if mnemonic == "mrc" && (word >> 12) & 15 == 15 {
                    "apsr_nzcv".to_owned()
                } else {
                    rd
                };
                format!(
                    "{mnemonic}{suffix} p{coprocessor}, #{}, {rt}, c{}, c{}, #{}",
                    (word >> 21) & 7,
                    (word >> 16) & 15,
                    word & 15,
                    (word >> 5) & 7
                )
            }
            Self::Coprocessor(kind @ (Coprocessor::Mcrr | Coprocessor::Mrrc)) => {
                let mnemonic = if kind == Coprocessor::Mcrr {
                    "mcrr"
                } else {
                    "mrrc"
                };
                format!(
                    "{mnemonic}{suffix} p{coprocessor}, #{}, {rd}, {rn}, c{}",
                    (word >> 4) & 15,
                    word & 15
                )
            }
            Self::Coprocessor(Coprocessor::Cdp) => format!(
                "cdp{suffix} p{coprocessor}, #{}, c{}, c{}, c{}, #{}",
                (word >> 20) & 15,
                (word >> 12) & 15,
                (word >> 16) & 15,
                word & 15,
                (word >> 5) & 7
            ),
            Self::Coprocessor(kind @ (Coprocessor::Ldc | Coprocessor::Stc)) => {
                let mnemonic = if kind == Coprocessor::Ldc {
                    "ldc"
                } else {
                    "stc"
                };
                let long = if word & 0x0040_0000 != 0 { "l" } else { "" };
                let sign = if word & 0x0080_0000 != 0 { "" } else { "-" };
                let offset = (word & 0xff) * 4;
                let address = match (word >> 24 & 1, word >> 21 & 1) {
                    (1, 0) => format!("[{rn}, #{sign}{offset}]"),
                    (1, _) => format!("[{rn}, #{sign}{offset}]!"),
                    (0, 1) => format!("[{rn}], #{sign}{offset}"),
                    _ => format!("[{rn}], {{{}}}", word & 0xff),
                };
                format!(
                    "{mnemonic}{long}{suffix} p{coprocessor}, c{}, {address}",
                    (word >> 12) & 15
                )
            }
            Self::SupervisorCall => format!("svc{suffix} #0x{:x}", word & 0x00ff_ffff),
            Self::RegisterShift { invert } => {
                let shift = ["lsl", "lsr", "asr", "ror"][((word >> 5) & 3) as usize];
                let flags = if word & 0x0010_0000 != 0 { "s" } else { "" };
                let rs = core_register(((word >> 8) & 15) as u8);
                if invert {
                    format!("mvn{flags}{suffix} {rd}, {rm}, {shift} {rs}")
                } else {
                    format!("{shift}{flags}{suffix} {rd}, {rm}, {rs}")
                }
            }
            Self::Barrier(name) => match word & 15 {
                15 => format!("{name} sy"),
                option => format!("{name} #{option}"),
            },
            Self::ProcessorState => {
                let mut text = match (word >> 18) & 3 {
                    2 => "cpsie ",
                    3 => "cpsid ",
                    _ => "cps",
                }
                .to_owned();
                for (bit, letter) in [(8, 'a'), (7, 'i'), (6, 'f')] {
                    if word >> bit & 1 != 0 {
                        text.push(letter);
                    }
                }
                if word & 0x2_0000 != 0 {
                    let comma = if text == "cps" { "" } else { "," };
                    text.push_str(&format!("{comma} #{}", word & 31));
                }
                text
            }
            Self::ClearExclusive => "clrex".to_owned(),
            Self::ConditionalReturn => String::new(),
            Self::Nop => "nop".to_owned(),
            Self::Undefined => format!("udf #{}", ((word >> 8) & 0xfff) << 4 | (word & 15)),
            Self::Media(name) => match name {
                "rev" | "rev16" | "revsh" | "rbit" | "sxtb" | "sxth" | "uxtb" | "uxth"
                | "sxtb16" | "uxtb16" => {
                    let rotation = (word >> 10) & 3;
                    let rotation = if rotation == 0 || name.starts_with('r') {
                        String::new()
                    } else {
                        format!(", ror #{}", rotation * 8)
                    };
                    format!("{name}{suffix} {rd}, {rm}{rotation}")
                }
                "sbfx" | "ubfx" => format!(
                    "{name}{suffix} {rd}, {rm}, #{}, #{}",
                    (word >> 7) & 31,
                    ((word >> 16) & 31) + 1
                ),
                "bfc" | "bfi" => {
                    let lsb = (word >> 7) & 31;
                    let width = ((word >> 16) & 31) + 1 - lsb.min(((word >> 16) & 31) + 1);
                    let source = if name == "bfi" {
                        format!("{rm}, ")
                    } else {
                        String::new()
                    };
                    format!("{name}{suffix} {rd}, {source}#{lsb}, #{width}")
                }
                "sdiv" | "udiv" => format!(
                    "{name}{suffix} {rn}, {rm}, {}",
                    core_register(((word >> 8) & 15) as u8)
                ),
                _ => format!("{name}{suffix} 0x{word:08x}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ArmMode, DecodeProfile, decode_with_profile};
    use iced_x86::FlowControl;

    fn decoded(word: u32, profile: DecodeProfile) -> super::super::Decoded {
        decode_with_profile(ArmMode::Arm, &word.to_le_bytes(), 0x6080_0300, profile)
    }

    #[test]
    fn coprocessor_media_and_svc_words_continue_under_the_system_profile_only() {
        // u-boot's reset path and common ARMv7-A compiler output.
        let cases: &[(u32, &str, FlowControl)] = &[
            (
                0xee11_0f10,
                "mrc p15, #0, r0, c1, c0, #0",
                FlowControl::Next,
            ),
            (
                0xee01_0f10,
                "mcr p15, #0, r0, c1, c0, #0",
                FlowControl::Next,
            ),
            (
                0xee07_0fd5,
                "mcr p15, #0, r0, c7, c5, #6",
                FlowControl::Next,
            ),
            (
                0xee10_1f10,
                "mrc p15, #0, r1, c0, c0, #0",
                FlowControl::Next,
            ),
            (0xec41_0f02, "mcrr p15, #0, r0, r1, c2", FlowControl::Next),
            (0xee00_0000, "cdp p0, #0, c0, c0, c0, #0", FlowControl::Next),
            (0xed90_1e00, "ldc p14, c1, [r0, #0]", FlowControl::Next),
            (0xe6ef_0070, "uxtb r0, r0", FlowControl::Next),
            (0xe6ff_3073, "uxth r3, r3", FlowControl::Next),
            (0xe6bf_2f32, "rev r2, r2", FlowControl::Next),
            (0xe7e7_0451, "ubfx r0, r1, #8, #8", FlowControl::Next),
            (0xe7c7_3010, "bfi r3, r0, #0, #8", FlowControl::Next),
            // u-boot's register-shifted moves and its barriers.
            (0xe1a0_231c, "lsl r2, r12, r3", FlowControl::Next),
            (0x11b0_0251, "asrsne r0, r1, r2", FlowControl::Next),
            (0xe1e0_0231, "mvn r0, r1, lsr r2", FlowControl::Next),
            (0xf57f_f05f, "dmb sy", FlowControl::Next),
            (0xf57f_f04f, "dsb sy", FlowControl::Next),
            (0xf57f_f06f, "isb sy", FlowControl::Next),
            (0xef00_0011, "svc #0x11", FlowControl::Exception),
            (0xe7f0_00f0, "udf #0", FlowControl::Exception),
            (0x08bd_8010, "", FlowControl::ConditionalBranch),
        ];
        for &(word, text, flow) in cases {
            let system = decoded(word, DecodeProfile::System);
            assert_eq!(system.len(), 4, "{word:08x}");
            assert_eq!(system.flow(), Some(flow), "{word:08x}");
            if !text.is_empty() {
                assert_eq!(system.text(), text, "{word:08x}");
            }
            for profile in [DecodeProfile::Parallel, DecodeProfile::Legacy] {
                assert!(decoded(word, profile).unknown_flow(), "{word:08x}");
            }
        }
        // Conditional returns: popeq {r4, pc}, bxne lr, ldrgt pc, [sp], #4,
        // movlt pc, lr. The taken path is the same return without the
        // condition; a pop that also loads LR, and an unconditional return,
        // are not.
        for word in [0x08bd_8010_u32, 0x112f_ff1e, 0xc49d_f004, 0xb1a0_f00e] {
            let system = decoded(word, DecodeProfile::System);
            assert_eq!(
                system.flow(),
                Some(FlowControl::ConditionalBranch),
                "{word:08x}"
            );
            assert_eq!(
                system.a32_return_word(),
                Some(word & 0x0fff_ffff | 0xe000_0000)
            );
            assert!(system.direct_target(0x1000).is_none());
            assert!(!system.text().is_empty());
        }
        for word in [0x08bd_c010_u32, 0xe8bd_8010, 0xe12f_ff1e] {
            assert_eq!(decoded(word, DecodeProfile::System).a32_return_word(), None);
        }
        // The PC as a destination, a conditional SVC, VFP coprocessors and
        // undefined media words keep no flow.
        for word in [
            0xee01_ff10_u32, // mcr p15, 0, pc, ...
            0xe6ef_f070,     // uxtb pc, r0
            0x0f00_0000,     // svceq
            0xe780_0030,     // undefined media
        ] {
            let system = decoded(word, DecodeProfile::System);
            assert!(system.flow() != Some(FlowControl::Next), "{word:08x}");
        }
        // The unconditional space is the decoder's own (MRC2).
        assert_eq!(
            decoded(0xfe11_0f10, DecodeProfile::System).flow(),
            decoded(0xfe11_0f10, DecodeProfile::Parallel).flow()
        );
    }

    /// The reset code of a raw image masks interrupts and changes modes. Both
    /// continue there; ELF code is read as it was.
    #[test]
    fn processor_state_changes_continue_in_raw_images_only() {
        for (word, text) in [
            (0xf10c_00c0_u32, "cpsid if"),
            (0xf108_0080, "cpsie i"),
            (0xf102_0013, "cps #19"),
            (0xf10e_00d2, "cpsid if, #18"),
            (0xf57f_f01f, "clrex"),
        ] {
            assert!(decoded(word, DecodeProfile::Hints).unknown_flow());
            for profile in [DecodeProfile::RawHints, DecodeProfile::RawFrames] {
                let raw = decoded(word, profile);
                assert_eq!(raw.flow(), Some(FlowControl::Next), "{word:08x}");
                assert_eq!(raw.text(), text);
            }
        }
        // Unpredictable: no mask bit, a mode without M, masks without imod,
        // imod 1, nothing at all. And SETEND, after which memory is read in
        // another byte order: nothing here follows that.
        for word in [
            0xf10c_0000_u32,
            0xf10c_00d3,
            0xf102_0093,
            0xf104_00c0,
            0xf100_0000,
            0xf101_0200,
        ] {
            let raw = decoded(word, DecodeProfile::RawHints);
            assert!(raw.unknown_flow(), "{word:08x}");
        }
        // MSR CPSR_c, from a register and as a constant, in both.
        for word in [0xe121_f000_u32, 0xe321_f0d3] {
            for profile in [DecodeProfile::Hints, DecodeProfile::RawHints] {
                let flow = decoded(word, profile).flow();
                assert_eq!(flow, Some(FlowControl::Next), "{word:08x}");
            }
        }
    }
}
