use iced_x86::FlowControl;
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{DecodeError, InstDecoder, Instruction, Opcode, Operand, SizeCode};

pub(crate) const INSTRUCTION_BYTES: usize = 4;

pub(crate) fn is_aarch64(architecture: &str) -> bool {
    matches!(architecture, "aarch64" | "aarch64_ilp32")
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Instruction, DecodeError> {
    // A64 instruction fetches are always little-endian. An ELF data byte
    // order flag does not change the order of these instruction bytes.
    InstDecoder::default().decode(&mut U8Reader::new(bytes))
}

/// A V2 fileset member has a distinct identity from a V1 view of the same
/// bytes. Keep the original spelling for every previously supported image,
/// including images that declare arm64e.x1 themselves.
#[derive(Clone, Copy)]
pub(crate) enum X1Decoder {
    Original,
    Fileset,
}

impl X1Decoder {
    pub(crate) fn for_image(image: &crate::image::Image) -> Option<Self> {
        if image.is_fileset_x1_view() {
            Some(Self::Fileset)
        } else {
            image.is_arm64e_x1().then_some(Self::Original)
        }
    }

    pub(crate) fn decode(self, bytes: &[u8]) -> crate::analysis::DecodedInstruction {
        use crate::analysis::DecodedInstruction;
        let mut decoded = decode_x1(bytes);
        // yaxpeax-arm 0.4 takes just four bits of Rt for MSR (register).
        // Bit 4 selects X16 through X30 and XZR. The immediate form has
        // different operands. The graph codec keeps its original predictor.
        if matches!(self, Self::Fileset)
            && let DecodedInstruction::Aarch64(Ok(i), INSTRUCTION_BYTES) = &mut decoded
            && i.opcode == Opcode::MSR
            && let [
                Operand::SystemReg(_),
                Operand::Register(SizeCode::X, rt),
                ..,
            ] = &mut i.operands
        {
            *rt = u16::from(bytes[0] & 31);
        }
        decoded
    }
}

/// One A64 word of arm64e.x1 code: the encodings of `crate::aarch64_ext`
/// first, then the vendored decoder, whose reading of the PC-relative
/// PAuth_LR forms is corrected.
pub(crate) fn decode_x1(bytes: &[u8]) -> crate::analysis::DecodedInstruction {
    use crate::analysis::DecodedInstruction;
    if let Ok(word) = <[u8; INSTRUCTION_BYTES]>::try_from(bytes) {
        let word = u32::from_le_bytes(word);
        if let Some(instruction) = crate::aarch64_ext::decode(word) {
            return DecodedInstruction::Aarch64Ext(instruction);
        }
        if let Some(instruction) = crate::aarch64_ext::corrected(word) {
            return DecodedInstruction::Aarch64(Ok(instruction), INSTRUCTION_BYTES);
        }
    }
    DecodedInstruction::Aarch64(decode(bytes), bytes.len())
}

pub(crate) fn flow(instruction: &Instruction) -> Option<FlowControl> {
    Some(match instruction.opcode {
        Opcode::B | Opcode::Bcc(14..=15) | Opcode::BCcc(14..=15) => {
            FlowControl::UnconditionalBranch
        }
        Opcode::BL => FlowControl::Call,
        Opcode::Bcc(_)
        | Opcode::BCcc(_)
        | Opcode::CBZ
        | Opcode::CBNZ
        | Opcode::TBZ
        | Opcode::TBNZ => FlowControl::ConditionalBranch,
        Opcode::BR | Opcode::BRAA | Opcode::BRAAZ | Opcode::BRAB | Opcode::BRABZ => {
            FlowControl::IndirectBranch
        }
        Opcode::BLR | Opcode::BLRAA | Opcode::BLRAAZ | Opcode::BLRAB | Opcode::BLRABZ => {
            FlowControl::IndirectCall
        }
        Opcode::RET
        | Opcode::RETAA
        | Opcode::RETAB
        | Opcode::RETAASPPC
        | Opcode::RETABSPPC
        | Opcode::RETAASPPCR
        | Opcode::RETABSPPCR => FlowControl::Return,
        // Exception return may transfer to a different instruction stream.
        Opcode::ERET | Opcode::ERETAA | Opcode::ERETAB | Opcode::DRPS => {
            FlowControl::IndirectBranch
        }
        Opcode::UDF
        | Opcode::SVC
        | Opcode::HVC
        | Opcode::SMC
        | Opcode::BRK
        | Opcode::HLT
        | Opcode::DCPS1
        | Opcode::DCPS2
        | Opcode::DCPS3 => FlowControl::Exception,
        Opcode::Invalid => return None,
        _ => FlowControl::Next,
    })
}

pub(crate) fn direct_target(address: u64, instruction: &Instruction) -> Option<u64> {
    instruction.operands.iter().find_map(|operand| {
        if let Operand::PCOffset(offset) = operand {
            Some(address.wrapping_add_signed(*offset))
        } else {
            None
        }
    })
}

/// A canonical frame record, optionally preceded by landing-pad and PAC hints.
/// This is speculative entry evidence, independent of the decoder. In
/// arm64e.x1 code (`arm64e_x1`) the return address may also be signed with
/// the FEAT_PAuth_LR forms PACIASPPC and PACIBSPPC, which arm64e.x1
/// functions use where arm64e functions use PACIASP and PACIBSP.
pub(crate) fn frame_sequence(bytes: &[u8], arm64e_x1: bool) -> Option<usize> {
    fn word(bytes: &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
    }

    let mut frame = 0;
    if matches!(word(bytes)?, 0xd503245f | 0xd50324df) {
        frame += INSTRUCTION_BYTES;
    }
    let sign = word(&bytes[frame..])?;
    if matches!(sign, 0xd503233f | 0xd503237f)
        || (arm64e_x1 && matches!(sign, 0xdac1a3fe | 0xdac1a7fe))
    {
        frame += INSTRUCTION_BYTES;
    }
    let save = word(&bytes[frame..])?;
    let setup = word(&bytes[frame + INSTRUCTION_BYTES..])?;
    // STP x29, x30, [sp, #-offset]!; MOV x29, sp
    (save & 0xffe0_7fff == 0xa9a0_7bfd && setup == 0x9100_03fd).then_some(frame)
}

#[cfg(test)]
mod arm64e_x1_tests {
    use super::*;
    use crate::analysis::{DecodedInstruction, InstructionDecoder, InstructionSet};

    fn decoded(word: u32, address: u64, x1: bool) -> DecodedInstruction {
        let bytes = word.to_le_bytes();
        InstructionDecoder::new(InstructionSet::Aarch64, &bytes, address)
            .with_arm64e_x1(x1)
            .decode()
    }

    #[test]
    fn the_x1_decoder_reads_what_the_vendored_one_rejects() {
        // smax x10, x9, x10; addpt x27, x26, x8, lsl #3; cbgt x3, x2, $-0x4
        for word in [0x9aca_612a_u32, 0x9a08_2f5b, 0xf402_3fe3] {
            assert!(matches!(
                decoded(word, 0x1000, false),
                DecodedInstruction::Aarch64(Err(_), 4)
            ));
            assert!(matches!(
                decoded(word, 0x1000, true),
                DecodedInstruction::Aarch64Ext(_)
            ));
        }
        let mut formatter = None;
        let smax = decoded(0x9aca_612a, 0x1000, true);
        assert_eq!(smax.flow(), Some(FlowControl::Next));
        assert_eq!(smax.text(&mut formatter), "smax x10, x9, x10");
        // CMPBR is a conditional branch with a direct target.
        let branch = decoded(0xf402_3fe3, 0x1000, true);
        assert_eq!(branch.flow(), Some(FlowControl::ConditionalBranch));
        assert_eq!(branch.direct_target(0x1000), Some(0x0ffc));
        // A word both decoders read is decoded alike.
        let add = 0x8b08_0020;
        assert_eq!(
            decoded(add, 0x1000, true).text(&mut formatter),
            decoded(add, 0x1000, false).text(&mut formatter)
        );
    }

    #[test]
    fn pauth_lr_offsets_and_xzr_are_corrected_on_x1_only() {
        let mut formatter = None;
        // retabsppc $-0x238 (objdump); the vendored decoder reads the
        // offset as -((0xffff - imm16) << 2).
        let retab = decoded(0x5520_11df, 0x4000, true);
        assert_eq!(retab.flow(), Some(FlowControl::Return));
        assert_eq!(retab.direct_target(0x4000), Some(0x4000 - 0x238));
        assert_ne!(
            decoded(0x5520_11df, 0x4000, false).direct_target(0x4000),
            Some(0x4000 - 0x238)
        );
        // autibsppcr xzr
        let text = decoded(0xdac1_97fe, 0x4000, true).text(&mut formatter);
        assert!(text.ends_with("xzr"), "{text}");
        let text = decoded(0xdac1_97fe, 0x4000, false).text(&mut formatter);
        assert!(text.ends_with("sp"), "{text}");
    }

    fn fileset_word(word: u32) -> DecodedInstruction {
        let bytes = word.to_le_bytes();
        InstructionDecoder::new(InstructionSet::Aarch64, &bytes, 0x1000)
            .with_x1_decoder(Some(X1Decoder::Fileset))
            .decode()
    }

    #[test]
    fn only_fileset_x1_uses_all_five_bits_of_msr_rt() {
        let mut formatter = None;
        for (base, system) in [(0xd510_0000, "s2_0_c0_c0_0"), (0xd51b_4220, "s3_3_c4_c2_1")] {
            for rt in 0..32 {
                let word = base | rt;
                let historical = format!("msr {system}, x{}", rt & 15);
                for x1 in [false, true] {
                    assert_eq!(decoded(word, 0x1000, x1).text(&mut formatter), historical);
                }
                let register = if rt == 31 {
                    "xzr".to_owned()
                } else {
                    format!("x{rt}")
                };
                let instruction = fileset_word(word);
                assert_eq!(
                    instruction.text(&mut formatter),
                    format!("msr {system}, {register}")
                );
                assert_eq!(instruction.flow(), Some(FlowControl::Next));
                assert_eq!(instruction.direct_target(0x1000), None);
            }
        }

        // MRS X19, DAIF and MSR DAIFSet, #15, plus SYS and SYSL with Rt = 19.
        for word in [0xd53b_4233, 0xd503_4fdf, 0xd50b_7b33, 0xd52b_7b33] {
            let original = decoded(word, 0x1000, true);
            assert!(matches!(original, DecodedInstruction::Aarch64(Ok(_), 4)));
            assert_eq!(
                fileset_word(word).text(&mut formatter),
                original.text(&mut formatter)
            );
        }
    }

    #[test]
    fn packed_msr_keeps_each_spelling_and_lifts_x19_in_both_views() -> anyhow::Result<()> {
        use crate::analysis::{Limits, analyze_function};
        use crate::image::{Image, fileset_starts};
        use crate::ir::{self, Aarch64SystemOp, Effect, Location, Value};
        use crate::{graph_codec, strings::fixtures};

        let scratch = fixtures::Scratch::new("fileset-msr");
        let (mut bytes, entry) = fileset_starts::tests::cssc_kernel(0xc000_000c);
        bytes[0x4000..0x4004].copy_from_slice(&0xd51b_4233_u32.to_le_bytes());
        let path = fixtures::write(&scratch.0, &bytes);
        let limits = Limits {
            max_instructions: 8,
            max_blocks: 4,
        };
        for (v2, text) in [
            (false, "msr s3_3_c4_c2_1, x3"),
            (true, "msr s3_3_c4_c2_1, x19"),
        ] {
            let image = Image::open_fileset(&path, 0, v2)?;
            let graph = analyze_function(&image, entry, limits)?;
            assert_eq!(graph.blocks[0].instructions[0].text, text);
            let packed = graph_codec::encode(&graph)?;
            // The existing predictor supplies the V1 text. Only the new
            // register spelling requires a literal.
            assert_eq!(packed.text, if v2 { text.as_bytes() } else { &[] });
            let saved = graph_codec::decode(
                &packed.structure,
                &packed.bytes,
                &packed.text,
                &packed.extra,
            )?;
            assert!(graph_codec::same_graph(&saved, &graph, true));
            let instruction = ir::lift_aarch64_record(
                &saved,
                &saved.blocks[0].instructions[0],
                ir::AARCH64_SYSTEM_IR_SCHEMA_VERSION,
            );
            assert_eq!(instruction.status, ir::LiftStatus::Exact);
            assert!(matches!(
                instruction.effects.as_slice(),
                [Effect::Aarch64System {
                    op: Aarch64SystemOp::WriteRegister,
                    name,
                    source: Some(Value::Read { location }),
                    ..
                }] if name == "daif" && matches!(location.as_ref(),
                    Location::Register { slice } if slice.root == "x19" && slice.bits == 64)
            ));
        }
        Ok(())
    }

    #[test]
    fn fileset_msr_names_the_callee_output_in_either_view_order() -> anyhow::Result<()> {
        use crate::analysis::{
            AnalysisProfile, AnalysisStatus, Limits, analyze_function_with_profile,
        };
        use crate::image::fileset_starts;
        use crate::strings::{fixtures::Scratch, import_fixture};
        use crate::{fileset_view, native_view, store};

        let (mut bytes, entry) = fileset_starts::tests::cssc_kernel(0xc000_000c);
        let target = entry + 0x1000;
        // Grow the first executable segment and its section for the caller.
        let segment = 0x1000 + 32 + 72;
        for at in [segment + 32, segment + 48, segment + 72 + 40] {
            bytes[at..at + 8].copy_from_slice(&20_u64.to_le_bytes());
        }
        let caller = [
            0xa9bf_7bfd_u32, // stp x29, x30, [sp, #-16]!
            0x9400_03ff,     // bl target
            0xd51b_4233,     // msr daif, x19 (the caller's only use of x19)
            0xa8c1_7bfd,     // ldp x29, x30, [sp], #16
            0xd65f_03c0,     // ret
        ];
        for (slot, word) in bytes[0x4000..0x4014].chunks_exact_mut(4).zip(caller) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        // The callee sets X19 to 1 and returns with X3 unchanged.
        bytes[0x5000..0x5004].copy_from_slice(&0xd280_0033_u32.to_le_bytes());
        let limits = Limits {
            max_instructions: 16,
            max_blocks: 4,
        };
        for order in [[false, true], [true, false]] {
            let scratch = Scratch::new("fileset-msr-call");
            let root = &scratch.0;
            let id = import_fixture(root, &bytes);
            let parent = store::open_snapshot(root, &id)?;
            for v2 in order {
                let view = if v2 {
                    fileset_view::select(root, &parent, &id, 0)?.0
                } else {
                    let mut descriptor = b"ZWFSV001".to_vec();
                    descriptor.extend_from_slice(id.as_bytes());
                    descriptor.extend_from_slice(&0_u64.to_le_bytes());
                    native_view::publish(root, &descriptor)?
                };
                assert_eq!(view.binary_id, fileset_view::view_id(&id, 0, v2)?);
                let image = native_view::ImageSource::resolve_in_store(root, &view.path)?.open()?;
                assert_eq!(image.is_fileset_x1_view(), v2);
                let expected = if v2 {
                    vec![
                        format!("callee writes: 0x{target:x} x19"),
                        format!("callee overwrites preserved: 0x{target:x} x19"),
                    ]
                } else {
                    vec![format!("callee preserves: 0x{target:x} x3")]
                };
                // v117/v198 sweeps and direct function analysis.
                for profile in [
                    AnalysisProfile::PreMachoUnwindRows,
                    AnalysisProfile::Current,
                ] {
                    let graph =
                        analyze_function_with_profile(&image, entry, limits, profile, None)?;
                    assert_eq!(
                        graph.status,
                        AnalysisStatus::Complete,
                        "{:?}",
                        graph.warnings
                    );
                    assert_eq!(graph.instruction_count, caller.len());
                    assert_eq!(graph.call_targets, [target]);
                    let warnings: Vec<_> = graph
                        .warnings
                        .into_iter()
                        .filter(|s| s.starts_with("callee "))
                        .collect();
                    assert_eq!(warnings, expected, "v2={v2}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn a_pac_lr_signed_frame_is_entry_evidence_in_x1_code_only() {
        let frame = |sign: u32| -> Vec<u8> {
            [sign, 0xa9bf_7bfd, 0x9100_03fd]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect()
        };
        assert_eq!(frame_sequence(&frame(0xd503_237f), false), Some(4));
        assert_eq!(frame_sequence(&frame(0xd503_237f), true), Some(4));
        for sign in [0xdac1_a3fe, 0xdac1_a7fe] {
            assert_eq!(frame_sequence(&frame(sign), true), Some(4));
            assert_eq!(frame_sequence(&frame(sign), false), None);
        }
    }
}
