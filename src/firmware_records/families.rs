//! The chips UF2 family IDs name, by the list the format's authors keep
//! (`utils/uf2families.json` in microsoft/uf2). The processor is the chip's.
//! IDs that name no chip, or one whose processor is not certain, are absent.

/// Blocks for an address in flash whatever its partitions; no processor.
pub(crate) const RP2XXX_ABSOLUTE: u32 = 0xe48b_ff57;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cpu {
    CortexM,
    /// ARM9 or Cortex-A: starts in A32 state.
    Arm,
    RiscV,
    Xtensa,
    Avr,
    Mcs51,
}

impl Cpu {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::CortexM => "Cortex-M",
            Self::Arm => "32-bit ARM",
            Self::RiscV => "RISC-V",
            Self::Xtensa => "Xtensa",
            Self::Avr => "AVR",
            Self::Mcs51 => "8051",
        }
    }
}

/// The chip and its processor.
pub(crate) fn of(id: u32) -> Option<(&'static str, Cpu)> {
    let at = FAMILIES.binary_search_by_key(&id, |family| family.0).ok()?;
    let (_, chip, cpu) = FAMILIES[at];
    Some((chip, cpu))
}

/// By ID.
#[rustfmt::skip]
pub(super) const FAMILIES: &[(u32, &str, Cpu)] = &[
    (0x00ff_6919, "STM32L4", Cpu::CortexM),
    (0x0424_0bdf, "STM32L5", Cpu::CortexM),
    (0x06d1_097b, "STM32F411xC", Cpu::CortexM),
    (0x11de_784a, "BL702", Cpu::RiscV),
    (0x1657_3617, "ATmega32", Cpu::Avr),
    (0x1851_780a, "SAML21", Cpu::CortexM),
    (0x1b57_745f, "nRF52", Cpu::CortexM),
    (0x1c5f_21b0, "ESP32", Cpu::Xtensa),
    (0x1e1f_432d, "STM32L1", Cpu::CortexM),
    (0x202e_3a91, "STM32L0", Cpu::CortexM),
    (0x2146_0ff0, "STM32WL", Cpu::CortexM),
    (0x22e0_d6fc, "RTL8710B", Cpu::CortexM),
    (0x2abc_77ec, "LPC55", Cpu::CortexM),
    (0x2b88_d29c, "ESP32-C2", Cpu::RiscV),
    (0x2dc3_09c5, "STM32F411xE", Cpu::CortexM),
    (0x300f_5633, "STM32G0", Cpu::CortexM),
    (0x3101_f7c1, "ESP32-S31", Cpu::RiscV),
    (0x31d2_28c6, "GD32F350", Cpu::CortexM),
    (0x3327_26f6, "ESP32-H2", Cpu::RiscV),
    (0x3379_cfe2, "RTL8720D", Cpu::CortexM),
    (0x3d30_8e94, "ESP32-P4", Cpu::RiscV),
    (0x4b68_4d71, "BL618", Cpu::RiscV),
    (0x4c71_240a, "STM32G4", Cpu::CortexM),
    (0x4e8f_1c5d, "STM32H5", Cpu::CortexM),
    (0x4fb2_d5bd, "i.MX RT10xx", Cpu::CortexM),
    (0x51e9_03a8, "XR809", Cpu::CortexM),
    (0x53b8_0f00, "STM32F7", Cpu::CortexM),
    (0x540d_df62, "ESP32-C6", Cpu::RiscV),
    (0x5511_4460, "SAMD51", Cpu::CortexM),
    (0x5775_5a57, "STM32F4", Cpu::CortexM),
    (0x5a18_069b, "FX2", Cpu::Mcs51),
    (0x5d1a_0a2e, "STM32F2", Cpu::CortexM),
    (0x5ee2_1072, "STM32F1", Cpu::CortexM),
    (0x621e_937a, "nRF52833", Cpu::CortexM),
    (0x6478_24b6, "STM32F0", Cpu::CortexM),
    (0x675a_40b0, "BK7231U", Cpu::Arm),
    (0x68ed_2b88, "SAMD21", Cpu::CortexM),
    (0x699b_62ec, "CH32V2xx or CH32V3xx", Cpu::RiscV),
    (0x6a82_cc42, "BK7251", Cpu::Arm),
    (0x6b84_6188, "STM32F3", Cpu::CortexM),
    (0x6d09_22fa, "STM32F407", Cpu::CortexM),
    (0x6db6_6082, "STM32H7", Cpu::CortexM),
    (0x6f75_2678, "nRF52832xxAB", Cpu::CortexM),
    (0x70d1_6653, "STM32WB", Cpu::CortexM),
    (0x7272_1d4e, "nRF52832xxAA", Cpu::CortexM),
    (0x7410_520a, "MAX32690", Cpu::CortexM),
    (0x77d8_50c4, "ESP32-C61", Cpu::RiscV),
    (0x7b3e_f230, "BK7231N", Cpu::Arm),
    (0x7be8_976d, "RA4M1", Cpu::CortexM),
    (0x7d7a_66ef, "PY32F071", Cpu::CortexM),
    (0x7eab_61ed, "ESP8266", Cpu::Xtensa),
    (0x7f83_e793, "KL32L2", Cpu::CortexM),
    (0x820d_9a5f, "nRF52820", Cpu::CortexM),
    (0x8fb0_60fe, "STM32F407VG", Cpu::CortexM),
    (0x91d3_fd18, "MAX78002", Cpu::CortexM),
    (0x9517_422f, "RZ/A1LU", Cpu::Arm),
    (0x9af0_3e33, "GD32VF103", Cpu::RiscV),
    (0x9e0b_aa8a, "ESP32-H4", Cpu::RiscV),
    (0x9fff_d543, "RTL8710A", Cpu::CortexM),
    (0xa0c9_7b8e, "AT32F415", Cpu::CortexM),
    (0xada5_2840, "nRF52840", Cpu::CortexM),
    (0xb6dd_00af, "ESP32-H21", Cpu::RiscV),
    (0xbfdd_4eee, "ESP32-S2", Cpu::Xtensa),
    (0xc47e_5767, "ESP32-S3", Cpu::Xtensa),
    (0xd42b_a06c, "ESP32-C3", Cpu::RiscV),
    (0xd63f_8632, "MAX32650", Cpu::CortexM),
    (0xde12_70b7, "BL602", Cpu::RiscV),
    (0xe08f_7564, "RTL8720C", Cpu::CortexM),
    (0xe48b_ff56, "RP2040", Cpu::CortexM),
    (0xe48b_ff59, "RP2350 (secure Arm image)", Cpu::CortexM),
    (0xe48b_ff5a, "RP2350 (RISC-V image)", Cpu::RiscV),
    (0xe48b_ff5b, "RP2350 (non-secure Arm image)", Cpu::CortexM),
    (0xf0c3_0d71, "MAX32665", Cpu::CortexM),
    (0xf71c_0343, "ESP32-C5", Cpu::RiscV),
];
