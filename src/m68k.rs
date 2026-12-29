//! Motorola 68000-family code: architectures `m68k` (the MC68000
//! instruction set) and `m68020` (with the MC68010 and MC68020 integer
//! additions), in raw images mapped at a load address (`raw_firmware`).
//!
//! Addresses are 32-bit values as the instructions form them. The MC68000
//! drives 24 address lines, so `$ffff8000` and `$00ff8000` name one byte
//! there; nothing here folds the two, and an image maps where its view
//! says.
//!
//! The decoder (`decode.rs`) is a pure function of the instruction words.
//! This module maps decoder flow to the analysis' control-flow kinds, keeps
//! a compact copy of each decode for the analysis' instruction stream, and
//! reads the exception vector table and the Sega Mega Drive ROM header.

use iced_x86::FlowControl;

#[path = "m68k/decode.rs"]
pub(crate) mod decode;

pub(crate) use decode::{Base, Cpu, Ea, Flow, Index, Indirect, Insn, Op, Size};

pub(crate) const M68000_ARCHITECTURE: &str = "m68k";
pub(crate) const M68020_ARCHITECTURE: &str = "m68020";
/// The same processors with the calls and returns read under the GCC
/// convention ([`Abi::Gcc`]).
pub(crate) const M68000_GCC_ARCHITECTURE: &str = "m68k_gcc";
pub(crate) const M68020_GCC_ARCHITECTURE: &str = "m68020_gcc";

/// The calling convention a view's code is read under. A raw image does
/// not say; the user does (`--abi`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Abi {
    /// No convention: a call may change every register and all memory, and
    /// a function may return in any register or in the condition codes.
    #[default]
    None,
    /// The System V convention GCC follows: arguments on the stack in
    /// 4-byte slots above the return address, a result in D0 (a pointer
    /// also in A0), D2-D7, A2-A6 and the stack pointer preserved, D0, D1,
    /// A0 and A1 scratch.
    Gcc,
}

impl Abi {
    pub(crate) fn for_architecture(architecture: &str) -> Option<Self> {
        match architecture {
            M68000_ARCHITECTURE | M68020_ARCHITECTURE => Some(Self::None),
            M68000_GCC_ARCHITECTURE | M68020_GCC_ARCHITECTURE => Some(Self::Gcc),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gcc => "gcc",
        }
    }

    pub(crate) fn for_name(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "gcc" => Some(Self::Gcc),
            _ => None,
        }
    }
}

/// The longest instruction: a 68020 `move` with two full-format operands.
pub(crate) const MAX_INSTRUCTION_BYTES: usize = 22;
/// One past the highest address.
pub(crate) const ADDRESS_SPACE_END: u64 = 1 << 32;

impl Cpu {
    pub(crate) fn for_architecture(architecture: &str) -> Option<Self> {
        match architecture {
            M68000_ARCHITECTURE | M68000_GCC_ARCHITECTURE => Some(Self::M68000),
            M68020_ARCHITECTURE | M68020_GCC_ARCHITECTURE => Some(Self::M68020),
            _ => None,
        }
    }

    /// The architecture name of this processor's code read under `abi`.
    pub(crate) fn architecture(self, abi: Abi) -> &'static str {
        match (self, abi) {
            (Self::M68000, Abi::None) => M68000_ARCHITECTURE,
            (Self::M68020, Abi::None) => M68020_ARCHITECTURE,
            (Self::M68000, Abi::Gcc) => M68000_GCC_ARCHITECTURE,
            (Self::M68020, Abi::Gcc) => M68020_GCC_ARCHITECTURE,
        }
    }
}

pub(crate) fn is_m68k(architecture: &str) -> bool {
    Cpu::for_architecture(architecture).is_some()
}

pub(crate) fn flow_control(flow: Flow) -> FlowControl {
    match flow {
        Flow::Next => FlowControl::Next,
        Flow::Branch => FlowControl::UnconditionalBranch,
        Flow::Conditional => FlowControl::ConditionalBranch,
        Flow::Call => FlowControl::Call,
        Flow::IndirectBranch => FlowControl::IndirectBranch,
        Flow::IndirectCall => FlowControl::IndirectCall,
        Flow::Return => FlowControl::Return,
        Flow::Trap => FlowControl::Exception,
    }
}

/// Decode the instruction at `address`. `None` for an odd address (an
/// instruction fetch there is an address error), an undecodable encoding,
/// missing words, or a direct transfer to an odd address.
pub(crate) fn decode(address: u64, bytes: &[u8], cpu: Cpu) -> Option<Insn> {
    if !address.is_multiple_of(2) || address >= ADDRESS_SPACE_END {
        return None;
    }
    let bytes = &bytes[..bytes.len().min(MAX_INSTRUCTION_BYTES)];
    let instruction = decode::decode(bytes, address as u32, cpu)?;
    instruction
        .target
        .is_none_or(|target| target.is_multiple_of(2))
        .then_some(instruction)
}

/// A compact copy of one decode for the analysis' instruction stream: the
/// instruction is decoded again from `raw` for its text.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Compact {
    raw: [u8; MAX_INSTRUCTION_BYTES],
    address: u32,
    target: Option<u32>,
    /// Bytes consumed: the instruction's length, 2 for an undecodable
    /// word, or what is left when fewer bytes remain.
    pub len: u8,
    cpu: Cpu,
    flow: Option<Flow>,
    /// The bytes held a whole word.
    complete: bool,
}

impl Compact {
    pub(crate) fn decode(address: u64, bytes: &[u8], cpu: Cpu) -> Self {
        let instruction = decode(address, bytes, cpu);
        let len = instruction
            .map_or(2, |i| i.len)
            .min(bytes.len().clamp(1, MAX_INSTRUCTION_BYTES) as u8);
        let mut raw = [0; MAX_INSTRUCTION_BYTES];
        raw[..usize::from(len)].copy_from_slice(&bytes[..usize::from(len)]);
        Self {
            raw,
            address: address as u32,
            target: instruction.and_then(|i| i.target),
            len,
            cpu,
            flow: instruction.map(|i| i.flow),
            complete: bytes.len() >= 2,
        }
    }

    pub(crate) fn flow(&self) -> Option<FlowControl> {
        self.flow.map(flow_control)
    }

    pub(crate) fn target(&self) -> Option<u64> {
        self.target.map(u64::from)
    }

    pub(crate) fn unknown_flow(&self) -> bool {
        self.flow.is_none() && self.complete
    }

    pub(crate) fn next_ip(&self, address: u64) -> u64 {
        address.wrapping_add(u64::from(self.len)) & (ADDRESS_SPACE_END - 1)
    }

    pub(crate) fn text(&self) -> String {
        let bytes = &self.raw[..usize::from(self.len)];
        match self.flow {
            Some(_) => decode::decode(bytes, self.address, self.cpu)
                .map(|instruction| instruction.to_string())
                .unwrap_or_default(),
            None if self.complete => "unrecognized m68k opcode word".to_owned(),
            None => "truncated m68k opcode word".to_owned(),
        }
    }
}

/// The instruction of a record's hex bytes (file order) at `address`.
pub(crate) fn record_instruction(address: u64, hex: &str, cpu: Cpu) -> Option<Insn> {
    let mut raw = [0_u8; MAX_INSTRUCTION_BYTES];
    let len = crate::ir::decode_hex_into(hex, &mut raw)?;
    let instruction = decode(address, &raw[..len], cpu)?;
    (usize::from(instruction.len) == len).then_some(instruction)
}

/// Vectors of the exception vector table read as entry points: 64 vectors
/// of four bytes (reset SSP, reset PC, the exceptions, the interrupt
/// autovectors and the sixteen `trap` vectors). The user interrupt vectors
/// (64 to 255) are a device's choice and are not read.
pub(crate) const VECTOR_COUNT: usize = 64;
pub(crate) const VECTOR_TABLE_BYTES: usize = VECTOR_COUNT * 4;

/// The name of exception vector `index` (M68000PRM table B-1).
pub(crate) fn vector_name(index: usize) -> String {
    match index {
        0 => "reset_ssp".to_owned(),
        1 => "reset_pc".to_owned(),
        2 => "bus_error".to_owned(),
        3 => "address_error".to_owned(),
        4 => "illegal_instruction".to_owned(),
        5 => "zero_divide".to_owned(),
        6 => "chk".to_owned(),
        7 => "trapv".to_owned(),
        8 => "privilege_violation".to_owned(),
        9 => "trace".to_owned(),
        10 => "line_a".to_owned(),
        11 => "line_f".to_owned(),
        15 => "uninitialized_interrupt".to_owned(),
        24 => "spurious_interrupt".to_owned(),
        25..=31 => format!("autovector_level_{}", index - 24),
        32..=47 => format!("trap_{}", index - 32),
        _ => format!("vector_{index}"),
    }
}

/// One vector of the table that names code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Vector {
    pub index: usize,
    pub address: u64,
}

/// The table at the start of `bytes`: the initial supervisor stack pointer
/// and every vector from the reset PC on, as stored (big-endian).
pub(crate) fn vector_table(bytes: &[u8]) -> Option<(u32, Vec<Vector>)> {
    let table = bytes.get(..VECTOR_TABLE_BYTES)?;
    let word = |index: usize| {
        u32::from_be_bytes([
            table[index * 4],
            table[index * 4 + 1],
            table[index * 4 + 2],
            table[index * 4 + 3],
        ])
    };
    let vectors = (1..VECTOR_COUNT)
        .map(|index| Vector {
            index,
            address: u64::from(word(index)),
        })
        .collect();
    Some((word(0), vectors))
}

/// The offset of the Sega Mega Drive / Genesis ROM header.
pub(crate) const MEGA_DRIVE_HEADER: usize = 0x100;
pub(crate) const MEGA_DRIVE_HEADER_END: usize = 0x200;

/// A ROM in the Mega Drive layout: the system type at 0x100 names SEGA
/// (`SEGA MEGA DRIVE`, `SEGA GENESIS`, `SEGA 32X`, ...; a few releases
/// start it with a space).
pub(crate) fn is_mega_drive(bytes: &[u8]) -> bool {
    bytes.len() >= MEGA_DRIVE_HEADER_END
        && (bytes[0x100..].starts_with(b"SEGA") || bytes[0x100..].starts_with(b" SEGA"))
}

/// Text fields of the Mega Drive header: (name, offset, length).
pub(crate) const MEGA_DRIVE_TEXT_FIELDS: [(&str, usize, usize); 6] = [
    ("system_type", 0x100, 16),
    ("copyright", 0x110, 16),
    ("domestic_title", 0x120, 48),
    ("overseas_title", 0x150, 48),
    ("serial", 0x180, 14),
    ("region", 0x1f0, 3),
];

/// Address fields of the Mega Drive header: (name, offset).
pub(crate) const MEGA_DRIVE_ADDRESS_FIELDS: [(&str, usize); 4] = [
    ("rom_start", 0x1a0),
    ("rom_end", 0x1a4),
    ("ram_start", 0x1a8),
    ("ram_end", 0x1ac),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_keeps_flow_target_and_text() {
        // bsr.s $1004; rts
        let bytes = [0x61, 0x02, 0x4e, 0x75];
        let compact = Compact::decode(0x1000, &bytes, Cpu::M68000);
        assert_eq!(compact.len, 2);
        assert_eq!(compact.flow(), Some(FlowControl::Call));
        assert_eq!(compact.target(), Some(0x1004));
        assert_eq!(compact.text(), "bsr.s $1004");
        assert_eq!(compact.next_ip(0x1000), 0x1002);
        // An odd address, an odd target and a reserved word do not decode.
        assert!(Compact::decode(0x1001, &bytes, Cpu::M68000).unknown_flow());
        let odd = Compact::decode(0x1000, &[0x60, 0x01], Cpu::M68000);
        assert!(odd.unknown_flow());
        assert_eq!(odd.len, 2);
        assert_eq!(odd.text(), "unrecognized m68k opcode word");
        let short = Compact::decode(0x1000, &[0x4e], Cpu::M68000);
        assert!(!short.unknown_flow());
        assert_eq!(short.len, 1);
        assert_eq!(short.text(), "truncated m68k opcode word");
        assert!(
            std::mem::size_of::<Compact>() <= 40,
            "the analysis keeps one of these per instruction"
        );
    }

    #[test]
    fn records_decode_from_their_bytes() {
        let instruction = record_instruction(0x200, "4eb900001234", Cpu::M68000).unwrap();
        assert_eq!(instruction.to_string(), "jsr ($1234).l");
        // Trailing bytes are not part of the record's instruction.
        assert!(record_instruction(0x200, "4e754e75", Cpu::M68000).is_none());
    }

    #[test]
    fn vector_table_and_mega_drive_header() {
        let mut rom = vec![0_u8; 0x200];
        rom[..4].copy_from_slice(&0x00ff_fe00_u32.to_be_bytes());
        rom[4..8].copy_from_slice(&0x0000_0200_u32.to_be_bytes());
        rom[0x78..0x7c].copy_from_slice(&0x0000_0300_u32.to_be_bytes());
        assert!(!is_mega_drive(&rom));
        rom[0x100..0x110].copy_from_slice(b"SEGA MEGA DRIVE ");
        assert!(is_mega_drive(&rom));
        let (ssp, vectors) = vector_table(&rom).unwrap();
        assert_eq!(ssp, 0x00ff_fe00);
        assert_eq!(
            vectors[0],
            Vector {
                index: 1,
                address: 0x200
            }
        );
        assert_eq!(vectors[29].address, 0x300);
        assert_eq!(vector_name(30), "autovector_level_6");
        assert_eq!(vector_name(33), "trap_1");
        assert!(vector_table(&rom[..0xff]).is_none());
    }
}
