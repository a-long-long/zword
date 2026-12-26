//! What a Game Boy Advance program reads from its cartridge.
//!
//! The cartridge ROM cannot be written, so a load from it always gives the
//! bytes of the file. A range the user mapped to work RAM can change, except
//! the literal pool words its own code loads relative to the PC, which are
//! part of the copied code (`decompile::device_memory::stable_pool` asks
//! first whether the code writes them). Every other address (work RAM, I/O
//! registers, video and save memory) has no bytes here and is never
//! answered, nor is the GPIO port, which answers for a device on the
//! cartridge in place of six bytes of the ROM.
//!
//! Nor is an address that is no multiple of the width: the ARM7TDMI reads
//! the aligned word or halfword there and rotates it, and `LDRSH` loads one
//! byte (GBATEK, "ARM CPU Memory Alignments").

use std::sync::Mutex;

use crate::{
    gba,
    image::{Image, ImageInput},
};

pub(crate) struct RomReader {
    input: Mutex<ImageInput>,
    /// `(start, end, file offset, writable)` of the mapped ranges.
    ranges: Vec<(u64, u64, u64, bool)>,
}

impl std::fmt::Debug for RomReader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RomReader")
            .field("ranges", &self.ranges)
            .finish_non_exhaustive()
    }
}

impl RomReader {
    /// A reader of `image` with a file position of its own; `None` for an
    /// image of another platform.
    pub(crate) fn new(image: &Image) -> Option<Self> {
        if image.info.format != gba::FORMAT {
            return None;
        }
        Some(Self {
            input: Mutex::new(image.independent_input()?),
            ranges: image
                .info
                .segments
                .iter()
                .map(|segment| {
                    (
                        segment.address,
                        segment.address.saturating_add(segment.file_size),
                        segment.file_offset,
                        segment.writable,
                    )
                })
                .collect(),
        })
    }

    fn read<const N: usize>(&self, address: u64, copies: bool) -> Option<[u8; N]> {
        if !address.is_multiple_of(N as u64) {
            return None;
        }
        let &(start, _, offset, _) = self.ranges.iter().find(|(start, end, _, writable)| {
            *start <= address
                && address
                    .checked_add(N as u64)
                    .is_some_and(|last| last <= *end)
                && (copies || !writable)
        })?;
        if gba::is_gpio(address, N as u64) {
            return None;
        }
        let mut bytes = [0; N];
        self.input
            .lock()
            .ok()?
            .read_exact_at(offset.checked_add(address - start)?, &mut bytes)
            .ok()?;
        Some(bytes)
    }

    /// The `bits` the ROM holds at `address`.
    pub(crate) fn value(&self, address: u64, bits: u16) -> Option<u128> {
        Some(match bits {
            8 => u8::from_le_bytes(self.read(address, false)?).into(),
            16 => u16::from_le_bytes(self.read(address, false)?).into(),
            32 => u32::from_le_bytes(self.read(address, false)?).into(),
            _ => return None,
        })
    }

    /// The word a PC-relative load reads at `address`, in the ROM or in a
    /// mapped copy of it.
    pub(crate) fn pool_word(&self, address: u64) -> Option<u32> {
        self.read(address, true).map(u32::from_le_bytes)
    }
}
