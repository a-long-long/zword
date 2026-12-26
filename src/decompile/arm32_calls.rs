//! Direct calls of an ARM32 ELF image (the called-starts layer,
//! `PassSet::CALLED_STARTS`): where its `BL` and `BLX` instructions go.
//!
//! A stripped ARM32 image names none of its functions, so a jump from one
//! function to the start of another (a tail call, `b.w f` in tail
//! position) is followed into that function's code as if it were the
//! jumping function's own: the text then holds two functions as one. An
//! address that a direct call of the image enters is a function start by
//! the call's own meaning: the call hands it a return address in the link
//! register. The layer lets such a start decide a jump to it as a symbol's
//! start would (`tailcall::trim`), with every other rule of that decision
//! kept: the start must be reached only by unconditional jumps, and each
//! jump must be in tail position, else its blocks are put back.
//!
//! The evidence is observed bytes, read once per image:
//!
//! - Thumb code is swept linearly from the start of each executable
//!   segment, one instruction at a time (a halfword from `0xe800` up begins
//!   a 32-bit instruction), so the second halfword of a wide instruction is
//!   never read as an instruction of its own. A `BL` enters Thumb code at
//!   its destination; a `BLX` with an immediate enters A32 code.
//! - A32 code is read at every word, in an image that may hold A32 code
//!   (one whose build attributes do not declare a Thumb-only core). A `BL`
//!   enters A32 code; a `BLX` with an immediate enters Thumb code.
//!
//! Each destination is kept with the instruction set the call enters it
//! in, and only when it lies in an executable segment at that set's
//! alignment. A jump asks for the set it runs in (a direct `B` never
//! changes it), so a call read in the other set, where the bytes are not
//! that set's instructions, never answers for it.

use crate::arm32::{ArmMode, direct_call};
use crate::image::Image;

/// Executable bytes one index reads; more leave no index.
const MAX_CODE_BYTES: u64 = 256 << 20;
/// Destinations one index keeps; more leave no index.
const MAX_TARGETS: usize = 1 << 22;
/// Bytes read at once.
const PIECE: usize = 64 * 1024;

/// The destinations of an image's direct calls, by the instruction set
/// each call enters (see the module documentation).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Arm32Calls {
    /// Thumb destinations, sorted and without repeats.
    thumb: Vec<u64>,
    /// A32 destinations, sorted and without repeats.
    arm: Vec<u64>,
}

impl Arm32Calls {
    /// The index of an ARM32 ELF image; `None` for any other image, or when
    /// a bound is reached or a read fails (no answer is then better than
    /// one that missed a call).
    pub fn build(image: &Image) -> Option<Self> {
        if image.info.format != "elf" || image.info.architecture != "arm" {
            return None;
        }
        let segments: Vec<(u64, u64)> = image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| (segment.address, segment.file_size.min(segment.memory_size)))
            .filter(|&(_, backed)| backed != 0)
            .collect();
        let total = segments
            .iter()
            .try_fold(0u64, |sum, &(_, backed)| sum.checked_add(backed))?;
        if segments.is_empty() || total > MAX_CODE_BYTES {
            return None;
        }
        // A core that runs Thumb only (Cortex-M) holds no A32 code.
        let thumb_only = image.arm32_elf_core_mode(segments[0].0).is_some();
        let mut calls = Self::default();
        for &(address, backed) in &segments {
            let bytes = read_segment(image, address, backed)?;
            calls.scan::<MAX_TARGETS>(address, &bytes, thumb_only, &|target| {
                image.is_executable_address(target)
            })?;
        }
        calls.thumb.sort_unstable();
        calls.thumb.dedup();
        calls.arm.sort_unstable();
        calls.arm.dedup();
        Some(calls)
    }

    /// Unique starts used for call-argument evidence in either mode.
    pub(super) const MAX_ARGUMENT_STARTS: usize = 1 << 16;

    /// The destinations of the `BL` instructions of an AArch64 image, among
    /// the A32 ones.
    pub(super) fn of_aarch64(image: &Image) -> Option<Self> {
        let mut calls = Self::default();
        let mut total = 0u64;
        for segment in image.info.segments.iter().filter(|s| s.executable) {
            let backed = segment.file_size.min(segment.memory_size);
            total = total.checked_add(backed)?;
            if total > MAX_CODE_BYTES || segment.address % 4 != 0 {
                return None;
            }
            let mut at = 0;
            while at < backed {
                if super::cancel::requested() {
                    return None;
                }
                let want = (backed - at).min(PIECE as u64) as usize;
                let address = segment.address.checked_add(at)?;
                let bytes = image.read_code(address, want).ok()?;
                if bytes.len() != want {
                    return None;
                }
                calls.scan_aarch64::<MAX_TARGETS>(address, &bytes)?;
                at += want as u64;
            }
        }
        calls.arm.sort_unstable();
        calls.arm.dedup();
        // A membership check walks the segment list. Bound the product
        // before the first such check, including out-of-image targets.
        if calls.arm.len() > Self::MAX_ARGUMENT_STARTS
            || calls.arm.len().saturating_mul(image.info.segments.len()) > 1 << 24
        {
            return None;
        }
        calls
            .arm
            .retain(|&target| image.is_executable_address(target));
        calls.arm.shrink_to_fit();
        Some(calls)
    }

    /// The function starts an AArch64 image lists, ascending, in place of the
    /// destinations of its calls.
    pub(super) fn of_aarch64_starts(starts: &[u64]) -> Self {
        Self {
            arm: starts.to_vec(),
            ..Self::default()
        }
    }

    fn scan_aarch64<const LIMIT: usize>(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
        for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let word = u32::from_le_bytes(*word);
            if word & 0xfc00_0000 == 0x9400_0000 {
                if self.arm.len() >= LIMIT {
                    return None;
                }
                let by = i64::from((word << 6) as i32 >> 6) * 4;
                let pc = address.checked_add(4 * i as u64)?;
                self.arm.push(pc.wrapping_add_signed(by));
            }
        }
        Some(())
    }

    /// The same for `bytes` at `address` (tests).
    #[cfg(test)]
    pub(crate) fn of_aarch64_bytes(address: u64, bytes: &[u8]) -> Self {
        let mut calls = Self::default();
        calls
            .scan_aarch64::<MAX_TARGETS>(address, bytes)
            .expect("fixture fits the index");
        calls.arm.sort_unstable();
        calls.arm.dedup();
        calls
    }

    /// The calls of one executable segment's bytes, which start at
    /// `address`. Count before deduplication across both instruction sets.
    /// If one more destination would exceed the limit, discard the index.
    fn scan<const LIMIT: usize>(
        &mut self,
        address: u64,
        bytes: &[u8],
        thumb_only: bool,
        executable: &dyn Fn(u64) -> bool,
    ) -> Option<()> {
        address.checked_add(bytes.len().saturating_sub(1) as u64)?;
        let mut keep = |target: u64, mode: ArmMode| {
            let aligned = match mode {
                ArmMode::Thumb => target.is_multiple_of(2),
                ArmMode::Arm => target.is_multiple_of(4),
            };
            if aligned && executable(target) {
                if self.thumb.len() + self.arm.len() >= LIMIT {
                    return None;
                }
                match mode {
                    ArmMode::Thumb => self.thumb.push(target),
                    ArmMode::Arm => self.arm.push(target),
                }
            }
            Some(())
        };
        // Thumb, swept one instruction at a time from the segment's start.
        if address.is_multiple_of(2) {
            let mut at = 0usize;
            while at + 2 <= bytes.len() {
                let first = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
                if first < 0xe800 {
                    at += 2;
                    continue;
                }
                if let Some((target, mode)) =
                    direct_call(ArmMode::Thumb, &bytes[at..], address + at as u64)
                {
                    keep(target, mode)?;
                }
                at += 4;
            }
        }
        // A32, at every word, unless the core runs Thumb only.
        if !thumb_only {
            let skip = ((4 - address % 4) % 4) as usize;
            let mut at = skip;
            while at + 4 <= bytes.len() {
                if let Some((target, mode)) =
                    direct_call(ArmMode::Arm, &bytes[at..], address + at as u64)
                {
                    keep(target, mode)?;
                }
                at += 4;
            }
        }
        Some(())
    }

    /// Destinations in the index.
    pub(super) fn len(&self) -> usize {
        self.thumb.len() + self.arm.len()
    }

    /// The next address after `address` that a direct call enters.
    pub(super) fn after(&self, address: u64) -> Option<u64> {
        let next = |targets: &[u64]| {
            let at = targets.partition_point(|&target| target <= address);
            targets.get(at).copied()
        };
        [next(&self.thumb), next(&self.arm)]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether some direct call of the image enters `address` in `mode`.
    pub fn called(&self, address: u64, mode: ArmMode) -> bool {
        let targets = match mode {
            ArmMode::Thumb => &self.thumb,
            ArmMode::Arm => &self.arm,
        };
        targets.binary_search(&address).is_ok()
    }

    /// The index of `bytes` at `address`, read as the image's one
    /// executable segment (tests).
    #[cfg(test)]
    pub(crate) fn of_bytes(address: u64, bytes: &[u8], thumb_only: bool) -> Self {
        let end = address + bytes.len() as u64;
        let mut calls = Self::default();
        calls
            .scan::<MAX_TARGETS>(address, bytes, thumb_only, &|target| {
                (address..end).contains(&target)
            })
            .expect("fixture fits the index");
        calls.thumb.sort_unstable();
        calls.thumb.dedup();
        calls.arm.sort_unstable();
        calls.arm.dedup();
        calls
    }
}

/// The file-backed bytes of the executable segment at `address`, read in
/// pieces; `None` when a read fails.
pub(super) fn read_segment(image: &Image, address: u64, backed: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(usize::try_from(backed).ok()?);
    while (bytes.len() as u64) < backed {
        let want = (backed - bytes.len() as u64).min(PIECE as u64) as usize;
        let chunk = image
            .read_code(address.checked_add(bytes.len() as u64)?, want)
            .ok()?;
        if chunk.is_empty() {
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes)
}

#[test]
fn aarch64_counts_call_targets_before_growing_the_index() {
    let mut calls = Arm32Calls::default();
    let two = 0x9400000094000000u64.to_le_bytes();
    assert_eq!(calls.scan_aarch64::<1>(0x1000, &two), None);
    assert_eq!(calls.arm, [0x1000]);
    assert_eq!(calls.scan_aarch64::<4>(u64::MAX - 3, &two), None);
    assert_eq!(calls.arm, [0x1000, u64::MAX - 3]);
}

#[cfg(test)]
#[path = "arm32_calls_tests.rs"]
mod tests;
