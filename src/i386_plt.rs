//! Import stubs (PLT entries) of i386 ELF images.
//!
//! A linker gives a call of an imported function a stub that jumps through a
//! slot of the global offset table. In a program that is linked for one
//! address the stub names the slot by its address, `jmp dword ptr [slot]`.
//! In position-independent code it names it by its distance from the table,
//! `jmp dword ptr [ebx + n]`: a caller of such a stub has the table's
//! address, which `DT_PLTGOT` gives, in `ebx` (System V ABI, Intel386
//! Architecture Processor Supplement, "Procedure Linkage Table"). GNU ld,
//! gold and LLD write both forms, with `endbr32` before them where the image
//! is built for indirect branch tracking. The stub says which slot it jumps
//! through; only the slot's relocation says whose it is
//! (`Image::loader_slots`).

/// The addresses at which linkers put a stub are multiples of this.
pub(crate) const ALIGNMENT: u64 = 8;

/// The slot the stub that starts with `bytes` jumps through. `got` is the
/// address of the global offset table (`Image::loader_got`); without it no
/// position-independent stub is read.
pub(crate) fn stub_slot(bytes: &[u8], got: Option<u64>) -> Option<u64> {
    const ENDBR32: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfb];
    let jump = bytes.strip_prefix(&ENDBR32).unwrap_or(bytes);
    let operand = u32::from_le_bytes(jump.get(2..6)?.try_into().ok()?);
    match jump[..2] {
        // jmp dword ptr [disp32]
        [0xff, 0x25] => Some(u64::from(operand)),
        // jmp dword ptr [ebx + disp32]
        [0xff, 0xa3] => {
            let got = u32::try_from(got?).ok()?;
            Some(u64::from(got.wrapping_add(operand)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The position-independent stubs are the first of `.plt` and of
    /// `.plt.got` in a GNU ld program whose table is at 0x90ff4, with the
    /// slots `readelf -r` lists.
    #[test]
    fn a_stub_names_its_slot() {
        let position_independent = [0xff, 0xa3, 0x0c, 0, 0, 0, 0x68, 0, 0, 0, 0];
        assert_eq!(
            stub_slot(&position_independent, Some(0x9_0ff4)),
            Some(0x9_1000)
        );
        assert_eq!(stub_slot(&position_independent, None), None);
        // `.plt.got`: the slot lies below the table.
        let below = [0xff, 0xa3, 0x94, 0xff, 0xff, 0xff, 0x66, 0x90];
        assert_eq!(stub_slot(&below, Some(0x9_0ff4)), Some(0x9_0f88));
        let fixed = [0xff, 0x25, 0x0c, 0xc0, 0x04, 0x08, 0x68, 0, 0, 0, 0];
        assert_eq!(stub_slot(&fixed, None), Some(0x0804_c00c));
        // `.plt.sec`: endbr32 first.
        for (jump, slot) in [(position_independent, 0x9_1000), (fixed, 0x0804_c00c)] {
            let tracked = [&[0xf3, 0x0f, 0x1e, 0xfb], &jump[..6]].concat();
            assert_eq!(stub_slot(&tracked, Some(0x9_0ff4)), Some(slot));
        }
    }

    #[test]
    fn other_code_names_none() {
        let got = Some(0x9_0ff4);
        // call dword ptr [ebx + 12]; jmp dword ptr [eax + 12]; push [ebx + 4]
        // (the first entry of a table); jmp dword ptr [ebx + ecx * 4 + 12];
        // endbr64 before a jump; and a jump cut off.
        for bytes in [
            &[0xff, 0x93, 0x0c, 0, 0, 0][..],
            &[0xff, 0xa0, 0x0c, 0, 0, 0],
            &[0xff, 0xb3, 0x04, 0, 0, 0],
            &[0xff, 0xa4, 0x8b, 0x0c, 0, 0, 0],
            &[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0xa3, 0x0c, 0, 0, 0],
            &[0xff, 0xa3, 0x0c, 0, 0],
            &[],
        ] {
            assert_eq!(stub_slot(bytes, got), None, "{bytes:x?}");
        }
    }
}
