//! Little-endian ELF32 ARM relocatable objects (`.o`, kernel modules `.ko`)
//! laid out as linked images (src/elf_rel_arm.rs).
//!
//! The objects in tests/fixtures/arm32_kmod were built by its build.sh from
//! kmod.c and kmod.mod.c. Expected addresses and values come from the
//! readelf and objdump dumps written beside them and from the layout rules
//! documented in src/elf_rel.rs and src/elf_rel_arm.rs, computed by hand
//! from those dumps; never from zword's own output. Instruction fields are
//! decoded here by the Arm ARM encodings, apart from the code under test.

use std::path::{Path, PathBuf};
use std::process::Command;

use zword::elf_rel::LayoutReport;
use zword::image::Image;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        #[cfg(windows)]
        let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let dir = parent.join(format!(
            "zword-arm32-relocatable-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(windows)]
        zword::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(
            &dir,
        )
        .unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

fn open(scratch: &Scratch, name: &str, object: &[u8]) -> (Image, LayoutReport) {
    let layout = zword::elf_rel::layout(object, "test").unwrap();
    let path = scratch.file(name, &layout.bytes);
    (Image::open(&path).unwrap(), layout.report)
}

fn bytes_at(image: &Image, address: u64, length: usize) -> Vec<u8> {
    image.read_mapped_bytes(address, length).unwrap().bytes
}

fn word(image: &Image, address: u64) -> u32 {
    u32::from_le_bytes(bytes_at(image, address, 4).try_into().unwrap())
}

fn half(image: &Image, address: u64) -> u16 {
    u16::from_le_bytes(bytes_at(image, address, 2).try_into().unwrap())
}

fn c_string(image: &Image, address: u64) -> String {
    let bytes = bytes_at(image, address, 64);
    let end = bytes.iter().position(|&b| b == 0).unwrap();
    String::from_utf8(bytes[..end].to_vec()).unwrap()
}

/// A32 `B`/`BL` target: PC + 8 + SignExtend(imm24:'00').
fn a32_branch_target(image: &Image, address: u64) -> u64 {
    let offset = ((word(image, address) << 8) as i32 >> 8) << 2;
    (address + 8).wrapping_add_signed(i64::from(offset))
}

/// A32 `MOVW`/`MOVT` imm16 (imm4:imm12).
fn a32_imm16(image: &Image, address: u64) -> u64 {
    let word = word(image, address);
    u64::from(((word >> 4) & 0xf000) | (word & 0xfff))
}

/// The address an A32 `movw`/`movt` pair at `address` builds.
fn a32_address(image: &Image, address: u64) -> u64 {
    assert_eq!(word(image, address) & 0x0ff0_0000, 0x0300_0000);
    assert_eq!(word(image, address + 4) & 0x0ff0_0000, 0x0340_0000);
    a32_imm16(image, address) | a32_imm16(image, address + 4) << 16
}

/// T32 `BL`, `BLX` or `B.W` target and whether it is a `BLX`:
/// SignExtend(S:I1:I2:imm10:imm11:'0') from PC + 4, with I = NOT(J EOR S);
/// `BLX` computes from Align(PC, 4).
fn t32_branch_target(image: &Image, address: u64) -> (u64, bool) {
    let first = u32::from(half(image, address));
    let second = u32::from(half(image, address + 2));
    assert_eq!(first & 0xf800, 0xf000, "{first:#x}");
    let s = (first >> 10) & 1;
    let i1 = 1 ^ ((second >> 13) & 1) ^ s;
    let i2 = 1 ^ ((second >> 11) & 1) ^ s;
    let value =
        (s << 24) | (i1 << 23) | (i2 << 22) | ((first & 0x3ff) << 12) | ((second & 0x7ff) << 1);
    let offset = i64::from((value << 7) as i32 >> 7);
    let blx = second & 0xd000 == 0xc000;
    let pc = address + 4;
    let base = if blx { pc & !3 } else { pc };
    (base.wrapping_add_signed(offset), blx)
}

/// T32 `MOVW`/`MOVT` imm16 (imm4:i:imm3:imm8).
fn t32_imm16(image: &Image, address: u64) -> u64 {
    let first = u64::from(half(image, address));
    let second = u64::from(half(image, address + 2));
    ((first & 0xf) << 12)
        | (((first >> 10) & 1) << 11)
        | (((second >> 12) & 7) << 8)
        | (second & 0xff)
}

fn t32_address(image: &Image, address: u64) -> u64 {
    assert_eq!(half(image, address) & 0xfbf0, 0xf240);
    assert_eq!(half(image, address + 4) & 0xfbf0, 0xf2c0);
    t32_imm16(image, address) | t32_imm16(image, address + 4) << 16
}

/// The slot an A32 import stub jumps through: `add ip, pc, #a; add ip, ip,
/// #b; ldr pc, [ip, #c]!` (the PLT entry of GNU ld for ARM).
fn a32_stub_slot(image: &Image, stub: u64) -> u64 {
    let (first, second, third) = (
        word(image, stub),
        word(image, stub + 4),
        word(image, stub + 8),
    );
    assert_eq!(first & 0xffff_ff00, 0xe28f_c600);
    assert_eq!(second & 0xffff_ff00, 0xe28c_ca00);
    assert_eq!(third & 0xffff_f000, 0xe5bc_f000);
    stub + 8
        + (u64::from(first & 0xff) << 20)
        + (u64::from(second & 0xff) << 12)
        + u64::from(third & 0xfff)
}

fn rows(report: &LayoutReport) -> (Vec<(&str, u64, u64)>, Vec<(&str, &str, u64, u64)>) {
    (
        report
            .sections
            .iter()
            .map(|s| (s.name.as_str(), s.address, s.size))
            .collect(),
        report
            .externs
            .iter()
            .map(|e| (e.name.as_str(), e.kind.as_str(), e.stub, e.slot))
            .collect(),
    )
}

/// kmod-arm.ko: kmod-arm.ko.readelf.txt and kmod-arm.ko.objdump.txt.
#[test]
fn arm_kernel_module_is_laid_out_with_its_relocations_applied() {
    let scratch = Scratch::new("arm");
    let (image, report) = open(&scratch, "arm", &read_fixture("arm32_kmod/kmod-arm.ko"));
    assert_eq!(image.info.format, "elf");
    assert_eq!(image.info.architecture, "arm");
    // Layout rule (v2): code from 0x10000 in section-table order at each
    // section's alignment (readelf -S: .text 0x150, .init.text 0xa4,
    // .exit.text 0x70, all aligned 4); a guard page, the stubs (0x12000), the
    // import slots (0x13000), the marker page (0x14000), the data cells
    // (0x15000); read-only data, writable data and zero-fill, each group on
    // a new page. `.data` is empty and is not laid out.
    let (sections, externs) = rows(&report);
    assert_eq!(
        sections,
        [
            (".text", 0x10000, 0x150),
            (".init.text", 0x10150, 0xa4),
            (".exit.text", 0x101f4, 0x70),
            (".rodata", 0x16000, 0x8),
            (".rodata.str1.4", 0x16008, 0x40),
            (".modinfo", 0x16048, 0x7e),
            ("___ksymtab+zw_sum", 0x160c8, 0x8),
            ("__ksymtab_strings", 0x160d0, 0x7),
            ("__versions", 0x160d8, 0xc0),
            (".gnu.linkonce.this_module", 0x17000, 0x214),
            (".bss", 0x18000, 0xc),
        ]
    );
    // Externs in order of first reference (.rel.text, .rel.init.text,
    // .rel.exit.text). jiffies is only named by MOVW/MOVT, so it gets a
    // 16-byte data cell; the ones a branch names get 12-byte stubs; one
    // 4-byte import slot each, in extern order.
    assert_eq!(
        externs,
        [
            ("__gnu_mcount_nc", "code", 0x12000, 0x13000),
            ("printk", "code", 0x1200c, 0x13004),
            ("jiffies", "data", 0x15000, 0x13008),
            ("kfree", "code", 0x12018, 0x1300c),
            ("__kmalloc", "code", 0x12024, 0x13010),
            ("__register_chrdev", "code", 0x12030, 0x13014),
            ("__unregister_chrdev", "code", 0x1203c, 0x13018),
        ]
    );
    // readelf -r: 21 + 13 + 10 + 2 + 2 + 2 rows.
    assert_eq!(report.relocations_applied, 50);
    assert_eq!(report.relocations_unapplied, 0);
    assert_eq!(report.unresolved_branches, 0);

    // zw_sum+0x10: bl __gnu_mcount_nc (R_ARM_CALL, stored ebfffffe).
    assert_eq!(word(&image, 0x10010) >> 24, 0xeb);
    assert_eq!(a32_branch_target(&image, 0x10010), 0x12000);
    // dev_open: movw/movt r3, .LANCHOR0 (.bss + 0); movw/movt r0, .LC0
    // (.rodata.str1.4 + 0); bl printk.
    assert_eq!(a32_address(&image, 0x10058), 0x18000);
    assert_eq!(a32_address(&image, 0x10060), 0x16008);
    assert_eq!(c_string(&image, 0x16008), "zwkmod: open %d\n");
    assert_eq!(a32_branch_target(&image, 0x10074), 0x1200c);
    // dev_ioctl+0x44: movw/movt r3, jiffies: its data cell.
    assert_eq!(a32_address(&image, 0x100c4), 0x15000);
    // The conditional pair at dev_ioctl+0x24 (movweq/movteq) keeps its
    // condition (objdump: 03003000, 03403000).
    assert_eq!(word(&image, 0x100a4) >> 28, 0);
    assert_eq!(a32_address(&image, 0x100a4), 0x18000);
    // zw_release+0x28: b kfree (R_ARM_JUMP24, stored eafffffe).
    assert_eq!(word(&image, 0x1014c) >> 24, 0xea);
    assert_eq!(a32_branch_target(&image, 0x1014c), 0x12018);
    // init_module (.init.text + 0): bl __kmalloc at +0x2c; movw/movt r3,
    // .LANCHOR1 (.rodata + 0: zw_fops) at +0x40; .LC1 (.rodata.str1.4 +
    // 0x14, the symbol's value) at +0x54; bl __register_chrdev at +0x5c;
    // .LC2 (+0x1c) at +0x70; bl printk; bl kfree at +0x8c.
    let init = 0x10150;
    assert_eq!(a32_branch_target(&image, init + 0x2c), 0x12024);
    assert_eq!(a32_address(&image, init + 0x40), 0x16000);
    assert_eq!(a32_address(&image, init + 0x54), 0x1601c);
    assert_eq!(c_string(&image, 0x1601c), "zwkmod");
    assert_eq!(a32_branch_target(&image, init + 0x5c), 0x12030);
    assert_eq!(
        c_string(&image, a32_address(&image, init + 0x70)),
        "zwkmod: major %d\n"
    );
    assert_eq!(a32_branch_target(&image, init + 0x78), 0x1200c);
    assert_eq!(a32_branch_target(&image, init + 0x8c), 0x12018);
    // cleanup_module (.exit.text + 0): bl __unregister_chrdev at +0x30;
    // b printk at +0x6c.
    let exit = 0x101f4;
    assert_eq!(a32_branch_target(&image, exit + 0x30), 0x1203c);
    assert_eq!(a32_branch_target(&image, exit + 0x6c), 0x1200c);
    // Branches inside a section carry no relocation and are unchanged:
    // zw_sum+0x18 ble 3c.
    assert_eq!(word(&image, 0x10018), 0xda00_0007);

    // Data words (R_ARM_ABS32). zw_fops = { dev_open (.text + 0x44),
    // dev_ioctl (.text + 0x80) }.
    assert_eq!(word(&image, 0x16000), 0x10044);
    assert_eq!(word(&image, 0x16004), 0x10080);
    // __ksymtab_zw_sum = { &zw_sum, __kstrtab_zw_sum }.
    assert_eq!(word(&image, 0x160c8), 0x10000);
    assert_eq!(word(&image, 0x160cc), 0x160d0);
    assert_eq!(c_string(&image, 0x160d0), "zw_sum");
    // __this_module: name at +0xc, init at +0xec, exit at +0x1f0.
    assert_eq!(c_string(&image, 0x1700c), "zwkmod");
    assert_eq!(word(&image, 0x170ec), 0x10150);
    assert_eq!(word(&image, 0x171f0), 0x101f4);
    // .modinfo: __mod_description at +0, __mod_license at +0x33.
    assert_eq!(
        c_string(&image, 0x16048),
        "description=zword ARM32 relocatable object fixture"
    );
    assert_eq!(c_string(&image, 0x1607b), "license=GPL");
    // __versions: { crc, name[60] } rows.
    assert_eq!(word(&image, 0x160d8), 0x2f1f_f3c5);
    assert_eq!(c_string(&image, 0x160dc), "module_layout");

    // Each stub is the A32 PLT entry through its slot; the slots are zero.
    for row in report.externs.iter().filter(|row| row.kind == "code") {
        assert_eq!(a32_stub_slot(&image, row.stub), row.slot, "{}", row.name);
        assert_eq!(word(&image, row.slot), 0);
    }
    assert!(image.is_executable_address(0x10000) && image.is_executable_address(0x12000));
    assert!(!image.is_executable_address(0x16000) && !image.is_executable_address(0x15000));
    // The guard page and the unused marker page are not mapped.
    assert!(!image.is_executable_address(0x11000) && !image.is_executable_address(0x14000));
    assert!(image.dyld_warnings()[0].contains("relocatable arm ELF object laid out by zword"));
    // The object's bytes at a site are the stored addend (objdump: ebfffffe).
    let object = read_fixture("arm32_kmod/kmod-arm.ko");
    assert_eq!(
        &object[0x34 + 0x10..0x34 + 0x14],
        &0xebff_fffeu32.to_le_bytes()
    );
}

/// kmod-thumb.ko: kmod-thumb.ko.readelf.txt and kmod-thumb.ko.objdump.txt.
#[test]
fn thumb_kernel_module_is_laid_out_with_its_relocations_applied() {
    let scratch = Scratch::new("thumb");
    let (image, report) = open(&scratch, "thumb", &read_fixture("arm32_kmod/kmod-thumb.ko"));
    // readelf -S: .text 0xcc, .init.text 0x6c, .exit.text 0x4c (aligned 4).
    // The empty .ARM.extab.* and .data sections are not laid out.
    let (sections, externs) = rows(&report);
    assert_eq!(
        sections,
        [
            (".text", 0x10000, 0xcc),
            (".init.text", 0x100cc, 0x6c),
            (".exit.text", 0x10138, 0x4c),
            (".rodata", 0x16000, 0x8),
            (".rodata.str1.4", 0x16008, 0x40),
            (".ARM.exidx.init.text", 0x16048, 0x8),
            (".ARM.exidx.exit.text", 0x16050, 0x8),
            (".modinfo", 0x16058, 0x7e),
            ("___ksymtab+zw_sum", 0x160d8, 0x8),
            ("__ksymtab_strings", 0x160e0, 0x7),
            ("__versions", 0x160e8, 0xc0),
            (".ARM.extab", 0x161a8, 0xc),
            (".ARM.exidx", 0x161b4, 0x28),
            (".gnu.linkonce.this_module", 0x17000, 0x214),
            (".bss", 0x18000, 0xc),
        ]
    );
    // __aeabi_unwind_cpp_pr0 and _pr1 are named by R_ARM_NONE rows of the
    // exidx sections only: a dependency for a linker, not a reference to
    // their addresses, so they are not imports of the layout.
    assert_eq!(
        externs,
        [
            ("__gnu_mcount_nc", "code", 0x12000, 0x13000),
            ("printk", "code", 0x1200c, 0x13004),
            ("jiffies", "data", 0x15000, 0x13008),
            ("kfree", "code", 0x12018, 0x1300c),
            ("__kmalloc", "code", 0x12024, 0x13010),
            ("__register_chrdev", "code", 0x12030, 0x13014),
            ("__unregister_chrdev", "code", 0x1203c, 0x13018),
        ]
    );
    // readelf -r: 21 + 13 + 10 + 2 + 2 + 2 + 2 + 8 + 2 rows, of which 4 are
    // R_ARM_NONE (no site to write).
    assert_eq!(report.relocations_applied, 58);
    assert_eq!(report.relocations_unapplied, 0);

    // printk and kfree are jumped to from Thumb code (R_ARM_THM_JUMP24 at
    // .exit.text+0x48 and .text+0xc8), which cannot change the instruction
    // set: their stubs are T32 (movw ip; movt ip; ldr.w pc, [ip]). The
    // others are only called: A32 stubs, reached by BLX.
    for (stub, slot) in [(0x1200c, 0x13004), (0x12018, 0x1300c)] {
        assert_eq!(half(&image, stub + 2) & 0x0f00, 0x0c00); // Rd = ip
        assert_eq!(t32_address(&image, stub), slot);
        assert_eq!(
            (half(&image, stub + 8), half(&image, stub + 10)),
            (0xf8dc, 0xf000)
        );
    }
    for (stub, slot) in [
        (0x12000, 0x13000),
        (0x12024, 0x13010),
        (0x12030, 0x13014),
        (0x1203c, 0x13018),
    ] {
        assert_eq!(a32_stub_slot(&image, stub), slot);
    }
    // zw_sum+2: bl __gnu_mcount_nc becomes blx to the A32 stub.
    assert_eq!(t32_branch_target(&image, 0x10002), (0x12000, true));
    // dev_open+0x1e (0x42): bl printk stays bl, to the T32 stub.
    assert_eq!(t32_branch_target(&image, 0x10042), (0x1200c, false));
    // zw_release+0x10 (0xc8): b.w kfree.
    assert_eq!(half(&image, 0x100ca) & 0xd000, 0x9000);
    assert_eq!(t32_branch_target(&image, 0x100c8), (0x12018, false));
    // init_module (.init.text): bl __kmalloc at +0x1a (a BLX from an
    // address that is 2 mod 4), bl __register_chrdev at +0x3c, bl printk at
    // +0x50, bl kfree at +0x5c.
    let init = 0x100cc;
    assert_eq!(t32_branch_target(&image, init + 0x1a), (0x12024, true));
    assert_eq!(t32_branch_target(&image, init + 0x3c), (0x12030, true));
    assert_eq!(t32_branch_target(&image, init + 0x50), (0x1200c, false));
    assert_eq!(t32_branch_target(&image, init + 0x5c), (0x12018, false));
    // cleanup_module (.exit.text): b.w printk at +0x48.
    assert_eq!(t32_branch_target(&image, 0x10138 + 0x48), (0x1200c, false));
    // dev_open+8 (0x2c): movw/movt r3, .LANCHOR0 (.bss); +0x10: .LC0.
    assert_eq!(t32_address(&image, 0x1002c), 0x18000);
    assert_eq!(
        c_string(&image, t32_address(&image, 0x10034)),
        "zwkmod: open %d\n"
    );
    // dev_ioctl+0x30 (0x7c): jiffies.
    assert_eq!(t32_address(&image, 0x1007c), 0x15000);
    // init_module+0x34: .LC1 ("zwkmod").
    assert_eq!(c_string(&image, t32_address(&image, init + 0x34)), "zwkmod");

    // R_ARM_ABS32 words that name Thumb functions have bit 0 set (readelf:
    // dev_open 0x25, dev_ioctl 0x4d, zw_sum 0x1, init_module 0x1 in
    // .init.text, cleanup_module 0x1 in .exit.text).
    assert_eq!(word(&image, 0x16000), 0x10025);
    assert_eq!(word(&image, 0x16004), 0x1004d);
    assert_eq!(word(&image, 0x160d8), 0x10001);
    assert_eq!(word(&image, 0x160dc), 0x160e0);
    assert_eq!(word(&image, 0x170ec), 0x100cd);
    assert_eq!(word(&image, 0x171f0), 0x10139);
    // .ARM.exidx.init.text: R_ARM_PREL31 to .init.text; bit 31 is clear.
    let entry = word(&image, 0x16048);
    assert_eq!(entry >> 31, 0);
    let offset = i64::from((entry << 1) as i32 >> 1);
    assert_eq!(0x16048u64.wrapping_add_signed(offset), 0x100cc);
    // .ARM.exidx row 0: .text + 0; row 2 (at +0x10): .text + 0x4c is
    // dev_ioctl (objdump), stored as the addend of the section symbol.
    let entry = word(&image, 0x161b4);
    let offset = i64::from((entry << 1) as i32 >> 1);
    assert_eq!(0x161b4u64.wrapping_add_signed(offset), 0x10000);
}

/// The laid-out image keeps what says which bytes are A32, T32 and data:
/// the Thumb bit of function symbols, the mapping symbols (with the stubs'
/// own) and the object's `.ARM.attributes`. Read from the image's tables
/// with the `object` crate, not with zword's reader.
#[test]
fn the_image_keeps_thumb_bits_mapping_symbols_and_attributes() {
    use object::read::elf::{ElfFile32, FileHeader, SectionHeader, Sym};
    use object::{LittleEndian, Object};
    let layout = zword::elf_rel::layout(&read_fixture("arm32_kmod/kmod-thumb.ko"), "test").unwrap();
    let file = ElfFile32::<LittleEndian>::parse(&*layout.bytes).unwrap();
    let endian = LittleEndian;
    assert_eq!(file.elf_header().e_type(endian), object::elf::ET_EXEC);
    assert_eq!(file.elf_header().e_machine(endian), object::elf::EM_ARM);
    // The object's e_flags (EABI version 5) are kept.
    assert_eq!(file.elf_header().e_flags(endian).0 >> 24, 5);
    assert!(file.entry() == 0);
    let table = file.elf_symbol_table();
    let strings = table.strings();
    let mut symbols = Vec::new();
    for symbol in table.iter() {
        let name = String::from_utf8_lossy(symbol.name(endian, strings).unwrap()).into_owned();
        symbols.push((
            name,
            symbol.st_value(endian),
            symbol.st_type(),
            symbol.st_size(endian),
        ));
    }
    let value = |name: &str| {
        let found: Vec<_> = symbols.iter().filter(|row| row.0 == name).collect();
        assert_eq!(found.len(), 1, "{name}");
        (found[0].1, found[0].2)
    };
    // readelf -s: zw_sum 0x1 in .text, dev_ioctl 0x4d, zw_release 0xb9,
    // init_module 0x1 in .init.text; all FUNC.
    assert_eq!(value("zw_sum"), (0x10001, object::elf::STT_FUNC));
    assert_eq!(value("dev_ioctl"), (0x1004d, object::elf::STT_FUNC));
    assert_eq!(value("zw_release"), (0x100b9, object::elf::STT_FUNC));
    assert_eq!(value("init_module"), (0x100cd, object::elf::STT_FUNC));
    assert_eq!(value("__this_module"), (0x17000, object::elf::STT_OBJECT));
    // The stubs: T32 ones have the Thumb bit; the data cell is an object.
    assert_eq!(value("printk"), (0x1200d, object::elf::STT_FUNC));
    assert_eq!(value("kfree"), (0x12019, object::elf::STT_FUNC));
    assert_eq!(value("__kmalloc"), (0x12024, object::elf::STT_FUNC));
    assert_eq!(value("jiffies"), (0x15000, object::elf::STT_OBJECT));
    // Mapping symbols: `$t` at the start of each code section (readelf:
    // $t at 0 of sections 1, 3 and 5), and for the stubs `$a` at 0x12000,
    // `$t` at 0x1200c (printk, kfree), `$a` at 0x12024.
    let mapping: Vec<_> = symbols
        .iter()
        .filter(|row| (0x10000..0x13000).contains(&row.1) && row.0.starts_with('$'))
        .map(|row| (row.0.as_str(), row.1))
        .collect();
    assert_eq!(
        mapping,
        [
            ("$t", 0x10000),
            ("$t", 0x100cc),
            ("$t", 0x10138),
            ("$a", 0x12000),
            ("$t", 0x1200c),
            ("$a", 0x12024),
        ]
    );
    // .ARM.attributes is the object's (0x2f bytes at 0x604), unloaded.
    let object_bytes = read_fixture("arm32_kmod/kmod-thumb.ko");
    let attributes = file
        .elf_section_table()
        .iter()
        .find(|section| section.sh_type(endian) == object::elf::SHT_ARM_ATTRIBUTES)
        .expect(".ARM.attributes");
    assert_eq!(attributes.sh_addr(endian), 0);
    assert_eq!(
        attributes.data(endian, &*layout.bytes).unwrap(),
        &object_bytes[0x604..0x604 + 0x2f]
    );
    // The imports: one .dynsym row and one R_ARM_GLOB_DAT row per extern
    // (the 7 the relocations refer to; not the two personality routines
    // that only R_ARM_NONE rows name).
    let dynamic: Vec<_> = file
        .elf_dynamic_symbol_table()
        .iter()
        .skip(1)
        .map(|symbol| {
            let strings = file.elf_dynamic_symbol_table().strings();
            String::from_utf8_lossy(symbol.name(endian, strings).unwrap()).into_owned()
        })
        .collect();
    assert_eq!(dynamic.len(), 7);
    assert_eq!(dynamic[1], "printk");
    let bound: Vec<_> = file
        .dynamic_relocations()
        .expect("dynamic relocations")
        .map(|(slot, relocation)| (slot, relocation.flags()))
        .collect();
    assert_eq!(bound.len(), 7);
    assert_eq!(bound[1].0, 0x13004);
    assert!(matches!(
        bound[1].1,
        object::RelocationFlags::Elf {
            r_type: object::elf::R_ARM_GLOB_DAT
        }
    ));
}

/// Offset of the `row`-th entry of the relocation section at `table`.
fn rel_info(table: usize, row: usize) -> usize {
    table + row * 8 + 4
}

/// A relocation of a type zword does not apply is reported and its site is
/// never left to read as a branch to a real address.
#[test]
fn unknown_relocation_types_are_reported_and_their_branches_marked() {
    let scratch = Scratch::new("unknown");
    // kmod-arm.ko, .rel.text at 0xc70 (readelf): row 0 is R_ARM_CALL
    // __gnu_mcount_nc at .text+0x10 (info 0x00003c1c). Type 200 is not one
    // the ABI assigns to a static relocation zword knows.
    let mut object = read_fixture("arm32_kmod/kmod-arm.ko");
    assert_eq!(object[rel_info(0xc70, 0)], 0x1c);
    object[rel_info(0xc70, 0)] = 200;
    let (image, report) = open(&scratch, "arm", &object);
    assert_eq!(report.relocations_applied, 49);
    assert_eq!(report.relocations_unapplied, 1);
    assert!(report.unapplied_examples[0].contains("type 200 at .text+0x10"));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("were not applied"))
    );
    // The stored `bl` (ebfffffe) would read as a call to itself. The `$a`
    // mapping symbol at .text + 0 says the site is A32, so it is pointed at
    // the marker on the page after the import slots (0x14000): udf #0.
    assert_eq!(report.unresolved_branches, 1);
    assert_eq!(word(&image, 0x10010) >> 24, 0xeb);
    assert_eq!(a32_branch_target(&image, 0x10010), 0x14000);
    assert_eq!(word(&image, 0x14000), 0xe7f0_00f0);
    assert!(image.is_executable_address(0x14000));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("__zword_unresolved_relocation") && w.contains("0x14000"))
    );
    // The other calls of __gnu_mcount_nc still reach its stub.
    assert_eq!(a32_branch_target(&image, 0x10054), 0x12000);
    // The marker says that the target is not known, not that the call never
    // returns: the path goes on behind it.
    let graph = graph_of(&image, 0x10000);
    assert!(
        graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|record| record.address == 0x10014),
        "{:?}",
        graph.warnings
    );

    // A data relocation of an unknown type keeps the stored word: .rel.rodata
    // at 0xdd0, row 0 is R_ARM_ABS32 dev_open at .rodata+0 (stored 0).
    let mut object = read_fixture("arm32_kmod/kmod-arm.ko");
    object[rel_info(0xdd0, 0)] = 200;
    let (image, report) = open(&scratch, "arm-data", &object);
    assert_eq!(report.relocations_unapplied, 1);
    assert_eq!(report.unresolved_branches, 0);
    assert_eq!(word(&image, 0x16000), 0);
    assert_eq!(word(&image, 0x16004), 0x10080);

    // kmod-thumb.ko, .rel.text at 0xcc4: row 0 is R_ARM_THM_CALL
    // __gnu_mcount_nc at .text+2; row 20 is R_ARM_THM_JUMP24 kfree at
    // .text+0xc8 (info 0x0000411e).
    let mut object = read_fixture("arm32_kmod/kmod-thumb.ko");
    assert_eq!(object[rel_info(0xcc4, 0)], 0x0a);
    assert_eq!(object[rel_info(0xcc4, 20)], 0x1e);
    object[rel_info(0xcc4, 0)] = 200;
    object[rel_info(0xcc4, 20)] = 200;
    let (image, report) = open(&scratch, "thumb", &object);
    assert_eq!(report.relocations_unapplied, 2);
    // The call becomes a BLX to the A32 marker; the jump cannot enter A32
    // code and is replaced by udf #0 (de00) twice.
    assert_eq!(report.unresolved_branches, 1);
    assert_eq!(report.unresolved_branches_trapped, 1);
    assert_eq!(t32_branch_target(&image, 0x10002), (0x14000, true));
    assert_eq!(
        (half(&image, 0x100c8), half(&image, 0x100ca)),
        (0xde00, 0xde00)
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("replaced by an undefined instruction"))
    );
    // kfree is still called (R_ARM_THM_CALL) but no longer jumped to, so
    // its stub is A32 now and the calls are BLX (init_module+0x5c).
    assert_eq!(a32_stub_slot(&image, 0x12018), 0x1300c);
    assert_eq!(t32_branch_target(&image, 0x100cc + 0x5c), (0x12018, true));

    // A relocation whose site does not hold the instruction of its type is
    // not applied either: R_ARM_MOVW_ABS_NC moved onto the `bl` at .text+0x10
    // (row 2 of .rel.text is the MOVW at 0x58; its offset becomes 0x10).
    let mut object = read_fixture("arm32_kmod/kmod-arm.ko");
    object[0xc70 + 2 * 8..0xc70 + 2 * 8 + 4].copy_from_slice(&0x10u32.to_le_bytes());
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.relocations_unapplied, 1);
    assert!(layout.report.unapplied_examples[0].contains("not an A32 MOVW"));
}

/// Damaged objects: every truncation and every single-byte change either
/// lays out or returns an error; nothing panics, and the output stays
/// bounded. A laid-out result opens (or is refused) without a panic.
#[test]
fn damaged_objects_never_panic() {
    let scratch = Scratch::new("damage");
    for name in [
        "arm32_kmod/kmod-arm.ko",
        "arm32_kmod/kmod-thumb.ko",
        "arm32_apcs/pg-O2.o",
        "arm32_apcs/apcs-O0.o",
    ] {
        let original = read_fixture(name);
        let lay = |bytes: &[u8], open: bool| {
            if let Ok(layout) = zword::elf_rel::layout(bytes, "t") {
                assert!(layout.bytes.len() < 80 << 20, "{name}: unbounded output");
                assert!(
                    serde_json::to_vec(&layout.report).unwrap().len() < 1 << 20,
                    "{name}: unbounded report"
                );
                if open {
                    let _ = Image::open(&scratch.file("damaged", &layout.bytes));
                }
            }
        };
        for length in (0..original.len()).step_by(7) {
            lay(&original[..length], false);
        }
        for at in 0..original.len() {
            for value in [0x00, 0xff, 0x7f, 0x80] {
                if original[at] == value {
                    continue;
                }
                let mut bytes = original.clone();
                bytes[at] = value;
                // Opening every result would take minutes: every 16th.
                lay(&bytes, at % 16 == 0 && value == 0xff);
            }
        }
    }
}

/// An ELF32 ARM relocatable object: the header, `sections` (after the null
/// section) as `(type, flags, offset, size, link, info, align)` and
/// `payload` bytes at offset 52.
fn arm_object(sections: &[(u32, u32, u32, u32, u32, u32, u32)], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 52];
    out[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0]);
    out[16..18].copy_from_slice(&1u16.to_le_bytes());
    out[18..20].copy_from_slice(&40u16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..42].copy_from_slice(&52u16.to_le_bytes());
    out[46..48].copy_from_slice(&40u16.to_le_bytes());
    out[48..50].copy_from_slice(&(sections.len() as u16 + 1).to_le_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
    let table = out.len() as u32;
    out[32..36].copy_from_slice(&table.to_le_bytes());
    out.extend_from_slice(&[0u8; 40]);
    for &(kind, flags, offset, size, link, info, align) in sections {
        let mut header = [0u8; 40];
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[8..12].copy_from_slice(&flags.to_le_bytes());
        header[16..20].copy_from_slice(&offset.to_le_bytes());
        header[20..24].copy_from_slice(&size.to_le_bytes());
        header[24..28].copy_from_slice(&link.to_le_bytes());
        header[28..32].copy_from_slice(&info.to_le_bytes());
        header[32..36].copy_from_slice(&align.to_le_bytes());
        if kind == 2 {
            header[36..40].copy_from_slice(&16u32.to_le_bytes());
        }
        out.extend_from_slice(&header);
    }
    out
}

const ALLOC: u32 = 2;
const ALLOC_EXEC: u32 = 6;
const ALLOC_WRITE: u32 = 3;

fn refusal(object: &[u8]) -> String {
    format!(
        "{:#}",
        zword::elf_rel::layout(object, "t")
            .map(|layout| layout.bytes.len())
            .expect_err("must be refused")
    )
}

/// The limits of the object loader hold for ELF32 ARM objects: alignment
/// padding and section headers sharing bytes cannot multiply the output
/// past the layout budget (four times the object plus 64 MiB).
#[test]
fn layout_budget_bounds_padding_and_shared_bytes() {
    // 2,000 one-byte sections aligned to 64 KiB lay out to 131 MiB.
    let sections = vec![(1u32, ALLOC, 52u32, 1u32, 0u32, 0u32, 0x10000u32); 2000];
    let object = arm_object(&sections, &[0x90]);
    assert!(object.len() < 100_000);
    assert!(refusal(&object).contains("layout limit"));
    // 500 are inside the budget, each at its aligned address.
    let layout = zword::elf_rel::layout(&arm_object(&sections[..500], &[0x90]), "t").unwrap();
    assert_eq!(layout.report.sections.len(), 500);
    assert_eq!(
        layout.report.sections[499].address - layout.report.sections[0].address,
        499 * 0x10000
    );
    // An alignment that is not a power of two, or above 64 KiB, is bounded.
    let odd = [(1u32, ALLOC, 52u32, 1u32, 0u32, 0u32, 0xffff_ffffu32); 4];
    let layout = zword::elf_rel::layout(&arm_object(&odd, &[0x90]), "t").unwrap();
    assert_eq!(
        layout.report.sections[3].address - layout.report.sections[0].address,
        0x30000
    );
    assert!(
        layout
            .report
            .warnings
            .iter()
            .any(|w| w.starts_with("4 laid-out sections declare an alignment")),
        "{:?}",
        layout.report.warnings
    );
    // 48 headers over the same 4 MiB lay out to 192 MiB from a 4 MiB object.
    let payload = vec![0x41u8; 4 << 20];
    let sections = vec![(1u32, ALLOC, 52u32, 4u32 << 20, 0u32, 0u32, 1u32); 48];
    assert!(refusal(&arm_object(&sections, &payload)).contains("layout limit"));
}

/// Everything laid out has an address below 4 GiB: zero-fill sections and
/// common symbols are address space only, and their sum is checked.
#[test]
fn layouts_stay_inside_the_32_bit_address_space() {
    // Three 2 GiB zero-fill sections.
    let bss = (8u32, ALLOC_WRITE, 0u32, 0x8000_0000u32, 0u32, 0u32, 4u32);
    assert!(refusal(&arm_object(&[bss; 3], &[])).contains("32-bit address space"));
    // One is laid out, as address space: the image stays small.
    let layout = zword::elf_rel::layout(&arm_object(&[bss], &[]), "t").unwrap();
    assert_eq!(layout.report.sections[0].size, 0x8000_0000);
    assert!(layout.bytes.len() < 1 << 20);
    // 60,000 sections of 4 GiB - 1 each do not overflow the arithmetic.
    let huge = vec![(8u32, ALLOC_WRITE, 0u32, u32::MAX, 0u32, 0u32, 0x10000u32); 60_000];
    assert!(refusal(&arm_object(&huge, &[])).contains("32-bit address space"));
    // A common symbol of 4 GiB - 1 after a 2 GiB section: .symtab (link:
    // section 3, an empty string table) with one SHN_COMMON row.
    let mut symtab = vec![0u8; 32];
    symtab[16 + 4..16 + 8].copy_from_slice(&4u32.to_le_bytes()); // alignment
    symtab[16 + 8..16 + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    symtab[16 + 12] = 0x11; // GLOBAL OBJECT
    symtab[16 + 14..16 + 16].copy_from_slice(&0xfff2u16.to_le_bytes());
    let object = arm_object(
        &[bss, (2, 0, 52, 32, 3, 1, 4), (3, 0, 52, 0, 0, 0, 1)],
        &symtab,
    );
    assert!(refusal(&object).contains("32-bit address space"));
    // A program-bits section whose bytes are not in the file is refused.
    let missing = (1u32, ALLOC, 52u32, 0x7fff_ffffu32, 0u32, 0u32, 1u32);
    assert!(refusal(&arm_object(&[missing], &[0; 8])).contains("extends past the object"));
    let wrapped = (1u32, ALLOC, 0xffff_fff0u32, 0x100u32, 0u32, 0u32, 1u32);
    assert!(refusal(&arm_object(&[wrapped], &[0; 8])).contains("extends past the object"));
}

/// Symbol rows sharing one long name, relocation headers sharing one table
/// and counts past the file are refused or bounded, as for ELF64 objects.
#[test]
fn symbol_and_relocation_tables_are_bounded() {
    // 20,000 16-byte rows naming one 4 KiB string: 82 MB of names.
    let build = |rows: usize| {
        let mut payload = vec![0u8; rows * 16];
        let strings_at = 52 + payload.len() as u32;
        payload.extend(vec![b'A'; 4096]);
        arm_object(
            &[
                (2, 0, 52, rows as u32 * 16, 2, 1, 4),
                (3, 0, strings_at, 4096, 0, 0, 1),
            ],
            &payload,
        )
    };
    assert!(refusal(&build(20_000)).contains("symbol names add up"));
    zword::elf_rel::layout(&build(2_000), "t").expect("inside the name budget");

    // 400 relocation headers over one 512-row table: 204,800 rows from a
    // 21 KB object.
    let build = |headers: usize| {
        let mut payload = vec![0u8; 16]; // .text at 52: four `andeq r0, r0, r0`
        payload.extend([0u8; 16]); // .symtab at 68: the null symbol
        payload.extend(vec![0u8; 512 * 8]); // the table at 84
        let mut sections = vec![
            (1u32, ALLOC_EXEC, 52u32, 16u32, 0u32, 0u32, 4u32),
            (2, 0, 68, 16, 3, 1, 4),
            (3, 0, 52, 0, 0, 0, 1),
        ];
        sections.extend(vec![
            (9u32, 0u32, 84u32, 512 * 8u32, 2u32, 1u32, 4u32);
            headers
        ]);
        arm_object(&sections, &payload)
    };
    assert!(refusal(&build(400)).contains("relocation tables add up"));
    // One header over the table: 512 R_ARM_NONE rows (info 0), all skipped.
    let layout = zword::elf_rel::layout(&build(1), "t").expect("one relocation table");
    assert_eq!(layout.report.relocations_applied, 0);
    assert_eq!(layout.report.relocations_unapplied, 0);

    // Relocation rows that point outside their section, name a symbol past
    // the table, or sit in a table that names another symbol table.
    let mut payload = 0xebff_fffeu32.to_le_bytes().repeat(4); // .text: 4 x bl
    payload.extend([0u8; 16]); // null symbol
    for (offset, info) in [
        (0xffff_fffcu32, 0x0000_001cu32), // R_ARM_CALL past the section
        (14, 0x0000_001c),                // R_ARM_CALL straddling its end
        (0, 0xffff_ff1c),                 // symbol 0xffffff
        (4, 0x0000_0102),                 // R_ARM_ABS32, symbol 1 of 1
        (8, 0x0000_00ff),                 // type 255
    ] {
        payload.extend(offset.to_le_bytes());
        payload.extend(info.to_le_bytes());
    }
    let object = arm_object(
        &[
            (1, ALLOC_EXEC, 52, 16, 0, 0, 4),
            (2, 0, 68, 16, 3, 1, 4),
            (3, 0, 52, 0, 0, 0, 1),
            (9, 0, 84, 40, 2, 1, 4),
            (9, 0, 84, 40, 3, 1, 4),  // links the string table
            (9, 0, 84, 40, 2, 99, 4), // relocates a section that does not exist
        ],
        &payload,
    );
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.relocations_applied, 0);
    // 5 rows of the valid table, and the 5 of the one with another link.
    assert_eq!(layout.report.relocations_unapplied, 10);
    assert_eq!(layout.report.relocations_skipped, 5);
    let examples = layout.report.unapplied_examples.join("\n");
    assert!(examples.contains("outside its section"), "{examples}");
    assert!(examples.contains("has no laid-out address"), "{examples}");
    assert!(examples.contains("type 255"), "{examples}");

    // Headers: a truncated file, a section table past the end, a count
    // read from section 0 that is over the limit, an entry size of 0.
    let object = arm_object(&[(1, ALLOC_EXEC, 52, 4, 0, 0, 4)], &[0; 4]);
    for length in [0, 19, 20, 51, 52, 60, object.len() - 1] {
        assert!(
            zword::elf_rel::layout(&object[..length], "t").is_err(),
            "{length}"
        );
    }
    let mut moved = object.clone();
    moved[32..36].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert!(refusal(&moved).contains("past the end of the object"));
    let mut counted = object.clone();
    counted[48..50].copy_from_slice(&0u16.to_le_bytes());
    let table = u32::from_le_bytes(object[32..36].try_into().unwrap()) as usize;
    counted[table + 20..table + 24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(refusal(&counted).contains("sections"));
    let mut sized = object.clone();
    sized[46..48].copy_from_slice(&0u16.to_le_bytes());
    assert!(refusal(&sized).contains("section header table"));
    zword::elf_rel::layout(&object, "t").expect("the unchanged object");
}

/// Mapping symbols that are not ones by the ABI (typed, sized, global,
/// outside their section, off an instruction boundary, or contradicting
/// another) are left out of the image and counted: the image reader takes
/// the mapping symbols of an image all or none.
#[test]
fn invalid_mapping_symbols_are_left_out_and_reported() {
    // .text (16 bytes), .symtab (link 3), .strtab "\0$a\0$t\0$d\0".
    let strings = b"\0$a\0$t\0$d\0";
    let symbol = |name: u32, value: u32, size: u32, info: u8, shndx: u16| {
        let mut row = [0u8; 16];
        row[0..4].copy_from_slice(&name.to_le_bytes());
        row[4..8].copy_from_slice(&value.to_le_bytes());
        row[8..12].copy_from_slice(&size.to_le_bytes());
        row[12] = info;
        row[14..16].copy_from_slice(&shndx.to_le_bytes());
        row
    };
    let rows = [
        symbol(0, 0, 0, 0, 0),
        symbol(1, 0, 0, 0, 1),     // $a at 0: kept
        symbol(4, 0, 0, 0, 1),     // $t at 0: contradicts it
        symbol(1, 6, 0, 0, 1),     // $a at 6: not a multiple of 4
        symbol(4, 8, 0, 0, 1),     // $t at 8: kept
        symbol(7, 16, 0, 0, 1),    // $d at the section's end
        symbol(7, 12, 4, 0, 1),    // $d with a size
        symbol(4, 10, 0, 0x10, 1), // global $t
        symbol(7, 14, 0, 1, 1),    // $d typed OBJECT
    ];
    let mut payload = vec![0u8; 16];
    payload.extend(rows.concat());
    let strings_at = 52 + payload.len() as u32;
    payload.extend_from_slice(strings);
    let object = arm_object(
        &[
            (1, ALLOC_EXEC, 52, 16, 0, 0, 4),
            (2, 0, 68, rows.len() as u32 * 16, 3, 1, 4),
            (3, 0, strings_at, strings.len() as u32, 0, 0, 1),
        ],
        &payload,
    );
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert!(
        layout
            .report
            .warnings
            .iter()
            .any(|w| w.starts_with("6 ARM mapping symbols")),
        "{:?}",
        layout.report.warnings
    );
    // The image opens with its modes: the two valid symbols are there.
    let scratch = Scratch::new("mapping");
    let image = Image::open(&scratch.file("laid-out", &layout.bytes)).unwrap();
    assert!(image.is_executable_address(0x10000));
    use object::read::elf::{ElfFile32, Sym};
    let file = ElfFile32::<object::LittleEndian>::parse(&*layout.bytes).unwrap();
    let table = file.elf_symbol_table();
    let kept: Vec<_> = table
        .iter()
        .skip(1)
        .map(|symbol| {
            (
                symbol
                    .name(object::LittleEndian, table.strings())
                    .unwrap()
                    .to_vec(),
                symbol.st_value(object::LittleEndian),
            )
        })
        .collect();
    assert_eq!(kept, [(b"$a".to_vec(), 0x10000), (b"$t".to_vec(), 0x10008)]);
}

/// A store folder as Zword creates one: 0700 on Unix, with its parents.
fn create_private_dir_all(path: &Path) {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).unwrap();
}

/// Copy a fixture into a store as Zword writes its files: 0600 on Unix.
/// (`std::fs::copy` would give the copy the fixture's mode.)
fn copy_private(from: &Path, to: &Path) {
    use std::io::Write;
    let bytes = std::fs::read(from).unwrap();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(to).unwrap().write_all(&bytes).unwrap();
}

fn zword(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .answer()
        .unwrap();
    // Failures are reported on standard output as a JSON reply.
    assert!(
        output.status.success(),
        "{arguments:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    // sweep-run prints progress lines before its final document.
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

fn pseudocode(store: &str, id: &str, function: &str) -> (String, String) {
    let reply = zword(&["decompile", id, function, "--store", store]);
    (
        reply["status"].as_str().unwrap_or_default().to_owned(),
        reply["pseudocode"].as_str().unwrap_or_default().to_owned(),
    )
}

/// End to end through a store: import, sweep, names and decompilation of
/// both modules. Function names come from the objects' symbol tables, call
/// targets from their relocations and the expected expressions from kmod.c.
#[test]
fn stored_modules_sweep_and_decompile_with_kernel_symbol_names() {
    let scratch = Scratch::new("store");
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    for object in ["kmod-arm.ko", "kmod-thumb.ko"] {
        let path = fixture("arm32_kmod").join(object);
        let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
        let id = imported["binary_id"].as_str().unwrap().to_owned();
        let plan = zword(&["sweep-prepare", &id, "--store", store]);
        assert_eq!(plan["discovery_status"], "partial", "{object}");
        let warnings = plan["discovery_warnings"].to_string();
        assert!(
            warnings.contains("relocatable arm ELF object laid out by zword"),
            "{object}: {warnings}"
        );
        // The 7 functions of kmod.c (init_module and cleanup_module are
        // aliases of zw_init and zw_exit) and the 6 import stubs.
        assert_eq!(plan["candidate_count"], 13, "{object}: {plan}");
        let sweep_id = plan["sweep_id"].as_str().unwrap().to_owned();
        let run = zword(&["sweep-run", &id, &sweep_id, "--all", "--store", store]);
        let progress = &run["progress"];
        assert_eq!(progress["pending"], 0, "{object}");
        assert_eq!(progress["failed"], 0, "{object}");
        assert_eq!(progress["unsupported"], 0, "{object}");
        // Whole: zw_sum, dev_open, zw_sum16, zw_release, init_module and
        // cleanup_module, and in A32 code dev_ioctl. Partial, each with its
        // reason: the Thumb dev_ioctl (an IT block with loads, which the
        // lifter does not model) and the 6 synthesized stubs, whose jump
        // through an import slot has no target in the object.
        let a32 = object == "kmod-arm.ko";
        assert_eq!(progress["complete"], 6 + u64::from(a32), "{object}: {run}");
        assert_eq!(progress["partial"], 7 - u64::from(a32), "{object}: {run}");
        for name in [
            "zw_sum",
            "dev_open",
            "dev_ioctl",
            "zw_sum16",
            "zw_release",
            "init_module",
            "cleanup_module",
            "printk",
            "__kmalloc",
        ] {
            let found = zword(&["find-function", &id, name, "--store", store]);
            assert!(
                found["matches"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["name"] == name),
                "{object}: {name} not found: {found}"
            );
        }
        // A mapping symbol is not a name: the answer names the function by
        // its function symbol, and no function is found under `$a`.
        let reply = zword(&["decompile", &id, "zw_sum", "--store", store]);
        assert_eq!(reply["function"]["name"], "zw_sum", "{object}: {reply}");
        for mapping in ["$a", "$t", "$d"] {
            let found = zword(&["find-function", &id, mapping, "--store", store]);
            assert!(
                found["matches"]
                    .as_array()
                    .is_none_or(|rows| rows.is_empty()),
                "{object}: {found}"
            );
        }
        let whole = |function: &str| {
            let (status, text) = pseudocode(store, &id, function);
            assert_eq!(status, "complete", "{object} {function}: {text}");
            // The profiling call is no call, and nothing is left opaque.
            for gap in ["mcount", "__unknown", "__opaque", "sub_1"] {
                assert!(!text.contains(gap), "{object} {function}: {gap} in {text}");
            }
            text
        };
        // int zw_sum(const int *p, int n)
        let sum = whole("zw_sum");
        assert!(
            sum.contains("zw_sum(uint32_t arm_r0, uint32_t arm_r1)"),
            "{object}: {sum}"
        );
        // dev_open: zw_opens++; printk("zwkmod: open %d\n", zw_opens);
        let open = whole("dev_open");
        assert!(
            open.contains("printk(\"zwkmod: open %d\\012\""),
            "{object}: {open}"
        );
        assert!(open.contains("+ 1"), "{object}: {open}");
        // zw_init: __kmalloc(64, 0x24000c0); -12 without memory;
        // __register_chrdev(0, 0, 256, "zwkmod", &zw_fops); kfree on
        // failure; printk("zwkmod: major %d\n", g_major).
        let init = whole("init_module");
        for part in [
            "__kmalloc(0x40, 0x24000c0)",
            "0xfffffff4",
            "__register_chrdev(0, 0, 0x100, \"zwkmod\"",
            "&zw_fops",
            "kfree(",
            "printk(\"zwkmod: major %d\\012\"",
        ] {
            assert!(init.contains(part), "{object}: {part} in {init}");
        }
        // zw_exit: __unregister_chrdev(g_major, 0, 256, "zwkmod");
        // kfree(g_buf); the tail call printk("zwkmod: sum %d\n", ...).
        let exit = whole("cleanup_module");
        for part in [
            "__unregister_chrdev(",
            "0x100, \"zwkmod\"",
            "kfree(",
            "printk(\"zwkmod: sum %d\\012\"",
            "tail call",
        ] {
            assert!(exit.contains(part), "{object}: {part} in {exit}");
        }
        // zw_release: the tail call kfree(g_buf).
        let release = whole("zw_release");
        assert!(
            release.contains("kfree(") && release.contains("tail call"),
            "{object}: {release}"
        );
        // dev_ioctl reads jiffies (its data cell, 0x15000). The Thumb one
        // says what it does not model.
        let (status, ioctl) = pseudocode(store, &id, "dev_ioctl");
        assert!(ioctl.contains("g_15000"), "{object}: {ioctl}");
        if a32 {
            // case 1: g_buf[arg & 15] = jiffies, 0; case 2: g_buf[arg &
            // 15]; else -25.
            assert_eq!(status, "complete", "{object}: {ioctl}");
            for part in [
                "arm_r1 == 1",
                "= g_15000;",
                "return 0;",
                "if (arm_r1 != 2) return 0xffffffe7;",
                "(arm_r2 & 0xf) * 4",
            ] {
                assert!(ioctl.contains(part), "{object}: {part} in {ioctl}");
            }
        } else {
            assert_eq!(status, "partial", "{object}: {ioctl}");
        }
    }
}

/// A store that recorded an ARM32 object as unsupported does not answer
/// for the object once it is laid out. tests/fixtures/arm32_kmod/
/// store-before-layout holds what such a store keeps for kmod-arm.ko (see
/// the README there): a plan sealed with no candidates under the default
/// profile, and an empty function index.
#[test]
fn a_store_that_recorded_the_object_as_unsupported_is_not_served_stale() {
    const OLD_SWEEP: &str = "417ecdd5c096411bb9c57ba2a1ddedc6fd60757e5dba425be5f4bad6fed6c239";
    const INVENTORY: &str =
        "inventory-1b1bfccd7690385ddee5a3ce97f6c8d4dcf556d0fdfbd7760c0a98d15f02c5d5.bin";
    let scratch = Scratch::new("stale");
    let store_path = scratch.0.join("store");
    let store = store_path.to_str().unwrap();
    let path = fixture("arm32_kmod").join("kmod-arm.ko");
    let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let old = fixture("arm32_kmod/store-before-layout");
    let object = Path::new(imported["path"].as_str().unwrap())
        .parent()
        .unwrap()
        .to_owned();
    let object = if object.is_absolute() {
        object
    } else {
        store_path.join("objects").join(&id[..2]).join(&id)
    };
    // The files and folders get the modes 0.2.3 wrote them with (private to
    // the user): a macOS store refuses a store directory or file that is not.
    copy_private(
        &old.join("function-index-v6.zwi"),
        &object.join("function-index-v6.zwi"),
    );
    let sweep = store_path.join("sweeps").join(&id).join(OLD_SWEEP);
    // A plan's folder also has `claims` and `results`, empty in this one.
    for folder in ["claims", "results"] {
        create_private_dir_all(&sweep.join(folder));
    }
    for file in ["manifest.json", INVENTORY] {
        copy_private(&old.join(file), &sweep.join(file));
    }
    // The old plan is intact and asked for by ID it is answered as a plan of
    // the release that made it: 0.2.3 wrote this store, and a later version
    // reports its sweeps `unsupported` with `made_by` instead of reading them.
    // (It reports failure by its exit status, as an unsupported plan does.)
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["sweep-progress", &id, OLD_SWEEP, "--store", store])
        .output()
        .unwrap();
    // The fixture's manifest records `profile_version: "0.2.3+image-sweep-v70"`.
    assert!(!output.status.success());
    let progress: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(progress["status"], "unsupported", "{progress}");
    assert_eq!(progress["made_by"], "0.2.3", "{progress}");
    // It is not chosen as the object's sweep: there is none yet.
    let listed = zword(&["functions", &id, "--store", store]);
    assert_eq!(listed["status"], "sweep_not_prepared", "{listed}");
    // Names and decompilation come from the laid-out image, not from the
    // empty index.
    let found = zword(&["find-function", &id, "zw_sum", "--store", store]);
    assert_eq!(found["matches"][0]["address"], "0x10000", "{found}");
    let (status, text) = pseudocode(store, &id, "zw_sum");
    assert_eq!(status, "complete", "{text}");
    // A plan made now is another plan, with the object's functions.
    let plan = zword(&["sweep-prepare", &id, "--store", store]);
    assert_ne!(plan["sweep_id"], OLD_SWEEP);
    assert_eq!(plan["candidate_count"], 13, "{plan}");
    let listed = zword(&["functions", &id, "--store", store]);
    assert_eq!(listed["sweep_id"], plan["sweep_id"], "{listed}");
    assert_eq!(
        listed["functions"].as_array().unwrap().len(),
        13,
        "{listed}"
    );
}

/// A hand-built ELF32 ARM relocatable object: sections, a symbol table and
/// its string table, relocation tables.
struct Object {
    /// (type, flags, bytes, link, info, align); the link [`SYMTAB`] is the
    /// symbol table's index.
    sections: Vec<(u32, u32, Vec<u8>, u32, u32, u32)>,
    symbols: Vec<[u8; 16]>,
    strings: Vec<u8>,
    /// Section names, when any section has one: (section index, name).
    names: Vec<(u16, String)>,
}

const SYMTAB: u32 = u32::MAX;
const LOCAL: u8 = 0x00;
const LOCAL_FUNC: u8 = 0x02;
const GLOBAL: u8 = 0x10;
const GLOBAL_OBJECT: u8 = 0x11;
const GLOBAL_FUNC: u8 = 0x12;
const WEAK: u8 = 0x20;
const R_ABS32: u32 = 2;
const R_REL32: u32 = 3;
const R_THM_CALL: u32 = 10;
const R_GOTOFF32: u32 = 24;
const R_CALL: u32 = 28;
const R_JUMP24: u32 = 29;
const R_THM_JUMP24: u32 = 30;
const R_V4BX: u32 = 40;
const R_TARGET2: u32 = 41;
const R_PREL31: u32 = 42;
const R_MOVW_PREL_NC: u32 = 45;
const R_MOVT_PREL: u32 = 46;
const R_THM_MOVW_PREL_NC: u32 = 49;
const R_THM_MOVT_PREL: u32 = 50;
const R_THM_JUMP19: u32 = 51;

fn a32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn t32(halves: &[u16]) -> Vec<u8> {
    halves.iter().flat_map(|half| half.to_le_bytes()).collect()
}

impl Object {
    fn new() -> Self {
        Self {
            sections: Vec::new(),
            symbols: vec![[0; 16]],
            strings: vec![0],
            names: Vec::new(),
        }
    }

    /// Name a section (the object then has a section name table, its last
    /// section).
    fn name(&mut self, section: u16, name: &str) {
        self.names.push((section, name.to_owned()));
    }

    /// Add a section; its index.
    fn section(&mut self, kind: u32, flags: u32, bytes: Vec<u8>, align: u32) -> u16 {
        self.sections.push((kind, flags, bytes, 0, 0, align));
        self.sections.len() as u16
    }

    /// Add a symbol; its index.
    fn symbol(&mut self, name: &str, value: u32, size: u32, info: u8, shndx: u16) -> u32 {
        let mut row = [0u8; 16];
        if !name.is_empty() {
            row[0..4].copy_from_slice(&(self.strings.len() as u32).to_le_bytes());
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
        }
        row[4..8].copy_from_slice(&value.to_le_bytes());
        row[8..12].copy_from_slice(&size.to_le_bytes());
        row[12] = info;
        row[14..16].copy_from_slice(&shndx.to_le_bytes());
        self.symbols.push(row);
        self.symbols.len() as u32 - 1
    }

    /// A `SHT_REL` table of `target`: (offset, symbol, type) rows.
    fn rel(&mut self, target: u16, rows: &[(u32, u32, u32)]) {
        self.rel_linked(target, rows, SYMTAB);
    }

    /// The same with `link` as the table's `sh_link`.
    fn rel_linked(&mut self, target: u16, rows: &[(u32, u32, u32)], link: u32) {
        let bytes = rows
            .iter()
            .flat_map(|&(offset, symbol, kind)| a32(&[offset, (symbol << 8) | kind]))
            .collect();
        self.sections
            .push((9, 0, bytes, link, u32::from(target), 4));
    }

    /// A `SHT_RELA` table of `target`: (offset, symbol, type, addend) rows.
    fn rela(&mut self, target: u16, rows: &[(u32, u32, u32, i32)]) {
        let bytes = rows
            .iter()
            .flat_map(|&(offset, symbol, kind, addend)| {
                a32(&[offset, (symbol << 8) | kind, addend as u32])
            })
            .collect();
        self.sections
            .push((4, 0, bytes, SYMTAB, u32::from(target), 4));
    }

    fn build(mut self) -> Vec<u8> {
        let symtab = self.sections.len() as u32 + 1;
        let symbols = self.symbols.concat();
        self.sections.push((2, 0, symbols, symtab + 1, 1, 4));
        let strings = std::mem::take(&mut self.strings);
        self.sections.push((3, 0, strings, 0, 0, 1));
        let mut payload = Vec::new();
        let mut headers = Vec::new();
        for (kind, flags, bytes, link, info, align) in &self.sections {
            payload.resize(payload.len().next_multiple_of(4), 0);
            let link = if *link == SYMTAB { symtab } else { *link };
            headers.push((
                *kind,
                *flags,
                52 + payload.len() as u32,
                bytes.len() as u32,
                link,
                *info,
                *align,
            ));
            payload.extend_from_slice(bytes);
        }
        if self.names.is_empty() {
            return arm_object(&headers, &payload);
        }
        // The section name table, and each name's offset in its header.
        let mut names = vec![0u8];
        let mut offsets = Vec::new();
        for (section, name) in &self.names {
            offsets.push((*section, names.len() as u32));
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
        payload.resize(payload.len().next_multiple_of(4), 0);
        headers.push((3, 0, 52 + payload.len() as u32, names.len() as u32, 0, 0, 1));
        payload.extend_from_slice(&names);
        let mut object = arm_object(&headers, &payload);
        let table = u32::from_le_bytes(object[32..36].try_into().unwrap()) as usize;
        for (section, offset) in offsets {
            let at = table + 40 * usize::from(section);
            object[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        }
        object[50..52].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        object
    }
}

fn lay_out(scratch: &Scratch, name: &str, object: Object) -> (Image, LayoutReport) {
    open(scratch, name, &object.build())
}

/// R_ARM_V4BX, GOTOFF32, TARGET2, MOVW/MOVT_PREL (A32 and T32) and
/// THM_JUMP19, by the formulas of ELF for the Arm Architecture (tables
/// 4-9 to 4-13) on addresses the layout rules give.
#[test]
fn position_relative_and_got_relocations_are_applied() {
    let scratch = Scratch::new("prel");
    let mut object = Object::new();
    // A32 at 0x10000: bx lr; movw r0, #0; movt r0, #0; two words (the
    // first stores the addend 8).
    let arm = object.section(
        1,
        ALLOC_EXEC,
        a32(&[0xe12f_ff1e, 0xe300_0000, 0xe340_0000, 8, 0]),
        4,
    );
    // T32 at 0x10014: bx lr; nop; beq.w . - 4 (the stored addend is -4:
    // f43f affe); movw r0, #0; movt r0, #0.
    let thumb = object.section(
        1,
        ALLOC_EXEC,
        t32(&[
            0x4770, 0xbf00, 0xf43f, 0xaffe, 0xf240, 0x0000, 0xf2c0, 0x0000,
        ]),
        2,
    );
    // Writable data on its own page, after the stub page (0x12000, also
    // the GOT origin without stubs), the marker page (0x13000) and the
    // data cells (0x14000, none): 0x14000.
    let data = object.section(1, ALLOC_WRITE, vec![0; 8], 4);
    object.symbol("$a", 0, 0, LOCAL, arm);
    object.symbol("$d", 12, 0, LOCAL, arm);
    object.symbol("$t", 0, 0, LOCAL, thumb);
    let tfn = object.symbol("tfn", 1, 4, LOCAL_FUNC, thumb);
    let dat = object.symbol("dat", 4, 4, GLOBAL_OBJECT, data);
    object.rel(
        arm,
        &[
            (0, 0, R_V4BX),
            (4, dat, R_MOVW_PREL_NC),
            (8, dat, R_MOVT_PREL),
            (12, dat, R_GOTOFF32),
            (16, dat, R_TARGET2),
        ],
    );
    object.rel(
        thumb,
        &[
            (4, tfn, R_THM_JUMP19),
            (8, dat, R_THM_MOVW_PREL_NC),
            (12, dat, R_THM_MOVT_PREL),
        ],
    );
    let (image, report) = lay_out(&scratch, "prel", object);
    let (sections, externs) = rows(&report);
    assert_eq!(
        sections,
        [("", 0x10000, 20), ("", 0x10014, 16), ("", 0x14000, 8)]
    );
    assert!(externs.is_empty());
    assert_eq!(report.relocations_applied, 8, "{:?}", report.warnings);
    assert_eq!(report.relocations_unapplied, 0);
    // dat = 0x14004. GOT_ORG = 0x12000, and dat's GOT slot is its first.
    // V4BX: the bx stays.
    assert_eq!(word(&image, 0x10000), 0xe12f_ff1e);
    // MOVW_PREL_NC: (S + A) - P = 0x14004 - 0x10004 = 0x4000.
    assert_eq!(word(&image, 0x10004), 0xe304_0000);
    // MOVT_PREL: (0x14004 - 0x10008) >> 16 = 0.
    assert_eq!(word(&image, 0x10008), 0xe340_0000);
    // GOTOFF32: S + A - GOT_ORG = 0x14004 + 8 - 0x12000.
    assert_eq!(word(&image, 0x1000c), 0x200c);
    // TARGET2 (GOT_PREL): GOT(S) + A - P = 0x12000 - 0x10010; the slot
    // holds S.
    assert_eq!(word(&image, 0x10010), 0x1ff0);
    assert_eq!(word(&image, 0x12000), 0x14004);
    // THM_JUMP19 at 0x10018: S + A - P = 0x10014 - 4 - 0x10018 = -8, so
    // imm6 = 0x3f, imm11 = 0x7fc, S = J1 = J2 = 1: f43f affc (beq.w 0x10014).
    assert_eq!(
        (half(&image, 0x10018), half(&image, 0x1001a)),
        (0xf43f, 0xaffc)
    );
    // THM_MOVW_PREL_NC at 0x1001c: 0x14004 - 0x1001c = 0x3fe8: imm4 = 3,
    // i = 1, imm3 = 7, imm8 = 0xe8.
    assert_eq!(
        (half(&image, 0x1001c), half(&image, 0x1001e)),
        (0xf643, 0x70e8)
    );
    assert_eq!(t32_imm16(&image, 0x1001c), 0x3fe8);
    // THM_MOVT_PREL at 0x10020: (0x14004 - 0x10020) >> 16 = 0.
    assert_eq!(
        (half(&image, 0x10020), half(&image, 0x10022)),
        (0xf2c0, 0x0000)
    );
}

/// An `SHT_RELA` table: the addend is the row's, not the one stored at the
/// site.
#[test]
fn rela_tables_take_their_addends_from_the_rows() {
    let scratch = Scratch::new("rela");
    let mut object = Object::new();
    // bl . (stored addend -8); a word with a stored value; f: bx lr.
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[0xebff_fffe, 0xdead_beef, 0xe12f_ff1e]),
        4,
    );
    object.symbol("$a", 0, 0, LOCAL, text);
    let f = object.symbol("f", 8, 4, GLOBAL_FUNC, text);
    object.rela(text, &[(0, f, R_CALL, -4), (4, f, R_ABS32, 0x10)]);
    let (image, report) = lay_out(&scratch, "rela", object);
    assert_eq!(report.relocations_applied, 2, "{:?}", report.warnings);
    // S + A - P = 0x10008 - 4 - 0x10000 = 4: imm24 = 1 (bl 0x1000c with
    // the PC bias, as the row says; the stored -8 would give 0x10008).
    assert_eq!(word(&image, 0x10000), 0xeb00_0001);
    // S + A = 0x10018, whatever the site held.
    assert_eq!(word(&image, 0x10004), 0x10018);
}

/// An object is not a final link: a weak undefined symbol that branches
/// name is an import like any other undefined function (a named stub, of
/// weak binding), and a call to it stays a call. A weak undefined symbol
/// that is only data has the address 0, as a linker gives it when nothing
/// defines it. The report names both.
#[test]
fn weak_undefined_functions_are_imports_and_weak_data_is_reported() {
    use object::read::elf::{ElfFile32, Sym};
    let scratch = Scratch::new("weak");
    let mut object = Object::new();
    // bl hook; .word hook + 0x20; b hook; .word table + 0x10.
    let arm = object.section(
        1,
        ALLOC_EXEC,
        a32(&[0xebff_fffe, 0x20, 0xeaff_fffe, 0x10]),
        4,
    );
    // bl hook (f7ff fffe).
    let thumb = object.section(1, ALLOC_EXEC, t32(&[0xf7ff, 0xfffe]), 2);
    object.symbol("$a", 0, 0, LOCAL, arm);
    object.symbol("$d", 4, 0, LOCAL, arm);
    object.symbol("$a", 8, 0, LOCAL, arm);
    object.symbol("$d", 12, 0, LOCAL, arm);
    object.symbol("$t", 0, 0, LOCAL, thumb);
    let hook = object.symbol("maybe_hook", 0, 0, WEAK, 0);
    let table = object.symbol("maybe_table", 0, 0, WEAK, 0);
    object.rel(
        arm,
        &[
            (0, hook, R_CALL),
            (4, hook, R_ABS32),
            (8, hook, R_JUMP24),
            (12, table, R_ABS32),
        ],
    );
    object.rel(thumb, &[(0, hook, R_THM_CALL)]);
    let (image, report) = lay_out(&scratch, "weak", object);
    // One import: the stub at 0x12000 (the page after the guard page that
    // follows the code), its slot at 0x13000. maybe_table is not one.
    let (_, externs) = rows(&report);
    assert_eq!(externs, [("maybe_hook", "code", 0x12000, 0x13000)]);
    assert_eq!(report.relocations_applied, 5);
    assert_eq!(report.relocations_unapplied, 0);
    // The branches reach the stub: bl and b stay what they are, the word
    // is S + A = 0x12020, and the T32 call (at 0x10010) is a blx to the A32
    // stub.
    assert_eq!(word(&image, 0x10000) >> 24, 0xeb);
    assert_eq!(a32_branch_target(&image, 0x10000), 0x12000);
    assert_eq!(word(&image, 0x10004), 0x12020);
    assert_eq!(word(&image, 0x10008) >> 24, 0xea);
    assert_eq!(a32_branch_target(&image, 0x10008), 0x12000);
    assert_eq!(t32_branch_target(&image, 0x10010), (0x12000, true));
    assert_eq!(a32_stub_slot(&image, 0x12000), 0x13000);
    // The data symbol: S = 0, so the word keeps its addend.
    assert_eq!(word(&image, 0x1000c), 0x10);
    let warning = report
        .warnings
        .iter()
        .find(|w| w.starts_with("2 undefined symbols are weak"))
        .unwrap_or_else(|| panic!("{:?}", report.warnings));
    assert!(
        warning.contains("1 are code and are imports like any other undefined function")
            && warning.contains("weak binding: maybe_hook")
            && warning.contains("1 are not shown to be code and are not imports")
            && warning.ends_with("defines: maybe_table"),
        "{warning}"
    );
    // The stub's symbol and the dynamic symbol keep the weak binding.
    let layout = std::fs::read(scratch.0.join("weak")).unwrap();
    let file = ElfFile32::<object::LittleEndian>::parse(&*layout).unwrap();
    let endian = object::LittleEndian;
    for table in [file.elf_symbol_table(), file.elf_dynamic_symbol_table()] {
        let found: Vec<_> = table
            .iter()
            .filter(|symbol| symbol.name(endian, table.strings()).unwrap() == b"maybe_hook")
            .collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].st_bind(), object::elf::STB_WEAK);
    }
}

/// The reviewer's case, end to end: `push {r4, lr}; bl must_run_check;
/// pop {r4, pc}` with a weak undefined target decompiles as a call to
/// `must_run_check`, not as an empty function.
#[test]
fn a_call_to_a_weak_undefined_function_is_decompiled_as_that_call() {
    let scratch = Scratch::new("weak-call");
    let mut object = Object::new();
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[0xe92d_4010, 0xebff_fffe, 0xe8bd_8010]),
        4,
    );
    object.symbol("$a", 0, 0, LOCAL, text);
    object.symbol("calls_weak", 0, 12, GLOBAL_FUNC, text);
    let weak = object.symbol("must_run_check", 0, 0, WEAK, 0);
    object.rel(text, &[(4, weak, R_CALL)]);
    let path = scratch.file("weak-call.o", &object.build());
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let reply = zword(&["decompile", &id, "calls_weak", "--store", store]);
    let text = reply["pseudocode"].as_str().unwrap_or_default();
    assert!(text.contains("must_run_check("), "{reply}");
    assert_eq!(reply["graph"]["status"], "complete", "{reply}");
    assert_eq!(reply["function"]["name"], "calls_weak", "{reply}");
}

/// A symbol whose section index is in the `SHT_SYMTAB_SHNDX` table
/// (`SHN_XINDEX`), and a common symbol.
#[test]
fn extended_section_indexes_and_common_symbols_are_placed() {
    use object::read::elf::{ElfFile32, Sym};
    let mut object = Object::new();
    let text = object.section(1, ALLOC_EXEC, a32(&[0xe12f_ff1e, 0xe12f_ff1e]), 4);
    // Two words: &far (stored addend 0) and &com + 4.
    let data = object.section(1, ALLOC_WRITE, a32(&[0, 4]), 4);
    object.symbol("$a", 0, 0, LOCAL, text);
    // far is in the section the extension table names (text), at +4.
    let far = object.symbol("far", 4, 4, GLOBAL_FUNC, 0xffff);
    // A common symbol: its value is its alignment.
    let com = object.symbol("com", 8, 0x20, GLOBAL_OBJECT, 0xfff2);
    object.rel(data, &[(0, far, R_ABS32), (4, com, R_ABS32)]);
    // SHT_SYMTAB_SHNDX: one word per symbol (null, $a, far, com).
    object
        .sections
        .push((18, 0, a32(&[0, 0, u32::from(text), 0]), SYMTAB, 0, 4));
    let layout = zword::elf_rel::layout(&object.build(), "t").unwrap();
    let report = &layout.report;
    // Code at 0x10000; without stubs or slots the stub page, the slots and
    // the marker page are all 0x12000, and data starts at 0x13000; the
    // common symbol follows on the next page, at its alignment.
    let (sections, _) = rows(report);
    assert_eq!(sections, [("", 0x10000, 8), ("", 0x13000, 8)]);
    assert_eq!(report.relocations_applied, 2, "{:?}", report.warnings);
    let scratch = Scratch::new("xindex");
    let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
    assert_eq!(word(&image, 0x13000), 0x10004);
    assert_eq!(word(&image, 0x13004), 0x14004);
    let file = ElfFile32::<object::LittleEndian>::parse(&*layout.bytes).unwrap();
    let table = file.elf_symbol_table();
    let value = |name: &[u8]| {
        table
            .iter()
            .find(|symbol| symbol.name(object::LittleEndian, table.strings()).unwrap() == name)
            .map(|symbol| symbol.st_value(object::LittleEndian))
    };
    assert_eq!(value(b"far"), Some(0x10004));
    assert_eq!(value(b"com"), Some(0x14000));
}

/// A big-endian ARM object is not laid out, and says so.
#[test]
fn big_endian_arm_objects_stay_unsupported() {
    let mut object = arm_object(&[(1, ALLOC_EXEC, 52, 4, 0, 0, 4)], &[0; 4]);
    // EI_DATA = ELFDATA2MSB; e_type and e_machine in that order.
    object[5] = 2;
    object[16..20].copy_from_slice(&[0, 1, 0, 40]);
    assert_eq!(zword::elf_rel::relocatable_architecture(&object), None);
    let reason = zword::elf_rel::unsupported_reason(&object).expect("a reason");
    assert!(
        reason.contains("ARM (32-bit) (ELF32, big-endian)"),
        "{reason}"
    );
    assert!(zword::elf_rel::layout(&object, "t").is_err());
    // The little-endian one is laid out and has no such reason.
    let object = arm_object(&[(1, ALLOC_EXEC, 52, 4, 0, 0, 4)], &[0; 4]);
    assert_eq!(
        zword::elf_rel::relocatable_architecture(&object),
        Some("arm")
    );
    assert_eq!(zword::elf_rel::unsupported_reason(&object), None);
}

/// An extern that A32 code calls and Thumb code jumps to has an A32 stub
/// and a T32 stub, both under its name: a Thumb jump cannot enter A32 code.
#[test]
fn an_extern_called_from_arm_and_jumped_to_from_thumb_has_two_stubs() {
    use object::read::elf::{ElfFile32, Sym};
    let mut object = Object::new();
    // bl ext.
    let arm = object.section(1, ALLOC_EXEC, a32(&[0xebff_fffe]), 4);
    // b.w ext (f7ff bffe); bl ext (f7ff fffe).
    let thumb = object.section(1, ALLOC_EXEC, t32(&[0xf7ff, 0xbffe, 0xf7ff, 0xfffe]), 2);
    object.symbol("$a", 0, 0, LOCAL, arm);
    object.symbol("$t", 0, 0, LOCAL, thumb);
    let ext = object.symbol("ext", 0, 0, GLOBAL, 0);
    object.rel(arm, &[(0, ext, R_CALL)]);
    object.rel(thumb, &[(0, ext, R_THM_JUMP24), (4, ext, R_THM_CALL)]);
    let layout = zword::elf_rel::layout(&object.build(), "t").unwrap();
    let report = &layout.report;
    let (sections, externs) = rows(report);
    assert_eq!(sections, [("", 0x10000, 4), ("", 0x10004, 8)]);
    // The row names the A32 stub, the symbol's address.
    assert_eq!(externs, [("ext", "code", 0x12000, 0x13000)]);
    assert_eq!(report.relocations_applied, 3, "{:?}", report.warnings);
    assert_eq!(report.relocations_unapplied, 0);
    let scratch = Scratch::new("two-stubs");
    let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
    // The stubs: A32 at 0x12000, T32 at 0x1200c, through the one slot.
    assert_eq!(a32_stub_slot(&image, 0x12000), 0x13000);
    assert_eq!(t32_address(&image, 0x1200c), 0x13000);
    assert_eq!(
        (half(&image, 0x12014), half(&image, 0x12016)),
        (0xf8dc, 0xf000)
    );
    // bl from A32 reaches the A32 stub; b.w and bl from T32 the T32 one
    // (the call stays a BL).
    assert_eq!(word(&image, 0x10000) >> 24, 0xeb);
    assert_eq!(a32_branch_target(&image, 0x10000), 0x12000);
    assert_eq!(half(&image, 0x10006) & 0xd000, 0x9000);
    assert_eq!(t32_branch_target(&image, 0x10004), (0x1200c, false));
    assert_eq!(t32_branch_target(&image, 0x10008), (0x1200c, false));
    // Both stubs are functions named ext; the T32 one has the Thumb bit.
    let file = ElfFile32::<object::LittleEndian>::parse(&*layout.bytes).unwrap();
    let table = file.elf_symbol_table();
    let mut named: Vec<_> = table
        .iter()
        .filter(|symbol| symbol.name(object::LittleEndian, table.strings()).unwrap() == b"ext")
        .map(|symbol| (symbol.st_value(object::LittleEndian), symbol.st_type()))
        .collect();
    named.sort();
    assert_eq!(
        named,
        [
            (0x12000, object::elf::STT_FUNC),
            (0x1200d, object::elf::STT_FUNC)
        ]
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("1 of them have an A32 and a T32 stub")),
        "{:?}",
        report.warnings
    );
}

/// What makes an undefined symbol code or data: a PREL31 reference and a
/// function type are observed; an address loaded from a literal and called
/// through its register is inferred, and reported as that. R_ARM_NONE
/// makes no import, and `_GLOBAL_OFFSET_TABLE_` is the GOT origin.
#[test]
fn undefined_symbols_are_classified_by_how_they_are_used() {
    let scratch = Scratch::new("imports");
    let mut object = Object::new();
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[
            0xe59f_3004, // 0x00: ldr r3, [pc, #4]   (the word at 0x0c)
            0xe12f_ff33, // 0x04: blx r3
            0xe12f_ff1e, // 0x08: bx lr
            0,           // 0x0c: .word lit_fn
            0xe59f_3000, // 0x10: ldr r3, [pc, #0]   (the word at 0x18)
            0xe593_0000, // 0x14: ldr r0, [r3]
            0,           // 0x18: .word lit_data
            0,           // 0x1c: .word typed_fn
            0,           // 0x20: .word _GLOBAL_OFFSET_TABLE_ - .
            0,           // 0x24: .word pers(prel31)
        ]),
        4,
    );
    for (name, at) in [("$a", 0), ("$d", 0x0c), ("$a", 0x10), ("$d", 0x18)] {
        object.symbol(name, at, 0, LOCAL, text);
    }
    let lit_fn = object.symbol("lit_fn", 0, 0, GLOBAL, 0);
    let lit_data = object.symbol("lit_data", 0, 0, GLOBAL, 0);
    let typed_fn = object.symbol("typed_fn", 0, 0, GLOBAL_FUNC, 0);
    let origin = object.symbol("_GLOBAL_OFFSET_TABLE_", 0, 0, GLOBAL, 0);
    let pers = object.symbol("pers", 0, 0, GLOBAL, 0);
    let none_only = object.symbol("none_only", 0, 0, GLOBAL, 0);
    object.rel(
        text,
        &[
            (0x00, none_only, 0),
            (0x0c, lit_fn, R_ABS32),
            (0x18, lit_data, R_ABS32),
            (0x1c, typed_fn, R_ABS32),
            (0x20, origin, R_REL32),
            (0x24, pers, R_PREL31),
        ],
    );
    let (image, report) = lay_out(&scratch, "imports", object);
    let (_, externs) = rows(&report);
    // Stubs from 0x12000 (12 bytes each), slots from 0x13000 in extern
    // order, the data cell at 0x15000.
    assert_eq!(
        externs,
        [
            ("lit_fn", "code", 0x12000, 0x13000),
            ("lit_data", "data", 0x15000, 0x13004),
            ("typed_fn", "code", 0x1200c, 0x13008),
            ("pers", "code", 0x12018, 0x1300c),
        ]
    );
    assert_eq!(report.relocations_applied, 5, "{:?}", report.warnings);
    assert_eq!(report.relocations_unapplied, 0);
    assert_eq!(word(&image, 0x1000c), 0x12000);
    assert_eq!(word(&image, 0x10018), 0x15000);
    assert_eq!(word(&image, 0x1001c), 0x1200c);
    // GOT_ORG - P = 0x13000 - 0x10020.
    assert_eq!(word(&image, 0x10020), 0x2fe0);
    // PREL31: S - P = 0x12018 - 0x10024.
    assert_eq!(word(&image, 0x10024), 0x1ff4);
    let inferred = report
        .warnings
        .iter()
        .find(|w| w.contains("by inference only"))
        .unwrap_or_else(|| panic!("{:?}", report.warnings));
    assert!(
        inferred.starts_with("1 of the imports") && inferred.ends_with("First: lit_fn"),
        "{inferred}"
    );
}

/// A32 code is laid out at a multiple of 4 whatever alignment its section
/// declares, so its `$a` stays a mapping symbol; Thumb-only sections keep
/// an alignment of 2.
#[test]
fn a32_sections_are_word_aligned_and_keep_their_mapping_symbols() {
    use object::read::elf::{ElfFile32, Sym};
    let mut object = Object::new();
    let first = object.section(1, ALLOC_EXEC, t32(&[0x4770]), 2);
    let second = object.section(1, ALLOC_EXEC, t32(&[0x4770]), 2);
    let arm = object.section(1, ALLOC_EXEC, a32(&[0xe12f_ff1e]), 1);
    object.symbol("$t", 0, 0, LOCAL, first);
    object.symbol("$t", 0, 0, LOCAL, second);
    object.symbol("$a", 0, 0, LOCAL, arm);
    let layout = zword::elf_rel::layout(&object.build(), "t").unwrap();
    let (sections, _) = rows(&layout.report);
    assert_eq!(
        sections,
        [("", 0x10000, 2), ("", 0x10002, 2), ("", 0x10004, 4)]
    );
    assert!(
        !layout
            .report
            .warnings
            .iter()
            .any(|w| w.contains("ARM mapping symbols (")),
        "{:?}",
        layout.report.warnings
    );
    let file = ElfFile32::<object::LittleEndian>::parse(&*layout.bytes).unwrap();
    let table = file.elf_symbol_table();
    let mapping: Vec<_> = table
        .iter()
        .skip(1)
        .map(|symbol| {
            (
                symbol
                    .name(object::LittleEndian, table.strings())
                    .unwrap()
                    .to_vec(),
                symbol.st_value(object::LittleEndian),
            )
        })
        .collect();
    assert_eq!(
        mapping,
        [
            (b"$t".to_vec(), 0x10000),
            (b"$t".to_vec(), 0x10002),
            (b"$a".to_vec(), 0x10004)
        ]
    );
    // An A32 section placed after two bytes of Thumb code with a declared
    // alignment of 2 lands on 0x10004, not 0x10002.
    let mut object = Object::new();
    let thumb = object.section(1, ALLOC_EXEC, t32(&[0x4770]), 2);
    let arm = object.section(1, ALLOC_EXEC, a32(&[0xe12f_ff1e]), 2);
    object.symbol("$t", 0, 0, LOCAL, thumb);
    object.symbol("$a", 0, 0, LOCAL, arm);
    let layout = zword::elf_rel::layout(&object.build(), "t").unwrap();
    assert_eq!(layout.report.sections[1].address, 0x10004);
}

/// The image is never larger than the layout budget (four times the object
/// plus 64 MiB) and the report bound, whatever shares names: section
/// headers naming one long string, and imports with long names.
#[test]
fn shared_names_cannot_multiply_the_image_past_the_budget() {
    let bound = |object: &[u8]| {
        zword::elf_rel::layout_budget(object.len()) + zword::elf_rel::MAX_REPORT_BYTES + 4096
    };
    // `count` one-byte sections, all named by the one 4 KiB string of the
    // section-name table (section 1).
    let named = |count: usize| {
        let mut sections = vec![(3u32, 0u32, 52u32, 4096u32, 0u32, 0u32, 1u32)];
        sections.extend(vec![(1u32, ALLOC, 52u32, 1u32, 0u32, 0u32, 1u32); count]);
        let mut object = arm_object(&sections, &[b'n'; 4096]);
        object[50..52].copy_from_slice(&1u16.to_le_bytes());
        object
    };
    // 60,000 headers x 4 KiB is 245 MB of names from a 2.4 MB object.
    assert!(refusal(&named(60_000)).contains("section names add up"));
    // 3,000 are inside the name budget (12 MB): each name is in the image
    // once, and the image is inside its own budget.
    let object = named(3_000);
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.sections.len(), 3_000);
    assert_eq!(layout.report.sections[2_999].name.len(), 4096);
    assert!(layout.bytes.len() > 12_000_000);
    assert!((layout.bytes.len() as u64) < bound(&object));

    // `count` undefined symbols with distinct 4 KiB names (windows of one
    // string table without a NUL), each called from A32 code and, with
    // `both`, jumped to from Thumb code, so that it has two stubs and its
    // name is in the image three times.
    let imports = |count: u32, table: usize, both: bool| {
        let mut object = Object::new();
        let arm = object.section(1, ALLOC_EXEC, a32(&vec![0xebff_fffe; count as usize]), 4);
        let thumb = object.section(
            1,
            ALLOC_EXEC,
            t32(&[0xf7ff, 0xbffe].repeat(count as usize)),
            2,
        );
        let mut state = 0x2545_f491u32;
        object.strings = (0..table)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                b'a' + (state % 26) as u8
            })
            .collect();
        object.strings[0] = 0;
        for index in 0..count {
            let mut row = [0u8; 16];
            row[0..4].copy_from_slice(&(1 + index * 16).to_le_bytes());
            row[12] = GLOBAL;
            object.symbols.push(row);
        }
        let calls: Vec<_> = (0..count).map(|i| (i * 4, i + 1, R_CALL)).collect();
        object.rel(arm, &calls);
        if both {
            let jumps: Vec<_> = (0..count).map(|i| (i * 4, i + 1, R_THM_JUMP24)).collect();
            object.rel(thumb, &jumps);
        }
        object.build()
    };
    // 2,000 imports: 8 MB of names, twice in the image.
    let object = imports(2_000, 1 << 20, false);
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.externs.len(), 2_000);
    assert_eq!(layout.report.externs[1_999].name.len(), 4096);
    assert_eq!(layout.report.relocations_applied, 2_000);
    assert!(layout.bytes.len() > 16_000_000);
    assert!((layout.bytes.len() as u64) < bound(&object));
    // 12,000 imports with both stubs in a 17 MB object: 49 MB of names
    // (inside the name budget of 51 MB) three times is over the image
    // budget of 136 MB, and is refused before any of it is built.
    let object = imports(12_000, 16 << 20, true);
    let refused = refusal(&object);
    assert!(
        refused.contains("synthesized tables") && refused.contains("12000 imports"),
        "{refused}"
    );
    // More names than the name budget are refused there.
    assert!(refusal(&imports(13_000, 16 << 20, false)).contains("symbol names add up"));
}

/// Very many relocations that fail on one site cost one example each up to
/// the report's limit and one unresolved-branch entry, not text and an
/// entry per row.
#[test]
fn many_failing_rows_on_one_site_are_counted_not_kept() {
    const ROWS: u32 = 200_000;
    let mut object = Object::new();
    let text = object.section(1, ALLOC_EXEC, a32(&[0xebff_fffe, 0xe12f_ff1e]), 4);
    object.symbol("$a", 0, 0, LOCAL, text);
    // A symbol without an address (a reserved section index), named by a
    // 4 KiB string.
    let long = "x".repeat(4096);
    let nowhere = object.symbol(&long, 0, 0, GLOBAL, 0xff01);
    let rows: Vec<_> = (0..ROWS)
        .map(|row| (0, nowhere, if row % 2 == 0 { R_CALL } else { 200 }))
        .collect();
    object.rel(text, &rows);
    let started = std::time::Instant::now();
    let layout = zword::elf_rel::layout(&object.build(), "t").unwrap();
    let report = &layout.report;
    assert_eq!(report.relocations_applied, 0);
    assert_eq!(report.relocations_unapplied, u64::from(ROWS));
    assert_eq!(report.unapplied_examples.len(), 16);
    assert!(report.unapplied_examples[0].contains("has no laid-out address"));
    assert!(report.unapplied_examples[1].contains("type 200 at +0x0: unsupported type"));
    // The one site is pointed at the marker once.
    assert_eq!(
        report.unresolved_branches + report.unresolved_branches_trapped,
        1
    );
    let scratch = Scratch::new("failing");
    let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
    // (Without stubs or slots the marker page is 0x12000.)
    assert_eq!(a32_branch_target(&image, 0x10000), 0x12000);
    assert_eq!(word(&image, 0x12000), 0xe7f0_00f0);
    // 200,000 rows of 4 KiB text each would be 800 MB of formatting.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
}

/// kmod-longcalls.ko (ARMv7: `movw`/`movt` then `blx`/`bx` through the
/// register) and kmod-longcalls-v5.ko (ARMv5: a literal-pool `ldr`), built
/// with `-mlong-calls`: no branch names an undefined symbol. The kernel
/// functions are code because their loaded address is called (inferred,
/// and reported as that); `jiffies`, which is read through its address, is
/// data. Offsets from the objdump and readelf dumps beside the objects.
#[test]
fn long_call_modules_get_stubs_for_the_functions_they_call_through_registers() {
    let scratch = Scratch::new("longcalls");
    // The externs in order of first reference (.rel.text: printk, jiffies,
    // kfree; .rel.init.text: __kmalloc, __register_chrdev; .rel.exit.text:
    // __unregister_chrdev), the same in both objects.
    let expected = [
        ("printk", "code", 0x12000, 0x13000),
        ("jiffies", "data", 0x15000, 0x13004),
        ("kfree", "code", 0x1200c, 0x13008),
        ("__kmalloc", "code", 0x12018, 0x1300c),
        ("__register_chrdev", "code", 0x12024, 0x13010),
        ("__unregister_chrdev", "code", 0x12030, 0x13014),
    ];
    let inferred = |report: &LayoutReport| {
        assert!(
            report.warnings.iter().any(|w| {
                w.starts_with("5 of the imports that are code are so by inference only")
                    && w.ends_with(
                        "First: printk, kfree, __kmalloc, __register_chrdev, __unregister_chrdev",
                    )
            }),
            "{:?}",
            report.warnings
        );
    };

    // ARMv7. readelf -S: .text 0xf8, .init.text 0xb4, .exit.text 0x74.
    let (image, report) = open(
        &scratch,
        "v7",
        &read_fixture("arm32_kmod/kmod-longcalls.ko"),
    );
    let (sections, externs) = rows(&report);
    assert_eq!(
        sections[..3],
        [
            (".text", 0x10000, 0xf8),
            (".init.text", 0x100f8, 0xb4),
            (".exit.text", 0x101ac, 0x74)
        ]
    );
    assert_eq!(externs, expected);
    // readelf -r: 18 + 16 + 12 + 2 + 2 + 2 rows.
    assert_eq!(report.relocations_applied, 52);
    assert_eq!(report.relocations_unapplied, 0);
    inferred(&report);
    // dev_open+0x18: movw/movt r2, printk; +0x28: blx r2.
    assert_eq!(a32_address(&image, 0x10048), 0x12000);
    assert_eq!(word(&image, 0x10058), 0xe12f_ff32);
    // dev_ioctl+0x30: movw/movt r3, jiffies; then ldr r3, [r3].
    assert_eq!(a32_address(&image, 0x10094), 0x15000);
    // zw_release+8: movw/movt r3, kfree; bx r3.
    assert_eq!(a32_address(&image, 0x100e8), 0x1200c);
    // init_module: __kmalloc at +0x1c, __register_chrdev at +0x54.
    assert_eq!(a32_address(&image, 0x100f8 + 0x1c), 0x12018);
    assert_eq!(a32_address(&image, 0x100f8 + 0x54), 0x12024);
    // cleanup_module: __unregister_chrdev at +0x20.
    assert_eq!(a32_address(&image, 0x101ac + 0x20), 0x12030);
    for row in report.externs.iter().filter(|row| row.kind == "code") {
        assert_eq!(a32_stub_slot(&image, row.stub), row.slot, "{}", row.name);
    }

    // ARMv5. readelf -S: .text 0xf4, .init.text 0xb4, .exit.text 0x74.
    let (image, report) = open(
        &scratch,
        "v5",
        &read_fixture("arm32_kmod/kmod-longcalls-v5.ko"),
    );
    let (sections, externs) = rows(&report);
    assert_eq!(
        sections[..3],
        [
            (".text", 0x10000, 0xf4),
            (".init.text", 0x100f4, 0xb4),
            (".exit.text", 0x101a8, 0x74)
        ]
    );
    assert_eq!(externs, expected);
    // readelf -r: 8 + 8 + 6 + 2 + 2 + 2 rows.
    assert_eq!(report.relocations_applied, 28);
    inferred(&report);
    // The literal words: printk at .text+0x5c (dev_open's `ldr r2, [pc,
    // #24]` at +0x3c reads it, `blx r2` at +0x4c calls it), jiffies at
    // +0xac, kfree at +0xf0; __kmalloc at .init.text+0x94.
    assert_eq!(word(&image, 0x1003c), 0xe59f_2018);
    assert_eq!(word(&image, 0x1005c), 0x12000);
    assert_eq!(word(&image, 0x100ac), 0x15000);
    assert_eq!(word(&image, 0x100f0), 0x1200c);
    assert_eq!(word(&image, 0x100f4 + 0x94), 0x12018);

    // Through a store: the stubs are functions under the kernel's names,
    // and the functions that call through registers decompile whole. The
    // calls print the stub's address, not its name: the ARM32 pseudocode
    // does not name the target of a call through a register.
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    let path = fixture("arm32_kmod").join("kmod-longcalls.ko");
    let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    for (name, address) in [("printk", "0x12000"), ("__kmalloc", "0x12018")] {
        let found = zword(&["find-function", &id, name, "--store", store]);
        assert_eq!(found["matches"][0]["address"], address, "{found}");
    }
    let (status, open_text) = pseudocode(store, &id, "dev_open");
    assert_eq!(status, "complete", "{open_text}");
    assert!(
        open_text.contains("0x12000)(\"zwkmod: open %d\\012\""),
        "{open_text}"
    );
    let (status, init) = pseudocode(store, &id, "init_module");
    assert_eq!(status, "complete", "{init}");
    for part in [
        "0x12018)(0x40, 0x24000c0",
        "0x12024)(0, 0, 0x100, \"zwkmod\"",
        "0x12000)(\"zwkmod: major %d\\012\"",
    ] {
        assert!(init.contains(part), "{part} in {init}");
    }
}

/// The graph of the function at `entry` of a laid-out image.
fn graph_of(image: &Image, entry: u64) -> zword::analysis::FunctionGraph {
    let limits = zword::analysis::Limits {
        max_instructions: 8192,
        max_blocks: 2048,
    };
    zword::analysis::analyze_function(image, entry, limits).unwrap()
}

/// The reason a graph gives for relocation sites the layout did not apply.
fn unapplied_reason(graph: &zword::analysis::FunctionGraph) -> Option<&str> {
    let reason = graph
        .warnings
        .iter()
        .find(|warning| warning.starts_with("unapplied relocations: "))?;
    assert_eq!(
        graph.status,
        zword::analysis::AnalysisStatus::Partial,
        "{reason}"
    );
    Some(reason)
}

/// The shapes of site the relocation-type table is tested on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// An A32 instruction at `f`.
    A32(u32),
    /// A 32-bit T32 instruction at `f`.
    T32(u16, u16),
    /// A 16-bit T32 instruction at `f`.
    T16(u16),
    /// A literal-pool word that `f` loads with `ldr r0, [pc, #0]`.
    Literal,
    /// The first halfword and the first byte of that word.
    Half,
    Byte,
}

/// An object with a function `f` that holds or loads one relocation site
/// of `kind` in the given shape, and a function `g` after it that the
/// relocation names (an absolute symbol for the 16-bit and 8-bit data
/// types). Returns the object and the site's offset.
fn one_site(kind: u32, shape: Shape) -> (Vec<u8>, u32) {
    let mut object = Object::new();
    const BX_LR: u32 = 0xe12f_ff1e;
    let (bytes, site, thumb, g, data) = match shape {
        Shape::A32(word) => (a32(&[word, BX_LR, BX_LR]), 0, false, 8, None),
        // f: <site>; bx lr; nop. g: bx lr.
        Shape::T32(first, second) => (
            t32(&[first, second, 0x4770, 0x46c0, 0x4770]),
            0,
            true,
            8,
            None,
        ),
        // f: <site>; bx lr. g: bx lr.
        Shape::T16(first) => (t32(&[first, 0x4770, 0x4770]), 0, true, 4, None),
        // f: ldr r0, [pc, #0]; bx lr; .word 0. g: bx lr.
        Shape::Literal | Shape::Half | Shape::Byte => {
            (a32(&[0xe59f_0000, BX_LR, 0, BX_LR]), 8, false, 12, Some(8))
        }
    };
    let text = object.section(1, ALLOC_EXEC, bytes, 4);
    object.symbol(if thumb { "$t" } else { "$a" }, 0, 0, LOCAL, text);
    if let Some(data) = data {
        object.symbol("$d", data, 0, LOCAL, text);
        object.symbol("$a", data + 4, 0, LOCAL, text);
    }
    let bit = u32::from(thumb);
    object.symbol("f", bit, g, GLOBAL_FUNC, text);
    let g = object.symbol("g", g | bit, if thumb { 2 } else { 4 }, GLOBAL_FUNC, text);
    let small = object.symbol("small", 0x12, 0, GLOBAL, 0xfff1);
    let symbol = if matches!(shape, Shape::Half | Shape::Byte) {
        small
    } else {
        g
    };
    object.rel(text, &[(site, symbol, kind)]);
    (object.build(), site)
}

/// Every relocation type is in exactly one of two classes: applied (its
/// site holds the linked value and nothing is reported), or never applied
/// and marked (the relocation is counted, a branch at the site is pointed
/// at the marker or trapped, and the function that holds or loads the site
/// is partial and names the type). The table of src/elf_rel_arm.rs lists
/// the types of the ABI; every other number, known to no one, is marked.
#[test]
fn every_relocation_type_is_applied_or_marks_its_function() {
    use zword::elf_rel::{ARM_RELOCATION_TYPES, ArmRelocationTreatment};
    let scratch = Scratch::new("types");
    // The types that are applied, each with a site of its instruction (the
    // encodings are those of the Arm ARM; the stored addends are what an
    // assembler leaves: -8 in an A32 branch, -4 in a T32 one).
    let applied: &[(u32, Shape)] = &[
        (0, Shape::A32(0xe1a0_0000)),     // NONE
        (1, Shape::A32(0xebff_fffe)),     // PC24: bl
        (2, Shape::Literal),              // ABS32
        (3, Shape::Literal),              // REL32
        (5, Shape::Half),                 // ABS16
        (8, Shape::Byte),                 // ABS8
        (10, Shape::T32(0xf7ff, 0xfffe)), // THM_CALL: bl
        (24, Shape::Literal),             // GOTOFF32
        (25, Shape::Literal),             // BASE_PREL
        (26, Shape::Literal),             // GOT_BREL
        (27, Shape::A32(0xebff_fffe)),    // PLT32
        (28, Shape::A32(0xebff_fffe)),    // CALL
        (29, Shape::A32(0xeaff_fffe)),    // JUMP24: b
        (30, Shape::T32(0xf7ff, 0xbffe)), // THM_JUMP24: b.w
        (38, Shape::Literal),             // TARGET1
        (40, Shape::A32(0xe12f_ff1e)),    // V4BX: bx lr
        (41, Shape::Literal),             // TARGET2
        (42, Shape::Literal),             // PREL31
        (43, Shape::A32(0xe300_0000)),    // MOVW_ABS_NC: movw r0, #0
        (44, Shape::A32(0xe340_0000)),    // MOVT_ABS: movt r0, #0
        (45, Shape::A32(0xe300_0000)),    // MOVW_PREL_NC
        (46, Shape::A32(0xe340_0000)),    // MOVT_PREL
        (47, Shape::T32(0xf240, 0x0000)), // THM_MOVW_ABS_NC
        (48, Shape::T32(0xf2c0, 0x0000)), // THM_MOVT_ABS
        (49, Shape::T32(0xf240, 0x0000)), // THM_MOVW_PREL_NC
        (50, Shape::T32(0xf2c0, 0x0000)), // THM_MOVT_PREL
        (51, Shape::T32(0xf43f, 0xaffe)), // THM_JUMP19: beq.w
        (55, Shape::Literal),             // ABS32_NOI
        (56, Shape::Literal),             // REL32_NOI
        (96, Shape::Literal),             // GOT_PREL
        (100, Shape::Literal),            // GNU_VTENTRY
        (101, Shape::Literal),            // GNU_VTINHERIT
        (102, Shape::T16(0xe7fe)),        // THM_JUMP11: b
        (103, Shape::T16(0xd0fe)),        // THM_JUMP8: beq
    ];
    // The table and this list agree on which types are applied, the table
    // names each number once, and its names are the ABI's.
    let mut listed: Vec<u32> = Vec::new();
    for &(kind, name, treatment) in ARM_RELOCATION_TYPES {
        assert!(name.starts_with("R_ARM_"), "{kind}: {name}");
        assert!(!listed.contains(&kind), "{kind} is listed twice");
        listed.push(kind);
        assert_eq!(
            treatment == ArmRelocationTreatment::Applied,
            applied.iter().any(|row| row.0 == kind),
            "{name} ({kind})"
        );
    }
    for &(kind, _) in applied {
        assert!(listed.contains(&kind), "{kind} is not in the table");
    }
    assert!(listed.len() >= 112, "{}", listed.len());
    for number in [112, 128, 161, 200, 255] {
        assert!(!listed.contains(&number), "{number}");
    }

    for &(kind, shape) in applied {
        let (object, site) = one_site(kind, shape);
        let (image, report) = open(&scratch, "applied", &object);
        // Three of them have nothing to write and are not counted.
        let counted = u64::from(!matches!(kind, 0 | 100 | 101));
        assert_eq!(report.relocations_applied, counted, "type {kind}");
        assert_eq!(report.relocations_unapplied, 0, "type {kind}: {report:?}");
        assert_eq!(
            report.unresolved_branches + report.unresolved_branches_trapped,
            0
        );
        assert!(
            !report.warnings.iter().any(|w| w.contains("not applied")),
            "type {kind}"
        );
        let graph = graph_of(&image, 0x10000);
        assert_eq!(unapplied_reason(&graph), None, "type {kind}");
        let _ = site;
    }

    // Every other number of the 8-bit type field, on each shape of site.
    let shapes = [
        Shape::A32(0xebff_fffe),
        Shape::T32(0xf7ff, 0xfffe),
        Shape::T16(0xe7fe),
        Shape::Literal,
    ];
    for kind in (0..=255u32).filter(|kind| !applied.iter().any(|row| row.0 == *kind)) {
        for shape in shapes {
            let (object, site) = one_site(kind, shape);
            let (image, report) = open(&scratch, "marked", &object);
            assert_eq!(report.relocations_applied, 0, "type {kind} {shape:?}");
            assert_eq!(report.relocations_unapplied, 1, "type {kind} {shape:?}");
            assert!(
                report.unapplied_examples[0]
                    .starts_with(&format!("type {kind} at +0x{site:x}: unsupported type")),
                "{:?}",
                report.unapplied_examples
            );
            // A branch never reads as a branch to code of the object: the
            // A32 and T32 calls reach the marker (0x12000: the page after
            // the guard page, there being no stubs or slots), the 16-bit
            // branch is `udf #0`, and the literal keeps its stored word.
            let (pointed, trapped) = (
                report.unresolved_branches,
                report.unresolved_branches_trapped,
            );
            match shape {
                Shape::A32(_) => {
                    assert_eq!((pointed, trapped), (1, 0), "type {kind}");
                    assert_eq!(a32_branch_target(&image, 0x10000), 0x12000);
                }
                Shape::T32(..) => {
                    assert_eq!((pointed, trapped), (1, 0), "type {kind}");
                    assert_eq!(t32_branch_target(&image, 0x10000), (0x12000, true));
                }
                Shape::T16(_) => {
                    assert_eq!((pointed, trapped), (0, 1), "type {kind}");
                    assert_eq!(half(&image, 0x10000), 0xde00);
                    assert_eq!(half(&image, 0x10002), 0x4770);
                }
                _ => {
                    assert_eq!((pointed, trapped), (0, 0), "type {kind}");
                    assert_eq!(word(&image, 0x10008), 0);
                }
            }
            // The function is partial and says which relocation, where.
            let graph = graph_of(&image, 0x10000);
            let reason = unapplied_reason(&graph)
                .unwrap_or_else(|| panic!("type {kind} {shape:?}: {:?}", graph.warnings));
            let named = ARM_RELOCATION_TYPES
                .iter()
                .find(|row| row.0 == kind)
                .map_or_else(
                    || format!("type {kind} at"),
                    |row| format!("{} ({kind}) at", row.1),
                );
            assert!(
                reason.contains(&format!("{named} 0x{:x}", 0x10000 + site)),
                "type {kind} {shape:?}: {reason}"
            );
            // The function after it is whole.
            let other = graph_of(&image, 0x10000 + u64::from(g_offset(shape)));
            assert_eq!(unapplied_reason(&other), None, "type {kind} {shape:?}");
        }
    }
}

/// Where `g` is in the object of [`one_site`].
fn g_offset(shape: Shape) -> u32 {
    match shape {
        Shape::A32(_) | Shape::T32(..) => 8,
        Shape::T16(_) => 4,
        _ => 12,
    }
}

/// 16-bit Thumb branches (`R_ARM_THM_JUMP11`, `JUMP8`) and the Thumb-1 `BL`
/// pair (`R_ARM_THM_CALL`): applied in range, by S + A - P with the stored
/// addend (ELF for the Arm Architecture, table 4-13); out of range (an
/// import stub is pages away) the branch is replaced by a 16-bit `udf` and
/// its function is partial with the reason, never a `while (true)` loop.
/// `R_ARM_THM_JUMP6` (`cbz`, `cbnz`) is never applied: GNU as rejects a
/// `cbz` to another section and clang assembles it without a relocation,
/// so there is no object of a toolchain to take the stored addend and the
/// PC bias of its site from, and a formula of zword's own would give a
/// branch to a real but wrong address. Its site is trapped and its
/// function partial, in range or not.
#[test]
fn sixteen_bit_thumb_branches_are_applied_in_range_or_trapped() {
    let scratch = Scratch::new("thumb16");
    let mut object = Object::new();
    let text = object.section(
        1,
        ALLOC_EXEC,
        t32(&[
            0xe7fe, // 0x00 near: b g          (addend -4)
            0xd0fe, // 0x02       beq g        (addend -4)
            0xb100, // 0x04       cbz r0, g    (never applied)
            0xf7ff, // 0x06       bl g         (the Thumb-1 pair, addend -4)
            0xfffe, //
            0x4770, // 0x0a       bx lr
            0x46c0, // 0x0c       nop
            0x46c0, // 0x0e       nop
            0x4770, // 0x10 g:    bx lr
            0x2800, // 0x12 cond: cmp r0, #0
            0xd0fe, // 0x14       beq ext_cond
            0x2002, // 0x16       movs r0, #2
            0x4770, // 0x18       bx lr
            0x2001, // 0x1a tail: movs r0, #1
            0xe7fe, // 0x1c       b ext_tail   (the last instruction of the section)
        ]),
        2,
    );
    object.symbol("$t", 0, 0, LOCAL, text);
    object.symbol("near", 1, 0x10, GLOBAL_FUNC, text);
    let g = object.symbol("g", 0x11, 2, GLOBAL_FUNC, text);
    object.symbol("cond", 0x13, 8, GLOBAL_FUNC, text);
    object.symbol("tail", 0x1b, 4, GLOBAL_FUNC, text);
    let ext_tail = object.symbol("ext_tail", 0, 0, GLOBAL, 0);
    let ext_cond = object.symbol("ext_cond", 0, 0, GLOBAL, 0);
    object.rel(
        text,
        &[
            (0x00, g, 102),
            (0x02, g, 103),
            (0x04, g, 52),
            (0x06, g, R_THM_CALL),
            (0x14, ext_cond, 103),
            (0x1c, ext_tail, 102),
        ],
    );
    let bytes = object.build();
    let (image, report) = open(&scratch, "thumb16", &bytes);
    assert_eq!(report.relocations_applied, 3, "{report:?}");
    // b: S + A - P = 0x10010 - 4 - 0x10000 = 0xc, imm11 = 6.
    assert_eq!(half(&image, 0x10000), 0xe006);
    // beq: 0x10010 - 4 - 0x10002 = 0xa, imm8 = 5.
    assert_eq!(half(&image, 0x10002), 0xd005);
    // cbz: not applied, so `udf #0` stands in its place.
    assert_eq!(half(&image, 0x10004), 0xde00);
    // bl: 0x10010 - 4 - 0x10006 = 6: imm11 = 3, and S = 0 keeps J1 = J2 = 1,
    // which is the second half of a Thumb-1 pair (f800 | imm11).
    assert_eq!(
        (half(&image, 0x10006), half(&image, 0x10008)),
        (0xf000, 0xf803)
    );
    assert_eq!(t32_branch_target(&image, 0x10006), (0x10010, false));
    // `near` leaves by its first instruction and does not reach the `cbz`;
    // code entered at the `cbz` is partial and names it.
    assert_eq!(unapplied_reason(&graph_of(&image, 0x10000)), None);
    let entered = graph_of(&image, 0x10004);
    let reason = unapplied_reason(&entered).unwrap_or_else(|| panic!("{:?}", entered.warnings));
    assert!(
        reason.contains("1 relocation sites") && reason.contains("R_ARM_THM_JUMP6 (52) at 0x10004"),
        "{reason}"
    );

    // The imports are code with T32 stubs (a jump cannot change the
    // instruction set), 0x12000 and 0x1200c: out of the reach of a 16-bit
    // branch (2 KiB, 256 bytes), so neither is applied.
    let (_, externs) = rows(&report);
    assert_eq!(
        externs,
        [
            ("ext_cond", "code", 0x12000, 0x13000),
            ("ext_tail", "code", 0x1200c, 0x13004)
        ]
    );
    assert_eq!(report.relocations_unapplied, 3);
    assert!(
        report.unapplied_examples[0].starts_with("type 52 at +0x4: unsupported type")
            && report.unapplied_examples[1].starts_with("type 103 at +0x14: branch distance")
            && report.unapplied_examples[2].starts_with("type 102 at +0x1c: branch distance"),
        "{:?}",
        report.unapplied_examples
    );
    assert_eq!(report.unresolved_branches, 0);
    assert_eq!(report.unresolved_branches_trapped, 3);
    // udf #0 (de00) in place of each branch; the instructions around them
    // are the object's.
    assert_eq!(half(&image, 0x10014), 0xde00);
    assert_eq!(half(&image, 0x10016), 0x2002);
    assert_eq!(half(&image, 0x1001a), 0x2001);
    assert_eq!(half(&image, 0x1001c), 0xde00);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.starts_with("3 branches") && w.contains("a 16-bit branch cannot reach it")),
        "{:?}",
        report.warnings
    );
    for (entry, name, site) in [
        (0x1001a, "R_ARM_THM_JUMP11 (102)", 0x1001c),
        (0x10012, "R_ARM_THM_JUMP8 (103)", 0x10014),
    ] {
        let graph = graph_of(&image, entry);
        let reason = unapplied_reason(&graph).unwrap_or_else(|| panic!("{:?}", graph.warnings));
        assert!(
            reason.contains(&format!("{name} at 0x{site:x}")),
            "{reason}"
        );
    }

    // Through a store: `tail` is partial, and the brief answer says why.
    let path = scratch.file("thumb16.o", &bytes);
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let reply = zword(&["decompile", &id, "tail", "--store", store]);
    assert_eq!(reply["status"], "partial", "{reply}");
    assert_eq!(reply["graph"]["status"], "partial", "{reply}");
    let reason = reply["graph"]["unapplied_relocations"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("R_ARM_THM_JUMP11 (102) at 0x1001c"),
        "{reply}"
    );
    assert!(
        !reply["pseudocode"]
            .as_str()
            .unwrap_or_default()
            .contains("while (true)"),
        "{reply}"
    );
}

/// A relocation section whose `sh_link` is not the object's symbol table:
/// its rows are unapplied relocations like any other, so the `bl .` they
/// leave is pointed at the marker and its function is partial; it does not
/// read as a call to its own site.
#[test]
fn relocation_sections_of_another_symbol_table_mark_their_sites() {
    let scratch = Scratch::new("foreign");
    let mut object = Object::new();
    // push {r4, lr}; bl .; pop {r4, pc}.
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[0xe92d_4010, 0xebff_fffe, 0xe8bd_8010]),
        4,
    );
    object.symbol("$a", 0, 0, LOCAL, text);
    object.symbol("wronglink", 0, 12, GLOBAL_FUNC, text);
    let callee = object.symbol("callee", 0, 0, GLOBAL_FUNC, 0);
    // Section 2 is this table; its link is itself, not the symbol table.
    object.rel_linked(text, &[(4, callee, R_CALL)], 2);
    let (image, report) = lay_out(&scratch, "foreign", object);
    assert_eq!(report.relocations_applied, 0);
    assert_eq!(report.relocations_unapplied, 1);
    assert_eq!(
        report.unapplied_examples,
        ["type 28 at +0x4: its relocation section names another symbol table"]
    );
    // No import is made from a row whose symbol is unknown.
    assert!(report.externs.is_empty());
    assert_eq!(report.unresolved_branches, 1);
    assert_eq!(a32_branch_target(&image, 0x10004), 0x12000);
    assert_eq!(word(&image, 0x12000), 0xe7f0_00f0);
    let unapplied = report
        .warnings
        .iter()
        .find(|w| w.starts_with("1 relocations were not applied"))
        .unwrap_or_else(|| panic!("{:?}", report.warnings));
    assert!(
        unapplied.contains(
            "1 of them are the rows of 1 relocation sections that name a symbol table other \
             than the object's (first: , index 2)"
        ),
        "{unapplied}"
    );
    let graph = graph_of(&image, 0x10000);
    let reason = unapplied_reason(&graph).unwrap_or_else(|| panic!("{:?}", graph.warnings));
    assert!(reason.contains("R_ARM_CALL (28) at 0x10004"), "{reason}");
}

/// The image reader keeps eight layout warnings. The layout writes the
/// summaries first (the layout, what was not applied, the marker, the
/// imports, the weak symbols) and counts relocation sections of another
/// symbol table in one of them, so no number of such sections or of lesser
/// notes pushes a summary out; what does not fit is folded into the last.
#[test]
fn layout_warnings_keep_the_summaries_whatever_else_is_reported() {
    let scratch = Scratch::new("warnings");
    let mut object = Object::new();
    // bl ext; bl weak; bl .; bx lr; .word weak_data. An alignment of 3 is
    // not a power of two (a note).
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[0xebff_fffe, 0xebff_fffe, 0xebff_fffe, 0xe12f_ff1e, 0]),
        3,
    );
    // b.w . in Thumb code: a jump that cannot reach the A32 marker.
    let thumb = object.section(1, ALLOC_EXEC, t32(&[0xf7ff, 0xbffe]), 2);
    object.symbol("$t", 0, 0, LOCAL, thumb);
    object.symbol("$a", 0, 0, LOCAL, text);
    object.symbol("$d", 16, 0, LOCAL, text);
    // A typed mapping symbol is left out (a note), and a function symbol
    // outside its section is not placed (a note).
    object.symbol("$a", 4, 0, LOCAL_FUNC, text);
    object.symbol("stray", 0x400, 4, GLOBAL_FUNC, text);
    object.symbol("f", 0, 16, GLOBAL_FUNC, text);
    let ext = object.symbol("ext", 0, 0, GLOBAL, 0);
    let weak = object.symbol("weak_fn", 0, 0, WEAK, 0);
    let weak_data = object.symbol("weak_data", 0, 0, WEAK, 0);
    object.rel(
        text,
        &[
            (0, ext, R_CALL),
            (4, weak, R_CALL),
            (8, ext, 200),
            (16, weak_data, R_ABS32),
        ],
    );
    object.rel(thumb, &[(0, ext, 200)]);
    // Ten relocation sections that name themselves as their symbol table
    // (sections 5 to 14).
    for table in 0..10 {
        object.rel_linked(text, &[(8, ext, R_CALL)], 5 + table);
    }
    let bytes = object.build();
    let layout = zword::elf_rel::layout(&bytes, "t").unwrap();
    let warnings = &layout.report.warnings;
    assert_eq!(layout.report.relocations_unapplied, 12);
    assert_eq!(warnings.len(), 8, "{warnings:#?}");
    for (slot, start, part) in [
        (0, "relocatable arm ELF object laid out by zword", ""),
        (
            1,
            "12 relocations were not applied",
            "10 of them are the rows of 10 relocation sections that name a symbol table other \
             than the object's",
        ),
        (
            2,
            "1 branches whose relocation was not applied were pointed at",
            "",
        ),
        (
            3,
            "1 branches whose relocation was not applied could not be pointed at",
            "",
        ),
        (4, "2 undefined symbols are imports of this layout", ""),
        (5, "2 undefined symbols are weak", "weak_fn"),
        (
            6,
            "1 function symbols have a value outside their section and were not placed",
            "stray",
        ),
        (
            7,
            "2 more notes of this layout, shortened: 1 laid-out sections declare an alignment",
            " | 1 ARM mapping symbols ($a, $t, $d) of code sections were left out",
        ),
    ] {
        assert!(
            warnings[slot].starts_with(start) && warnings[slot].contains(part),
            "{slot}: {}",
            warnings[slot]
        );
    }
    // The image carries the same eight.
    let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
    let opened = image.dyld_warnings();
    for warning in warnings {
        assert!(opened.contains(warning), "{warning}");
    }
}

/// An object whose long calls go through literal pools: every one of its
/// undefined functions is code however many there are and in whatever
/// order the relocation table lists them (the search reads each section
/// once; it used to stop, silently, after about 2,000 literals, and the
/// rest were data).
#[test]
fn literal_pool_calls_are_classified_whatever_their_number_and_order() {
    let build = |count: u32, reversed: bool| {
        let mut object = Object::new();
        // Per function: ldr r3, [pc, #4]; blx r3; bx lr; .word ext_N.
        let words: Vec<u32> = (0..count)
            .flat_map(|_| [0xe59f_3004, 0xe12f_ff33, 0xe12f_ff1e, 0])
            .collect();
        let text = object.section(1, ALLOC_EXEC, a32(&words), 4);
        let mut rows = Vec::new();
        for index in 0..count {
            object.symbol("$a", index * 16, 0, LOCAL, text);
            object.symbol("$d", index * 16 + 12, 0, LOCAL, text);
            let ext = object.symbol(&format!("ext_{index}"), 0, 0, GLOBAL, 0);
            rows.push((index * 16 + 12, ext, R_ABS32));
        }
        if reversed {
            rows.reverse();
        }
        object.rel(text, &rows);
        zword::elf_rel::layout(&object.build(), "t").unwrap().report
    };
    for count in [1_900u32, 2_100] {
        for reversed in [false, true] {
            let report = build(count, reversed);
            assert_eq!(report.externs.len(), count as usize);
            let data: Vec<&str> = report
                .externs
                .iter()
                .filter(|row| row.kind != "code")
                .map(|row| row.name.as_str())
                .collect();
            assert!(data.is_empty(), "{count} {reversed}: {data:?}");
            assert_eq!(report.relocations_applied, u64::from(count));
            assert!(
                report.warnings.iter().any(|w| w.starts_with(&format!(
                    "{count} of the imports that are code are so by inference only"
                ))),
                "{:?}",
                report.warnings
            );
            assert!(!report.warnings.iter().any(|w| w.contains("work limit")));
        }
    }
}

/// The search for literal-pool calls has a work limit that only section
/// headers sharing bytes reach. When it is reached the layout says so and
/// takes no symbol as code from a literal load, so the classification is
/// the same in whatever order the sections and tables come.
#[test]
fn the_literal_search_limit_is_reported_and_does_not_depend_on_order() {
    // One 512 KiB blob of A32 code that `sections` section headers share:
    // `ldr r3, [pc, #4]; blx r3; bx lr; .word called` and zeros (`andeq`).
    // Every 4,200 bytes a word names `other`, so each section has 124
    // literals whose 4 KiB neighbourhoods do not overlap: about 2,050
    // instruction words are read for each.
    const BLOB: u32 = 512 * 1024;
    const STEP: u32 = 4200;
    let build = |sections: u32, reversed: bool| {
        let mut payload = a32(&[0xe59f_3004, 0xe12f_ff33, 0xe12f_ff1e, 0]);
        payload.resize(BLOB as usize, 0);
        let mut symbols = vec![[0u8; 16]];
        let mut strings = vec![0u8];
        let mut symbol = |name: &str, value: u32, info: u8, shndx: u16| {
            let mut row = [0u8; 16];
            row[0..4].copy_from_slice(&(strings.len() as u32).to_le_bytes());
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            row[4..8].copy_from_slice(&value.to_le_bytes());
            row[12] = info;
            row[14..16].copy_from_slice(&shndx.to_le_bytes());
            symbols.push(row);
            symbols.len() as u32 - 1
        };
        for section in 1..=sections {
            symbol("$a", 0, LOCAL, section as u16);
            symbol("$d", 12, LOCAL, section as u16);
            symbol("$a", 16, LOCAL, section as u16);
        }
        let called = symbol("called", 0, GLOBAL, 0);
        let other = symbol("other", 0, GLOBAL, 0);
        let first_global = symbols.len() as u32 - 2;
        let mut rows = vec![(12u32, called)];
        rows.extend((1..BLOB / STEP).map(|index| (index * STEP, other)));
        if reversed {
            rows.reverse();
        }
        let table: Vec<u8> = rows
            .iter()
            .flat_map(|&(offset, symbol)| a32(&[offset, (symbol << 8) | R_ABS32]))
            .collect();
        // Sections 1..=sections share the blob; then one relocation table
        // per section (they share their rows too), the symbol table and its
        // strings.
        let symtab = 2 * sections + 1;
        let mut headers = Vec::new();
        for _ in 0..sections {
            headers.push((1, ALLOC_EXEC, 52, BLOB, 0, 0, 4));
        }
        let table_at = 52 + payload.len() as u32;
        // One table's rows per section, so that the tables add up to no
        // more than the object (the loader refuses shared tables that do).
        for section in 1..=sections {
            let at = table_at + (section - 1) * table.len() as u32;
            headers.push((9, 0, at, table.len() as u32, symtab, section, 4));
        }
        for _ in 0..sections {
            payload.extend_from_slice(&table);
        }
        let symbols_at = 52 + payload.len() as u32;
        let symbol_bytes = symbols.concat();
        payload.extend_from_slice(&symbol_bytes);
        headers.push((
            2,
            0,
            symbols_at,
            symbol_bytes.len() as u32,
            symtab + 1,
            first_global,
            4,
        ));
        let strings_at = 52 + payload.len() as u32;
        payload.extend_from_slice(&strings);
        headers.push((3, 0, strings_at, strings.len() as u32, 0, 0, 1));
        zword::elf_rel::layout(&arm_object(&headers, &payload), "t")
            .unwrap()
            .report
    };
    let kinds = |report: &LayoutReport| -> Vec<(String, String)> {
        report
            .externs
            .iter()
            .map(|row| (row.name.clone(), row.kind.clone()))
            .collect()
    };
    let pair = |called: &str| {
        vec![
            ("called".to_owned(), called.to_owned()),
            ("other".to_owned(), "data".to_owned()),
        ]
    };
    // One section: about 255,000 words, far inside the limit (4,194,304
    // and four per byte of the object).
    for reversed in [false, true] {
        let report = build(1, reversed);
        let mut found = kinds(&report);
        found.sort();
        assert_eq!(found, pair("code"), "{reversed}");
        assert!(!report.warnings.iter().any(|w| w.contains("work limit")));
    }
    // Forty sections of the same bytes: about 10 million words against a
    // limit of about 6.5 million (the object is about 570 KiB).
    for reversed in [false, true] {
        let report = build(40, reversed);
        let mut found = kinds(&report);
        found.sort();
        assert_eq!(found, pair("data"), "{reversed}");
        let warning = report
            .warnings
            .iter()
            .find(|w| w.contains("stopped at its work limit"))
            .unwrap_or_else(|| panic!("{:?}", report.warnings));
        assert!(
            warning.contains("no undefined symbol was taken as code because of such a load"),
            "{warning}"
        );
    }
}

/// A function symbol whose value is not inside its section is not placed:
/// it would name bytes of another section or padding. The layout says so,
/// and a call to it is an unapplied relocation of its caller.
#[test]
fn function_symbols_outside_their_section_are_refused() {
    use object::read::elf::{ElfFile32, Sym};
    let scratch = Scratch::new("stray");
    let mut object = Object::new();
    // caller: bl beyond; bx lr. Then a second code section, which a symbol
    // at .text + 0x10 would land in.
    let text = object.section(1, ALLOC_EXEC, a32(&[0xebff_fffe, 0xe12f_ff1e]), 4);
    let other = object.section(1, ALLOC_EXEC, a32(&[0xe12f_ff1e; 4]), 4);
    object.symbol("$a", 0, 0, LOCAL, text);
    object.symbol("$a", 0, 0, LOCAL, other);
    object.symbol("caller", 0, 8, GLOBAL_FUNC, text);
    let beyond = object.symbol("beyond", 0x10, 4, GLOBAL_FUNC, text);
    // The end of a section is outside it too; a Thumb bit is not an offset.
    object.symbol("at_end", 8, 0, GLOBAL_FUNC, text);
    object.symbol("last_thumb", 7, 0, GLOBAL_FUNC, text);
    object.symbol("inside", 4, 4, GLOBAL_FUNC, text);
    // An untyped label at the end of a section is an ordinary end label.
    object.symbol("text_end", 8, 0, GLOBAL, text);
    object.rel(text, &[(0, beyond, R_CALL)]);
    let (image, report) = lay_out(&scratch, "stray", object);
    let warning = report
        .warnings
        .iter()
        .find(|w| w.starts_with("2 function symbols have a value outside their section"))
        .unwrap_or_else(|| panic!("{:?}", report.warnings));
    assert!(
        warning.ends_with("not applied): beyond, at_end"),
        "{warning}"
    );
    assert_eq!(report.relocations_applied, 0);
    assert_eq!(report.relocations_unapplied, 1);
    assert_eq!(
        report.unapplied_examples,
        ["type 28 at +0x0: symbol beyond has no laid-out address"]
    );
    // The call is pointed at the marker, not at the other section's code.
    assert_eq!(report.unresolved_branches, 1);
    assert_eq!(a32_branch_target(&image, 0x10000), 0x12000);
    let graph = graph_of(&image, 0x10000);
    assert!(unapplied_reason(&graph).is_some(), "{:?}", graph.warnings);
    let layout = std::fs::read(scratch.0.join("stray")).unwrap();
    let file = ElfFile32::<object::LittleEndian>::parse(&*layout).unwrap();
    let table = file.elf_symbol_table();
    let names: Vec<String> = table
        .iter()
        .map(|symbol| {
            String::from_utf8_lossy(symbol.name(object::LittleEndian, table.strings()).unwrap())
                .into_owned()
        })
        .collect();
    for (name, placed) in [
        ("caller", true),
        ("inside", true),
        ("last_thumb", true),
        ("text_end", true),
        ("beyond", false),
        ("at_end", false),
    ] {
        assert_eq!(names.iter().any(|found| found == name), placed, "{name}");
    }
}

/// A literal-pool word and a `MOVW` whose relocation is not applied make
/// the function that loads or holds them partial, with the site and the
/// type; a function that does neither stays whole.
#[test]
fn unapplied_data_sites_of_code_mark_the_function_that_reads_them() {
    let scratch = Scratch::new("data-sites");
    let mut object = Object::new();
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[
            0xe59f_0000, // 0x00 loads: ldr r0, [pc, #0]  (the word at 0x08)
            0xe12f_ff1e, // 0x04        bx lr
            0,           // 0x08        .word nowhere
            0xe300_0000, // 0x0c holds: movw r0, #0
            0xe12f_ff1e, // 0x10        bx lr
            0xe3a0_0001, // 0x14 whole: mov r0, #1
            0xe12f_ff1e, // 0x18        bx lr
        ]),
        4,
    );
    for (name, at) in [("$a", 0), ("$d", 8), ("$a", 12)] {
        object.symbol(name, at, 0, LOCAL, text);
    }
    object.symbol("loads", 0, 8, GLOBAL_FUNC, text);
    object.symbol("holds", 12, 8, GLOBAL_FUNC, text);
    object.symbol("whole", 20, 8, GLOBAL_FUNC, text);
    // A reserved section index: the symbol has no address.
    let nowhere = object.symbol("nowhere", 0, 0, GLOBAL, 0xff01);
    object.rel(text, &[(8, nowhere, R_ABS32), (12, nowhere, 43)]);
    let (image, report) = lay_out(&scratch, "data-sites", object);
    assert_eq!(report.relocations_unapplied, 2);
    assert_eq!(
        report.unresolved_branches + report.unresolved_branches_trapped,
        0
    );
    let unapplied = report
        .warnings
        .iter()
        .find(|w| w.starts_with("2 relocations were not applied"))
        .unwrap();
    assert!(
        unapplied.contains(
            "2 sites, in code and in data, are listed in .zword.unapplied: a function whose \
             instructions hold one, load one or form the address of one is partial and names it"
        ),
        "{unapplied}"
    );
    let loads = graph_of(&image, 0x10000);
    let reason = unapplied_reason(&loads).unwrap_or_else(|| panic!("{:?}", loads.warnings));
    assert!(
        reason.contains("R_ARM_ABS32 (2) at 0x10008, loaded by the instruction at 0x10000"),
        "{reason}"
    );
    let holds = graph_of(&image, 0x1000c);
    let reason = unapplied_reason(&holds).unwrap_or_else(|| panic!("{:?}", holds.warnings));
    assert!(
        reason.contains("R_ARM_MOVW_ABS_NC (43) at 0x1000c"),
        "{reason}"
    );
    let whole = graph_of(&image, 0x10014);
    assert_eq!(unapplied_reason(&whole), None);
    assert_eq!(whole.status, zword::analysis::AnalysisStatus::Complete);
}

/// A section of a laid-out image, read from its section header table (ELF32
/// headers of 40 bytes: name, type, flags, address, offset, size, link,
/// info, alignment, entry size).
struct ImageSection {
    name: String,
    kind: u32,
    flags: u32,
    address: u32,
    entry_size: u32,
    bytes: Vec<u8>,
    /// Where its header is in the file.
    header: usize,
}

fn image_sections(image: &[u8]) -> Vec<ImageSection> {
    let u32_at = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let u16_at = |at: usize| u16::from_le_bytes(image[at..at + 2].try_into().unwrap());
    let table = u32_at(32) as usize;
    let count = usize::from(u16_at(48));
    let names = table + 40 * usize::from(u16_at(50));
    let names = u32_at(names + 16) as usize;
    (0..count)
        .map(|index| {
            let header = table + 40 * index;
            let name = &image[names + u32_at(header) as usize..];
            let name = &name[..name.iter().position(|&byte| byte == 0).unwrap()];
            let kind = u32_at(header + 4);
            let (offset, size) = (u32_at(header + 16) as usize, u32_at(header + 20) as usize);
            ImageSection {
                name: String::from_utf8_lossy(name).into_owned(),
                kind,
                flags: u32_at(header + 8),
                address: u32_at(header + 12),
                entry_size: u32_at(header + 36),
                bytes: if kind == 8 || kind == 0 {
                    Vec::new()
                } else {
                    image[offset..offset + size].to_vec()
                },
                header,
            }
        })
        .collect()
}

/// The (address, type) rows of `.zword.unapplied` and whether the overflow
/// row ends them.
fn unapplied_rows(image: &[u8]) -> (Vec<(u32, u32)>, bool) {
    let sections = image_sections(image);
    let mut lists = sections
        .iter()
        .filter(|section| section.name == ".zword.unapplied");
    let Some(list) = lists.next() else {
        return (Vec::new(), false);
    };
    assert!(lists.next().is_none(), "two lists");
    assert_eq!((list.kind, list.flags, list.entry_size), (1, 0, 8));
    let mut rows: Vec<(u32, u32)> = list
        .bytes
        .chunks_exact(8)
        .map(|row| {
            (
                u32::from_le_bytes(row[..4].try_into().unwrap()),
                u32::from_le_bytes(row[4..].try_into().unwrap()),
            )
        })
        .collect();
    let overflow = rows.last() == Some(&(u32::MAX, u32::MAX));
    if overflow {
        rows.pop();
    }
    (rows, overflow)
}

/// (name, value) of the symbols of a laid-out image's `.symtab`.
fn image_symbols(image: &[u8]) -> Vec<(String, u32)> {
    let sections = image_sections(image);
    let table = sections.iter().find(|section| section.kind == 2).unwrap();
    let link = u32::from_le_bytes(
        image[table.header + 24..table.header + 28]
            .try_into()
            .unwrap(),
    );
    let strings = &sections[link as usize].bytes;
    table
        .bytes
        .chunks_exact(16)
        .map(|row| {
            let name = &strings[u32::from_le_bytes(row[..4].try_into().unwrap()) as usize..];
            let name = &name[..name.iter().position(|&byte| byte == 0).unwrap()];
            (
                String::from_utf8_lossy(name).into_owned(),
                u32::from_le_bytes(row[4..8].try_into().unwrap()),
            )
        })
        .collect()
}

const R_TLS_GD32: u32 = 104;
const BX_LR: u32 = 0xe12f_ff1e;
/// A reserved section index: a symbol there has no address, so a
/// relocation that names it is not applied.
const NO_ADDRESS: u16 = 0xff01;

/// An object with `loads` (it loads a literal whose relocation, a TLS
/// type, is never applied), `calls` (a `bl` of an unknown type) and
/// `whole`. With `reserved`, it also has allocated sections under every
/// name zword synthesizes, some with the type of a table, and symbols
/// under the marker's name.
fn object_with_reserved_names(reserved: bool) -> Vec<u8> {
    let mut object = Object::new();
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[
            0xe59f_0000, // 0x00 loads: ldr r0, [pc, #0]
            BX_LR,       // 0x04
            0,           // 0x08        .word x(tlsgd)
            0xe92d_4010, // 0x0c calls: push {r4, lr}
            0xebff_fffe, // 0x10        bl .
            0xe8bd_8010, // 0x14        pop {r4, pc}
            0xe3a0_0001, // 0x18 whole: mov r0, #1
            BX_LR,       // 0x1c
        ]),
        4,
    );
    object.name(text, ".text");
    for (name, at) in [("$a", 0), ("$d", 8), ("$a", 12)] {
        object.symbol(name, at, 0, LOCAL, text);
    }
    object.symbol("loads", 0, 8, GLOBAL_FUNC, text);
    object.symbol("calls", 12, 12, GLOBAL_FUNC, text);
    object.symbol("whole", 24, 8, GLOBAL_FUNC, text);
    let x = object.symbol("x", 0, 0, GLOBAL, NO_ADDRESS);
    if reserved {
        // The list of unapplied sites, empty of sites: twice allocated,
        // once not (a section that is not allocated is not in the image).
        for (name, kind, flags) in [
            (".zword.unapplied", 1, ALLOC),
            (".zword.unapplied", 1, ALLOC_WRITE),
            (".zword.unapplied", 1, 0),
            (".zword.unresolved", 1, ALLOC_EXEC),
            (".zword.common", 8, ALLOC_WRITE),
            (".zword.extern", 1, ALLOC_WRITE),
            (".zword.future", 1, ALLOC),
            (".plt", 1, ALLOC_EXEC),
            (".plt.sec", 1, ALLOC_EXEC),
            (".plt.got", 1, ALLOC_EXEC),
            (".got", 1, ALLOC_WRITE),
            (".got.plt", 1, ALLOC_WRITE),
            // Tables by type as well as by name.
            (".dynsym", 11, ALLOC),
            (".dynstr", 3, ALLOC),
            (".rel.dyn", 9, ALLOC),
            (".rel.plt", 9, ALLOC),
            (".dynamic", 6, ALLOC_WRITE),
            (".symtab", 3, ALLOC),
            (".strtab", 3, ALLOC),
            (".shstrtab", 3, ALLOC),
            (".ARM.attributes", 0x7000_0003, ALLOC),
            // A table type under a name of the object's own.
            ("mine", 6, ALLOC),
        ] {
            let section = object.section(kind, flags, vec![0; 16], 4);
            object.name(section, name);
        }
        object.symbol("__zword_unresolved_relocation", 24, 8, GLOBAL_FUNC, text);
        object.symbol("__zword_other", 0x44, 0, GLOBAL, 0xfff1);
    }
    object.rel(text, &[(8, x, R_TLS_GD32), (0x10, x, 200)]);
    object.build()
}

/// The names zword gives to what it synthesizes are not the object's to
/// use. A section named `.zword.unapplied` in the object used to be the
/// one the image reader took for the list of unapplied sites (the first of
/// the name; the object's sections come first), so an object that has one
/// was complete where the same object without it is partial. An allocated
/// section under a reserved name is renamed, one with the type of a table
/// is plain bytes in the image, and a symbol named like the marker is
/// renamed, so that each synthesized name and table is in the image once
/// and is zword's.
#[test]
fn reserved_names_of_the_object_do_not_stand_for_what_zword_synthesizes() {
    let scratch = Scratch::new("reserved");
    for reserved in [false, true] {
        let object = object_with_reserved_names(reserved);
        let layout = zword::elf_rel::layout(&object, "t").unwrap();
        let report = &layout.report;
        assert_eq!(report.relocations_unapplied, 2, "{reserved}");
        assert_eq!(report.unresolved_branches, 1, "{reserved}");
        let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
        // The functions are what they are without the sections.
        let loads = graph_of(&image, 0x10000);
        let reason = unapplied_reason(&loads).unwrap_or_else(|| panic!("{:?}", loads.warnings));
        assert!(
            reason
                .contains("R_ARM_TLS_GD32 (104) at 0x10008, loaded by the instruction at 0x10000"),
            "{reserved}: {reason}"
        );
        let calls = graph_of(&image, 0x1000c);
        let reason = unapplied_reason(&calls).unwrap_or_else(|| panic!("{:?}", calls.warnings));
        assert!(
            reason.contains("type 200 at 0x10010"),
            "{reserved}: {reason}"
        );
        let whole = graph_of(&image, 0x10018);
        assert_eq!(unapplied_reason(&whole), None, "{reserved}");
        assert_eq!(whole.status, zword::analysis::AnalysisStatus::Complete);
        assert_eq!(
            unapplied_rows(&layout.bytes),
            (vec![(0x10008, 104), (0x10010, 200)], false),
            "{reserved}"
        );

        let sections = image_sections(&layout.bytes);
        let count = |name: &str| sections.iter().filter(|s| s.name == name).count();
        let symbols = image_symbols(&layout.bytes);
        let values = |name: &str| -> Vec<u32> {
            symbols
                .iter()
                .filter(|(found, _)| found == name)
                .map(|&(_, value)| value)
                .collect()
        };
        // The marker's name is the marker's alone: the `bl` reaches it.
        let marker = a32_branch_target(&image, 0x10010);
        assert_eq!(values("__zword_unresolved_relocation"), [marker as u32]);
        assert_eq!(word(&image, marker), 0xe7f0_00f0);
        // Every reserved name is in the image at most once.
        for name in zword::elf_rel::ARM_RESERVED_SECTIONS {
            assert!(count(name) <= 1, "{reserved}: {name}");
        }
        for section in &sections {
            if section.name.starts_with(".zword.") {
                assert_eq!(count(&section.name), 1, "{}", section.name);
            }
        }
        assert_eq!(count(".zword.unapplied"), 1);
        assert_eq!(count(".zword.unresolved"), 1);
        // One table of each type a reader finds by type.
        for kind in [2, 6, 11, 0x7000_0003] {
            assert!(
                sections.iter().filter(|s| s.kind == kind).count() <= 1,
                "{reserved}: type {kind:#x}"
            );
        }
        if !reserved {
            assert!(!sections.iter().any(|s| s.name.starts_with(".object")));
            assert!(!report.warnings.iter().any(|w| w.contains("zword reserves")));
            continue;
        }
        // The object's sections are there under their new names, as bytes.
        assert_eq!(count(".object.zword.unapplied"), 2);
        for name in [
            ".zword.unresolved",
            ".zword.common",
            ".zword.extern",
            ".zword.future",
            ".plt",
            ".plt.sec",
            ".plt.got",
            ".got",
            ".got.plt",
            ".dynsym",
            ".dynstr",
            ".rel.dyn",
            ".rel.plt",
            ".dynamic",
            ".symtab",
            ".strtab",
            ".shstrtab",
            ".ARM.attributes",
        ] {
            let renamed = format!(".object{name}");
            let found: Vec<&ImageSection> = sections.iter().filter(|s| s.name == renamed).collect();
            assert_eq!(found.len(), 1, "{renamed}");
            let expected = if name == ".zword.common" { 8 } else { 1 };
            assert_eq!(found[0].kind, expected, "{renamed}");
            assert!(found[0].flags & ALLOC != 0 && found[0].address >= 0x10000);
        }
        let mine: Vec<&ImageSection> = sections.iter().filter(|s| s.name == "mine").collect();
        assert_eq!((mine.len(), mine[0].kind), (1, 1));
        assert_eq!(values("__object__zword_unresolved_relocation"), [0x10018]);
        assert_eq!(values("__object__zword_other"), [0x44]);
        assert!(values("__zword_other").is_empty());
        let all = report.warnings.join("\n");
        for part in [
            "20 allocated sections of the object have a name zword reserves",
            "named .object<name> in this image",
            ".zword.unapplied, .zword.unapplied, .zword.unresolved",
            "10 allocated sections of the object have the type of a table",
            ".dynsym (type 0xb)",
            "2 symbols of the object have a name zword reserves",
            "__zword_unresolved_relocation, __zword_other",
        ] {
            assert!(all.contains(part), "{part}: {all}");
        }
    }
}

/// The image reader takes the list of unapplied sites only from the one
/// section the layout writes: a file with two sections of the name, or one
/// that is not the layout's (loaded, of another entry size or type, cut
/// off), has no list to go by, and every function of it is partial.
#[test]
fn a_list_of_unapplied_sites_that_is_not_the_layouts_marks_every_function() {
    let scratch = Scratch::new("forged-list");
    let layout = zword::elf_rel::layout(&object_with_reserved_names(false), "t").unwrap();
    let sections = image_sections(&layout.bytes);
    let list = sections
        .iter()
        .find(|section| section.name == ".zword.unapplied")
        .unwrap()
        .header;
    let other = sections
        .iter()
        .find(|section| section.name == ".shstrtab")
        .unwrap()
        .header;
    let whole = |bytes: &[u8]| {
        let image = Image::open(&scratch.file("image", bytes)).unwrap();
        let graph = graph_of(&image, 0x10018);
        unapplied_reason(&graph).map(str::to_owned)
    };
    assert_eq!(whole(&layout.bytes), None);
    let name = u32::from_le_bytes(layout.bytes[list..list + 4].try_into().unwrap());
    let patches: [(&str, usize, u32); 7] = [
        ("a second section of the name", other, name),
        ("allocated", list + 8, 2),
        ("an address", list + 12, 0x10000),
        ("an entry size of 4", list + 36, 4),
        ("zero-fill", list + 4, 8),
        ("a size that is not of rows", list + 20, 12),
        ("no bytes", list + 20, 0),
    ];
    for (what, at, value) in patches {
        let mut bytes = layout.bytes.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        let reason = whole(&bytes).unwrap_or_else(|| panic!("{what}: complete"));
        assert!(
            reason.contains("the layout does not list every site"),
            "{what}: {reason}"
        );
    }
}

/// (address, size) of the laid-out sections of a report.
fn rows_of_sections(report: &LayoutReport) -> Vec<(u64, u64)> {
    report
        .sections
        .iter()
        .map(|section| (section.address, section.size))
        .collect()
}

/// A function that reaches a word whose relocation was not applied by
/// another way than a PC-relative `LDR` is partial too: a literal load of
/// another width (`ldrb`, `ldrh`, `ldrd`, `vldr`), a load through an
/// address it forms (`adr`, a `MOVW`/`MOVT` pair, a literal word that is an
/// address, a PC-relative offset added to the PC), and an address it only
/// forms. The word may be in a data section: the layout lists those sites
/// as well. A function that loads a word that was relocated stays whole.
#[test]
fn functions_that_reach_an_unapplied_word_through_an_address_are_partial() {
    let scratch = Scratch::new("reach");
    let mut object = Object::new();
    // A32 functions, each `(name, instructions, literal words)`; the
    // literals follow the instructions.
    let arm: &[(&str, &[u32], usize)] = &[
        // ldrb r0, [pc, #0]; bx lr; .word site
        ("byte", &[0xe5df_0000, BX_LR], 1),
        // ldrh r0, [pc, #0]; bx lr; .word site
        ("half", &[0xe1df_00b0, BX_LR], 1),
        // ldrd r0, r1, [pc, #0]; bx lr; .word 0, site
        ("pair", &[0xe1cf_00d0, BX_LR], 2),
        // vldr d0, [pc, #0]; bx lr; .word 0, site
        ("float", &[0xed9f_0b00, BX_LR], 2),
        // adr r1, <literal>; ldr r0, [r1]; bx lr; .word site
        ("adr", &[0xe28f_1004, 0xe591_0000, BX_LR], 1),
        // adr r0, <literal>; bx lr; .word site
        ("taken", &[0xe28f_0000, BX_LR], 1),
        // movw r1, #:lower16:cell; movt r1, #:upper16:cell; ldr r0, [r1];
        // bx lr
        ("wide", &[0xe300_1000, 0xe340_1000, 0xe591_0000, BX_LR], 0),
        // ldr r1, [pc, #4]; ldr r0, [r1]; bx lr; .word cell
        ("pool", &[0xe59f_1004, 0xe591_0000, BX_LR], 1),
        // ldr r3, [pc, #8]; add r3, pc, r3; ldr r0, [r3]; bx lr;
        // .word cell - (. - 4): the offset of `cell` from the `add`'s PC.
        ("pic", &[0xe59f_3008, 0xe08f_3003, 0xe593_0000, BX_LR], 1),
        // ldr r1, [pc, #4]; ldr r0, [r1]; bx lr; .word linked
        ("whole", &[0xe59f_1004, 0xe591_0000, BX_LR], 1),
    ];
    let mut words = Vec::new();
    // (name, start, the offset of its last word).
    let mut placed = Vec::new();
    for &(name, code, literals) in arm {
        let start = 4 * words.len() as u32;
        words.extend_from_slice(code);
        words.extend(std::iter::repeat_n(0, literals));
        // `pic` stores the addend 4: the literal is 4 past the `add`'s PC.
        if name == "pic" {
            *words.last_mut().unwrap() = 4;
        }
        placed.push((name, start, 4 * words.len() as u32 - 4));
    }
    let text = object.section(1, ALLOC_EXEC, a32(&words), 4);
    // T32 functions at 0, 12 and 28 of their section.
    let thumb = object.section(
        1,
        ALLOC_EXEC,
        t32(&[
            0xa101, // 0x00 t_adr:  adr r1, 0x8
            0x6808, // 0x02         ldr r0, [r1]
            0x4770, // 0x04         bx lr
            0x46c0, // 0x06         nop
            0, 0, //      0x08         .word site
            0xe9df, 0x0101, // 0x0c t_pair: ldrd r0, r1, [pc, #4]
            0x4770, // 0x10         bx lr
            0x46c0, // 0x12         nop
            0, 0, 0, 0, // 0x14         .word 0, site
            0xf240, 0x0100, // 0x1c t_wide: movw r1, #:lower16:cell
            0xf2c0, 0x0100, // 0x20         movt r1, #:upper16:cell
            0x6808, // 0x24         ldr r0, [r1]
            0x4770, // 0x26         bx lr
        ]),
        4,
    );
    // Writable data: `cell` (a word whose relocation is not applied), and
    // `linked`, a word that is relocated to `target`, 16 bytes further.
    let data = object.section(1, ALLOC_WRITE, vec![0; 40], 4);
    let mut rows = Vec::new();
    let nowhere = object.symbol("nowhere", 0, 0, GLOBAL, NO_ADDRESS);
    let cell = object.symbol("cell", 0, 4, GLOBAL_OBJECT, data);
    let linked = object.symbol("linked", 16, 4, GLOBAL_OBJECT, data);
    let target = object.symbol("target", 32, 4, GLOBAL_OBJECT, data);
    for &(name, start, last) in &placed {
        let code = arm.iter().find(|row| row.0 == name).unwrap();
        let end = start + 4 * code.1.len() as u32;
        object.symbol("$a", start, 0, LOCAL, text);
        if code.2 != 0 {
            object.symbol("$d", end, 0, LOCAL, text);
        }
        object.symbol(name, start, end - start, GLOBAL_FUNC, text);
        match name {
            "wide" => {
                rows.push((start, cell, 43));
                rows.push((start + 4, cell, 44));
            }
            "pool" => rows.push((last, cell, R_ABS32)),
            "pic" => rows.push((last, cell, R_REL32)),
            "whole" => rows.push((last, linked, R_ABS32)),
            _ => rows.push((last, nowhere, R_TLS_GD32)),
        }
    }
    object.rel(text, &rows);
    for (name, at) in [("$t", 0), ("$d", 8), ("$t", 12), ("$d", 20), ("$t", 28)] {
        object.symbol(name, at, 0, LOCAL, thumb);
    }
    object.symbol("t_adr", 1, 8, GLOBAL_FUNC, thumb);
    object.symbol("t_pair", 13, 8, GLOBAL_FUNC, thumb);
    object.symbol("t_wide", 29, 12, GLOBAL_FUNC, thumb);
    object.rel(
        thumb,
        &[
            (8, nowhere, R_TLS_GD32),
            (24, nowhere, R_TLS_GD32),
            (28, cell, 47),
            (32, cell, 48),
        ],
    );
    object.rel(data, &[(0, nowhere, R_TLS_GD32), (16, target, R_ABS32)]);
    let object = object.build();
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    let report = &layout.report;
    // Layout rule: the A32 section at 0x10000, the T32 section after it at
    // its alignment of 4; a guard page (0x11000); no stubs, slots or data
    // cells, so the page kept for the marker is 0x12000 (where the tests
    // above find the marker of an object without imports), and the
    // writable data starts the next page.
    let code_end = 0x10000 + 4 * words.len() as u32;
    let (thumb_at, data_at) = (code_end, 0x13000u32);
    assert_eq!(
        rows_of_sections(report),
        [
            (0x10000, 4 * words.len() as u64),
            (u64::from(thumb_at), 40),
            (u64::from(data_at), 40)
        ]
    );
    // Six A32 literals, two T32 ones and `cell` are not applied; the eight
    // rows that name `cell`, `linked` or `target` are.
    assert_eq!(report.relocations_unapplied, 9, "{report:?}");
    assert_eq!(report.relocations_applied, 8, "{report:?}");
    let site = |name: &str| {
        let row = placed.iter().find(|row| row.0 == name).unwrap();
        (0x10000 + row.1, 0x10000 + row.2)
    };
    let mut listed: Vec<(u32, u32)> = ["byte", "half", "pair", "float", "adr", "taken"]
        .iter()
        .map(|name| (site(name).1, R_TLS_GD32))
        .collect();
    listed.extend([
        (thumb_at + 8, R_TLS_GD32),
        (thumb_at + 24, R_TLS_GD32),
        (data_at, R_TLS_GD32),
    ]);
    assert_eq!(unapplied_rows(&layout.bytes), (listed, false));
    let unapplied = report
        .warnings
        .iter()
        .find(|w| w.starts_with("9 relocations were not applied"))
        .unwrap_or_else(|| panic!("{:?}", report.warnings));
    assert!(
        unapplied.contains("9 sites, in code and in data, are listed in .zword.unapplied"),
        "{unapplied}"
    );

    let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
    assert_eq!(word(&image, u64::from(data_at) + 16), data_at + 32);
    let reason_of = |entry: u32| {
        let graph = graph_of(&image, u64::from(entry));
        unapplied_reason(&graph).map(str::to_owned)
    };
    // (function, the site, the instruction that loads it).
    let cell_at = data_at;
    for (name, at, loader) in [
        ("byte", site("byte").1, site("byte").0),
        ("half", site("half").1, site("half").0),
        ("pair", site("pair").1, site("pair").0),
        ("float", site("float").1, site("float").0),
        ("adr", site("adr").1, site("adr").0 + 4),
        ("wide", cell_at, site("wide").0 + 8),
        ("pool", cell_at, site("pool").0 + 4),
        ("pic", cell_at, site("pic").0 + 8),
    ] {
        let reason = reason_of(site(name).0).unwrap_or_else(|| panic!("{name} is complete"));
        assert!(
            reason.contains("1 relocation sites of this function were not applied")
                && reason.contains(&format!(
                    "R_ARM_TLS_GD32 (104) at 0x{at:x}, loaded by the instruction at 0x{loader:x}"
                )),
            "{name}: {reason}"
        );
    }
    let (start, at) = site("taken");
    let reason = reason_of(start).unwrap();
    assert!(
        reason.contains(&format!(
            "R_ARM_TLS_GD32 (104) at 0x{at:x}, whose address the instruction at 0x{start:x} \
             forms or loads"
        )),
        "{reason}"
    );
    for (name, entry, at, loader) in [
        ("t_adr", thumb_at, thumb_at + 8, thumb_at + 2),
        ("t_pair", thumb_at + 12, thumb_at + 24, thumb_at + 12),
        ("t_wide", thumb_at + 28, cell_at, thumb_at + 36),
    ] {
        let reason = reason_of(entry).unwrap_or_else(|| panic!("{name} is complete"));
        assert!(
            reason.contains(&format!(
                "R_ARM_TLS_GD32 (104) at 0x{at:x}, loaded by the instruction at 0x{loader:x}"
            )),
            "{name}: {reason}"
        );
    }
    // `whole` loads `linked`, whose relocation was applied.
    let whole = graph_of(&image, u64::from(site("whole").0));
    assert_eq!(unapplied_reason(&whole), None);
    assert_eq!(whole.status, zword::analysis::AnalysisStatus::Complete);
}

/// More unapplied sites than the image lists: the lowest addresses are
/// kept, in whatever order the relocation table names them, the list ends
/// with the overflow row and every function is partial. (The warning said
/// "the first by address" of a list that kept the first rows of the
/// table.)
#[test]
fn unapplied_sites_past_the_limit_are_the_lowest_addresses() {
    let scratch = Scratch::new("overflow");
    const SITES: u32 = (1 << 16) + 5;
    for descending in [true, false] {
        let mut object = Object::new();
        let text = object.section(1, ALLOC_EXEC, a32(&[0xe3a0_0001, BX_LR]), 4);
        let data = object.section(1, ALLOC_WRITE, vec![0; 4 * SITES as usize], 4);
        object.symbol("$a", 0, 0, LOCAL, text);
        object.symbol("whole", 0, 8, GLOBAL_FUNC, text);
        let nowhere = object.symbol("nowhere", 0, 0, GLOBAL, NO_ADDRESS);
        let mut rows: Vec<(u32, u32, u32)> = (0..SITES)
            .map(|index| (4 * index, nowhere, R_TLS_GD32))
            .collect();
        if descending {
            rows.reverse();
        }
        object.rel(data, &rows);
        let layout = zword::elf_rel::layout(&object.build(), "t").unwrap();
        assert_eq!(layout.report.relocations_unapplied, u64::from(SITES));
        // The data is at 0x13000 (see the test above).
        let (listed, overflow) = unapplied_rows(&layout.bytes);
        assert!(overflow, "{descending}");
        assert_eq!(listed.len(), 1 << 16, "{descending}");
        for (index, &(address, kind)) in listed.iter().enumerate() {
            assert_eq!(
                (address, kind),
                (0x13000 + 4 * index as u32, R_TLS_GD32),
                "{descending}"
            );
        }
        let unapplied = &layout.report.warnings[1];
        assert!(
            unapplied.contains(
                "65536 sites, in code and in data, are listed in .zword.unapplied (the lowest \
                 addresses; there are more, so every function of this image is partial)"
            ),
            "{unapplied}"
        );
        let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
        let graph = graph_of(&image, 0x10000);
        let reason = unapplied_reason(&graph).unwrap_or_else(|| panic!("{:?}", graph.warnings));
        assert!(
            reason.contains("the layout does not list every site"),
            "{reason}"
        );
    }
}

/// An image with more sections than ARM and Thumb modes are read from
/// (16,384) still names the unapplied sites of its functions: the list is
/// read apart from the modes. Its report is cut to its size limit, and the
/// note that says so is one of the eight warnings a reader keeps, not a
/// ninth.
#[test]
fn many_sections_keep_the_reasons_and_eight_warnings() {
    let scratch = Scratch::new("many");
    let mut object = Object::new();
    // An alignment of 3 is not a power of two (a note).
    let text = object.section(
        1,
        ALLOC_EXEC,
        a32(&[
            0xe59f_0000, // 0x00 loads: ldr r0, [pc, #0]
            BX_LR,       // 0x04
            0,           // 0x08        .word x(tlsgd)
            0xe3a0_0001, // 0x0c whole: mov r0, #1
            BX_LR,       // 0x10
            0xebff_fffe, // 0x14 calls: bl ext
            0xebff_fffe, // 0x18        bl weak_fn
            0xebff_fffe, // 0x1c        bl . (an unknown type)
            BX_LR,       // 0x20
            0,           // 0x24        .word weak_data
        ]),
        3,
    );
    // b.w . in Thumb code: a jump that cannot reach the A32 marker.
    let thumb = object.section(1, ALLOC_EXEC, t32(&[0xf7ff, 0xbffe]), 2);
    const EXTRA: usize = 16_500;
    for _ in 0..EXTRA {
        object.section(1, ALLOC, vec![0; 4], 4);
    }
    object.symbol("$t", 0, 0, LOCAL, thumb);
    for (name, at) in [("$a", 0), ("$d", 8), ("$a", 12), ("$d", 36)] {
        object.symbol(name, at, 0, LOCAL, text);
    }
    // More notes: a typed mapping symbol, a function symbol outside its
    // section, imports, weak symbols.
    object.symbol("$a", 4, 0, LOCAL_FUNC, text);
    object.symbol("stray", 0x400, 4, GLOBAL_FUNC, text);
    object.symbol("loads", 0, 8, GLOBAL_FUNC, text);
    object.symbol("whole", 12, 8, GLOBAL_FUNC, text);
    object.symbol("calls", 20, 16, GLOBAL_FUNC, text);
    let x = object.symbol("x", 0, 0, GLOBAL, NO_ADDRESS);
    let ext = object.symbol("ext", 0, 0, GLOBAL, 0);
    let weak = object.symbol("weak_fn", 0, 0, WEAK, 0);
    let weak_data = object.symbol("weak_data", 0, 0, WEAK, 0);
    object.rel(
        text,
        &[
            (8, x, R_TLS_GD32),
            (20, ext, R_CALL),
            (24, weak, R_CALL),
            (28, ext, 200),
            (36, weak_data, R_ABS32),
        ],
    );
    object.rel(thumb, &[(0, ext, 200)]);
    let object = object.build();
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.sections.len(), EXTRA + 2);
    assert_eq!(layout.report.relocations_unapplied, 3);
    // More than eight warnings before folding: eight in the report.
    let warnings = &layout.report.warnings;
    assert_eq!(warnings.len(), 8, "{warnings:#?}");
    assert!(
        warnings[7].contains(" more notes of this layout, shortened: "),
        "{}",
        warnings[7]
    );
    let path = scratch.file("image", &layout.bytes);
    // The stored report is within its limit, lists fewer sections than
    // there are, and has eight warnings; the last counts the notes that
    // did not fit, the note about the cut among them.
    let stored = zword::elf_rel::read_trailer(&mut std::fs::File::open(&path).unwrap())
        .unwrap()
        .unwrap();
    assert!(stored.sections_omitted > 0 && stored.sections.len() < EXTRA);
    assert_eq!(stored.warnings.len(), 8, "{:#?}", stored.warnings);
    assert_eq!(stored.warnings[..7], warnings[..7]);
    let last = &stored.warnings[7];
    assert!(
        last.contains(" more notes of this layout, shortened: ")
            && last.contains(&format!(
                " | the layout report lists the first {} of {} laid-out sections",
                stored.sections.len(),
                EXTRA + 2
            )),
        "{last}"
    );
    let image = Image::open(&path).unwrap();
    let opened = image.dyld_warnings();
    for warning in &stored.warnings {
        assert!(opened.contains(warning), "{warning}");
    }
    // The modes are not read (more than 16,384 sections), so a function
    // is analysed only where its symbol gives the mode: through a store.
    let limits = zword::analysis::Limits {
        max_instructions: 64,
        max_blocks: 16,
    };
    assert!(zword::analysis::analyze_function(&image, 0x10000, limits).is_err());
    let path = scratch.file("many.o", &object);
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    for (function, part) in [
        (
            "loads",
            "R_ARM_TLS_GD32 (104) at 0x10008, loaded by the instruction at 0x10000",
        ),
        ("calls", "type 200 at 0x1001c"),
    ] {
        let reply = zword(&["decompile", &id, function, "--store", store]);
        assert_eq!(reply["status"], "partial", "{reply}");
        assert_eq!(reply["graph"]["status"], "partial", "{reply}");
        let reason = reply["graph"]["unapplied_relocations"]
            .as_str()
            .unwrap_or_default();
        assert!(reason.contains(part), "{function}: {reply}");
    }
    let reply = zword(&["decompile", &id, "whole", "--store", store]);
    assert!(reply["graph"]["unapplied_relocations"].is_null(), "{reply}");
}

/// `object` with `copies` more copies of section header `index` at the end
/// of its section header table (the last thing in the file).
fn with_aliased_headers(mut object: Vec<u8>, index: usize, copies: usize) -> Vec<u8> {
    let table = u32::from_le_bytes(object[32..36].try_into().unwrap()) as usize;
    let count = usize::from(u16::from_le_bytes(object[48..50].try_into().unwrap()));
    assert_eq!(table + 40 * count, object.len());
    let header = object[table + 40 * index..table + 40 * index + 40].to_vec();
    for _ in 0..copies {
        object.extend_from_slice(&header);
    }
    object[48..50].copy_from_slice(&((count + copies) as u16).to_le_bytes());
    object
}

/// Relocation sections that name another symbol table are counted apart
/// from the object's relocations: the rows of such sections never were a
/// reason to refuse an object (0.2.3 skipped them unread), so section
/// headers that share one such table past what the object has bytes for
/// leave it laid out. The rows past that are not visited, the layout says
/// so, and every function is partial. The same headers with the object's
/// own symbol table are refused as before.
#[test]
fn shared_tables_of_another_symbol_table_do_not_refuse_the_object() {
    let scratch = Scratch::new("foreign-shared");
    let build = |link: u32| {
        let mut object = Object::new();
        // calls: push {r4, lr}; bl .; pop {r4, pc}. whole: mov r0, #1;
        // bx lr.
        let text = object.section(
            1,
            ALLOC_EXEC,
            a32(&[0xe92d_4010, 0xebff_fffe, 0xe8bd_8010, 0xe3a0_0001, BX_LR]),
            4,
        );
        object.symbol("$a", 0, 0, LOCAL, text);
        object.symbol("calls", 0, 12, GLOBAL_FUNC, text);
        object.symbol("whole", 12, 8, GLOBAL_FUNC, text);
        let callee = object.symbol("callee", 0, 0, GLOBAL_FUNC, 0);
        // Section 2: 64 rows that name the `bl`.
        object.rel_linked(text, &[(4, callee, R_CALL); 64], link);
        // 199 more headers of the same 512 bytes: 102,400 bytes of rows in
        // an object of about 9 KB.
        with_aliased_headers(object.build(), 2, 199)
    };
    // Its own table (section 2) as its symbol table.
    let object = build(2);
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    let report = &layout.report;
    assert_eq!(report.relocations_applied, 0);
    assert_eq!(report.relocations_unapplied, 200 * 64);
    // As many tables as the object has bytes for are visited.
    let visited = object.len() / 512;
    assert!((1..200).contains(&visited), "{visited}");
    let unapplied = &report.warnings[1];
    assert!(
        unapplied.starts_with("12800 relocations were not applied")
            && unapplied.contains(
                "12800 of them are the rows of 200 relocation sections that name a symbol \
                 table other than the object's (first: , index 2)"
            )
            && unapplied.contains(&format!(
                "; {} of those rows, in {} such sections, are past what is read of them",
                64 * (200 - visited),
                200 - visited
            ))
            && unapplied.contains(
                "1 sites, in code and in data, are listed in .zword.unapplied (the lowest \
                 addresses; there are more, so every function of this image is partial)"
            ),
        "{unapplied}"
    );
    assert_eq!(
        unapplied_rows(&layout.bytes),
        (vec![(0x10004, R_CALL)], true)
    );
    // The `bl` of the visited rows reaches the marker, once.
    assert_eq!(report.unresolved_branches, 1);
    let image = Image::open(&scratch.file("image", &layout.bytes)).unwrap();
    assert_eq!(a32_branch_target(&image, 0x10004), 0x12000);
    let whole = graph_of(&image, 0x1000c);
    let reason = unapplied_reason(&whole).unwrap_or_else(|| panic!("{:?}", whole.warnings));
    assert!(
        reason.contains("the layout does not list every site"),
        "{reason}"
    );

    // The object's own symbol table (the section after the two the test
    // made: index 3).
    let Err(error) = zword::elf_rel::layout(&build(3), "t") else {
        panic!("shared tables of the object's symbol table were laid out");
    };
    assert!(
        format!("{error:#}").contains("section headers share one table"),
        "{error:#}"
    );
}

/// Crafted objects of the shapes above, damaged: every truncation and
/// single-byte change either lays out or is refused, the image opens or is
/// refused, and its functions are analysed; nothing panics.
#[test]
fn damaged_crafted_objects_never_panic() {
    let scratch = Scratch::new("crafted-damage");
    let foreign = {
        let mut object = Object::new();
        // push {r4, lr}; bl .; pop {r4, pc}; adr r1, . + 8; ldr r0, [r1].
        let text = object.section(
            1,
            ALLOC_EXEC,
            a32(&[
                0xe92d_4010,
                0xebff_fffe,
                0xe8bd_8010,
                0xe28f_1000,
                0xe591_0000,
            ]),
            4,
        );
        let data = object.section(1, ALLOC_WRITE, vec![0; 8], 4);
        object.symbol("$a", 0, 0, LOCAL, text);
        object.symbol("calls", 0, 20, GLOBAL_FUNC, text);
        let callee = object.symbol("callee", 0, 0, GLOBAL_FUNC, 0);
        object.rel_linked(text, &[(4, callee, R_CALL); 8], 3);
        object.rel(data, &[(0, callee, R_TLS_GD32), (4, callee, 52)]);
        with_aliased_headers(object.build(), 3, 40)
    };
    let mut analysed = 0u32;
    for (name, original) in [
        ("reserved", object_with_reserved_names(true)),
        ("foreign", foreign),
    ] {
        let mut lay = |bytes: &[u8]| {
            let Ok(layout) = zword::elf_rel::layout(bytes, "t") else {
                return;
            };
            assert!(layout.bytes.len() < 8 << 20, "{name}: unbounded output");
            assert!(serde_json::to_vec(&layout.report).unwrap().len() < 1 << 20);
            let Ok(image) = Image::open(&scratch.file("damaged", &layout.bytes)) else {
                return;
            };
            let limits = zword::analysis::Limits {
                max_instructions: 256,
                max_blocks: 64,
            };
            for entry in [0x10000, 0x1000c, 0x10018] {
                let _ = zword::analysis::analyze_function(&image, entry, limits);
                analysed += 1;
            }
        };
        for length in (0..original.len()).step_by(5) {
            lay(&original[..length]);
        }
        for at in 0..original.len() {
            for value in [0x00, 0xff, 0x7f, 0x80] {
                if original[at] == value || (value != 0xff && at % 3 != 0) {
                    continue;
                }
                let mut bytes = original.clone();
                bytes[at] = value;
                lay(&bytes);
            }
        }
    }
    assert!(analysed > 1_000, "{analysed}");
}

/// The image of a layout, damaged in the list of unapplied sites, in the
/// section headers and in the file header, opens or is refused and its
/// functions are analysed without a panic.
#[test]
fn damaged_lists_of_unapplied_sites_never_panic() {
    let scratch = Scratch::new("list-damage");
    let layout = zword::elf_rel::layout(&object_with_reserved_names(true), "t").unwrap();
    let sections = image_sections(&layout.bytes);
    let list = sections
        .iter()
        .find(|section| section.name == ".zword.unapplied")
        .unwrap();
    let rows = u32::from_le_bytes(
        layout.bytes[list.header + 16..list.header + 20]
            .try_into()
            .unwrap(),
    ) as usize;
    let table = u32::from_le_bytes(layout.bytes[32..36].try_into().unwrap()) as usize;
    let mut places: Vec<usize> = (rows..rows + list.bytes.len()).collect();
    places.extend(table..table + 40 * sections.len());
    places.extend(0..52);
    let mut opened = 0u32;
    for at in places {
        for value in [0x00, 0xff, 0x7f, 0x80, 0x01, 0x08] {
            let mut bytes = layout.bytes.clone();
            if bytes[at] == value {
                continue;
            }
            bytes[at] = value;
            let Ok(image) = Image::open(&scratch.file("damaged", &bytes)) else {
                continue;
            };
            opened += 1;
            let limits = zword::analysis::Limits {
                max_instructions: 256,
                max_blocks: 64,
            };
            for entry in [0x10000, 0x1000c, 0x10018] {
                let _ = zword::analysis::analyze_function(&image, entry, limits);
            }
        }
    }
    assert!(opened > 1_000, "{opened}");
}

/// A site in data that a function reaches over more than one block, or
/// with an address the instructions change, makes it partial as a load in
/// one block does: the base from a literal in the entry block and the load
/// behind a branch, a `MOVW` and its `MOVT` in two blocks, a base kept
/// around a loop, an offset added or subtracted in every encoding, a
/// register that a conditional instruction may have changed, and a byte
/// load into the middle of the site. A function that only takes the
/// address of the variable below a site is whole; with a load that is not
/// followed it is partial, and the reason says the site is near. An
/// address formed in a way the registers are not followed through is found
/// by the values of the decompiler.
#[test]
fn unapplied_data_sites_are_followed_over_blocks_and_offsets() {
    let scratch = Scratch::new("data-site-flow");
    let mut object = Object::new();
    // What a literal names: the table, the table's end, the variable `x`.
    #[derive(Clone, Copy, PartialEq)]
    enum Literal {
        None,
        Table,
        TableEnd,
        Below,
    }
    use Literal::{Below, Table, TableEnd};
    // (name, code, literal, movw and movt offsets).
    let arm: &[(&str, &[u32], Literal, Option<(u32, u32)>)] = &[
        // ldr r3, =tbl; cmp r0, #0; beq 1f; ldr r0, [r3, #12]; 1: bx lr
        (
            "cross",
            &[0xe59f_300c, 0xe350_0000, 0x0a00_0000, 0xe593_000c, BX_LR],
            Table,
            None,
        ),
        // movw r3, #:lower16:slot; cmp r0, #0; beq 1f;
        // movt r3, #:upper16:slot; ldr r0, [r3]; 1: bx lr
        (
            "split",
            &[
                0xe300_3000,
                0xe350_0000,
                0x0a00_0001,
                0xe340_3000,
                0xe593_0000,
                BX_LR,
            ],
            Literal::None,
            Some((0, 12)),
        ),
        // ldr r3, =tbl; mov r2, #0; 1: ldr r1, [r3, #0x30]; add r2, r2, r1;
        // subs r0, r0, #1; bne 1b; mov r0, r2; bx lr
        (
            "looped",
            &[
                0xe59f_3018,
                0xe3a0_2000,
                0xe593_1030,
                0xe082_2001,
                0xe250_0001,
                0x1aff_fffb,
                0xe1a0_0002,
                BX_LR,
            ],
            Table,
            None,
        ),
        // ldr r3, =tbl; add r3, r3, #0x30; ldr r0, [r3]; bx lr
        (
            "added",
            &[0xe59f_3008, 0xe283_3030, 0xe593_0000, BX_LR],
            Table,
            None,
        ),
        // ldr r3, =tbl; ldrb r0, [r3, #13]; bx lr
        ("middle", &[0xe59f_3004, 0xe5d3_000d, BX_LR], Table, None),
        // ldr r0, =x; bx lr
        ("neighbour", &[0xe59f_0000, BX_LR], Below, None),
        // ldr r3, =x; ldr r0, [r3, r1, lsl #2]; bx lr
        ("indexed", &[0xe59f_3004, 0xe793_0101, BX_LR], Below, None),
        // ldr r3, =tbl; cmp r0, #0; movne r3, #0x1000; ldr r0, [r3, #12];
        // bx lr
        (
            "either",
            &[0xe59f_300c, 0xe350_0000, 0x13a0_3a01, 0xe593_000c, BX_LR],
            Table,
            None,
        ),
        // ldr r3, =tbl; orr r3, r3, #0x30; ldr r0, [r3]; bx lr
        (
            "ored",
            &[0xe59f_3008, 0xe383_3030, 0xe593_0000, BX_LR],
            Table,
            None,
        ),
        // ldr r3, =tbl; ldr r0, [r3, #0x20]; bx lr
        ("whole", &[0xe59f_3004, 0xe593_0020, BX_LR], Table, None),
    ];
    // Thumb: 16 bytes each, a literal in the last four.
    let thumb: &[(&str, &[u16], Literal, Option<(u32, u32)>)] = &[
        // ldr r3, =tbl; cmp r0, #0; beq 1f; ldr r0, [r3, #12]; 1: bx lr
        (
            "t_cross",
            &[0x4b02, 0x2800, 0xd000, 0x68d8, 0x4770, 0x46c0],
            Table,
            None,
        ),
        // movw r3; cmp r0, #0; beq 1f; movt r3; ldr r0, [r3]; 1: bx lr
        (
            "t_split",
            &[
                0xf240, 0x0300, 0x2800, 0xd002, 0xf2c0, 0x0300, 0x6818, 0x4770,
            ],
            Literal::None,
            Some((0, 8)),
        ),
        // ldr r3, =tbl; add.w r3, r3, #0x30; ldr r0, [r3]; bx lr
        (
            "t_addw",
            &[0x4b02, 0xf103, 0x0330, 0x6818, 0x4770, 0x46c0],
            Table,
            None,
        ),
        // ldr r3, =tbl + 0x40; sub.w r3, r3, #0x10; ldr r0, [r3]; bx lr
        (
            "t_subw",
            &[0x4b02, 0xf1a3, 0x0310, 0x6818, 0x4770, 0x46c0],
            TableEnd,
            None,
        ),
        // ldr r3, =tbl + 0x40; movs r2, #0x10; sub.w r3, r3, r2;
        // ldr r0, [r3]; bx lr
        (
            "t_subr",
            &[0x4b02, 0x2210, 0xeba3, 0x0302, 0x6818, 0x4770],
            TableEnd,
            None,
        ),
        // ldr r3, =tbl; cmp r0, #0; it ne; movne r3, #0; ldr r0, [r3, #12];
        // bx lr
        (
            "t_it",
            &[0x4b02, 0x2800, 0xbf18, 0x2300, 0x68d8, 0x4770],
            Table,
            None,
        ),
    ];
    let mut words = Vec::new();
    // name -> (start, the offset of its literal).
    let mut placed = Vec::new();
    for &(name, code, literal, _) in arm {
        let start = 4 * words.len() as u32;
        words.extend_from_slice(code);
        if literal != Literal::None {
            // A REL addend is the word stored at the site.
            words.push(if literal == TableEnd { 0x40 } else { 0 });
        }
        placed.push((name, start, 4 * words.len() as u32 - 4));
    }
    let mut halves = Vec::new();
    for &(name, code, literal, _) in thumb {
        let start = 2 * halves.len() as u32;
        halves.extend_from_slice(code);
        if literal != Literal::None {
            halves.extend([if literal == TableEnd { 0x40 } else { 0 }, 0]);
        }
        assert_eq!(2 * halves.len() as u32, start + 16, "{name}");
        placed.push((name, start, start + 12));
    }
    let text = object.section(1, ALLOC_EXEC, a32(&words), 4);
    let thumb_text = object.section(1, ALLOC_EXEC, t32(&halves), 4);
    // `tbl`: 64 bytes with two words whose relocation is not applied, at
    // 12 (`slot`) and at 0x30; `x` is the word below the second.
    let data = object.section(1, ALLOC_WRITE, vec![0; 64], 64);
    let nowhere = object.symbol("nowhere", 0, 0, GLOBAL, NO_ADDRESS);
    let table = object.symbol("tbl", 0, 64, GLOBAL_OBJECT, data);
    let slot = object.symbol("slot", 12, 4, GLOBAL_OBJECT, data);
    let below = object.symbol("x", 0x2c, 4, GLOBAL_OBJECT, data);
    let symbol_of = |literal: Literal| match literal {
        Below => below,
        _ => table,
    };
    let mut rows = Vec::new();
    for (&(name, code, literal, pair), &(_, start, last)) in arm.iter().zip(&placed) {
        let end = start + 4 * code.len() as u32;
        object.symbol("$a", start, 0, LOCAL, text);
        object.symbol(name, start, end - start, GLOBAL_FUNC, text);
        if literal != Literal::None {
            object.symbol("$d", end, 0, LOCAL, text);
            rows.push((last, symbol_of(literal), R_ABS32));
        }
        if let Some((movw, movt)) = pair {
            rows.push((start + movw, slot, 43));
            rows.push((start + movt, slot, 44));
        }
    }
    object.rel(text, &rows);
    let mut rows = Vec::new();
    for (&(name, _, literal, pair), &(_, start, last)) in thumb.iter().zip(&placed[arm.len()..]) {
        object.symbol("$t", start, 0, LOCAL, thumb_text);
        object.symbol(name, start | 1, 12, GLOBAL_FUNC, thumb_text);
        if literal != Literal::None {
            object.symbol("$d", last, 0, LOCAL, thumb_text);
            rows.push((last, symbol_of(literal), R_ABS32));
        }
        if let Some((movw, movt)) = pair {
            rows.push((start + movw, slot, 47));
            rows.push((start + movt, slot, 48));
        }
    }
    object.rel(thumb_text, &rows);
    object.rel(
        data,
        &[(12, nowhere, R_TLS_GD32), (0x30, nowhere, R_TLS_GD32)],
    );
    let (image, report) = lay_out(&scratch, "flow", object);
    assert_eq!(report.relocations_unapplied, 2, "{report:?}");
    let sections = rows_of_sections(&report);
    let (text_at, thumb_at, table_at) = (sections[0].0, sections[1].0, sections[2].0);
    assert_eq!(table_at % 64, 0);
    let at = |name: &str| {
        let row = placed.iter().position(|row| row.0 == name).unwrap();
        let base = if row < arm.len() { text_at } else { thumb_at };
        base + u64::from(placed[row].1)
    };
    let reason_of = |name: &str| {
        let graph = graph_of(&image, at(name));
        let reason = unapplied_reason(&graph).map(str::to_owned);
        (graph.status, reason)
    };
    // (function, the site's offset in the table, the loading instruction's
    // offset in the function).
    for (name, site, loader) in [
        ("cross", 12, 12),
        ("split", 12, 16),
        ("looped", 0x30, 8),
        ("added", 0x30, 8),
        ("middle", 12, 4),
        ("either", 12, 12),
        ("t_cross", 12, 6),
        ("t_split", 12, 12),
        ("t_addw", 0x30, 6),
        ("t_subw", 0x30, 6),
        ("t_subr", 0x30, 8),
        ("t_it", 12, 8),
    ] {
        let (_, reason) = reason_of(name);
        let reason = reason.unwrap_or_else(|| panic!("{name} has no reason"));
        let expected = format!(
            "R_ARM_TLS_GD32 (104) at 0x{:x}, loaded by the instruction at 0x{:x}",
            table_at + site,
            at(name) + loader
        );
        assert!(
            reason.contains("1 relocation sites of this function were not applied")
                && reason.contains(&expected),
            "{name}: {reason}"
        );
    }
    // The address of `x`, 4 bytes below a site, and nothing read: whole.
    // A load of the table that reaches no site: whole.
    for name in ["neighbour", "whole"] {
        assert_eq!(
            reason_of(name),
            (zword::analysis::AnalysisStatus::Complete, None),
            "{name}"
        );
    }
    // The same address with a load through an index that is not known.
    let (_, reason) = reason_of("indexed");
    let reason = reason.expect("indexed has no reason");
    assert!(
        reason.contains(&format!(
            "R_ARM_TLS_GD32 (104) at 0x{:x}, 4 bytes above an address the instruction at \
             0x{:x} forms or loads as a word, in a function with loads through registers that \
             are not followed",
            table_at + 0x30,
            at("indexed")
        )),
        "{reason}"
    );
    // `orr` is not followed through the registers; the decompiler's values
    // give the address.
    let (_, reason) = reason_of("ored");
    let reason = reason.expect("ored has no reason");
    assert!(
        reason.contains("1 relocation sites that this function reads at constant addresses")
            && reason.contains(&format!(
                "R_ARM_TLS_GD32 (104) at 0x{0:x}, of which the function reads 4 bytes at 0x{0:x}",
                table_at + 0x30
            )),
        "{reason}"
    );
}
