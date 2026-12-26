//! Relocatable objects laid out as linked images (src/elf_rel.rs,
//! src/coff_obj.rs), static archives (src/ar_archive.rs) and explicit states
//! for inputs the native sweep does not analyze (src/sweep.rs).
//!
//! The objects in tests/fixtures/relocatable were compiled locally by
//! build.sh (gcc, clang, MinGW-w64 GCC, llvm-lib) from demo.c and module.c.
//! Expected values come from the readelf, objdump, llvm-objdump and
//! llvm-readobj dumps written beside them, and from the layout rules
//! documented in src/elf_rel.rs and src/coff_obj.rs computed by hand from
//! those dumps; never from zword's own output.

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
            "zword-relocatable-{name}-{}-{:?}",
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
        .join("tests/fixtures/relocatable")
        .join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

/// Lay out a fixture and open the derived image.
fn laid_out(scratch: &Scratch, name: &str) -> (Image, LayoutReport) {
    let bytes = read_fixture(name);
    let layout = if name.ends_with(".obj") {
        zword::coff_obj::layout(&bytes, "test").unwrap()
    } else {
        zword::elf_rel::layout(&bytes, "test").unwrap()
    };
    let path = scratch.file(&format!("{name}.laid-out"), &layout.bytes);
    (Image::open(&path).unwrap(), layout.report)
}

fn bytes_at(image: &Image, address: u64, length: usize) -> Vec<u8> {
    image.read_mapped_bytes(address, length).unwrap().bytes
}

fn u64_at(image: &Image, address: u64) -> u64 {
    u64::from_le_bytes(bytes_at(image, address, 8).try_into().unwrap())
}

/// The target of an x86-64 instruction of `length` bytes at `address` whose
/// last four bytes are a rel32 displacement (call/jmp rel32, RIP-relative
/// operands without an immediate).
fn x86_rel32_target(image: &Image, address: u64, length: usize) -> u64 {
    let bytes = bytes_at(image, address, length);
    let displacement = i32::from_le_bytes(bytes[length - 4..].try_into().unwrap());
    (address + length as u64).wrapping_add_signed(i64::from(displacement))
}

fn word(image: &Image, address: u64) -> u32 {
    u32::from_le_bytes(bytes_at(image, address, 4).try_into().unwrap())
}

/// AArch64 `bl`/`b` target (imm26).
fn a64_branch_target(image: &Image, address: u64) -> u64 {
    let imm = word(image, address) & 0x03ff_ffff;
    let offset = (i64::from(imm << 6) << 32 >> 32) >> 4;
    address.wrapping_add_signed(offset)
}

/// AArch64 `adrp` page.
fn a64_adrp_page(image: &Image, address: u64) -> u64 {
    let word = word(image, address);
    let imm = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2);
    let pages = (i64::from(imm) << 43) >> 43;
    (address & !0xfff).wrapping_add_signed(pages << 12)
}

/// AArch64 `add`/`ldr`/`str` unsigned imm12, unscaled.
fn a64_imm12(image: &Image, address: u64) -> u64 {
    u64::from((word(image, address) >> 10) & 0xfff)
}

fn c_string(image: &Image, address: u64) -> String {
    let bytes = bytes_at(image, address, 32);
    let end = bytes.iter().position(|&b| b == 0).unwrap();
    String::from_utf8(bytes[..end].to_vec()).unwrap()
}

/// demo-x86_64.o: sections, symbols and relocations from
/// demo-x86_64.o.readelf.txt and demo-x86_64.o.objdump.txt.
#[test]
fn x86_64_object_is_laid_out_with_its_relocations_applied() {
    let scratch = Scratch::new("x86-64");
    let (image, report) = laid_out(&scratch, "demo-x86_64.o");
    // Layout rule (v2): code from 0x10000; after it a guard page, the stubs
    // (0x12000), the import slots (0x13000), the marker page (0x14000) and
    // the data cells (0x15000); then read-only and writable data, each group
    // on a new page, sections in table order at their alignment (readelf -S).
    let sections: Vec<_> = report
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.address, s.size))
        .collect();
    assert_eq!(
        sections,
        [
            (".text", 0x10000, 0xb5),
            (".rodata.str1.1", 0x16000, 0x23),
            (".note.gnu.property", 0x16028, 0x20),
            (".eh_frame", 0x16048, 0xb0),
            (".data.rel.ro.local", 0x17000, 0x10),
        ]
    );
    // shared_total is COMMON (size 4, alignment 4): the next page, 0x18000.
    // Externs in order of first reference in .rela.text. external_counter
    // is only read (PC32 after opcode 03 05), so it gets a 16-byte data cell
    // at 0x15000; the called ones get 8-byte stubs one guard page after the
    // code's page (0x12000); one import slot each, in extern order, on the
    // page after the stubs (0x13000).
    let externs: Vec<_> = report
        .externs
        .iter()
        .map(|e| (e.name.as_str(), e.kind.as_str(), e.stub, e.slot))
        .collect();
    assert_eq!(
        externs,
        [
            ("report_value", "code", 0x12000, 0x13000),
            ("external_counter", "data", 0x15000, 0x13008),
            ("puts", "code", 0x12008, 0x13010),
            ("malloc", "code", 0x12010, 0x13018),
        ]
    );
    // 10 + 2 + 6 rows in .rela.text, .rela.data.rel.ro.local, .rela.eh_frame.
    assert_eq!(report.relocations_applied, 18);
    assert_eq!(report.relocations_unapplied, 0);
    // Function symbols at .text + st_value.
    // add_scaled+0x0e: call report_value (R_X86_64_PLT32 at 0x2f).
    assert_eq!(x86_rel32_target(&image, 0x1002e, 5), 0x12000);
    // add_scaled+0x20: add eax, [rip+external_counter] (PC32 at 0x42).
    assert_eq!(x86_rel32_target(&image, 0x10040, 6), 0x15000);
    // apply: lea rdx, operations; add [rip+shared_total], esi.
    assert_eq!(x86_rel32_target(&image, 0x10056, 7), 0x17000);
    assert_eq!(x86_rel32_target(&image, 0x1005d, 6), 0x18000);
    // greeting: lea rdi, .LC0; call puts; lea rax, .LC1.
    let hello = x86_rel32_target(&image, 0x10078, 7);
    assert_eq!(hello, 0x16000);
    assert_eq!(c_string(&image, hello), "hello from demo");
    assert_eq!(x86_rel32_target(&image, 0x1007f, 5), 0x12008);
    assert_eq!(
        c_string(&image, x86_rel32_target(&image, 0x10084, 7)),
        "demo"
    );
    // make_buffer: call malloc; lea rdi, .LC2; call puts.
    assert_eq!(x86_rel32_target(&image, 0x10095, 5), 0x12010);
    assert_eq!(
        c_string(&image, x86_rel32_target(&image, 0x100a7, 7)),
        "out of memory"
    );
    assert_eq!(x86_rel32_target(&image, 0x100ae, 5), 0x12008);
    // operations[] = { square, negate }: R_X86_64_64 .text+0 and .text+0x10.
    assert_eq!(u64_at(&image, 0x17000), 0x10000);
    assert_eq!(u64_at(&image, 0x17008), 0x10010);
    // Each stub is `jmp [rip+slot]` through its slot.
    for row in report.externs.iter().filter(|row| row.kind == "code") {
        assert_eq!(bytes_at(&image, row.stub, 2), [0xff, 0x25]);
        assert_eq!(x86_rel32_target(&image, row.stub, 6), row.slot);
    }
    // The object's unrelocated bytes at a site are zero (objdump: e8 00 00 00 00).
    let object = read_fixture("demo-x86_64.o");
    assert_eq!(&object[0x40 + 0x2f..0x40 + 0x33], &[0, 0, 0, 0]);
    assert!(image.is_executable_address(0x10000) && image.is_executable_address(0x12000));
    assert!(!image.is_executable_address(0x17000) && !image.is_executable_address(0x15000));
    // The guard page between the code and the stubs, and the unused marker
    // page, are not mapped.
    assert!(!image.is_executable_address(0x11000) && !image.is_executable_address(0x14000));
    // Every inferred part is reported with the image.
    assert!(image.dyld_warnings()[0].contains("laid out by zword"));
}

/// demo-aarch64.o: demo-aarch64.o.readelf.txt and demo-aarch64.o.objdump.txt.
#[test]
fn aarch64_object_is_laid_out_with_its_relocations_applied() {
    let scratch = Scratch::new("aarch64");
    let (image, report) = laid_out(&scratch, "demo-aarch64.o");
    let sections: Vec<_> = report
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.address))
        .collect();
    assert_eq!(
        sections,
        [
            (".text", 0x10000),
            (".rodata.str1.1", 0x16000),
            (".eh_frame", 0x16028),
            (".data.rel.ro", 0x17000),
        ]
    );
    // COMMON shared_total at 0x18000; external_counter (GOT loads only) a
    // data cell at 0x15000; 16-byte stubs of the called externs from 0x12000;
    // slots from 0x13000.
    let externs: Vec<_> = report
        .externs
        .iter()
        .map(|e| (e.name.as_str(), e.kind.as_str(), e.stub, e.slot))
        .collect();
    assert_eq!(
        externs,
        [
            ("report_value", "code", 0x12000, 0x13000),
            ("external_counter", "data", 0x15000, 0x13008),
            ("puts", "code", 0x12010, 0x13010),
            ("malloc", "code", 0x12020, 0x13018),
        ]
    );
    // 17 + 2 + 6 rows.
    assert_eq!(report.relocations_applied, 25);
    assert_eq!(report.relocations_unapplied, 0);
    // add_scaled: bl report_value (CALL26 at 0x14).
    assert_eq!(a64_branch_target(&image, 0x10014), 0x12000);
    // adrp x8, :got:external_counter; ldr x8, [x8, :got_lo12:external_counter]
    assert_eq!(a64_adrp_page(&image, 0x10018), 0x13000);
    assert_eq!(a64_imm12(&image, 0x10020) * 8, 0x008);
    // apply: shared_total (0x18000) and operations (0x17000).
    assert_eq!(a64_adrp_page(&image, 0x10050), 0x18000);
    assert_eq!(a64_imm12(&image, 0x10060) * 4, 0);
    assert_eq!(a64_adrp_page(&image, 0x10058), 0x17000);
    assert_eq!(a64_imm12(&image, 0x1005c), 0);
    // greeting: adrp/add .rodata.str1.1, bl puts, adrp/add .rodata.str1.1+0x10.
    let hello = a64_adrp_page(&image, 0x10080) + a64_imm12(&image, 0x10084);
    assert_eq!(c_string(&image, hello), "hello from demo");
    assert_eq!(a64_branch_target(&image, 0x10088), 0x12010);
    let demo = a64_adrp_page(&image, 0x1008c) + a64_imm12(&image, 0x10090);
    assert_eq!((demo, c_string(&image, demo).as_str()), (0x16010, "demo"));
    // make_buffer: bl malloc, string, bl puts.
    assert_eq!(a64_branch_target(&image, 0x100a8), 0x12020);
    let oom = a64_adrp_page(&image, 0x100b0) + a64_imm12(&image, 0x100b4);
    assert_eq!(c_string(&image, oom), "out of memory");
    assert_eq!(a64_branch_target(&image, 0x100c0), 0x12010);
    // operations[] = { square (.text+0x40), negate (.text+0x48) }.
    assert_eq!(u64_at(&image, 0x17000), 0x10040);
    assert_eq!(u64_at(&image, 0x17008), 0x10048);
    // Stubs: adrp x16, slot page; ldr x17, [x16, #slot&0xfff]; br x17.
    for row in report.externs.iter().filter(|row| row.kind == "code") {
        assert_eq!(a64_adrp_page(&image, row.stub), row.slot & !0xfff);
        assert_eq!(a64_imm12(&image, row.stub + 4) * 8, row.slot & 0xfff);
        assert_eq!(word(&image, row.stub + 8), 0xd61f_0220);
    }
}

/// module-x86_64.o (kernel code model, .init.text and .exit.text): the
/// R_X86_64_32S immediates and the sections of module-x86_64.o.readelf.txt.
#[test]
fn kernel_style_object_resolves_absolute_and_relative_relocations() {
    let scratch = Scratch::new("module");
    let (image, report) = laid_out(&scratch, "module-x86_64.o");
    let sections: Vec<_> = report
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.address))
        .collect();
    assert_eq!(
        sections,
        [
            (".text", 0x10000),
            (".init.text", 0x10020),
            (".exit.text", 0x10050),
            (".rodata.str1.1", 0x16000),
            (".rodata", 0x16030),
            (".note.gnu.property", 0x16040),
            (".bss", 0x17000),
        ]
    );
    // After the code: the printk stub at 0x12000, slots at 0x13000, the
    // marker page 0x14000 and jiffies' data cell at 0x15000 (v2).
    assert_eq!(
        report
            .externs
            .iter()
            .map(|e| (e.name.as_str(), e.stub))
            .collect::<Vec<_>>(),
        [("jiffies", 0x15000), ("printk", 0x12000)]
    );
    assert_eq!(report.relocations_applied, 9);
    // demo_query: mov eax, [rip+.bss]; add eax, [rdi*4+.rodata] (32S at 0x10).
    assert_eq!(x86_rel32_target(&image, 0x10007, 6), 0x17000);
    assert_eq!(
        u32::from_le_bytes(bytes_at(&image, 0x10010, 4).try_into().unwrap()),
        0x16030
    );
    // The table at .rodata is { 3, 1, 4, 1 }.
    assert_eq!(
        bytes_at(&image, 0x16030, 16)[..13],
        [3, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 1]
    );
    // demo_init: mov rax, [rip+jiffies]; mov rdi, "demo loaded %d\n" (32S);
    // mov [rip+counter], eax; call printk.
    assert_eq!(x86_rel32_target(&image, 0x10028, 7), 0x15000);
    let format = u32::from_le_bytes(bytes_at(&image, 0x10032, 4).try_into().unwrap());
    assert_eq!(c_string(&image, u64::from(format)), "demo loaded %d\n");
    assert_eq!(x86_rel32_target(&image, 0x10036, 6), 0x17000);
    assert_eq!(x86_rel32_target(&image, 0x10040, 5), 0x12000);
    // demo_exit: tail jump to printk with "demo unloaded %d\n".
    let format = u32::from_le_bytes(bytes_at(&image, 0x1005d, 4).try_into().unwrap());
    assert_eq!(c_string(&image, u64::from(format)), "demo unloaded %d\n");
    assert_eq!(bytes_at(&image, 0x10063, 1), [0xe9]);
    assert_eq!(x86_rel32_target(&image, 0x10063, 5), 0x12000);
}

/// demo-mingw-x86_64.obj: demo-mingw-x86_64.obj.llvm-objdump.txt and
/// .llvm-readobj.txt (section sizes and alignments).
#[test]
fn mingw_coff_object_is_laid_out_as_a_pe_image() {
    let scratch = Scratch::new("mingw");
    let (image, report) = laid_out(&scratch, "demo-mingw-x86_64.obj");
    assert_eq!(image.info.format, "pe");
    assert_eq!(image.info.entry, None);
    // .text (0xc0) at RVA 0x1000; .stubs after a guard page at 0x3000;
    // .rdata group at 0x4000: .xdata (0x28, align 4) at 0, .rdata (align 16)
    // at 0x30, .rdata$zzz at 0x70, .rdata$.refptr.external_counter at 0x90;
    // .pdata at 0x5000; .edata 0x6000; .idata 0x7000; .bss at 0x8000.
    let base = 0x1000_0000;
    let sections: Vec<_> = report
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.address - base))
        .collect();
    assert_eq!(
        sections,
        [
            (".text", 0x1000),
            (".bss", 0x8000),
            (".xdata", 0x4000),
            (".pdata", 0x5000),
            (".rdata", 0x4030),
            (".rdata$zzz", 0x4070),
            (".rdata$.refptr.external_counter", 0x4090),
        ]
    );
    // Undefined symbols in symbol table order (report_value, puts, malloc,
    // external_counter), 8-byte stubs.
    let stubs: Vec<_> = report
        .externs
        .iter()
        .map(|e| (e.name.as_str(), e.stub - base))
        .collect();
    assert_eq!(
        stubs,
        [
            ("report_value", 0x3000),
            ("puts", 0x3008),
            ("malloc", 0x3010),
            ("external_counter", 0x3018)
        ]
    );
    assert_eq!(report.relocations_unapplied, 0);
    // add_scaled: call report_value; mov rdx, [rip+.refptr.external_counter]
    assert_eq!(x86_rel32_target(&image, base + 0x102a, 5), base + 0x3000);
    let refptr = x86_rel32_target(&image, base + 0x102f, 7);
    assert_eq!(refptr, base + 0x4090);
    assert_eq!(u64_at(&image, refptr), base + 0x3018);
    // apply: add [rip+.bss], edx; lea rdx, [rip+.rdata+0x30] (operations).
    assert_eq!(x86_rel32_target(&image, base + 0x1050, 6), base + 0x8000);
    let operations = x86_rel32_target(&image, base + 0x105a, 7);
    assert_eq!(operations, base + 0x4060);
    assert_eq!(u64_at(&image, operations), base + 0x1000);
    assert_eq!(u64_at(&image, operations + 8), base + 0x1010);
    // greeting and make_buffer strings and calls.
    assert_eq!(
        c_string(&image, x86_rel32_target(&image, base + 0x1074, 7)),
        "hello from demo"
    );
    assert_eq!(x86_rel32_target(&image, base + 0x107b, 5), base + 0x3008);
    assert_eq!(x86_rel32_target(&image, base + 0x1095, 5), base + 0x3010);
    assert_eq!(
        c_string(&image, x86_rel32_target(&image, base + 0x10ab, 7)),
        "out of memory"
    );
}

fn zword(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .answer()
        .unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    // sweep-run prints progress lines before its final document.
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

/// As [`zword`], for a command whose reply says nothing was produced
/// (status unsupported or failed), which exits non-zero.
fn zword_refused(arguments: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .answer()
        .unwrap();
    assert!(
        !output.status.success(),
        "{arguments:?} must exit non-zero: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

/// End to end through a store: import, sweep, names and decompilation of
/// every fixture object. Function names and call targets come from the
/// objects' symbol tables (readelf -s, llvm-objdump -t) and relocations.
#[test]
fn stored_objects_sweep_and_decompile_with_symbol_names() {
    let scratch = Scratch::new("store");
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    for object in [
        "demo-x86_64.o",
        "demo-aarch64.o",
        "demo-mingw-x86_64.obj",
        "demo-msvc-x86_64.obj",
        "demo-msvc-arm64.obj",
    ] {
        let path = fixture(object);
        let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
        let id = imported["binary_id"].as_str().unwrap().to_owned();
        let plan = zword(&["sweep-prepare", &id, "--store", store]);
        assert_eq!(plan["discovery_status"], "partial", "{object}");
        let warnings = plan["discovery_warnings"].to_string();
        assert!(
            warnings.contains("laid out by zword"),
            "{object}: {warnings}"
        );
        let sweep_id = plan["sweep_id"].as_str().unwrap().to_owned();
        let run = zword(&["sweep-run", &id, &sweep_id, "--all", "--store", store]);
        assert_eq!(run["progress"]["pending"], 0, "{object}");
        assert_eq!(run["progress"]["failed"], 0, "{object}");
        for name in [
            "square",
            "negate",
            "add_scaled",
            "apply",
            "greeting",
            "make_buffer",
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
        let decompiled = zword(&["decompile", &id, "make_buffer", "--store", store]);
        let text = decompiled["pseudocode"].as_str().unwrap_or_default();
        assert!(text.contains("malloc("), "{object}: {text}");
        assert!(text.contains("puts("), "{object}: {text}");
        let decompiled = zword(&["decompile", &id, "add_scaled", "--store", store]);
        let text = decompiled["pseudocode"].as_str().unwrap_or_default();
        assert!(text.contains("report_value("), "{object}: {text}");
    }
}

/// String literal arguments are printed for objects too. ELF objects keep
/// their strings in merged-string sections (`.rodata.str1.1` in readelf -S
/// of both ELF fixtures), COFF objects in `.rdata`; greeting passes
/// "hello from demo" to puts (demo.c).
#[test]
fn string_arguments_of_objects_print_as_literals() {
    let scratch = Scratch::new("strings");
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    for object in [
        "demo-x86_64.o",
        "demo-aarch64.o",
        "demo-mingw-x86_64.obj",
        "demo-msvc-x86_64.obj",
    ] {
        let path = fixture(object);
        let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
        let id = imported["binary_id"].as_str().unwrap().to_owned();
        let decompiled = zword(&["decompile", &id, "greeting", "--store", store]);
        let text = decompiled["pseudocode"].as_str().unwrap_or_default();
        assert!(
            text.contains("puts(\"hello from demo\""),
            "{object}: {decompiled}"
        );
    }
}

/// Objects with zero-fill far larger than a branch's reach (robustness-3):
/// big64.c has a 200 MiB `.bss`, past the +-128 MiB of CALL26; big.c a
/// 3 GiB `.lbss` (gcc -mcmodel=medium), past the +-2 GiB of PLT32 and
/// GOTPC32. The stubs, slots and marker page follow the code (layout v2),
/// so every relocation applies and `touch` calls `report` through its stub
/// (*.readelf.txt, *.objdump.txt).
#[test]
fn large_zero_fill_does_not_push_stubs_out_of_reach() {
    let scratch = Scratch::new("large-bss");
    // AArch64: .text 0x10000 (0x38 bytes); report's stub 0x12000; slots
    // 0x13000; marker page 0x14000; no data cells, so .eh_frame at 0x15000;
    // .bss at 0x16000.
    let (image, report) = laid_out(&scratch, "big64-clang-aarch64.o");
    assert_eq!(
        report.relocations_unapplied, 0,
        "{:?}",
        report.unapplied_examples
    );
    assert_eq!(report.relocations_applied, 4);
    assert_eq!(report.unresolved_branches, 0);
    let sections: Vec<_> = report
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.address, s.size))
        .collect();
    assert_eq!(
        sections,
        [
            (".text", 0x10000, 0x38),
            (".eh_frame", 0x15000, 0x40),
            (".bss", 0x16000, 0xc80_0000),
        ]
    );
    // touch: bl report (CALL26 at 0x10); adrp/add .bss (0x14, 0x18).
    assert_eq!(a64_branch_target(&image, 0x10010), 0x12000);
    assert_eq!(report.externs[0].name, "report");
    assert_eq!(report.externs[0].stub, 0x12000);
    assert_eq!(a64_adrp_page(&image, 0x10014), 0x16000);
    assert_eq!(a64_imm12(&image, 0x10018), 0);

    // x86-64: report (PLT32) is code, _GLOBAL_OFFSET_TABLE_ (GOTPC32 only)
    // a data extern: stub 0x12000, slots 0x13000 (the GOT base), marker page
    // 0x14000, the cell at 0x15000; read-only data from 0x16000 in table
    // order (.note.gnu.property, 0x20 bytes, then .eh_frame); .lbss 0x17000.
    let (image, report) = laid_out(&scratch, "big-gcc-medium.o");
    assert_eq!(
        report.relocations_unapplied, 0,
        "{:?}",
        report.unapplied_examples
    );
    assert_eq!(report.relocations_applied, 4);
    let sections: Vec<_> = report
        .sections
        .iter()
        .map(|s| (s.name.as_str(), s.address))
        .collect();
    assert_eq!(
        sections,
        [
            (".text", 0x10000),
            (".note.gnu.property", 0x16000),
            (".eh_frame", 0x16020),
            (".lbss", 0x17000),
        ]
    );
    // call report at 0x7; lea rax, [rip + GOT] at 0xf; movabs rcx,
    // big_table@GOTOFF at 0x19 (S - GOT = 0x17000 - 0x13000).
    assert_eq!(x86_rel32_target(&image, 0x10007, 5), 0x12000);
    assert_eq!(x86_rel32_target(&image, 0x1000f, 7), 0x13000);
    assert_eq!(u64_at(&image, 0x1001b), 0x4000);
}

/// Mach-O relocatable objects (MH_OBJECT) are not laid out: their calls are
/// unrelocated (`bl #0` at 0x14 and 0x88 of demo-arm64-apple.o, `callq` to
/// the next instruction in demo-x86_64-apple.o, *.llvm-objdump.txt), so
/// analysis is an explicit unsupported state rather than functions calling
/// themselves; the symbol table is still listed as stored.
#[test]
fn macho_objects_are_unsupported_not_analyzed() {
    let scratch = Scratch::new("macho-objects");
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    for object in ["demo-arm64-apple.o", "demo-x86_64-apple.o"] {
        let path = fixture(object);
        let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
        let id = imported["binary_id"].as_str().unwrap().to_owned();
        // Nothing can be analyzed, so these commands exit non-zero with
        // status unsupported (issue #11).
        let plan = zword_refused(&["sweep-prepare", &id, "--store", store]);
        assert_eq!(plan["status"], "unsupported", "{object}: {plan}");
        assert_eq!(plan["discovery_status"], "unsupported", "{object}: {plan}");
        assert_eq!(plan["candidate_count"], 0, "{object}: {plan}");
        let warnings = plan["discovery_warnings"].to_string();
        assert!(warnings.contains("MH_OBJECT"), "{object}: {warnings}");
        let decompiled = zword_refused(&["decompile", &id, "_greeting", "--store", store]);
        assert_eq!(
            decompiled["status"], "unsupported",
            "{object}: {decompiled}"
        );
        assert!(
            decompiled.to_string().contains("MH_OBJECT"),
            "{object}: {decompiled}"
        );
        let found = zword_refused(&["find-function", &id, "_greeting", "--store", store]);
        assert_eq!(found["status"], "unsupported", "{object}: {found}");
        let symbols = zword(&["symbols", &id, "--store", store]);
        assert!(
            symbols.to_string().contains("_greeting"),
            "{object}: {symbols}"
        );
    }
}

/// libdemo.a and libdemo-coff.a against `ar tv`; demo-import.lib against
/// llvm-nm (one import per short import object) and demo.def.
#[test]
fn ar_archives_list_members_and_import_libraries_list_imports() {
    use zword::ar_archive::{self, MemberRole};
    let mut file = std::fs::File::open(fixture("libdemo.a")).unwrap();
    let page = ar_archive::page(&mut file, 0, 100).unwrap();
    let objects: Vec<_> = page
        .members
        .iter()
        .filter(|m| m.role == MemberRole::ElfObject)
        .map(|m| (m.name.as_str(), m.size))
        .collect();
    assert_eq!(
        objects,
        [("demo-x86_64.o", 2744), ("module-x86_64.o", 2120)]
    );
    // The member bytes are the object archived.
    let member = ar_archive::member(&mut file, 1).unwrap();
    let archive = read_fixture("libdemo.a");
    let start = member.data_offset as usize;
    assert_eq!(
        &archive[start..start + member.size as usize],
        read_fixture("demo-x86_64.o").as_slice()
    );

    let mut file = std::fs::File::open(fixture("libdemo-coff.a")).unwrap();
    let page = ar_archive::page(&mut file, 0, 100).unwrap();
    assert!(
        page.members
            .iter()
            .any(|m| m.name == "demo-mingw-x86_64.obj"
                && m.size == 1834
                && m.role == MemberRole::CoffObject)
    );

    let mut file = std::fs::File::open(fixture("demo-import.lib")).unwrap();
    let page = ar_archive::page(&mut file, 0, 100).unwrap();
    assert_eq!(page.variant, "msvc");
    let imports: Vec<_> = page
        .members
        .iter()
        .filter_map(|m| m.import.as_ref())
        .map(|i| (i.symbol.as_str(), i.dll.as_str(), i.kind))
        .collect();
    assert_eq!(
        imports,
        [
            ("add_scaled", "demo.dll", "code"),
            ("apply", "demo.dll", "code"),
            ("greeting", "demo.dll", "code"),
            ("shared_total", "demo.dll", "data"),
        ]
    );
    assert_eq!(page.import_members, 4);
    // Paging.
    let first = ar_archive::page(&mut file, 0, 2).unwrap();
    assert_eq!((first.members.len(), first.next_offset), (2, Some(2)));
}

/// Materializing an archive member through the archive entry point that ZIP
/// members use.
#[test]
fn ar_members_materialize_like_zip_members() {
    let scratch = Scratch::new("materialize");
    let output = zword::artifact::materialize_zip_entry(
        &fixture("libdemo.a"),
        2,
        &scratch.0.join("out"),
        1 << 20,
    )
    .unwrap();
    assert_eq!(output.entry_name, "module-x86_64.o");
    assert_eq!(output.size, 2120);
    assert_eq!(output.kind, zword::artifact::ArtifactKind::Elf);
    assert_eq!(
        std::fs::read(&output.path).unwrap(),
        read_fixture("module-x86_64.o")
    );
    let info = zword::artifact::inspect(&fixture("demo-import.lib"), 100).unwrap();
    assert_eq!(info.kind, zword::artifact::ArtifactKind::ArArchive);
    let info = zword::artifact::inspect(&fixture("demo-msvc-x86_64.obj"), 10).unwrap();
    assert_eq!(info.kind, zword::artifact::ArtifactKind::CoffObject);
    assert_eq!(info.relocatable.unwrap().status, "laid_out_on_analysis");
}

/// Inputs of other kinds get an explicit unsupported state that names the
/// tool for them; a damaged native image keeps a failed state.
#[test]
fn inputs_of_other_kinds_are_unsupported_with_a_route() {
    use zword::{discovery::DiscoveryLimits, sweep};
    let scratch = Scratch::new("routes");
    let store = scratch.0.join("store");
    // An MH_PRELOAD arm64 Mach-O (<mach-o/loader.h>) whose __TEXT segment
    // claims 64 KiB of file bytes the 104-byte file does not hold.
    let mut preload = Vec::new();
    for word in [0xfeed_facf_u32, 0x0100_000c, 0, 5, 1, 72, 0, 0] {
        preload.extend_from_slice(&word.to_le_bytes());
    }
    preload.extend_from_slice(&0x19_u32.to_le_bytes());
    preload.extend_from_slice(&72_u32.to_le_bytes());
    preload.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    for value in [0x1000_u64, 0x1000, 0, 0x10000] {
        preload.extend_from_slice(&value.to_le_bytes());
    }
    for word in [5_u32, 5, 0, 0] {
        preload.extend_from_slice(&word.to_le_bytes());
    }
    let cases: [(&str, Vec<u8>, &str); 8] = [
        ("preload.macho", preload, "firmware select"),
        // The WebAssembly binary format: magic and version 1.
        (
            "module.wasm",
            b"\0asm\x01\0\0\0".to_vec(),
            "wasm-sweep-prepare",
        ),
        // A JDK jimage starts with 0xCAFEDADA (little-endian).
        (
            "modules",
            [0xda, 0xda, 0xfe, 0xca, 1, 0, 0, 0].repeat(8),
            "jimage",
        ),
        ("empty.bin", Vec::new(), "empty"),
        (
            "noise.bin",
            (0..4096u32).map(|i| (i * 7 + 3) as u8 ^ 0x5a).collect(),
            "firmware select",
        ),
        // An ar archive with one member.
        (
            "lib.a",
            [
                &b"!<arch>\n"[..],
                b"a.o/            0           0     0     644     4         `\n",
                b"\x7fELF",
            ]
            .concat(),
            "materialize",
        ),
        // An i386 ELF relocatable object: no layout, a stated reason.
        (
            "x86.o",
            {
                let mut elf = vec![0u8; 52];
                elf[..4].copy_from_slice(b"\x7fELF");
                elf[4] = 1;
                elf[5] = 1;
                elf[6] = 1;
                elf[16] = 1; // ET_REL
                elf[18] = 3; // EM_386
                elf
            },
            "i386",
        ),
        // A short import object (IMPORT_OBJECT_HEADER) for puts in msvcrt.dll.
        (
            "import.obj",
            {
                let mut object = vec![0, 0, 0xff, 0xff, 0, 0, 0x64, 0x86, 0, 0, 0, 0];
                let names = b"puts\0msvcrt.dll\0";
                object.extend_from_slice(&(names.len() as u32).to_le_bytes());
                object.extend_from_slice(&[0, 0, 0, 0]);
                object.extend_from_slice(names);
                object
            },
            "import library",
        ),
    ];
    for (name, bytes, route) in cases {
        let path = scratch.file(name, &bytes);
        let snapshot = zword::store::snapshot_input(&path, &store, 1 << 20).unwrap();
        let plan =
            sweep::prepare_sweep(&store, &snapshot.binary_id, DiscoveryLimits::default()).unwrap();
        assert_eq!(
            serde_json::to_value(plan.status).unwrap(),
            "unsupported",
            "{name}: {:?}",
            plan.discovery_warnings
        );
        assert!(
            plan.discovery_warnings.iter().any(|w| w.contains(route)),
            "{name}: {:?}",
            plan.discovery_warnings
        );
    }
    // A truncated x86-64 ELF executable is a damaged native image: failed.
    let mut elf = read_fixture("demo-x86_64.o");
    elf[16] = 2; // ET_EXEC
    elf[32..40].copy_from_slice(&0xffff_0000u64.to_le_bytes()); // e_phoff past the end
    elf[56] = 1;
    let path = scratch.file("broken", &elf);
    let snapshot = zword::store::snapshot_input(&path, &store, 1 << 20).unwrap();
    let plan =
        sweep::prepare_sweep(&store, &snapshot.binary_id, DiscoveryLimits::default()).unwrap();
    assert_eq!(serde_json::to_value(plan.status).unwrap(), "failed");
}

/// A PE with a CLI header gets a note naming the CIL tools; the persisted
/// discovery is not changed by it.
#[test]
fn managed_pe_sweep_names_the_cil_tools() {
    let scratch = Scratch::new("clr");
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x84 + 16..0x84 + 18].copy_from_slice(&240u16.to_le_bytes());
    let optional = 0x84 + 20;
    pe[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
    // Data directory 14 (CLI header): RVA 0x2000, 0x48 bytes.
    let cli = optional + 112 + 14 * 8;
    pe[cli..cli + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    pe[cli + 4..cli + 8].copy_from_slice(&0x48u32.to_le_bytes());
    let path = scratch.file("managed.dll", &pe);
    assert!(zword::sweep::input_notes(&path)[0].contains("prepare_cil_sweep"));
    // Without the directory there is no note.
    pe[cli..cli + 8].fill(0);
    let path = scratch.file("native.dll", &pe);
    assert!(zword::sweep::input_notes(&path).is_empty());
}

/// Damaged objects: every truncation and every single-byte change of the
/// header and section table region either lays out or returns an error;
/// nothing panics and the output stays bounded.
#[test]
fn damaged_objects_never_panic() {
    for name in [
        "demo-x86_64.o",
        "demo-aarch64.o",
        "module-x86_64.o",
        "demo-mingw-x86_64.obj",
        "demo-msvc-x86_64.obj",
        "demo-msvc-arm64.obj",
    ] {
        let original = read_fixture(name);
        let lay = |bytes: &[u8]| {
            let result = if name.ends_with(".obj") {
                zword::coff_obj::layout(bytes, "t")
            } else {
                zword::elf_rel::layout(bytes, "t")
            };
            if let Ok(layout) = result {
                assert!(layout.bytes.len() < 64 << 20, "{name}: unbounded output");
            }
        };
        for length in (0..original.len()).step_by(7) {
            lay(&original[..length]);
        }
        for at in 0..original.len() {
            for value in [0x00, 0xff, 0x7f, 0x80] {
                let mut bytes = original.clone();
                bytes[at] = value;
                lay(&bytes);
            }
        }
    }
    for name in ["libdemo.a", "demo-import.lib", "libdemo-coff.a"] {
        let original = read_fixture(name);
        let scratch = Scratch::new("ar-damage");
        for at in (0..original.len()).step_by(3) {
            let mut bytes = original.clone();
            bytes[at] ^= 0x41;
            let path = scratch.file("damaged.a", &bytes);
            let mut file = std::fs::File::open(&path).unwrap();
            let _ = zword::ar_archive::page(&mut file, 0, 100);
            let _ = zword::ar_archive::member(&mut file, 1);
        }
    }
}

/// An unknown relocation type is not applied: its site keeps the object's
/// bytes and the layout reports it, so the image is partial.
#[test]
fn unknown_relocation_types_are_reported_not_applied() {
    let mut object = read_fixture("demo-x86_64.o");
    // .rela.text at 0x470 (readelf): the first row's type (R_X86_64_PLT32,
    // call report_value at .text+0x2f) becomes 0x7fff.
    object[0x470 + 8..0x470 + 12].copy_from_slice(&0x7fffu32.to_le_bytes());
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.relocations_unapplied, 1);
    assert!(layout.report.unapplied_examples[0].contains("type 32767"));
    assert!(
        layout
            .report
            .warnings
            .iter()
            .any(|w| w.contains("were not applied"))
    );
    let scratch = Scratch::new("unknown-type");
    let path = scratch.file("laid-out", &layout.bytes);
    let image = Image::open(&path).unwrap();
    // The stored displacement (e8 00 00 00 00) would read as a call to the
    // next instruction, 0x10033, an address inside add_scaled: a wrong
    // target. The call is pointed at the synthesized trap function instead,
    // on the page reserved after the import slots (4 slots from 0x13000):
    // 0x14000.
    assert_eq!(layout.report.unresolved_branches, 1);
    assert_eq!(bytes_at(&image, 0x1002e, 1), [0xe8]);
    assert_eq!(x86_rel32_target(&image, 0x1002e, 5), 0x14000);
    assert_eq!(bytes_at(&image, 0x14000, 2), [0x0f, 0x0b]); // ud2
    assert!(image.is_executable_address(0x14000));
    assert!(
        layout
            .report
            .warnings
            .iter()
            .any(|w| w.contains("__zword_unresolved_relocation") && w.contains("0x14000"))
    );
    // The other calls are still linked. report_value is no longer named by
    // a branch relocation, so it is a data extern and puts has the first
    // stub (greeting: call puts at 0x1007f).
    assert_eq!(x86_rel32_target(&image, 0x1007f, 5), 0x12000);
}

/// A relocation section whose `sh_link` is not the object's symbol table:
/// its rows are unapplied relocations like any other. The calls they leave
/// (`e8 00 00 00 00`, a call to the next instruction) are pointed at the
/// marker, and one warning counts the sections.
#[test]
fn relocation_sections_of_another_symbol_table_mark_their_calls() {
    let mut object = read_fixture("demo-x86_64.o");
    // The section header table (e_shoff at 0x28, 64-byte headers): header 2
    // is .rela.text, sh_link at +40 is 13 (.symtab). It becomes 14 (.strtab).
    let table = u64::from_le_bytes(object[0x28..0x30].try_into().unwrap()) as usize;
    let link = table + 2 * 64 + 40;
    assert_eq!(object[link..link + 4], 13u32.to_le_bytes());
    object[link..link + 4].copy_from_slice(&14u32.to_le_bytes());
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    let report = &layout.report;
    // The ten rows of .rela.text (demo-x86_64.o.readelf.txt); the eight of
    // the other two tables are applied as before.
    assert_eq!(report.relocations_unapplied, 10, "{report:?}");
    assert_eq!(report.relocations_applied, 8);
    assert!(
        report.unapplied_examples[0].contains("its relocation section names another symbol table"),
        "{:?}",
        report.unapplied_examples
    );
    let counted: Vec<&String> = report
        .warnings
        .iter()
        .filter(|w| w.contains("name a symbol table other than the object's"))
        .collect();
    assert_eq!(counted.len(), 1, "{:?}", report.warnings);
    assert!(
        counted[0].starts_with("1 relocation sections name a symbol table")
            && counted[0].contains("(first: .rela.text, index 2)")
            && counted[0].ends_with("their 10 relocations were not applied"),
        "{}",
        counted[0]
    );
    // No import is made from rows whose symbols are unknown, so the marker
    // is on the page after the guard page that follows the data.
    assert!(report.externs.is_empty(), "{:?}", report.externs);
    // The four PLT32 calls (at 0x2e, 0x7f, 0x95 and 0xae) reach the marker.
    assert_eq!(report.unresolved_branches, 4);
    let scratch = Scratch::new("foreign-table");
    let image = Image::open(&scratch.file("laid-out", &layout.bytes)).unwrap();
    let marker = x86_rel32_target(&image, 0x1002e, 5);
    assert_eq!(bytes_at(&image, marker, 2), [0x0f, 0x0b]);
    for call in [0x1007f, 0x10095, 0x100ae] {
        assert_eq!(x86_rel32_target(&image, call, 5), marker, "{call:#x}");
    }
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("__zword_unresolved_relocation"))
    );
}

/// Without unresolved branches the marker is not placed (its page stays
/// unmapped) and the layout is the one the address tests above pin.
#[test]
fn complete_layouts_have_no_unresolved_marker() {
    for name in ["demo-x86_64.o", "demo-aarch64.o", "module-x86_64.o"] {
        let layout = zword::elf_rel::layout(&read_fixture(name), "t").unwrap();
        assert_eq!(layout.report.unresolved_branches, 0, "{name}");
        assert!(
            !layout
                .report
                .warnings
                .iter()
                .any(|w| w.contains("__zword_unresolved_relocation")),
            "{name}"
        );
    }
    for name in [
        "demo-mingw-x86_64.obj",
        "demo-msvc-x86_64.obj",
        "demo-msvc-arm64.obj",
    ] {
        let layout = zword::coff_obj::layout(&read_fixture(name), "t").unwrap();
        assert_eq!(layout.report.unresolved_branches, 0, "{name}");
    }
}

/// AArch64: an unknown type at `bl report_value` (CALL26 at .text+0x14,
/// first row of .rela.text at 0x440 in demo-aarch64.o.readelf.txt). The
/// stored `bl #0` would branch to itself; it is pointed at the marker.
#[test]
fn aarch64_unresolved_branch_targets_the_marker() {
    let mut object = read_fixture("demo-aarch64.o");
    object[0x440 + 8..0x440 + 12].copy_from_slice(&0x7fffu32.to_le_bytes());
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    assert_eq!(layout.report.relocations_unapplied, 1);
    assert_eq!(layout.report.unresolved_branches, 1);
    let scratch = Scratch::new("a64-unresolved");
    let image = Image::open(&scratch.file("laid-out", &layout.bytes)).unwrap();
    // report_value is no longer named by a branch relocation, so it is a
    // data extern: stubs of puts and malloc from 0x12000, slots from
    // 0x13000, marker at 0x14000, cells at 0x15000 (report_value) and 0x15010.
    assert_eq!(word(&image, 0x10014) & 0xfc00_0000, 0x9400_0000); // still bl
    assert_eq!(a64_branch_target(&image, 0x10014), 0x14000);
    assert_eq!(word(&image, 0x14000), 0xd420_0000); // brk #0
    assert_eq!(a64_branch_target(&image, 0x10088), 0x12000); // bl puts
}

/// COFF: an unsupported type at `call report_value` (REL32 at .text+0x2b,
/// first row of the .text relocations at 0x2F4 in
/// demo-mingw-x86_64.obj.llvm-readobj.txt) and at `bl report_value`
/// (BRANCH26 at .text+0x10, first row at 0x268 in
/// demo-msvc-arm64.obj.llvm-readobj.txt). The marker follows the four
/// import stubs.
#[test]
fn coff_unresolved_branches_target_the_marker() {
    let base = 0x1000_0000u64;
    let mut object = read_fixture("demo-mingw-x86_64.obj");
    // IMAGE_REL_AMD64_SSPAN32 (0x10) is not applied.
    object[0x2f4 + 8..0x2f4 + 10].copy_from_slice(&0x10u16.to_le_bytes());
    let layout = zword::coff_obj::layout(&object, "t").unwrap();
    assert_eq!(layout.report.relocations_unapplied, 1);
    assert_eq!(layout.report.unresolved_branches, 1);
    let scratch = Scratch::new("coff-unresolved");
    let image = Image::open(&scratch.file("mingw", &layout.bytes)).unwrap();
    // Stubs at RVA 0x3000, 8 bytes each for 4 externs: marker at 0x3020.
    assert_eq!(x86_rel32_target(&image, base + 0x102a, 5), base + 0x3020);
    assert_eq!(bytes_at(&image, base + 0x3020, 2), [0x0f, 0x0b]);
    // The other calls keep their stubs (call puts at 0x107b).
    assert_eq!(x86_rel32_target(&image, base + 0x107b, 5), base + 0x3008);

    let mut object = read_fixture("demo-msvc-arm64.obj");
    // IMAGE_REL_ARM64_TOKEN (0xc) is not applied.
    object[0x268 + 8..0x268 + 10].copy_from_slice(&0x0cu16.to_le_bytes());
    let layout = zword::coff_obj::layout(&object, "t").unwrap();
    assert_eq!(layout.report.unresolved_branches, 1);
    let image = Image::open(&scratch.file("arm64", &layout.bytes)).unwrap();
    let text = layout.report.sections[0].address;
    let stubs = layout.report.externs[0].stub;
    // 16-byte ARM64 stubs, one per extern, then the marker.
    let marker = stubs + 16 * layout.report.externs.len() as u64;
    assert_eq!(a64_branch_target(&image, text + 0x10), marker);
    assert_eq!(word(&image, marker), 0xd420_0000);
}

/// End to end: the marker is a named function of the laid-out image, and
/// the unresolved call decompiles as a call to it.
#[test]
fn unresolved_branch_marker_is_named_in_analysis() {
    let scratch = Scratch::new("unresolved-store");
    let mut object = read_fixture("demo-x86_64.o");
    object[0x470 + 8..0x470 + 12].copy_from_slice(&0x7fffu32.to_le_bytes());
    let path = scratch.file("demo-unknown.o", &object);
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();
    let imported = zword(&["import", path.to_str().unwrap(), "--store", store]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let plan = zword(&["sweep-prepare", &id, "--store", store]);
    assert_eq!(plan["discovery_status"], "partial");
    assert!(
        plan["discovery_warnings"]
            .to_string()
            .contains("__zword_unresolved_relocation")
    );
    let sweep_id = plan["sweep_id"].as_str().unwrap().to_owned();
    zword(&["sweep-run", &id, &sweep_id, "--all", "--store", store]);
    let decompiled = zword(&["decompile", &id, "add_scaled", "--store", store]);
    let text = decompiled["pseudocode"].as_str().unwrap_or_default();
    assert!(text.contains("__zword_unresolved_relocation("), "{text}");
    assert!(!text.contains("report_value("), "{text}");
}

/// A store failure while resolving the input (here: the stored snapshot no
/// longer matches its binary ID) is returned, not sealed into the sweep plan
/// as a failed state; after the store is repaired the plan is made normally.
/// An object that cannot be laid out is a property of the input: failed.
#[test]
fn store_failures_are_not_sealed_into_the_plan() {
    use zword::{discovery::DiscoveryLimits, sweep};
    let scratch = Scratch::new("store-failure");
    let store = scratch.0.join("store");
    let original = read_fixture("demo-x86_64.o");
    let path = scratch.file("demo.o", &original);
    let snapshot = zword::store::snapshot_input(&path, &store, 1 << 20).unwrap();
    let mut damaged = original.clone();
    damaged[0x100] ^= 0xff;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snapshot.path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(&snapshot.path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&snapshot.path, permissions).unwrap();
    }
    std::fs::write(&snapshot.path, &damaged).unwrap();
    assert!(sweep::prepare_sweep(&store, &snapshot.binary_id, DiscoveryLimits::default()).is_err());
    std::fs::write(&snapshot.path, &original).unwrap();
    let plan =
        sweep::prepare_sweep(&store, &snapshot.binary_id, DiscoveryLimits::default()).unwrap();
    assert_eq!(
        serde_json::to_value(plan.discovery_status).unwrap(),
        "partial"
    );

    // e_shoff past the end: the layout fails, an explicit failed state.
    let mut broken = original;
    broken[40..48].copy_from_slice(&0xffff_0000u64.to_le_bytes());
    let path = scratch.file("broken.o", &broken);
    let snapshot = zword::store::snapshot_input(&path, &store, 1 << 20).unwrap();
    let plan =
        sweep::prepare_sweep(&store, &snapshot.binary_id, DiscoveryLimits::default()).unwrap();
    assert_eq!(serde_json::to_value(plan.status).unwrap(), "failed");
    assert!(
        plan.discovery_warnings
            .iter()
            .any(|w| w.contains("laying out the relocatable object")),
        "{:?}",
        plan.discovery_warnings
    );
}

/// A layout trailer is bytes of the file: one whose format does not match
/// the image is ignored, and the warnings of a consistent one are bounded.
#[test]
fn layout_trailers_are_checked_and_bounded() {
    let layout = zword::elf_rel::layout(&read_fixture("demo-x86_64.o"), "t").unwrap();
    // Trailer: report, magic (12), version (u32), offset (u64), length (u64).
    let tail = &layout.bytes[layout.bytes.len() - 32..];
    assert_eq!(&tail[..12], b"ZWORDLAYOUT\0");
    let offset = u64::from_le_bytes(tail[16..24].try_into().unwrap()) as usize;
    let image_bytes = &layout.bytes[..offset];
    let with_report = |report: &serde_json::Value| {
        let json = serde_json::to_vec(report).unwrap();
        let mut bytes = image_bytes.to_vec();
        bytes.extend_from_slice(&json);
        bytes.extend_from_slice(b"ZWORDLAYOUT\0");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&(offset as u64).to_le_bytes());
        bytes.extend_from_slice(&(json.len() as u64).to_le_bytes());
        bytes
    };
    let mut report = serde_json::to_value(&layout.report).unwrap();
    let scratch = Scratch::new("trailer");
    // A COFF report on an ELF image is not this image's layout.
    report["format"] = "coff_object".into();
    report["warnings"] = serde_json::json!(["forged statement"]);
    let image = Image::open(&scratch.file("forged", &with_report(&report))).unwrap();
    assert!(
        !image
            .dyld_warnings()
            .iter()
            .any(|w| w.contains("forged statement"))
    );
    // A consistent report with 20 warnings of 12 KB each: at most 8 kept,
    // each at most 8 KiB plus the truncation mark.
    report["format"] = "elf_relocatable".into();
    report["warnings"] = serde_json::json!(vec!["w".repeat(12_000); 20]);
    let bytes = with_report(&report);
    let image = Image::open(&scratch.file("long", &bytes)).unwrap();
    let kept: Vec<_> = image
        .dyld_warnings()
        .iter()
        .filter(|w| w.starts_with('w'))
        .collect();
    assert!(!kept.is_empty() && kept.len() <= 8, "{}", kept.len());
    assert!(kept.iter().all(|w| w.len() <= 8192 + 16));
}

/// Real Linux kernel modules (read-only, from /lib/modules in WSL or
/// ZWORD_KO_DIR): each lays out with every relocation of its code applied
/// and keeps every STT_FUNC symbol that `readelf -Ws` lists in a code
/// section. Run with `cargo test --test relocatable_objects -- --ignored`.
#[test]
#[ignore]
fn real_kernel_modules_lay_out() {
    let root = std::env::var("ZWORD_KO_DIR").unwrap_or_else(|_| "/lib/modules".to_owned());
    let mut modules = Vec::new();
    let mut stack = vec![PathBuf::from(root)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "ko") {
                modules.push(path);
            }
        }
    }
    modules.sort();
    assert!(!modules.is_empty(), "no .ko files found");
    for path in &modules {
        let bytes = std::fs::read(path).unwrap();
        let layout = zword::elf_rel::layout(&bytes, "ko").unwrap();
        let output = Command::new("readelf")
            .args(["-W", "-s"])
            .arg(path)
            .output()
            .expect("readelf");
        let text = String::from_utf8_lossy(&output.stdout);
        let functions = text
            .lines()
            .filter(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.len() >= 8 && fields[3] == "FUNC" && fields[6] != "UND"
            })
            .count();
        let moved = layout.report.warnings[0].clone();
        assert!(
            moved.contains(&format!("({functions} function symbols)")),
            "{}: readelf lists {functions} functions; {moved}",
            path.display()
        );
        assert_eq!(
            layout.report.relocations_unapplied,
            0,
            "{}: {:?}",
            path.display(),
            layout.report.unapplied_examples
        );
    }
}

/// The layout version is 2, as in 0.2.3, and the layouts of the objects
/// compilers write are byte for byte the ones 0.2.3 wrote: the hashes
/// below are of the output of the layout module of the 0.2.3 release
/// (src/elf_rel.rs as tagged, built on its own) for these fixtures with
/// the source name "pin". Derived images are found through a pointer file
/// named for the version and are identified by a hash of these bytes, so
/// a store written by 0.2.3 keeps resolving to the same images. What the
/// version does not cover is argued at `elf_rel::LAYOUT_VERSION`: the
/// bytes differ from 0.2.3 only for objects with a relocation section of
/// another symbol table (the two tests above and below), and for ELF32 ARM
/// objects, which 0.2.3 refused.
#[test]
fn layouts_of_compiler_objects_are_the_bytes_of_the_0_2_3_layout() {
    use sha2::{Digest, Sha256};
    assert_eq!(zword::elf_rel::LAYOUT_VERSION, 2);
    assert_eq!(zword::image::OBJECT_LAYOUT_POINTER, "object-layout-v2.id");
    for (name, length, sha256) in [
        (
            "big-gcc-medium.o",
            11896,
            "b6ea9c2ba837bd10b0865792358c93dbbaa4cffc5d00921790c0575f8c44e789",
        ),
        (
            "big64-clang-aarch64.o",
            11429,
            "b83a84eb21b4aa6bd4d7b405501a3ad2ed7c4000b14d14c212022a3aefd4c3b5",
        ),
        (
            "demo-aarch64.o",
            16784,
            "4781e87a18d0b3648654a2cbac86a7387e2d4136e6d86b80802c96cc50da6849",
        ),
        (
            "demo-x86_64.o",
            16968,
            "59260f6588181b820f27523ac47ff069aa9062e42922a65ebd1f5201fcc5e0e2",
        ),
        (
            "module-x86_64.o",
            12547,
            "59fd2b54d26d29973e19478f3d4050284a83a53be81d9401ce7e8ebebf6cff18",
        ),
    ] {
        let layout = zword::elf_rel::layout(&read_fixture(name), "pin").unwrap();
        assert_eq!(layout.report.layout_version, 2, "{name}");
        assert_eq!(layout.bytes.len(), length, "{name}");
        assert_eq!(
            format!("{:x}", Sha256::digest(&layout.bytes)),
            sha256,
            "{name}"
        );
    }
}

/// demo-x86_64.o with `.rela.text` naming `.strtab` as its symbol table
/// and `copies` more section headers of the same table.
fn object_with_shared_foreign_tables(copies: usize) -> Vec<u8> {
    let mut object = read_fixture("demo-x86_64.o");
    // The section header table (e_shoff at 0x28, e_shnum at 0x3c, 64-byte
    // headers) is the last thing in the file; header 2 is .rela.text (240
    // bytes at 0x470, sh_link 13 at +40).
    let table = u64::from_le_bytes(object[0x28..0x30].try_into().unwrap()) as usize;
    let count = usize::from(u16::from_le_bytes(object[0x3c..0x3e].try_into().unwrap()));
    assert_eq!((count, table + 64 * count), (16, object.len()));
    let link = table + 2 * 64 + 40;
    assert_eq!(object[link..link + 4], 13u32.to_le_bytes());
    object[link..link + 4].copy_from_slice(&14u32.to_le_bytes());
    let header = object[table + 2 * 64..table + 3 * 64].to_vec();
    for _ in 0..copies {
        object.extend_from_slice(&header);
    }
    object[0x3c..0x3e].copy_from_slice(&((count + copies) as u16).to_le_bytes());
    object
}

/// Relocation sections of another symbol table are counted apart from the
/// object's own relocations. 0.2.3 skipped such a section unread, so its
/// rows counted toward neither the relocation limit nor the bytes the
/// tables may take, and an object whose section headers share one such
/// table past what the object has bytes for was laid out. It still is:
/// as many tables as the object has bytes for are visited (their calls
/// reach the marker), the rest are counted as unapplied without being
/// read, and the warning says so.
#[test]
fn shared_tables_of_another_symbol_table_do_not_refuse_the_object() {
    // 201 headers of 240 bytes of rows: 48,240 bytes in an object of
    // 2,744 + 200 * 64 = 15,544 bytes, which has bytes for 64 tables.
    let object = object_with_shared_foreign_tables(200);
    assert_eq!(object.len(), 15_544);
    let layout = zword::elf_rel::layout(&object, "t").unwrap();
    let report = &layout.report;
    assert_eq!(report.relocations_unapplied, 2010, "{report:?}");
    assert_eq!(report.relocations_applied, 8);
    let counted: Vec<&String> = report
        .warnings
        .iter()
        .filter(|w| w.contains("name a symbol table other than the object's"))
        .collect();
    assert_eq!(counted.len(), 1, "{:?}", report.warnings);
    assert!(
        counted[0].starts_with("201 relocation sections name a symbol table")
            && counted[0].contains(
                "their 2010 relocations were not applied; 1370 of those rows, in 137 of the \
                 sections, are past what is read of them"
            )
            && counted[0].ends_with("so a branch there keeps its stored displacement"),
        "{}",
        counted[0]
    );
    // The four calls of the visited rows reach the marker, each once.
    assert_eq!(report.unresolved_branches, 4);
    let scratch = Scratch::new("foreign-shared");
    let image = Image::open(&scratch.file("laid-out", &layout.bytes)).unwrap();
    let marker = x86_rel32_target(&image, 0x1002e, 5);
    assert_eq!(bytes_at(&image, marker, 2), [0x0f, 0x0b]);
    for call in [0x1007f, 0x10095, 0x100ae] {
        assert_eq!(x86_rel32_target(&image, call, 5), marker, "{call:#x}");
    }

    // Within what the object has bytes for, every table is visited and
    // the warning is the one of a single such section.
    let layout = zword::elf_rel::layout(&object_with_shared_foreign_tables(3), "t").unwrap();
    assert_eq!(layout.report.relocations_unapplied, 40);
    assert!(
        layout.report.warnings.iter().any(|w| w
            .starts_with("4 relocation sections name a symbol table")
            && w.ends_with("their 40 relocations were not applied")),
        "{:?}",
        layout.report.warnings
    );

    // The object's own tables keep their limits: the same headers with the
    // object's symbol table are refused.
    let mut own = object;
    let table = u64::from_le_bytes(own[0x28..0x30].try_into().unwrap()) as usize;
    for index in std::iter::once(2).chain(16..216) {
        let link = table + index * 64 + 40;
        own[link..link + 4].copy_from_slice(&13u32.to_le_bytes());
    }
    let Err(error) = zword::elf_rel::layout(&own, "t") else {
        panic!("shared tables of the object's symbol table were laid out");
    };
    assert!(
        format!("{error:#}").contains("section headers share one table"),
        "{error:#}"
    );
}

/// The object of the test above, damaged in its section header table and
/// file header: it lays out or is refused, within bounds.
#[test]
fn damaged_objects_with_shared_foreign_tables_never_panic() {
    let original = object_with_shared_foreign_tables(40);
    let table = u64::from_le_bytes(original[0x28..0x30].try_into().unwrap()) as usize;
    let places = (0..64)
        .chain(table..table + 4 * 64)
        .chain(original.len() - 128..original.len());
    for at in places {
        for value in [0x00, 0xff, 0x7f, 0x80, 0x0d] {
            let mut bytes = original.clone();
            bytes[at] = value;
            if let Ok(layout) = zword::elf_rel::layout(&bytes, "t") {
                assert!(layout.bytes.len() < 64 << 20, "{at}: unbounded output");
                assert!(serde_json::to_vec(&layout.report).unwrap().len() < 1 << 20);
            }
        }
    }
}
