use super::*;
use std::io::Write;

#[path = "../../tests/kernel_fixture.rs"]
mod fixture;
use fixture::{Bytes, mach_header, segment_command, va};

// Empty reservations can have a real VM address and file offset at the end of __TEXT.
const PAYLOAD: u64 = 0x4000;

fn prelink(segment: &str, section: &str, size: u64) -> Vec<u8> {
    let addr = va(PAYLOAD);
    let sections = [(section, addr, size)];
    segment_command(segment, addr, size, PAYLOAD, size, 1, &sections)
}

fn reservations(cpu: u32) -> Vec<Vec<u8>> {
    let mut commands = vec![
        segment_command("__TEXT", va(0), PAYLOAD, 0, PAYLOAD, 5, &[]),
        prelink("__PRELINK_TEXT", "__text", 0),
        prelink("__PRELINK_INFO", "__info", 0),
    ];
    if cpu == CPU_TYPE_ARM64 {
        commands.extend([
            prelink("__PLK_TEXT_EXEC", "__text", 0),
            prelink("__PRELINK_DATA", "__data", 0),
            prelink("__PLK_DATA_CONST", "__data", 0),
            prelink("__PLK_LLVM_COV", "__llvm_covmap", 0),
            prelink("__PLK_LINKEDIT", "__data", 0),
        ]);
    }
    commands
}

fn open(cpu: u32, commands: &[Vec<u8>], payload: &[u8]) -> Result<Kernelcache> {
    let mut bytes = Bytes(mach_header(MH_EXECUTE, commands));
    let subtype = if cpu == CPU_TYPE_ARM64 {
        0xc000_0002
    } else {
        3
    };
    bytes.u32(4, cpu);
    bytes.u32(8, subtype);
    bytes.0.resize(PAYLOAD as usize, 0);
    bytes.0.extend_from_slice(payload);
    let path = std::env::temp_dir().join(format!(
        "zword-empty-prelink-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    File::create_new(&path)
        .unwrap()
        .write_all(&bytes.0)
        .unwrap();
    let cache = Kernelcache::open(&path);
    std::fs::remove_file(path).unwrap();
    cache
}

#[test]
fn empty_reservations_keep_a_single_standalone_kernel() {
    for (cpu, arch) in [(CPU_TYPE_X86_64, "x86_64"), (CPU_TYPE_ARM64, "arm64e")] {
        let commands = reservations(cpu);
        let cache = open(cpu, &commands, &[]).unwrap();
        let summary = cache.summary();
        assert!(cache.top.is_kernel_image());
        assert_eq!(summary.architecture, arch);
        assert_eq!(summary.top_segments.len(), commands.len());
        assert_eq!(summary.layout, Layout::Standalone, "{arch}");
        assert_eq!(summary.status, Status::Complete);
        assert!(summary.warnings.is_empty(), "{:?}", summary.warnings);
        assert_eq!((summary.image_count, summary.kext_count), (1, 0));
        let kernel = cache.kernel().unwrap();
        assert_eq!(kernel.status, Status::Complete);
        assert_eq!(kernel.evidence, Evidence::Convention);
    }
}

#[test]
fn empty_reservations_do_not_clear_independent_fixup_errors() {
    let mut commands = reservations(CPU_TYPE_ARM64);
    commands.push(
        [LC_DYLD_CHAINED_FIXUPS, 16, PAYLOAD as u32, 1]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect(),
    );
    let summary = open(CPU_TYPE_ARM64, &commands, &[0]).unwrap().summary();
    assert_eq!(summary.layout, Layout::Standalone);
    assert_eq!(summary.status, Status::Partial);
    assert!(matches!(summary.fixups, FixupSummary::Unreadable));
    assert_eq!(summary.warnings.len(), 1);
    assert!(summary.warnings[0].contains("fixups"));
}

#[test]
fn a_codeless_plist_is_prelinked_even_with_no_kext_images() {
    let plist = b"<dict><key>_PrelinkInfoDictionary</key><array><dict>\
        <key>CFBundleIdentifier</key><string>com.example.codeless</string>\
        </dict></array></dict>";
    let mut commands = reservations(CPU_TYPE_X86_64);
    commands[2] = prelink("__PRELINK_INFO", "__info", plist.len() as u64);
    let summary = open(CPU_TYPE_X86_64, &commands, plist).unwrap().summary();
    assert_eq!(summary.layout, Layout::Prelinked);
    assert_eq!(summary.status, Status::Complete);
    assert_eq!(summary.kext_count, 0);
    assert!(summary.warnings.is_empty());
}

#[test]
fn an_empty_info_section_still_allows_header_recovery_from_prelink_text() {
    let mut commands = reservations(CPU_TYPE_ARM64);
    commands[1] = prelink("__PRELINK_TEXT", "__text", 0x1000);
    let text = segment_command("__TEXT", va(PAYLOAD), 0x1000, PAYLOAD, 0x1000, 5, &[]);
    let mut payload = mach_header(MH_KEXT_BUNDLE, &[text]);
    payload.resize(0x1000, 0);
    let cache = open(CPU_TYPE_ARM64, &commands, &payload).unwrap();
    assert_eq!(cache.layout, Layout::Prelinked);
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.summary().kext_count, 1);
    assert_eq!(cache.images[1].header_file_offset, Some(PAYLOAD));
    assert_eq!(cache.images[1].evidence, Evidence::HeaderScan);
    assert_eq!(cache.images[1].status, Status::Partial);
}

#[test]
fn inconsistent_reservations_cannot_pass_as_empty() {
    let check = |commands: &[Vec<u8>], case: &str| match open(CPU_TYPE_ARM64, commands, &[]) {
        Ok(cache) => {
            assert_ne!(cache.layout, Layout::Standalone, "{case}");
            assert_ne!(cache.status, Status::Complete, "{case}");
            assert!(!cache.warnings.is_empty(), "{case}");
        }
        Err(error) => assert!(!error.is::<std::io::Error>(), "{case}: {error:#}"),
    };
    for (command, field, case) in [
        (1, 32, "VM size"),
        (2, 48, "file size"),
        (2, 72 + 40, "section size"),
        (1, 72 + 60, "relocation count"),
        (2, 72 + 16, "wrong section owner"),
        (3, 32, "__PLK_TEXT_EXEC VM size"),
        (4, 72 + 40, "__PRELINK_DATA section size"),
    ] {
        let mut commands = reservations(CPU_TYPE_ARM64);
        commands[command][field] ^= 1;
        check(&commands, case);
    }
    let mut commands = reservations(CPU_TYPE_ARM64);
    commands.push(commands[2].clone());
    check(&commands, "duplicate __PRELINK_INFO");
    commands.last_mut().unwrap()[8] = b'X';
    check(&commands, "__PRELINK_INFO section in another segment");

    let mut commands = reservations(CPU_TYPE_ARM64);
    let addr = va(PAYLOAD);
    let sections = [("__info", addr, 0), ("__kmod_start", addr, 8)];
    commands[2] = segment_command("__PRELINK_INFO", addr, 0, PAYLOAD, 0, 1, &sections);
    check(&commands, "nonempty module table after empty __info");

    let mut commands = reservations(CPU_TYPE_ARM64);
    check(&commands[1..], "no executable segment");
    for (offset, size, prot, case) in [
        (0, 32, 5, "only the header is mapped"),
        (PAYLOAD, 4, 5, "code past EOF"),
        (u64::MAX, 4, 5, "overflowing file range"),
        (0, PAYLOAD, 1, "read-only segment"),
    ] {
        commands[0] = segment_command("__TEXT", va(0), size, offset, size, prot, &[]);
        check(&commands, case);
    }

    for (size, count, case) in [
        (8, 1, "short chained fixups command"),
        (24, 1, "overlong chained fixups command"),
        (16, 2, "duplicate chained fixups commands"),
    ] {
        let mut commands = reservations(CPU_TYPE_ARM64);
        // Point into the zero padding in __TEXT so the range is in bounds.
        let mut command: Vec<_> = [LC_DYLD_CHAINED_FIXUPS, size, 0x2000, 32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        command.resize(size as usize, 0);
        commands.extend(vec![command; count]);
        check(&commands, case);
    }
}
