//! Kernelcache layers on synthetic collections whose bytes are written by
//! `kernel_fixture.rs`. Every expected value comes from the fixture's own
//! layout constants (the public formats), not from zword output.

mod kernel_fixture;

use std::fs;
use std::path::{Path, PathBuf};

use kernel_fixture::*;
use zword::kernel_query::{self, QueryOptions, View};
use zword::kernel_symbols::{self, Confidence, NameSource};
use zword::kernelcache::{Kernelcache, Layout, PointerProvenance, Status};
use zword::store;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "zword-kernelcache-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn store(&self) -> PathBuf {
        self.0.join("store")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names_at<'a>(analysis: &'a kernel_symbols::KernelAnalysis, address: u64) -> Vec<&'a str> {
    analysis
        .names_in(address, address + 1)
        .map(|name| name.name.as_str())
        .collect()
}

fn open(path: &Path) -> Kernelcache {
    Kernelcache::open(path).expect("synthetic kernelcache opens")
}

#[cfg(unix)]
#[test]
fn pinned_kernelcache_select_uses_admitted_bytes_after_path_swap() {
    use std::os::unix::fs::symlink;

    let scratch = Scratch::new("pinned-select-swap");
    let imports = scratch.0.join("imports");
    fs::create_dir(&imports).unwrap();
    let original = prelinked_kernelcache();
    let source = imports.join("kc");
    fs::write(&source, &original).unwrap();
    let outside = scratch.write("outside-kc", &fileset_kernelcache());
    let canonical = source.canonicalize().unwrap();
    let root = imports.canonicalize().unwrap();
    let pinned = store::pin_input_under_root(&canonical, &root, &scratch.store(), 1 << 20).unwrap();
    fs::rename(&source, imports.join("saved-kc")).unwrap();
    symlink(&outside, &source).unwrap();
    let (id, _) = kernel_query::kext_binary_id_from_pinned_path(
        &scratch.store(),
        pinned.path(),
        &canonical,
        OLD_KEXT_ID,
        1 << 20,
    )
    .unwrap();
    assert_eq!(
        fs::read(store::open_snapshot(&scratch.store(), &id).unwrap()).unwrap(),
        original
    );
}

#[test]
fn fileset_layout_kexts_and_chained_pointers() {
    let scratch = Scratch::new("fileset");
    let path = scratch.write("kc", &fileset_kernelcache());
    let cache = open(&path);
    assert_eq!(cache.layout, Layout::Fileset);
    assert_eq!(cache.architecture(), "arm64e");
    assert_eq!(cache.status, Status::Complete, "{:?}", cache.warnings);
    let ids: Vec<&str> = cache
        .images
        .iter()
        .map(|image| image.bundle_id.as_str())
        .collect();
    assert_eq!(ids, ["com.apple.kernel", KEXT_ID]);
    let kext = cache.image_by_bundle(KEXT_ID).unwrap();
    assert_eq!(kext.load_address, Some(va(KEXT_HEADER)));
    assert_eq!(kext.version.as_deref(), Some("1.0"));
    assert_eq!(kext.kmod_info, Some(va(KMOD_INFO)));
    assert_eq!(kext.fileset_ordinal, Some(1));
    // The image that owns kext code is the kext, not the enclosing segment.
    assert_eq!(cache.image_for(va(KEXT_INIT)).unwrap().bundle_id, KEXT_ID);
    assert_eq!(
        cache.image_for(va(KERNEL_INIT)).unwrap().bundle_id,
        "com.apple.kernel"
    );
    // A plain kernel-cache pointer: offset from the collection base.
    let read = cache.read_pointer(va(SYSENT)).unwrap();
    assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
    assert_eq!(read.target, Some(va(SYSCALL_HANDLERS)));
    assert!(read.auth.is_none());
    // An authenticated vtable entry keeps key, diversity and addrDiv.
    let read = cache
        .read_pointer(va(VTABLE_IOSERVICE + 16 + 3 * 8))
        .unwrap();
    assert_eq!(read.target, Some(va(F_START_IOSERVICE)));
    let auth = read.auth.unwrap();
    assert_eq!(
        (auth.key, auth.diversity, auth.address_diversity),
        (0, discriminator(MANGLED_START), true)
    );
    // Data that is not on a chain is not a pointer.
    let read = cache.read_pointer(va(SYSENT + 16)).unwrap();
    assert_eq!(read.provenance, PointerProvenance::NotAFixup);
    assert_eq!(read.target, None);
}

/// The kernel slot index and the general loader-fixup decoder of
/// `macho_fixups` (an independent implementation of fixup-chains.h) agree
/// on every slot of the collection: location, target and authentication.
#[test]
fn kernel_fixups_agree_with_the_loader_fixup_decoder() {
    let scratch = Scratch::new("fixups-agree");
    let bytes = fileset_kernelcache();
    let path = scratch.write("kc", &bytes);
    let cache = open(&path);
    let table = zword::macho_fixups::decode_bytes(&bytes);
    assert_eq!(table.pointer_formats, [8]);
    assert_eq!(Some(table.fixups.len()), cache.fixup_slot_count());
    for fixup in &table.fixups {
        let read = cache.read_pointer(fixup.location).unwrap();
        assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
        assert_eq!(
            read.target,
            fixup.static_value(),
            "slot 0x{:x}",
            fixup.location
        );
        assert_eq!(
            read.auth,
            fixup.auth.map(zword::thread_starts::AuthInfo::from),
            "slot 0x{:x}",
            fixup.location
        );
    }
}

mod standalone_page_tail {
    use super::*;
    use zword::kernel_fixups;
    use zword::kernelcache::{CPU_TYPE_X86_64, FixupSummary, MH_EXECUTE};

    const DATA_COMMAND: u64 = 32 + 72;
    const PRELINK_TEXT_COMMAND: u64 = DATA_COMMAND + 72;
    const FIXUPS_COMMAND: u64 = 32 + 5 * 72;
    const DIRECTORY: u64 = LINKEDIT + 32;
    const RECORD: u64 = DIRECTORY + 4 + 5 * 4;
    const TAIL: u64 = DATA_CONST + 0xffc;

    // One plain format-7 rebase straddles the page boundary. Its predecessor
    // points forward three four-byte strides. The second page starts a new chain.
    fn chains(bytes: &mut Bytes, page: u16) {
        let tail = DATA_CONST + u64::from(page) - 4;
        bytes.u16(RECORD + 4, page);
        bytes.u16(RECORD + 6, 7);
        bytes.u16(RECORD + 20, 2);
        bytes.u16(RECORD + 22, page - 16);
        bytes.u16(RECORD + 24, 4);
        bytes.u64(tail - 12, KERNEL_INIT | (3 << 51));
        bytes.u64(tail, PANIC);
        bytes.u64(tail + 8, ENOSYS);
    }

    fn kernel(page: u16) -> Bytes {
        let mut bytes = Bytes(vec![0; FILE_SIZE as usize]);
        let blob = chain_pointers(&mut bytes, &mut [], 1, 5, DATA_CONST, 2);
        let fixups = [0x8000_0034u32, 16, LINKEDIT as u32, blob.len() as u32];
        let size = 2 * u64::from(page);
        let header = mach_header(
            MH_EXECUTE,
            &[
                segment_command("__TEXT", BASE, DATA_CONST, 0, DATA_CONST, 5, &[]),
                segment_command("__DATA", va(DATA_CONST), size, DATA_CONST, size, 1, &[]),
                segment_command("__PRELINK_TEXT", va(LINKEDIT), 0, LINKEDIT, 0, 1, &[]),
                segment_command("__PRELINK_INFO", va(LINKEDIT), 0, LINKEDIT, 0, 1, &[]),
                segment_command("__LINKEDIT", va(LINKEDIT), 0x4000, LINKEDIT, 0x4000, 1, &[]),
                fixups.into_iter().flat_map(u32::to_le_bytes).collect(),
            ],
        );
        bytes.put(0, &header);
        bytes.put(LINKEDIT, &blob);
        chains(&mut bytes, page);
        bytes
    }

    #[test]
    fn only_the_standalone_kernel_reader_retains_the_terminal_rebase() {
        let scratch = Scratch::new("standalone-tail");
        for (auth, next) in [(false, 4), (true, 4), (true, 8)] {
            let mut bytes = kernel(4096);
            let anchor = TAIL + 4 + u64::from(next);
            bytes.u16(RECORD + 24, next);
            bytes.u64(TAIL + 8, 0);
            bytes.u64(anchor, ENOSYS);
            if auth {
                bytes.u64(
                    TAIL - 12,
                    KERNEL_INIT | (3 << 51) | (0xbeef << 32) | (1 << 63),
                );
            }
            let cache = open(&scratch.write("kernel", &bytes.0));
            assert_eq!(cache.layout, Layout::Standalone);
            assert_eq!(cache.status, Status::Complete, "{:?}", cache.fixup_summary);
            assert!(matches!(
                cache.fixup_summary,
                FixupSummary::Chained { slot_count: 3, auth_count, external_count: 0, chains_cut: 0, .. }
                    if auth_count == usize::from(auth)
            ));
            for (at, target) in [(TAIL - 12, KERNEL_INIT), (TAIL, PANIC), (anchor, ENOSYS)] {
                let read = cache.read_pointer(va(at)).unwrap();
                assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
                assert_eq!(read.target, Some(va(target)));
                assert_eq!(
                    read.auth.map(|info| info.diversity),
                    (auth && at < TAIL).then_some(0xbeef)
                );
            }
            assert_eq!(
                cache.read_pointer(va(DATA_CONST)).unwrap().provenance,
                PointerProvenance::NotAFixup
            );

            // The public walker has no evidence about the outer load commands.
            let starts =
                kernel_fixups::parse(&bytes.0[LINKEDIT as usize..(RECORD + 26) as usize]).unwrap();
            let walk = kernel_fixups::walk(&starts, BASE, 3, |at| cache.u64_va(at)).unwrap();
            assert_eq!(walk.locations, [(TAIL - 12) as u32, anchor as u32]);
            assert_eq!((walk.chains_cut, walk.auth_count), (1, usize::from(auth)));
            let loader = zword::macho_fixups::decode_bytes(&bytes.0);
            assert_eq!(loader.status, zword::macho_fixups::FixupStatus::Partial);
            assert_eq!(loader.fixups.len(), 2);
            assert!(loader.at(va(TAIL)).is_none());
        }
    }

    fn partial(cache: &Kernelcache, tail: u64, slots: usize, cuts: usize) {
        assert_eq!(cache.status, Status::Partial, "{:?}", cache.path);
        assert_eq!(cache.fixup_slot_count(), Some(slots), "{:?}", cache.path);
        assert!(
            matches!(cache.fixup_summary, FixupSummary::Chained { chains_cut, .. } if chains_cut == cuts),
            "{:?}",
            cache.path
        );
        assert!(!cache.is_fixup_slot(va(tail)));
        assert_eq!(cache.pointer_target(va(tail)), None);
        let read = cache.read_pointer(va(DATA_CONST)).unwrap();
        assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
        if slots == 2 {
            assert_eq!(cache.pointer_target(va(tail - 12)), Some(va(KERNEL_INIT)));
        }
    }

    #[test]
    fn a_terminal_rebase_needs_two_disjoint_chains_and_a_plain_last_slot() {
        let scratch = Scratch::new("standalone-links");
        for bits in [1u64 << 63, 1 << 62, 3 << 51, 1 << 42] {
            // Authenticated, bound, nonterminal, or a rebase that would wrap.
            let mut bytes = kernel(4096);
            bytes.u64(TAIL, PANIC | bits);
            let cache = open(&scratch.write("kernel", &bytes.0));
            partial(&cache, TAIL, 2, 1);
            let read = cache.read_pointer(va(TAIL)).unwrap();
            assert_eq!(read.raw, PANIC | bits);
            assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
        }
        for (first, next, slots) in [
            (0xffc, 4, 1),      // No preceding link.
            (0xff0, 0xffff, 1), // No independent start on the next page.
            (0xff0, 0, 2),      // The next chain overlaps the high word.
        ] {
            let mut bytes = kernel(4096);
            bytes.u16(RECORD + 22, first);
            bytes.u16(RECORD + 24, next);
            if next == 0 {
                bytes.u64(TAIL + 4, 0);
            }
            partial(&open(&scratch.write("kernel", &bytes.0)), TAIL, slots, 1);
        }
    }

    #[test]
    fn the_starts_directory_may_omit_only_a_trailing_non_executable_linkedit() {
        let scratch = Scratch::new("standalone-directory");
        let mut bytes = kernel(4096);
        bytes.u32(DIRECTORY, 4);
        let cache = open(&scratch.write("no-linkedit", &bytes.0));
        assert_eq!(cache.status, Status::Complete);
        assert_eq!(cache.fixup_slot_count(), Some(3));
        assert_eq!(cache.pointer_target(va(TAIL)), Some(va(PANIC)));

        for count in [2, 3] {
            bytes.u32(DIRECTORY, count);
            partial(&open(&scratch.write("short", &bytes.0)), TAIL, 2, 1);
        }
        bytes.u32(DIRECTORY, 4);
        let last = FIXUPS_COMMAND - 72;
        bytes.u32(last + 60, 5);
        partial(&open(&scratch.write("executable", &bytes.0)), TAIL, 2, 1);
        bytes.u32(last + 60, 1);
        bytes.put(last + 8, b"__OTHER\0");
        partial(&open(&scratch.write("other", &bytes.0)), TAIL, 2, 1);
    }

    #[test]
    fn an_unrelated_cut_keeps_both_page_diagnostics_and_the_strict_slots() {
        let scratch = Scratch::new("standalone-two-cuts");
        let mut bytes = kernel(4096);
        // From offset 4 on page two the next link lands one page past its start.
        bytes.u64(TAIL + 8, ENOSYS | (1023 << 51));
        let cache = open(&scratch.write("kernel", &bytes.0));
        partial(&cache, TAIL, 2, 2);
        assert_eq!(cache.pointer_target(va(TAIL + 8)), Some(va(ENOSYS)));
        let FixupSummary::Chained { warnings, .. } = &cache.fixup_summary else {
            panic!("missing chained fixups")
        };
        let expected =
            [TAIL, DATA_CONST + 8192].map(|at| format!("chain leaves page at 0x{:x}", va(at)));
        assert_eq!(warnings.as_slice(), expected);
    }

    #[test]
    fn format_seven_alone_does_not_authorize_a_page_crossing() {
        let scratch = Scratch::new("standalone-metadata");
        let changed = |name: &str, edit: fn(&mut Bytes)| {
            let mut bytes = kernel(4096);
            edit(&mut bytes);
            open(&scratch.write(name, &bytes.0))
        };
        let strict = |name, edit| partial(&changed(name, edit), TAIL, 2, 1);
        strict("no-reservations", |b| {
            b.put(PRELINK_TEXT_COMMAND + 8, b"__OTHER_TEXT\0");
            b.put(PRELINK_TEXT_COMMAND + 72 + 8, b"__OTHER_INFO\0");
        });
        strict("prelinked", |b| b.u64(PRELINK_TEXT_COMMAND + 32, 1));
        strict("intel", |b| b.u32(4, CPU_TYPE_X86_64));
        strict("format-eight", |b| b.u16(RECORD + 6, 8));
        strict("executable", |b| b.u32(DATA_COMMAND + 60, 5));
        strict("imports", |b| b.u32(LINKEDIT + 16, 1));
        strict("odd-record-size", |b| b.u32(RECORD, 27));
        strict("overflow-list", |b| {
            b.u32(FIXUPS_COMMAND + 12, (RECORD + 28 - LINKEDIT) as u32);
            b.u32(RECORD, 28);
            b.u16(RECORD + 22, 0x8002);
            b.u16(RECORD + 26, 0x8ff0);
        });
        strict("wrong-segment", |b| {
            b.u32(DIRECTORY + 4, (RECORD - DIRECTORY) as u32);
            b.u32(DIRECTORY + 8, 0);
        });
        strict("ambiguous", |b| {
            // A second mapping also backs the high word and the following start.
            b.u32(16, 7);
            b.u32(20, 6 * 72 + 16);
            b.put(
                FIXUPS_COMMAND + 16,
                &segment_command("__ALIAS", va(TAIL + 4), 4096, TAIL + 4, 4096, 1, &[]),
            );
        });
        let short = changed("unbacked", |b| b.u64(DATA_COMMAND + 48, 4096));
        partial(&short, TAIL, 1, 2);
        assert!(short.read_pointer(va(TAIL)).is_none());

        let unknown = changed("unsupported", |b| b.u16(RECORD + 6, 9));
        partial(&unknown, TAIL, 0, 0);
        assert!(matches!(
            &unknown.fixup_summary,
            FixupSummary::Chained { unsupported_formats, .. } if unsupported_formats.as_slice() == [9]
        ));
        let truncated = changed("truncated", |b| b.u32(RECORD, 24));
        assert_eq!(truncated.status, Status::Partial);
        assert!(matches!(truncated.fixup_summary, FixupSummary::Unreadable));
        assert_eq!(
            truncated.read_pointer(va(TAIL)).unwrap().provenance,
            PointerProvenance::IncompleteFixups
        );

        let large = open(&scratch.write("16k", &kernel(0x4000).0));
        partial(&large, DATA_CONST + 0x3ffc, 2, 1);
        let mut fileset = Bytes(fileset_kernelcache());
        chains(&mut fileset, 4096);
        partial(&open(&scratch.write("fileset", &fileset.0)), TAIL, 2, 1);
    }
}

#[test]
fn arm64_fileset_terminal_fixup_can_end_in_the_next_page() {
    use zword::macho_fixups::{FixupStatus, decode_bytes};

    let scratch = Scratch::new("fileset-page-tail");
    let slot = DATA_CONST + 0x3ffc;
    let fixture = |next_start: u64| {
        let mut bytes = Bytes(fileset_kernelcache());
        let mut pointers = [slot - 12, slot, slot + 4 + next_start].map(|at| Pointer {
            at,
            target: KEXT_INIT,
            auth: None,
        });
        let blob = chain_pointers(&mut bytes, &mut pointers, 3, 5, DATA_CONST, 4);
        bytes.put(LINKEDIT, &blob);
        bytes
    };
    for next_start in [4, 8] {
        let bytes = fixture(next_start);
        let cache = open(&scratch.write("kc", &bytes.0));
        let table = decode_bytes(&bytes.0);
        assert_eq!(cache.status, Status::Complete);
        assert_eq!(table.status, FixupStatus::Complete);
        assert_eq!(cache.fixup_slot_count(), Some(3));
        assert_eq!(table.fixups.len(), 3);
        for at in [slot - 12, slot, slot + 4 + next_start] {
            let read = cache.read_pointer(va(at)).unwrap();
            assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
            assert_eq!(read.target, Some(va(KEXT_INIT)));
            assert_eq!(table.at(va(at)).unwrap().static_value(), read.target);
        }
    }
    // The authentication fields live in the second page. An external
    // target still names its collection level and offset only.
    let mut bytes = fixture(4);
    let auth = Auth {
        key: 2,
        diversity: 0x7abc,
        address_diversity: true,
    };
    bytes.u64(
        slot,
        kernel_cache_pointer(KEXT_INIT, Some(auth), 0) | (1 << 30),
    );
    let cache = open(&scratch.write("auth", &bytes.0));
    let table = decode_bytes(&bytes.0);
    assert_eq!(cache.status, Status::Complete);
    assert_eq!(table.status, FixupStatus::Complete);
    let read = cache.read_pointer(va(slot)).unwrap();
    assert_eq!(read.external, Some((1, KEXT_INIT)));
    assert_eq!(read.target, None);
    let fixup = table.at(va(slot)).unwrap();
    assert_eq!(
        fixup.target,
        zword::macho_fixups::FixupTarget::OtherImage {
            level: 1,
            offset: KEXT_INIT
        }
    );
    let evidence = read.auth.unwrap();
    assert_eq!(
        (evidence.key, evidence.diversity, evidence.address_diversity),
        (2, 0x7abc, true)
    );
    assert_eq!(
        evidence,
        zword::thread_starts::AuthInfo::from(fixup.auth.unwrap())
    );

    let refused = |bytes: Bytes, at| {
        let cache = open(&scratch.write("kc", &bytes.0));
        let table = decode_bytes(&bytes.0);
        assert_eq!(cache.status, Status::Partial);
        assert!(matches!(
            cache.fixup_summary,
            zword::kernelcache::FixupSummary::Chained { chains_cut: 1, .. }
        ));
        assert_eq!(table.status, FixupStatus::Partial);
        assert!(!cache.is_fixup_slot(va(at)));
        assert!(table.at(va(at)).is_none());
        let missing = cache.read_pointer(va(at)).unwrap();
        assert_eq!(missing.provenance, PointerProvenance::IncompleteFixups);
        assert!(missing.target.is_none());
        // The proven preceding link keeps its own target.
        assert_eq!(cache.pointer_target(va(at - 12)), Some(va(KEXT_INIT)));
    };
    // The next page starts inside the slot.
    refused(fixture(0), slot);
    // A page's chain must not continue into the next one.
    let mut bytes = fixture(8);
    bytes.u64(slot, kernel_cache_pointer(KEXT_INIT, None, 3));
    refused(bytes, slot);
    // A neighbouring segment cannot supply the high word, even when the
    // virtual addresses and file offsets are contiguous. __PRELINK_INFO
    // is one page and immediately precedes __TEXT_EXEC.
    let mut bytes = fixture(4);
    let mut pointers = [TEXT_EXEC - 16, TEXT_EXEC - 4].map(|at| Pointer {
        at,
        target: KEXT_INIT,
        auth: None,
    });
    let blob = chain_pointers(&mut bytes, &mut pointers, 1, 5, PRELINK_INFO, 4);
    bytes.put(LINKEDIT, &blob);
    refused(bytes, TEXT_EXEC - 4);
    // Ordinary executables must retain their strict page bounds.
    let mut bytes = fixture(4);
    bytes.u32(12, zword::kernelcache::MH_EXECUTE);
    refused(bytes, slot);
}

#[test]
fn intel_fileset_terminal_fixup_uses_a_byte_stride_and_four_kib_pages() {
    use zword::kernelcache::{CPU_TYPE_ARM64, CPU_TYPE_X86_64};
    use zword::macho_fixups::{FixupStatus, decode_bytes};

    let scratch = Scratch::new("intel-page-tail");
    for (cpu, offset, distance, next_start, delta, valid) in [
        (CPU_TYPE_X86_64, 0xffcu16, 8u16, 16, 0, true),
        (CPU_TYPE_X86_64, 0xffa, 10, 4, 0, true),
        (CPU_TYPE_X86_64, 0xffe, 10, 8, 0, true),
        (CPU_TYPE_X86_64, 0xfff, 8, 7, 0, true),
        (CPU_TYPE_X86_64, 0xfff, 8, 6, 0, false),
        (CPU_TYPE_X86_64, 0xffc, 8, 0, 0, false),
        (CPU_TYPE_X86_64, 0xffe, 10, 4, 0, false),
        (CPU_TYPE_X86_64, 0xffc, 8, 8, 12, false),
        (CPU_TYPE_ARM64, 0xffc, 8, 8, 0, false),
    ] {
        let slot = DATA_CONST + u64::from(offset);
        let mut bytes = Bytes(fileset_kernelcache());
        bytes.u32(4, cpu);
        // The fixture's 32-byte fixup header and starts table (a count
        // followed by five offsets) precede the __DATA_CONST record.
        let record = LINKEDIT + 32 + 4 + 5 * 4;
        bytes.u16(record + 4, 0x1000);
        bytes.u16(record + 6, 11);
        bytes.u16(record + 20, 2);
        bytes.u16(record + 22, offset - distance);
        bytes.u16(record + 24, next_start);
        bytes.u64(
            slot - u64::from(distance),
            kernel_cache_pointer(KEXT_INIT, None, u64::from(distance)),
        );
        bytes.u64(slot, kernel_cache_pointer(KEXT_INIT, None, delta));
        bytes.u64(
            DATA_CONST + 0x1000 + u64::from(next_start),
            kernel_cache_pointer(KEXT_INIT, None, 0),
        );
        if valid {
            // The fixture starts as arm64. Changing just the outer CPU or
            // leaving either member arm64 cannot establish a local level.
            for (kernel, kext) in [
                (CPU_TYPE_ARM64, CPU_TYPE_ARM64),
                (CPU_TYPE_ARM64, CPU_TYPE_X86_64),
                (CPU_TYPE_X86_64, CPU_TYPE_ARM64),
            ] {
                bytes.u32(KERNEL_HEADER + 4, kernel);
                bytes.u32(KEXT_HEADER + 4, kext);
                let mixed = open(&scratch.write("mixed", &bytes.0));
                let table = decode_bytes(&bytes.0);
                assert_eq!(mixed.status, Status::Partial);
                assert_eq!(table.status, FixupStatus::Partial);
                let read = mixed.read_pointer(va(slot)).unwrap();
                assert_eq!(read.target, None);
                assert_eq!(read.external, Some((0, KEXT_INIT)));
                assert_eq!(
                    table.at(va(slot)).unwrap().target,
                    zword::macho_fixups::FixupTarget::OtherImage {
                        level: 0,
                        offset: KEXT_INIT
                    }
                );
            }
        }
        if cpu == CPU_TYPE_X86_64 {
            for header in [0, KERNEL_HEADER, KEXT_HEADER] {
                bytes.u32(header + 4, cpu);
                bytes.u32(header + 8, 3);
            }
        }
        let cache = open(&scratch.write("kc", &bytes.0));
        let table = decode_bytes(&bytes.0);
        let address = va(slot);
        if valid {
            assert_eq!(cache.status, Status::Complete);
            assert_eq!(table.status, FixupStatus::Complete);
            assert_eq!(cache.fixup_slot_count(), Some(3));
            assert_eq!(table.fixups.len(), 3);
            assert_eq!(cache.pointer_target(address), Some(va(KEXT_INIT)));
            assert_eq!(
                table.at(address).unwrap().static_value(),
                Some(va(KEXT_INIT))
            );
        } else {
            assert_eq!(cache.status, Status::Partial);
            assert_eq!(table.status, FixupStatus::Partial);
            assert!(!cache.is_fixup_slot(address));
            assert!(table.at(address).is_none());
        }
    }
}

#[test]
fn a_valid_page_tail_cannot_hide_an_earlier_overlapping_link() {
    use zword::macho_fixups::{FixupStatus, decode_bytes};

    let scratch = Scratch::new("overlapping-chain");
    let slot = DATA_CONST + 0x3ffc;
    let mut bytes = Bytes(fileset_kernelcache());
    let mut pointers = [slot - 24, slot - 20, slot - 12, slot].map(|at| Pointer {
        at,
        target: KEXT_INIT,
        auth: None,
    });
    // The second target occupies the high word of the first slot and
    // encodes a delta of four bytes, preserving the overlapping link.
    pointers[1].target = 1 << 19;
    let blob = chain_pointers(&mut bytes, &mut pointers, 3, 5, DATA_CONST, 4);
    bytes.put(LINKEDIT, &blob);
    let cache = open(&scratch.write("kc", &bytes.0));
    let table = decode_bytes(&bytes.0);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(table.warnings.iter().any(|w| w.contains("overlap")));
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.fixup_slot_count(), Some(0));
    // With the index withheld, neither the conflicting slots nor the
    // disjoint final link can be called plain data.
    for pointer in pointers {
        let address = va(pointer.at);
        let read = cache.read_pointer(address).unwrap();
        assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
        assert!(read.target.is_none());
        assert_eq!(cache.pointer_target(address), None);
        assert_eq!(cache.u64_va(address), Some(read.raw));
    }
}

#[test]
fn arm64_fileset_multi_starts_require_a_complete_overflow_list() {
    use zword::kernelcache::FixupSummary;

    let scratch = Scratch::new("arm-multi-starts");
    let fixture = |first, last| {
        let mut bytes = Bytes(fileset_kernelcache());
        // Reuse the four start words as two pages and two overflow entries.
        let record = LINKEDIT + 32 + 4 + 5 * 4;
        bytes.u16(record + 20, 2);
        bytes.u16(record + 22, first);
        bytes.u16(record + 24, 0);
        bytes.u16(record + 26, 0);
        bytes.u16(record + 28, last);
        for slot in [DATA_CONST, DATA_CONST + 8, DATA_CONST + 0x4000] {
            bytes.u64(slot, kernel_cache_pointer(KEXT_INIT, None, 0));
        }
        open(&scratch.write(&format!("kc-{first}-{last}"), &bytes.0))
    };
    let good = fixture(0x8002, 0x8008);
    assert_eq!(good.status, Status::Complete);
    assert_eq!(good.fixup_slot_count(), Some(3));
    for slot in [DATA_CONST, DATA_CONST + 8, DATA_CONST + 0x4000] {
        assert_eq!(good.pointer_target(va(slot)), Some(va(KEXT_INIT)));
    }
    assert_eq!(
        good.read_pointer(va(DATA_CONST + 16)).unwrap().provenance,
        PointerProvenance::NotAFixup
    );
    for (first, last) in [
        (0x8001, 0x8008), // inside the page directory
        (0x8004, 0x8008), // past the record
        (0x8002, 8),      // no LAST
        (0x8002, 0xc000), // last start outside the page
    ] {
        let cache = fixture(first, last);
        assert_eq!(cache.status, Status::Partial);
        assert!(matches!(
            &cache.fixup_summary,
            FixupSummary::Chained { chains_cut: 1, warnings, .. }
                if warnings.iter().any(|w| w.contains("multi-start"))
        ));
        assert_eq!(cache.fixup_slot_count(), Some(1));
        assert_eq!(
            cache.pointer_target(va(DATA_CONST + 0x4000)),
            Some(va(KEXT_INIT))
        );
        for slot in [DATA_CONST, DATA_CONST + 8, DATA_CONST + 16] {
            let read = cache.read_pointer(va(slot)).unwrap();
            assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
            assert_eq!(read.raw, good.read_pointer(va(slot)).unwrap().raw);
            assert!(read.target.is_none());
        }
    }
}

#[test]
fn arm64_fileset_ordinary_slots_must_belong_to_the_named_segment() {
    let scratch = Scratch::new("arm-slot-segment");
    let mut bytes = Bytes(fileset_kernelcache());
    // Give the __DATA_CONST record to __TEXT_EXEC without changing its
    // displacement. Its slot addresses still map to readable bytes.
    let directory = LINKEDIT + 32 + 4;
    bytes.u32(directory + 2 * 4, 4 + 5 * 4);
    bytes.u32(directory + 3 * 4, 0);
    let cache = open(&scratch.write("mismatch", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.fixup_slot_count(), None);
    let slot = cache.read_pointer(va(SYSENT)).unwrap();
    assert_eq!(slot.provenance, PointerProvenance::IncompleteFixups);
    assert!(slot.target.is_none());

    // __PRELINK_INFO has one page. Its second start points into the
    // adjacent __TEXT_EXEC segment with contiguous file offsets.
    let mut bytes = Bytes(fileset_kernelcache());
    let mut pointers = [TEXT_EXEC - 16, TEXT_EXEC + 8].map(|at| Pointer {
        at,
        target: KEXT_INIT,
        auth: None,
    });
    let blob = chain_pointers(&mut bytes, &mut pointers, 1, 5, PRELINK_INFO, 4);
    bytes.put(LINKEDIT, &blob);
    let cache = open(&scratch.write("neighbor", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.fixup_slot_count(), Some(1));
    assert_eq!(
        cache.pointer_target(va(TEXT_EXEC - 16)),
        Some(va(KEXT_INIT))
    );
    let slot = cache.read_pointer(va(TEXT_EXEC + 8)).unwrap();
    assert_eq!(slot.provenance, PointerProvenance::IncompleteFixups);
    assert!(slot.target.is_none());
}

#[test]
fn arm64_fileset_incomplete_starts_metadata_cannot_prove_a_miss() {
    use zword::kernelcache::FixupSummary;

    let scratch = Scratch::new("arm-starts-record");
    let directory = LINKEDIT + 32;
    let record = directory + 4 + 5 * 4;
    for (at, value) in [
        (LINKEDIT + 4, 0),                 // aliases the header as an empty directory
        (directory, 6),                    // more segments than load commands
        (directory + 4 + 3 * 4, 8),        // starts inside the directory
        (record, 31),                      // final byte outside the blob
        (record + 4, (11 << 16) | 0x1000), // Intel format on ARM64
    ] {
        let mut bytes = Bytes(fileset_kernelcache());
        bytes.u32(at, value);
        let cache = open(&scratch.write("kc", &bytes.0));
        assert_eq!(cache.status, Status::Partial);
        assert!(matches!(cache.fixup_summary, FixupSummary::Unreadable));
        let read = cache.read_pointer(va(SYSENT)).unwrap();
        assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
        assert!(read.target.is_none());
    }
}

#[test]
fn arm64_fileset_reads_only_the_declared_outer_linkedit_payload() {
    let scratch = Scratch::new("arm-linkedit");
    let mut bytes = Bytes(fileset_kernelcache());
    // Five segment commands and one section precede the descriptor.
    let command = 32 + 5 * 72 + 80;
    let size = 32 + 4 + 5 * 4 + 22 + 4 * 2;
    let other = DATA_CONST + 0x9000;
    bytes
        .0
        .copy_within(LINKEDIT as usize..LINKEDIT as usize + size, other as usize);
    bytes.u32(command + 8, other as u32);
    let cache = open(&scratch.write("misplaced", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert!(cache.warnings.iter().any(|w| w.contains("__LINKEDIT")));
    let read = cache.read_pointer(va(SYSENT)).unwrap();
    assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
    assert!(read.target.is_none());
}

#[test]
fn arm64_fileset_outer_fixup_command_requires_one_complete_descriptor() {
    use zword::kernelcache::{MH_EXECUTE, MH_FILESET, Source, parse_macho};

    let scratch = Scratch::new("arm-outer-command");
    let command = |size: u32| {
        let mut bytes = vec![0; size as usize];
        bytes[..4].copy_from_slice(&0x8000_0034u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        bytes
    };
    for commands in [
        vec![command(8)],
        vec![command(12)],
        vec![command(24)],
        vec![command(16), command(16)],
    ] {
        let header = mach_header(MH_FILESET, &commands);
        let error = Kernelcache::open(&scratch.write("kc", &header))
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("invalid or duplicate ARM64 LC_DYLD_CHAINED_FIXUPS"));
    }
    let mut bytes = Bytes(mach_header(MH_FILESET, &[command(16)]));
    bytes.u32(16, 0); // undercounted commands hide the descriptor
    let error = Kernelcache::open(&scratch.write("trailing", &bytes.0))
        .err()
        .unwrap();
    assert!(format!("{error:#}").contains("trailing ARM64 fileset load command bytes"));

    // Neither an ordinary executable nor an embedded header supplies this table.
    let mut bytes = mach_header(MH_EXECUTE, &[command(8)]);
    let offset = bytes.len() as u64;
    bytes.extend(mach_header(MH_FILESET, &[command(8)]));
    let source = Source::open(&scratch.write("other", &bytes)).unwrap();
    assert!(parse_macho(&source, 0).unwrap().chained_fixups.is_none());
    assert!(
        parse_macho(&source, offset)
            .unwrap()
            .chained_fixups
            .is_none()
    );
}

#[test]
fn declared_but_unreadable_fixups_do_not_turn_into_raw_pointers() {
    use zword::kernelcache::FixupSummary;

    let scratch = Scratch::new("unreadable-fixups");
    let mut bytes = Bytes(fileset_kernelcache());
    // A nonzero version prevents decoding the declared table.
    bytes.u32(LINKEDIT, 1);
    let cache = open(&scratch.write("kc", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert!(matches!(cache.fixup_summary, FixupSummary::Unreadable));
    assert!(cache.has_fixups());
    assert_eq!(cache.fixup_slot_count(), None);
    cache.for_each_candidate_slot(1, |_| panic!("unexpected raw pointer candidate"));
    let address = va(SYSENT);
    let read = cache.read_pointer(address).unwrap();
    assert_eq!(read.raw, cache.u64_va(address).unwrap());
    assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
    assert_eq!(read.target, None);
    assert_eq!(cache.code_pointer(address), None);

    // With an unsupported format, a successfully parsed table is partial.
    bytes.u32(LINKEDIT, 0);
    bytes.u16(LINKEDIT + 32 + 4 + 5 * 4 + 6, 0xffff);
    let cache = open(&scratch.write("unsupported", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    let read = cache.read_pointer(address).unwrap();
    assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
    assert!(read.target.is_none());
}

#[test]
fn incomplete_threaded_rebases_distinguish_unknown_from_plain_data() {
    let scratch = Scratch::new("incomplete-threaded");
    let mut bytes = Bytes(prelinked_kernelcache());
    let address = OLD_BASE + OLD_DATA + 16;
    let known = open(&scratch.write("known", &bytes.0));
    let plain = known.read_pointer(address).unwrap();
    assert_eq!(plain.provenance, PointerProvenance::NotAFixup);
    assert!(plain.target.is_none());

    // The first chain starts beyond the file. The second is still known.
    bytes.u32(OLD_THREAD_STARTS + 4, OLD_SIZE as u32);
    let partial = open(&scratch.write("partial", &bytes.0));
    assert_eq!(partial.status, Status::Partial);
    let missing = partial.read_pointer(address).unwrap();
    assert_eq!(missing.provenance, PointerProvenance::IncompleteFixups);
    assert!(missing.target.is_none());
    assert_eq!(missing.raw, plain.raw);
    let start = OLD_BASE + OLD_KMOD_INFO + 180;
    assert_eq!(
        partial.read_pointer(start).unwrap().provenance,
        PointerProvenance::ThreadedRebase
    );

    // Truncate the first section, __thread_starts, before its header ends.
    bytes.u64(32 + 72 + 40, 2);
    let unreadable = open(&scratch.write("unreadable", &bytes.0));
    assert!(matches!(
        unreadable.fixup_summary,
        zword::kernelcache::FixupSummary::Unreadable
    ));
    let read = unreadable.read_pointer(start).unwrap();
    assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
    assert!(read.target.is_none());
}

#[test]
fn repeated_threaded_rebases_keep_known_slots_but_leave_the_index_partial() {
    use zword::kernelcache::FixupSummary;

    let scratch = Scratch::new("overlapping-threaded");
    let mut bytes = Bytes(prelinked_kernelcache());
    // Replace the terminator with a third start at the first signed
    // sysent entry. Both original chains still reach their ends.
    bytes.u32(OLD_THREAD_STARTS + 12, (OLD_DATA + 24) as u32);
    let cache = open(&scratch.write("kc", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert!(matches!(
        &cache.fixup_summary,
        FixupSummary::Threaded {
            chain_count: 3,
            slot_count,
            auth_count,
            chains_cut: 0,
            warnings,
            ..
        } if *slot_count == SYSCALL_COUNT + 2
            && *auth_count == SYSCALL_COUNT / 2
            && warnings.len() == 1 && warnings[0].contains("overlap")
    ));
    let signed = cache.read_pointer(OLD_BASE + OLD_DATA + 24).unwrap();
    assert_eq!(signed.provenance, PointerProvenance::ThreadedRebase);
    assert_eq!(signed.target, Some(OLD_BASE + OLD_CODE + 4));
    assert_eq!(signed.auth.unwrap().diversity, 0x1001);
    let unknown = cache.read_pointer(OLD_BASE + OLD_DATA + 16).unwrap();
    assert_eq!(unknown.provenance, PointerProvenance::IncompleteFixups);
    assert_eq!(unknown.target, None);
}

#[test]
fn conflicting_threaded_slots_cannot_supply_observed_kmod_entry_points() {
    use zword::kernelcache::FixupSummary;

    let scratch = Scratch::new("conflicting-threaded");
    let mut bytes = Bytes(prelinked_kernelcache());
    // This additional start overlaps the first four bytes of kmod_start.
    bytes.u32(OLD_THREAD_STARTS + 12, (OLD_KMOD_INFO + 176) as u32);
    let cache = open(&scratch.write("kc", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert!(matches!(
        &cache.fixup_summary,
        FixupSummary::Threaded {
            slot_count: 0,
            auth_count: 0,
            warnings,
            ..
        } if warnings.iter().any(|w| w.contains("no slots retained"))
    ));
    for offset in [OLD_KMOD_INFO + 176, OLD_KMOD_INFO + 180, OLD_DATA + 24] {
        let read = cache.read_pointer(OLD_BASE + offset).unwrap();
        assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
        assert_eq!((read.target, read.auth), (None, None));
    }
    let analysis = kernel_symbols::analyze(&cache);
    assert_eq!(analysis.kexts[0].start, None);
    assert_eq!(analysis.kexts[0].stop, None);
    assert!(!analysis.names.iter().any(|name| {
        name.source == NameSource::KmodInfo && name.name.ends_with("::kmod_start")
    }));
}

#[test]
fn sysent_mach_traps_mig_and_kmod_are_named() {
    let scratch = Scratch::new("tables");
    let path = scratch.write("kc", &fileset_kernelcache());
    let cache = open(&path);
    let analysis = kernel_symbols::analyze(&cache);

    let sysent = analysis.syscalls.as_ref().expect("sysent located");
    assert_eq!(sysent.address, va(SYSENT));
    assert_eq!(sysent.entry_size, 24);
    assert_eq!(sysent.count, SYSCALL_COUNT);
    assert_eq!(sysent.reserved_handler, Some(va(ENOSYS)));
    assert_eq!(sysent.entries[3].arg_count, 3);
    // syscalls.master: 3 read, 59 execve, 197 mmap.
    assert_eq!(names_at(&analysis, va(SYSCALL_HANDLERS + 3 * 4)), ["_read"]);
    assert_eq!(
        names_at(&analysis, va(SYSCALL_HANDLERS + 59 * 4)),
        ["_execve"]
    );
    assert_eq!(
        names_at(&analysis, va(SYSCALL_HANDLERS + 197 * 4)),
        ["_mmap"]
    );
    assert_eq!(names_at(&analysis, va(ENOSYS)), ["_enosys"]);
    let read = analysis.name_at(va(SYSCALL_HANDLERS + 3 * 4)).unwrap();
    assert_eq!(read.source, NameSource::Sysent);
    assert_eq!(read.confidence, Confidence::InferredHigh);

    let traps = analysis
        .mach_traps
        .as_ref()
        .expect("mach_trap_table located");
    assert_eq!(traps.address, va(MACH_TRAPS));
    assert_eq!(traps.count, 128);
    assert_eq!(traps.invalid_handler, va(KERN_INVALID));
    // syscall_sw.c: 31 mach_msg_trap, 100 iokit_user_client_trap.
    assert_eq!(
        names_at(&analysis, va(TRAP_HANDLERS + 31 * 4)),
        ["_mach_msg_trap"]
    );
    assert_eq!(
        names_at(&analysis, va(TRAP_HANDLERS + 100 * 4)),
        ["_iokit_user_client_trap"]
    );

    assert_eq!(analysis.mig.len(), 2);
    let vm = analysis.mig.iter().find(|mig| mig.start == 4800).unwrap();
    assert_eq!(vm.address, va(MIG_VM_SUBSYSTEM));
    assert_eq!(vm.name.as_deref(), Some("mach_vm"));
    assert_eq!(vm.layout, "compact");
    assert_eq!(vm.routines.len(), MIG_VM_ROUTINES as usize);
    assert_eq!(vm.routines[2].stub, None);
    // mach_vm.defs: routine 11 is mach_vm_map.
    assert_eq!(
        names_at(&analysis, va(MIG_VM_STUBS + 11 * 4)),
        ["__Xmach_vm_map"]
    );
    let mig = analysis.mig.iter().find(|mig| mig.start == 3200).unwrap();
    assert_eq!(mig.address, va(MIG_SUBSYSTEM));
    assert_eq!((mig.start, mig.end), (3200, 3200 + MIG_ROUTINES));
    assert_eq!(mig.name.as_deref(), Some("mach_port"));
    assert_eq!(mig.layout, "classic");
    // mach_port.defs: routine 4 is mach_port_allocate.
    assert_eq!(
        names_at(&analysis, va(MIG_STUBS + 4 * 4)),
        ["__Xmach_port_allocate"]
    );
    assert_eq!(names_at(&analysis, va(MIG_SERVER)), ["_mach_port_server"]);

    let kmod = analysis
        .kexts
        .iter()
        .find(|entry| entry.bundle_id == KEXT_ID)
        .unwrap();
    assert_eq!(kmod.start, Some(va(KMOD_START)));
    assert_eq!(kmod.stop, Some(va(KMOD_STOP)));
    assert_eq!(kmod.name.as_deref(), Some(KEXT_ID));
    let start = analysis.name_at(va(KMOD_START)).unwrap();
    assert_eq!(start.name, format!("{KEXT_ID}::kmod_start"));
    assert_eq!(start.confidence, Confidence::Observed);
    assert_eq!(start.image.as_deref(), Some(KEXT_ID));
}

#[test]
fn mig_tables_keep_observed_names_and_require_valid_descriptors() {
    let scratch = Scratch::new("mig-ids");
    let mut bytes = Bytes(fileset_kernelcache());
    // Use the classic table for mach_host and the compact one for iokit.
    bytes.u32(MIG_SUBSYSTEM + 8, 200);
    bytes.u32(MIG_SUBSYSTEM + 12, 236);
    bytes.u32(MIG_VM_SUBSYSTEM + 8, 2800);
    bytes.u32(MIG_VM_SUBSYSTEM + 12, 2800 + MIG_VM_ROUTINES);
    // Make the host_info stub collide with the observed kmod start. Keep
    // the next link of this DYLD_CHAINED_PTR_64_KERNEL_CACHE pointer.
    let slot = MIG_SUBSYSTEM + 32 + 8;
    bytes.u32(slot, KMOD_START as u32);
    let path = scratch.write("kc", &bytes.0);
    let analysis = kernel_symbols::analyze(&open(&path));
    let observed = analysis.name_at(va(KMOD_START)).unwrap();
    assert_eq!(observed.source, NameSource::KmodInfo);
    assert_eq!(observed.confidence, Confidence::Observed);
    assert_eq!(observed.name, format!("{KEXT_ID}::kmod_start"));
    let inferred = analysis
        .names_in(va(KMOD_START), va(KMOD_START) + 1)
        .find(|name| name.source == NameSource::MigSubsystem)
        .unwrap();
    assert_eq!(inferred.name, "__Xhost_info");
    assert_eq!(inferred.confidence, Confidence::InferredHigh);
    let renamed = analysis.name_at(va(MIG_STUBS + 5 * 4)).unwrap();
    assert_eq!(renamed.name, "__Xmach_host_205");
    assert_eq!(renamed.confidence, Confidence::InferredMedium);
    // No code symbol for the missing stub at 2802.
    assert!(analysis.name_at(va(MIG_VM_STUBS + 2 * 4)).is_none());
    assert_eq!(
        names_at(&analysis, va(MIG_VM_STUBS + 16 * 4)),
        ["__Xio_service_close"]
    );

    // A known base cannot validate a stub pointing into non-code data.
    bytes.u32(slot, DATA_CONST as u32);
    let path = scratch.write("bad-stub", &bytes.0);
    let analysis = kernel_symbols::analyze(&open(&path));
    assert!(analysis.mig.iter().all(|s| s.start != 200));
    assert!(analysis.mig.iter().any(|s| s.start == 2800));
}

/// syscalls.master binds number 0 to `nosys`: its handler is named `_nosys`,
/// never `_syscall`, and a handler shared by two numbers (a configured-out
/// call) takes neither number's name.
#[test]
fn sysent_entry_zero_is_nosys_and_shared_handlers_stay_unnamed() {
    let scratch = Scratch::new("nosys");
    let mut bytes = fileset_kernelcache();
    // Point sysent[216] (open_dprotected_np) at sysent[0]'s handler: in a
    // DYLD_CHAINED_PTR_64_KERNEL_CACHE slot the target is bits 0..=29, an
    // offset from the collection base (== file offset in this fixture).
    let at = (SYSENT + 216 * 24) as usize;
    let raw = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let patched = (raw & !0x3fff_ffff) | SYSCALL_HANDLERS;
    bytes[at..at + 8].copy_from_slice(&patched.to_le_bytes());
    let path = scratch.write("kc", &bytes);
    let cache = open(&path);
    let analysis = kernel_symbols::analyze(&cache);
    let sysent = analysis.syscalls.as_ref().expect("sysent located");
    assert_eq!(sysent.entries[216].handler, va(SYSCALL_HANDLERS));
    assert_eq!(names_at(&analysis, va(SYSCALL_HANDLERS)), ["_nosys"]);
    // The unpatched fixture also names entry 0's own handler `_nosys`.
    let plain = scratch.write("kc-plain", &fileset_kernelcache());
    let analysis = kernel_symbols::analyze(&open(&plain));
    assert_eq!(names_at(&analysis, va(SYSCALL_HANDLERS)), ["_nosys"]);
    assert_eq!(
        names_at(&analysis, va(SYSCALL_HANDLERS + 216 * 4)),
        ["_open_dprotected_np"]
    );
}

#[test]
fn iokit_classes_vtables_and_cross_kext_stub() {
    let scratch = Scratch::new("iokit");
    let path = scratch.write("kc", &fileset_kernelcache());
    let cache = open(&path);
    let analysis = kernel_symbols::analyze(&cache);
    assert_eq!(analysis.metaclass_constructor, Some(va(METACLASS_CTOR)));
    let class = |name: &str| {
        analysis
            .classes
            .iter()
            .find(|class| class.name == name)
            .unwrap_or_else(|| panic!("class {name} found"))
    };
    let osobject = class("OSObject");
    assert_eq!(osobject.metaclass, va(META_OSOBJECT));
    assert_eq!(osobject.superclass, None);
    assert_eq!(osobject.size, 0x10);
    let ioservice = class("IOService");
    assert_eq!(ioservice.superclass.as_deref(), Some("OSObject"));
    assert_eq!(ioservice.size, 0x88);
    assert_eq!(ioservice.get_meta_class, Some(va(GETMETA_IOSERVICE)));
    assert_eq!(ioservice.vtable, Some(va(VTABLE_IOSERVICE + 16)));
    // The kext's class reaches the constructor through its stub and gets
    // its superclass metaclass through a GOT slot.
    let driver = class("MyDriver");
    assert_eq!(driver.superclass.as_deref(), Some("IOService"));
    assert_eq!(driver.size, 0x100);
    assert_eq!(driver.image.as_deref(), Some(KEXT_ID));
    assert_eq!(driver.vtable, Some(va(VTABLE_DRIVER + 16)));
    let driver_index = analysis
        .classes
        .iter()
        .position(|class| class.name == "MyDriver")
        .unwrap();
    let methods = analysis.vtable_methods(driver_index, 64);
    assert_eq!(driver.slot_count, 4);
    // Only the introduced or overridden slots are stored.
    assert_eq!(driver.methods.len(), 2);
    let slots: Vec<(&str, bool)> = methods
        .iter()
        .map(|method| (method.name.as_str(), method.inherited))
        .collect();
    assert_eq!(
        slots,
        [
            ("free", true),
            ("getMetaClass", false),
            ("init", true),
            ("start", false)
        ]
    );
    assert_eq!(
        methods[3].discriminator_match.as_deref(),
        Some(MANGLED_START)
    );
    // Each function is named once, by the class that introduces it.
    assert_eq!(names_at(&analysis, va(F_FREE)), ["OSObject::free"]);
    assert_eq!(
        names_at(&analysis, va(F_START_IOSERVICE)),
        ["IOService::start"]
    );
    assert_eq!(names_at(&analysis, va(F_START_DRIVER)), ["MyDriver::start"]);
    assert_eq!(
        names_at(&analysis, va(GETMETA_DRIVER)),
        ["MyDriver::getMetaClass"]
    );
    assert_eq!(
        analysis.name_at(va(META_DRIVER)).unwrap().name,
        "MyDriver::gMetaClass"
    );
    // The kext's stub reads as its kernel target.
    assert_eq!(
        names_at(&analysis, va(KEXT_STUB)),
        ["com.apple.kernel!__ZN11OSMetaClassC2EPKcPKS_j"]
    );
    // The panic format names its function, at low confidence only.
    let panic_name = analysis.name_at(va(PANIC_SITE)).unwrap();
    assert_eq!(panic_name.name, "vm_object_lock_fail");
    assert_eq!(panic_name.confidence, Confidence::InferredLow);
    assert_eq!(panic_name.source, NameSource::PanicString);

    // Callers of the constructor: two direct kernel calls and one kext call
    // through its stub.
    let callers = kernel_symbols::callers(&cache, va(METACLASS_CTOR), 64);
    let via_stub: Vec<_> = callers.iter().filter(|row| row.2.is_some()).collect();
    assert_eq!(callers.len(), 3, "{callers:x?}");
    assert_eq!(via_stub.len(), 1);
    assert_eq!(via_stub[0].2, Some(va(KEXT_STUB)));
    assert_eq!(cache.image_for(via_stub[0].0).unwrap().bundle_id, KEXT_ID);
}

#[test]
fn iokit_method_labels_require_unambiguous_ancestry() {
    let scratch = Scratch::new("iokit-lineage");
    let check = |bytes: Bytes| {
        let analysis = kernel_symbols::analyze(&open(&scratch.write("kc", &bytes.0)));
        let index = analysis
            .classes
            .iter()
            .position(|c| c.metaclass == va(META_DRIVER))
            .unwrap();
        let methods = analysis.vtable_methods(index, 4);
        assert_eq!(methods.len(), 4);
        assert_eq!(methods[3].name, "vmethod_3");
        assert_eq!(methods[3].pac_diversity, Some(discriminator(MANGLED_START)));
        assert!(methods[3].discriminator_match.is_none());
        let name = analysis.name_at(va(F_START_DRIVER)).unwrap();
        assert_eq!(name.source, NameSource::Vtable);
        assert_eq!(name.confidence, Confidence::InferredMedium);
    };
    let mut duplicate = Bytes(fileset_kernelcache());
    duplicate.put(DRIVER_NAME, b"IOService\0");
    check(duplicate);
    let mut cycle = Bytes(fileset_kernelcache());
    // The second constructor's superclass argument points back to MyDriver.
    let pc = KERNEL_INIT + 48;
    cycle.code(pc, &adrp_add(2, va(pc), va(META_DRIVER)));
    check(cycle);
    let mut conflict = Bytes(fileset_kernelcache());
    // Exchange two different, already present slot diversities. The
    // driver may claim neither label over the parent's contrary evidence.
    let first = (VTABLE_DRIVER + 16 + 4) as usize;
    let last = first + 3 * 8;
    for byte in 0..2 {
        conflict.0.swap(first + byte, last + byte);
    }
    let analysis = kernel_symbols::analyze(&open(&scratch.write("kc", &conflict.0)));
    let driver = analysis
        .classes
        .iter()
        .find(|c| c.name == "MyDriver")
        .unwrap();
    for slot in [0, 3] {
        let method = driver.methods.iter().find(|m| m.slot == slot).unwrap();
        assert_eq!(method.name, format!("vmethod_{slot}"));
        assert!(method.discriminator_match.is_none());
    }
}

#[test]
fn iokit_method_labels_keep_different_metadata_for_the_same_target() {
    let scratch = Scratch::new("iokit-slot-evidence");
    // Slot zero has the same target in OSObject, IOService and MyDriver.
    // Leave OSObject's known diversity in place and vary just the metadata
    // on the two derived slots. Zero and one are unknown in this dictionary.
    for (parent, child) in [(None, Some(0u16)), (Some(0u16), None), (Some(0), Some(1))] {
        let mut bytes = Bytes(fileset_kernelcache());
        for (table, diversity) in [(VTABLE_IOSERVICE, parent), (VTABLE_DRIVER, child)] {
            let at = table + 16;
            match diversity {
                Some(value) => bytes.put(at + 4, &value.to_le_bytes()),
                None => bytes.u64(at, kernel_cache_pointer(F_FREE, None, 2)),
            }
        }
        let cache = open(&scratch.write("kc", &bytes.0));
        let analysis = kernel_symbols::analyze(&cache);
        for (meta, table, expected) in [
            (META_IOSERVICE, VTABLE_IOSERVICE, parent),
            (META_DRIVER, VTABLE_DRIVER, child),
        ] {
            let index = analysis
                .classes
                .iter()
                .position(|c| c.metaclass == va(meta))
                .unwrap();
            let method = &analysis.vtable_methods(index, 1)[0];
            assert_eq!(method.target, va(F_FREE));
            assert_eq!(method.slot_address, va(table + 16));
            assert_eq!(method.pac_diversity, expected);
            assert!(!method.inherited);
            assert!(method.discriminator_match.is_none());
            if meta == META_DRIVER {
                assert_eq!(method.name, "vmethod_0");
            }
        }
    }
}

#[test]
fn iokit_method_labels_reject_a_key_moved_across_plain_overrides() {
    let scratch = Scratch::new("iokit-moved-key");
    let mut bytes = Bytes(fileset_kernelcache());
    // OSObject has a known free at slot zero and a plain slot two.
    // IOService borrows the free label through a plain entry. MyDriver
    // repeats that plain entry but carries the free key on slot two.
    let source = (VTABLE_OSOBJECT + 16 + 4) as usize;
    let moved = (VTABLE_DRIVER + 16 + 2 * 8 + 4) as usize;
    bytes.0.copy_within(source..source + 2, moved);
    for table in [VTABLE_IOSERVICE, VTABLE_DRIVER] {
        bytes.u64(table + 16, kernel_cache_pointer(F_FREE, None, 2));
    }
    let last = VTABLE_OSOBJECT + 16 + 2 * 8;
    bytes.u64(
        last,
        kernel_cache_pointer(F_INIT, None, (VTABLE_IOSERVICE + 16 - last) / 4),
    );
    bytes.u64(
        VTABLE_IOSERVICE + 16 + 2 * 8,
        kernel_cache_pointer(F_INIT, None, 2),
    );
    let analysis = kernel_symbols::analyze(&open(&scratch.write("kc", &bytes.0)));
    let methods = |meta| {
        let i = analysis
            .classes
            .iter()
            .position(|c| c.metaclass == va(meta))
            .unwrap();
        analysis.vtable_methods(i, 4)
    };
    let parent = methods(META_IOSERVICE);
    assert_eq!(parent[0].name, "free");
    assert!(parent[0].pac_diversity.is_none());
    assert!(parent[0].discriminator_match.is_none());
    let child = methods(META_DRIVER);
    assert_eq!(child.len(), 4);
    assert_eq!(child[0].target, parent[0].target);
    assert_eq!(child[2].pac_diversity, Some(discriminator(MANGLED_FREE)));
    for index in [0, 2] {
        assert_eq!(child[index].name, format!("vmethod_{index}"));
        assert!(!child[index].inherited);
        assert!(child[index].discriminator_match.is_none());
    }
}

#[test]
fn iokit_method_labels_respect_a_plain_ancestor_getter() {
    let scratch = Scratch::new("iokit-plain-getter");
    let mut bytes = Bytes(fileset_kernelcache());
    // Keep the getters independently identifiable while removing their
    // diversities. Neither ancestor carries the start key anywhere now.
    for (table, getter) in [
        (VTABLE_OSOBJECT, GETMETA_OSOBJECT),
        (VTABLE_IOSERVICE, GETMETA_IOSERVICE),
    ] {
        bytes.u64(table + 16 + 8, kernel_cache_pointer(getter, None, 2));
    }
    bytes.u64(
        VTABLE_IOSERVICE + 16 + 3 * 8,
        kernel_cache_pointer(F_START_IOSERVICE, None, 0),
    );
    // Switch the driver's getter and start entries without moving the
    // chain links. The new start position contradicts both ancestor getters.
    let first = (VTABLE_DRIVER + 16 + 8) as usize;
    let last = first + 2 * 8;
    for byte in 0..6 {
        bytes.0.swap(first + byte, last + byte);
    }
    let analysis = kernel_symbols::analyze(&open(&scratch.write("kc", &bytes.0)));
    let i = analysis
        .classes
        .iter()
        .position(|c| c.metaclass == va(META_DRIVER))
        .unwrap();
    let methods = analysis.vtable_methods(i, 4);
    assert_eq!(methods[1].target, va(F_START_DRIVER));
    assert_eq!(methods[1].pac_diversity, Some(discriminator(MANGLED_START)));
    assert!(methods[1].discriminator_match.is_none());
    assert_eq!(methods[1].name, "vmethod_1");
    assert_eq!(methods[3].name, "getMetaClass");
    assert_eq!(
        analysis.name_at(va(GETMETA_DRIVER)).unwrap().source,
        NameSource::OsMetaClass
    );
}

fn iokit_call(bytes: &mut Bytes, pc: u64, meta: u64, name: u64, target: u64) {
    bytes.code(pc, &adrp_add(0, va(pc), va(meta)));
    bytes.code(pc + 8, &adrp_add(1, va(pc + 8), va(name)));
    bytes.code(
        pc + 16,
        &[
            mov_x_zero(2),
            movz_w(3, 16),
            bl(va(pc + 24), va(target)),
            RET,
        ],
    );
}

/// Three constructor calls meet the identification threshold exactly. The
/// third name's NUL is the very last byte in the read-execute literal pool.
fn iokit_text_fixture() -> Bytes {
    let mut text = segment_command(
        "__TEXT",
        BASE,
        0x1000,
        0,
        0x1000,
        5,
        &[("__cstring", va(0x7e0), 0x2c), ("__text", va(0x400), 0x200)],
    );
    text[72 + 64..72 + 68].copy_from_slice(&2u32.to_le_bytes()); // S_CSTRING_LITERALS
    let data = segment_command("__DATA", va(0x1000), 0x1000, 0x1000, 0x1000, 3, &[]);
    let mut bytes = Bytes(mach_header(2, &[text, data]));
    bytes.0.resize(0x2000, 0);
    bytes.put(0x7e0, b"%s: failure\0");
    bytes.put(0x7f0, b"assertHelper\0");
    bytes.put(0x800, b"IOA\0IOB\0IOC\0IOD\0");
    for i in 0..3 {
        iokit_call(
            &mut bytes,
            0x400 + i * 0x20,
            0x1000 + i * 0x100,
            0x800 + i * 4,
            0x500,
        );
    }
    bytes.u32(0x500, RET);
    // Panic inference must not acquire the exception for class literals.
    bytes.code(0x540, &[PACIBSP]);
    bytes.code(0x544, &adrp_add(0, va(0x544), va(0x7e0)));
    bytes.code(0x54c, &adrp_add(1, va(0x54c), va(0x7f0)));
    bytes.code(0x554, &[bl(va(0x554), va(0x580)), RET]);
    bytes.u32(0x580, RET);
    bytes
}

#[test]
fn iokit_infers_names_from_typed_literals_inside_executable_text() {
    let scratch = Scratch::new("iokit-text");
    let cache = open(&scratch.write("kc", &iokit_text_fixture().0));
    assert!(cache.is_executable(va(0x800)));
    let analysis = kernel_symbols::analyze(&cache);
    assert_eq!(analysis.metaclass_constructor, Some(va(0x500)));
    assert_eq!(analysis.classes.len(), 3);
    for (index, name) in ["IOA", "IOB", "IOC"].into_iter().enumerate() {
        let meta = analysis.name_at(va(0x1000 + index as u64 * 0x100)).unwrap();
        assert_eq!(meta.name, format!("{name}::gMetaClass"));
        assert_eq!(meta.source, NameSource::OsMetaClass);
        assert_eq!(meta.confidence, Confidence::InferredHigh);
    }
    assert!(analysis.name_at(va(0x540)).is_none());
}

#[test]
fn iokit_rejects_ambiguous_untyped_and_unterminated_executable_literals() {
    let scratch = Scratch::new("iokit-invalid-text");
    const POOL: u64 = 32 + 72;
    const CODE: u64 = POOL + 80;
    const DATA: u64 = CODE + 80;
    for (reason, at, value) in [
        ("wrong section", POOL, 0),
        ("wrong segment", POOL + 16, 0),
        ("wrong parent", 32 + 8, 0),
        ("writable text", 32 + 60, 7),
        ("high VM mapping", 32 + 68, 1),
        ("regular data", POOL + 64, 0),
        ("instructions", POOL + 64, 0x8000_0002),
        ("offset mismatch", POOL + 48, 0x7e1),
        ("NUL outside section", POOL + 40, 0x2b),
        ("identifier after section", 0x44c, add_imm(1, 1, 0x80c)),
        ("section exceeds segment", POOL + 40, 0x900),
        ("overflowing section size", POOL + 44, u32::MAX),
        ("partially file-backed section", 32 + 48, 0x80b),
        ("overlapping code", CODE + 32, va(0x7fa) as u32),
        ("interior mapping", DATA + 24, va(0x7fa) as u32),
        ("aliased file bytes", DATA + 40, 0x7fa),
    ] {
        let mut bytes = iokit_text_fixture();
        bytes.u32(at, value);
        let analysis = kernel_symbols::analyze(&open(&scratch.write("kc", &bytes.0)));
        assert!(analysis.classes.is_empty(), "{reason}");
        assert_eq!(analysis.metaclass_constructor, None, "{reason}");
    }
}

#[test]
fn iokit_requires_executable_calls_and_distinct_mapped_metaclasses() {
    let scratch = Scratch::new("iokit-votes");
    let run = |bytes: &Bytes| kernel_symbols::analyze(&open(&scratch.write("kc", &bytes.0)));
    const CODE: u64 = 32 + 72 + 80;
    const DATA: u64 = CODE + 80;
    let mut bytes = iokit_text_fixture();
    bytes.u64(DATA + 48, 0); // All three objects are in zero-fill storage.
    assert_eq!(run(&bytes).classes.len(), 3);

    for (reason, at, word) in [
        ("null object", 0x404, mov_x_zero(0)),
        ("duplicate object", 0x404, add_imm(0, 0, 0x100)),
        ("unmapped object", 0x400, adrp(0, va(0x400), va(0x3000))),
        ("read-only object", DATA + 60, 1),
    ] {
        let mut bytes = iokit_text_fixture();
        bytes.u32(at, word);
        let analysis = run(&bytes);
        assert_eq!(analysis.metaclass_constructor, None, "{reason}");
        assert!(analysis.classes.is_empty(), "{reason}");
    }
    // The first BL itself is in a typed literal section.
    let mut bytes = iokit_text_fixture();
    bytes.u64(CODE + 32, va(0x418));
    bytes.u64(CODE + 40, 4);
    bytes.u32(CODE + 48, 0x418);
    bytes.u32(CODE + 64, 2);
    assert_eq!(run(&bytes).metaclass_constructor, None);

    // Literal pool, writable data, unmapped space and executable zero-fill.
    for target in [0x800, 0x1000, 0x2000, 0x3000] {
        let mut bytes = iokit_text_fixture();
        let extra = segment_command("__TEXT_EXEC", va(0x3000), 0x1000, 0, 0, 5, &[]);
        bytes.put(DATA + 72, &extra);
        bytes.u32(16, 3);
        bytes.u32(20, (DATA + 72 + 72 - 32) as u32);
        for i in 0..3 {
            let pc = 0x418 + i * 0x20;
            bytes.u32(pc, bl(va(pc), va(target)));
        }
        let analysis = run(&bytes);
        assert_eq!(analysis.metaclass_constructor, None, "{target:x}");
        assert!(analysis.classes.is_empty(), "{target:x}");
        assert!(analysis.name_at(va(target)).is_none(), "{target:x}");
    }
}

#[test]
fn equally_supported_iokit_constructors_use_the_lower_address() {
    let scratch = Scratch::new("iokit-tie");
    let mut bytes = iokit_text_fixture();
    bytes.put(0x1800, b"IOD\0IOE\0IOF\0");
    for i in 0..3 {
        iokit_call(
            &mut bytes,
            0x480 + i * 0x20,
            0x1300 + i * 0x100,
            0x1800 + i * 4,
            0x510,
        );
    }
    bytes.u32(0x510, RET);
    let analysis = kernel_symbols::analyze(&open(&scratch.write("kc", &bytes.0)));
    assert_eq!(analysis.metaclass_constructor, Some(va(0x500)));
    assert_eq!(analysis.classes.len(), 6);
}

/// Split-cache interfaces can be packed to just the header, __LINKEDIT
/// and LC_SYMTAB, with the next kext replacing the third command.
fn packed_interface() -> Vec<u8> {
    let info = format!(
        "<dict><key>_PrelinkInfoDictionary</key><array>\
         <dict><key>CFBundleIdentifier</key><string>com.example.interface</string>\
         <key>OSKernelResource</key><true/>\
         <key>_PrelinkKmodInfo</key><integer>0</integer>\
         <key>_PrelinkInterfaceUUID</key><data>AAAAAAAAAAAAAAAAAAAAAA==</data>\
         <key>_PrelinkExecutableSourceAddr</key><integer>{}</integer></dict>\
         <dict><key>CFBundleIdentifier</key><string>com.example.code</string>\
         <key>_PrelinkExecutableSourceAddr</key><integer>{}</integer></dict>\
         </array></dict>",
        va(0x1000),
        va(0x1080)
    );
    let mut bytes = mach_header(
        2,
        &[
            segment_command("__PRELINK_TEXT", va(0x1000), 0x1000, 0x1000, 0x1000, 1, &[]),
            segment_command(
                "__PRELINK_INFO",
                va(0x2000),
                0x1000,
                0x2000,
                0x1000,
                1,
                &[("__info", va(0x2000), info.len() as u64)],
            ),
        ],
    );
    bytes.resize(0x1000, 0);
    let mut symtab = vec![0; 24];
    symtab[..4].copy_from_slice(&2u32.to_le_bytes());
    symtab[4..8].copy_from_slice(&24u32.to_le_bytes());
    let mut interface = mach_header(
        0xb,
        &[
            segment_command("__LINKEDIT", 0, 64, 0x1000, 64, 1, &[]),
            symtab,
            vec![0; 24],
        ],
    );
    interface.truncate(128);
    bytes.extend(interface);
    bytes.extend(mach_header(
        0xb,
        &[segment_command(
            "__TEXT_EXEC",
            va(0x1800),
            16,
            0x1800,
            16,
            5,
            &[],
        )],
    ));
    bytes.resize(0x2000, 0);
    bytes.extend(info.as_bytes());
    bytes.resize(0x3000, 0);
    bytes
}

#[test]
fn split_interfaces_keep_metadata_without_borrowing_the_next_header() {
    let scratch = Scratch::new("packed-interface");
    let bytes = packed_interface();
    let cache = open(&scratch.write("kc", &bytes));
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.images.len(), 3);
    let interface = cache.image_by_bundle("com.example.interface").unwrap();
    assert_eq!(interface.status, Status::Partial);
    assert_eq!(interface.header_file_offset, Some(0x1000));
    assert!(interface.warnings[0].contains("metadata only"));
    assert!(interface.macho.is_none());
    assert!(interface.segments.is_empty());
    assert!(cache.image_symbols(interface).unwrap().is_empty());
    let code = cache.image_for(va(0x1800)).unwrap();
    assert_eq!(code.bundle_id, "com.example.code");
    assert_eq!(code.status, Status::Complete);
    assert_eq!(cache.executable_ranges(), &[(va(0x1800), va(0x1810))]);

    // Neither the plist marker nor a neighboring header alone suffices.
    let key = b"_PrelinkInterfaceUUID";
    let marker = bytes.windows(key.len()).position(|b| b == key).unwrap();
    for at in [marker, 0x1000 + 32 + 8, 0x1000 + 104, 0x1080] {
        let mut damaged = bytes.clone();
        damaged[at] ^= 1;
        let cache = open(&scratch.write("damaged", &damaged));
        assert_eq!(cache.images[1].status, Status::Failed, "at {at:#x}");
        assert!(cache.images[1].macho.is_none());
    }
}

/// Two merged modules in reverse plist order, a classic embedded kext,
/// and a codeless entry. Both tables and the kmod entry points are rebased.
fn merged_cache() -> Vec<u8> {
    merged_cache_with_id("first")
}

fn merged_cache_with_id(first_id: &str) -> Vec<u8> {
    let plist = format!(
        "<dict><key>_PrelinkInfoDictionary</key><array>\
         <dict><key>CFBundleIdentifier</key><string>second</string>\
         <key>ModuleIndex</key><integer>1</integer></dict>\
         <dict><key>CFBundleIdentifier</key><string>codeless</string></dict>\
         <dict><key>CFBundleIdentifier</key><string>classic</string>\
         <key>_PrelinkExecutableLoadAddr</key><integer>{}</integer></dict>\
         <dict><key>CFBundleIdentifier</key><string>{first_id}</string>\
         <key>ModuleIndex</key><integer>0</integer></dict>\
         </array></dict>",
        va(0x1800)
    );
    let mut bytes = mach_header(
        2,
        &[
            segment_command(
                "__TEXT",
                BASE,
                0x1000,
                0,
                0x1000,
                1,
                &[("__thread_starts", va(0x800), 36)],
            ),
            segment_command(
                "__TEXT_EXEC",
                va(0x1000),
                0x1000,
                0x1000,
                0x1000,
                5,
                &[("__text", va(0x1000), 0x200)],
            ),
            segment_command("__DATA", va(0x2000), 0x1000, 0x2000, 0x1000, 3, &[]),
            segment_command(
                "__PRELINK_INFO",
                va(0x3000),
                0x1000,
                0x3000,
                0x1000,
                1,
                &[
                    ("__kmod_info", va(0x3000), 16),
                    ("__kmod_start", va(0x3010), 24),
                    ("__info", va(0x3100), plist.len() as u64),
                ],
            ),
        ],
    );
    bytes.resize(0x1800, 0);
    bytes.extend(mach_header(0xb, &[]));
    bytes.resize(0x4000, 0);
    bytes[0x3100..0x3100 + plist.len()].copy_from_slice(plist.as_bytes());
    for at in [0x2008, 0x2108] {
        bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
    }
    bytes[0x2010..0x2015].copy_from_slice(b"other");
    for (i, (slot, target)) in [
        (0x20b4u32, 0x1010),
        (0x20bc, 0x1014),
        (0x3000, 0x2000),
        (0x3008, 0x2100),
        (0x3010, 0x1000),
        (0x3018, 0x1100),
        (0x3020, 0x1200),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x804 + i * 4;
        bytes[at..at + 4].copy_from_slice(&slot.to_le_bytes());
        let slot = slot as usize;
        bytes[slot..slot + 8].copy_from_slice(&threaded_slot(va(target), None, 0).to_le_bytes());
    }
    bytes[0x820..0x824].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes
}

#[test]
fn merged_prelink_uses_module_indices_and_resolved_half_open_ranges() {
    use zword::kernelcache::Evidence;
    let scratch = Scratch::new("merged-prelink");
    let cache = open(&scratch.write("kc", &merged_cache()));
    assert_eq!(cache.status, Status::Complete, "{:?}", cache.warnings);
    assert_eq!(cache.images.len(), 4);
    assert!(cache.image_by_bundle("codeless").is_none());
    let classic = cache.image_by_bundle("classic").unwrap();
    assert_eq!(classic.header_file_offset, Some(0x1800));
    assert!(classic.macho.is_some());
    let first = cache.image_by_bundle("first").unwrap();
    assert_eq!(first.evidence, Evidence::MergedPrelink);
    assert_eq!(first.kmod_info, Some(va(0x2000)));
    assert_eq!(first.header_file_offset, None);
    assert!(first.macho.is_none());
    assert_eq!(
        first.executable_ranges().collect::<Vec<_>>(),
        [(va(0x1000), va(0x1100))]
    );
    assert_eq!(cache.image_for(va(0x10ff)).unwrap().bundle_id, "first");
    assert_eq!(cache.image_for(va(0x1100)).unwrap().bundle_id, "second");
    assert_eq!(
        cache.image_for(va(0x11ff)).unwrap().kmod_info,
        Some(va(0x2100))
    );
    assert!(cache.image_for(va(0x1200)).unwrap().kernel);
}

#[test]
fn a_conflicting_merged_record_does_not_name_another_modules_code() {
    let scratch = Scratch::new("merged-entry-points");
    let mut bytes = merged_cache();
    let good = kernel_symbols::analyze(&open(&scratch.write("kc", &bytes)));
    assert!(names_at(&good, va(0x1010)).contains(&"first::kmod_start"));
    assert!(names_at(&good, va(0x1014)).contains(&"first::kmod_stop"));

    // Start now points into the second module or inside an instruction.
    // Stop still looks plausible, but neither function is safe to name.
    for target in [va(0x1110), va(0x1011)] {
        bytes[0x20b4..0x20bc].copy_from_slice(&threaded_slot(target, None, 0).to_le_bytes());
        let cache = open(&scratch.write("damaged", &bytes));
        assert_eq!(cache.pointer_target(va(0x20b4)), Some(target));
        let analysis = kernel_symbols::analyze(&cache);
        let entry = analysis
            .kexts
            .iter()
            .find(|kext| kext.bundle_id == "first")
            .unwrap();
        assert_eq!(entry.kmod_info, va(0x2000));
        assert_eq!((entry.start, entry.stop), (None, None));
        assert!(names_at(&analysis, va(0x2000)).contains(&"first::kmod_info"));
        assert!(!names_at(&analysis, target).contains(&"first::kmod_start"));
        assert!(!names_at(&analysis, va(0x1014)).contains(&"first::kmod_stop"));
    }
}

#[test]
fn merged_ownership_does_not_amplify_or_truncate_bad_bundle_ids() {
    let scratch = Scratch::new("merged-invalid-id");
    for id in ["", " ", "first\nsecond", &"x".repeat(129)] {
        let cache = open(&scratch.write("kc", &merged_cache_with_id(id)));
        assert_eq!(cache.status, Status::Partial);
        assert!(
            cache
                .warnings
                .iter()
                .any(|warning| warning.contains("bundle identifier"))
        );
        assert_eq!(cache.images.len(), 3);
        assert!(cache.image_for(va(0x1000)).unwrap().kernel);
        assert_eq!(cache.image_for(va(0x1100)).unwrap().bundle_id, "second");
    }
    let limit = "x".repeat(128);
    let cache = open(&scratch.write("kc", &merged_cache_with_id(&limit)));
    assert_eq!(cache.status, Status::Complete);
    assert_eq!(cache.image_for(va(0x1000)).unwrap().bundle_id, limit);
}

#[test]
fn merged_tables_without_the_module_dictionary_are_partial() {
    let scratch = Scratch::new("merged-no-info");
    let mut bytes = merged_cache();
    let info = b"__info";
    let at = bytes.windows(info.len()).position(|v| v == info).unwrap();
    bytes[at] = b'!';
    let cache = open(&scratch.write("kc", &bytes));
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.images.len(), 1);
    assert!(
        cache
            .warnings
            .iter()
            .any(|message| message.contains("__PRELINK_INFO,__info"))
    );
}

#[test]
fn bad_merged_tables_keep_plist_evidence_without_assigning_code() {
    let scratch = Scratch::new("merged-invalid");
    let original = merged_cache();
    let index = b"<integer>1</integer>";
    let index_at = original
        .windows(index.len())
        .position(|v| v == index)
        .unwrap()
        + 9;
    let table = b"__kmod_start";
    let table_at = original
        .windows(table.len())
        .position(|v| v == table)
        .unwrap();
    let text = b"__TEXT_EXEC";
    let text_at = original
        .windows(text.len())
        .position(|v| v == text)
        .unwrap();
    for (at, replacement, has_info) in [
        (text_at + 52, 1, true),   // non-executable merged segment
        (table_at, b'!', true),    // missing table
        (table_at + 40, 16, true), // missing sentinel
        (table_at + 48, 0, true),  // wrong section file offset
        (0x3018, 1, true),         // unaligned arm64 address
        (index_at, b'0', false),   // duplicate slot
        (index_at, b'9', false),   // out of range
        (0x2008, 2, false),        // wrong kmod_info version
        (0x80c, 4, false),         // __kmod_info slot is not on a thread
        (0x3019, 0x10, true),      // reversed or empty interval
        (0x3021, 0x13, true),      // last bound past __text
        (0x20b5, 0x11, true),      // start points into another module
    ] {
        let mut bytes = original.clone();
        bytes[at] = replacement;
        let cache = open(&scratch.write("kc", &bytes));
        assert_eq!(cache.status, Status::Partial, "at {at:#x}");
        let id = if at == index_at { "second" } else { "first" };
        let image = cache.image_by_bundle(id).unwrap();
        assert_eq!(image.status, Status::Partial, "at {at:#x}");
        assert!(!image.warnings.is_empty());
        assert_eq!(image.kmod_info.is_some(), has_info, "at {at:#x}");
        let analysis = kernel_symbols::analyze(&cache);
        let part = analysis
            .parts
            .iter()
            .find(|p| p.name == "kmod_info")
            .unwrap();
        assert_eq!(part.status, Status::Partial, "at {at:#x}");
        assert!(image.segments.is_empty());
        assert_eq!(
            cache.image_by_bundle("classic").unwrap().status,
            Status::Complete
        );
    }
}

#[test]
fn prelinked_threaded_kernel_resolves_rebases_and_kexts() {
    let scratch = Scratch::new("prelinked");
    let path = scratch.write("kc", &prelinked_kernelcache());
    let cache = open(&path);
    assert_eq!(cache.layout, Layout::Prelinked);
    let ids: Vec<&str> = cache
        .images
        .iter()
        .map(|image| image.bundle_id.as_str())
        .collect();
    // The codeless kext has no executable and is not an image.
    assert_eq!(ids, ["com.apple.kernel", OLD_KEXT_ID]);
    let kext = cache.image_by_bundle(OLD_KEXT_ID).unwrap();
    assert_eq!(kext.version.as_deref(), Some("2.5"));
    assert_eq!(kext.load_address, Some(OLD_BASE + OLD_PRELINK_TEXT));
    assert_eq!(kext.prelink_executable_size, Some(0x2000));
    // Plain threaded rebase: the unslid target.
    let read = cache.read_pointer(OLD_BASE + OLD_DATA).unwrap();
    assert_eq!(read.provenance, PointerProvenance::ThreadedRebase);
    assert_eq!(read.target, Some(OLD_BASE + OLD_CODE));
    // Authenticated: header + offset, key IA, diversity 0x1001, addrDiv.
    let read = cache.read_pointer(OLD_BASE + OLD_DATA + 24).unwrap();
    assert_eq!(read.target, Some(OLD_BASE + OLD_CODE + 4));
    let auth = read.auth.unwrap();
    assert_eq!(
        (auth.key, auth.diversity, auth.address_diversity),
        (0, 0x1001, true)
    );
    let analysis = kernel_symbols::analyze(&cache);
    let sysent = analysis.syscalls.as_ref().unwrap();
    assert_eq!(sysent.address, OLD_BASE + OLD_DATA);
    assert_eq!(sysent.count, SYSCALL_COUNT);
    assert_eq!(names_at(&analysis, OLD_BASE + OLD_CODE + 4 * 4), ["_write"]);
    let kmod = &analysis.kexts[0];
    assert_eq!(kmod.start, Some(OLD_BASE + OLD_PRELINK_TEXT + 0x1000));
}

#[test]
fn prelink_info_segment_offset_past_four_gib_is_not_truncated() {
    let scratch = Scratch::new("prelink-info-offset");
    let mut bytes = Bytes(fileset_kernelcache());
    // The second outer command: __PRELINK_INFO, here without its __info
    // section and at a 64-bit file offset whose low half is the plist's.
    let command = 32 + 72;
    bytes.put(command + 72, b"__other\0\0\0\0\0\0\0\0\0");
    bytes.u64(command + 40, PRELINK_INFO + (1 << 32));
    let cache = open(&scratch.write("kc", &bytes.0));
    assert_eq!(cache.status, Status::Partial);
    assert!(
        cache
            .warnings
            .iter()
            .any(|w| w.contains("prelink info segment file offset 0x100004000")),
        "{:?}",
        cache.warnings
    );
}

#[test]
fn intel_prelinked_kexts_keep_the_lenient_command_reader() {
    use zword::kernelcache::CPU_TYPE_X86_64;

    let scratch = Scratch::new("intel-prelinked");
    let mut bytes = Bytes(prelinked_kernelcache());
    // An x86-64 prelinked kernel (MH_EXECUTE, not a fileset) whose kext
    // declares eight command bytes past its last command.
    bytes.u32(4, CPU_TYPE_X86_64);
    bytes.u32(OLD_PRELINK_TEXT + 4, CPU_TYPE_X86_64);
    let declared = u32::from_le_bytes(
        bytes.0[OLD_PRELINK_TEXT as usize + 20..][..4]
            .try_into()
            .unwrap(),
    );
    bytes.u32(OLD_PRELINK_TEXT + 20, declared + 8);
    let cache = open(&scratch.write("kc", &bytes.0));
    assert_eq!(cache.layout, Layout::Prelinked);
    let kext = cache.image_by_bundle(OLD_KEXT_ID).unwrap();
    assert!(kext.macho.is_some(), "{:?}", kext.warnings);
    assert_ne!(kext.status, Status::Failed);
    assert!(
        kext.segments
            .iter()
            .any(|segment| segment.name == "__TEXT_EXEC"),
        "{:?}",
        kext.segments
    );
}

#[test]
fn prelinked_kmod_info_distinguishes_null_from_unreadable_records() {
    let scratch = Scratch::new("kmod-address");
    let original = format!("0x{:x}", OLD_BASE + OLD_KMOD_INFO);
    for (address, expected) in [
        (0, Status::Complete),
        (u64::MAX, Status::Partial),
        (OLD_BASE + OLD_SIZE - 188, Status::Partial),
    ] {
        let mut bytes = prelinked_kernelcache();
        let field = bytes
            .windows(original.len())
            .position(|value| value == original.as_bytes())
            .unwrap();
        bytes[field..field + original.len()]
            .copy_from_slice(format!("0x{address:016x}").as_bytes());
        let cache = open(&scratch.write("kc", &bytes));
        let image = cache.image_by_bundle(OLD_KEXT_ID).unwrap();
        assert_eq!(image.kmod_info, Some(address));
        let analysis = kernel_symbols::analyze(&cache);
        assert!(analysis.kexts.is_empty());
        assert!(
            !analysis
                .names
                .iter()
                .any(|n| n.source == NameSource::KmodInfo)
        );
        let part = analysis
            .parts
            .iter()
            .find(|p| p.name == "kmod_info")
            .unwrap();
        assert_eq!(part.status, expected);
    }
}

#[test]
fn im4p_lzfse_and_complzss_open_the_same_collection() {
    let scratch = Scratch::new("im4p");
    let plain = fileset_kernelcache();
    let mut lzfse = Vec::new();
    lzfse_rust::encode_bytes(&plain, &mut lzfse).unwrap();
    let wrapped_lzfse = scratch.write("kc.lzfse.im4p", &im4p(&lzfse, Some(plain.len())));
    let wrapped_lzss = scratch.write("kc.lzss.im4p", &im4p(&complzss(&plain), None));
    let store = scratch.store();
    for path in [&wrapped_lzfse, &wrapped_lzss] {
        let opened = kernel_query::open(&store, path).unwrap();
        assert!(opened.img4.is_some());
        assert_eq!(fs::read(&opened.raw_path).unwrap(), plain);
        assert_eq!(opened.cache.images.len(), 2);
    }
    // A second open reuses the decoded child.
    let again = kernel_query::open(&store, &wrapped_lzfse).unwrap();
    assert_eq!(again.img4.unwrap()["reused"], true);
}

#[test]
fn im4p_decode_record_does_not_alias_a_changed_middle() -> anyhow::Result<()> {
    let scratch = Scratch::new("im4p-decode-middle");
    let mut plain = fileset_kernelcache();
    plain.resize(3 * 1024 * 1024, 0xa5);
    let wrapper = im4p(&complzss(&plain), None);
    assert!(wrapper.len() > 2 * 1024 * 1024 + 1);
    let input = scratch.write("large-kernel.im4p", &wrapper);
    let store = scratch.store();
    let first = kernel_query::open(&store, &input)?;
    assert_eq!(fs::read(&first.raw_path)?, plain);

    let mut changed = wrapper.clone();
    changed[wrapper.len() / 2] ^= 1;
    assert_eq!(&changed[..1 << 20], &wrapper[..1 << 20]);
    assert_eq!(
        &changed[changed.len() - (1 << 20)..],
        &wrapper[wrapper.len() - (1 << 20)..]
    );
    fs::write(&input, changed)?;
    // The changed compressed payload may fail its checksum. It must never
    // return the earlier decoded kernel with `reused: true`.
    if let Ok(second) = kernel_query::open(&store, &input) {
        assert_eq!(second.img4.unwrap()["reused"], false);
    }
    Ok(())
}

#[test]
fn im4p_legacy_record_without_a_verified_child_is_redecoded() -> anyhow::Result<()> {
    let scratch = Scratch::new("im4p-legacy-record");
    let plain = fileset_kernelcache();
    let input = scratch.write("kernel.im4p", &im4p(&complzss(&plain), None));
    let store = scratch.store();
    let first = kernel_query::open(&store, &input)?;
    assert_eq!(fs::read(&first.raw_path)?, plain);

    let record_path = store
        .join("kernel-inputs")
        .join(format!("{}.json", store::hash_file(&input)?));
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&record_path)?)?;
    record.as_object_mut().unwrap().remove("snapshot_id");
    let wrong = scratch.write("wrong-decoded", &vec![0xff; plain.len()]);
    record["raw_path"] = serde_json::json!(wrong.display().to_string());
    fs::write(&record_path, serde_json::to_vec(&record)?)?;

    let second = kernel_query::open(&store, &input)?;
    assert_eq!(second.img4.unwrap()["reused"], false);
    assert_eq!(fs::read(&second.raw_path)?, plain);
    Ok(())
}

#[test]
fn queries_page_and_filter_by_kext() {
    let scratch = Scratch::new("query");
    let path = scratch.write("kc", &fileset_kernelcache());
    let store = scratch.store();
    let options = |kext: Option<&str>, query: Option<&str>| QueryOptions {
        kext: kext.map(str::to_owned),
        query: query.map(str::to_owned),
        address: None,
        offset: 0,
        limit: Some(8),
    };
    let result = kernel_query::query(&store, &path, View::Syscalls, &options(None, None)).unwrap();
    assert_eq!(result["result"]["count"], SYSCALL_COUNT);
    assert_eq!(result["result"]["page"]["returned"], 8);
    assert_eq!(result["result"]["page"]["next_offset"], 8);
    let result =
        kernel_query::query(&store, &path, View::Classes, &options(Some(KEXT_ID), None)).unwrap();
    let rows = result["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "MyDriver");
    // The second query reads the saved analysis.
    assert_eq!(result["analysis_reused"], true);
    let result = kernel_query::query(
        &store,
        &path,
        View::Find,
        &options(None, Some("_mach_msg_trap")),
    )
    .unwrap();
    assert_eq!(result["result"]["exact"], true);
    assert_eq!(
        result["result"]["page"]["rows"][0]["address"],
        format!("0x{:x}", va(TRAP_HANDLERS + 31 * 4))
    );
    let result = kernel_query::query(
        &store,
        &path,
        View::Callers,
        &options(Some(KEXT_ID), Some(&format!("0x{:x}", va(METACLASS_CTOR)))),
    )
    .unwrap();
    let rows = result["result"]["page"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["via_stub"], format!("0x{:x}", va(KEXT_STUB)));
    assert!(
        kernel_query::query(&store, &path, View::Kexts, &options(Some("no.such"), None)).is_err()
    );
}

#[test]
fn kext_selection_feeds_one_call_analysis() {
    let scratch = Scratch::new("onecall");
    let path = scratch.write("kc", &fileset_kernelcache());
    let store = scratch.store();
    let (binary_id, view) = kernel_query::kext_binary_id(&store, &path, KEXT_ID, 1 << 30).unwrap();
    assert_eq!(binary_id.len(), 64);
    assert_eq!(view["fileset_view"]["ordinal"], 1);
    // The kext's sweep is durable and resumable through the generic sweep.
    let mut events = Vec::new();
    let options = kernel_query::SweepOptions {
        kexts: vec![KEXT_ID.to_owned()],
        workers: Some(1),
        max_input_bytes: 1 << 30,
        ..Default::default()
    };
    let result = kernel_query::sweep_all(&store, &path, &options, &mut |row| {
        events.push(row.status.clone())
    })
    .unwrap();
    assert_eq!(result["images"], 1);
    assert_eq!(result["kexts"][0]["bundle_id"], KEXT_ID);
    assert!(result["candidates"].as_u64().unwrap() >= 1);
    assert_eq!(result["pending"], 0);
    // Running again only reads the saved state back.
    let again = kernel_query::sweep_all(&store, &path, &options, &mut |_| {}).unwrap();
    assert_eq!(again["complete"], result["complete"]);
}

#[test]
fn wrapped_kext_reuses_the_verified_decoded_snapshot() -> anyhow::Result<()> {
    let scratch = Scratch::new("direct-im4p");
    let raw = fileset_kernelcache();
    let mut compressed = Vec::new();
    lzfse_rust::encode_bytes(&raw, &mut compressed)?;
    let input = scratch.write("kernel.im4p", &im4p(&compressed, Some(raw.len())));
    let raw_input = scratch.write("raw-kernel", &raw);
    let max = raw.len() as u64;

    let expected = kernel_query::kext_binary_id(&scratch.0.join("raw"), &raw_input, KEXT_ID, max)?;
    let store = scratch.store();
    let decoded = kernel_query::kext_binary_id(&store, &input, KEXT_ID, max)?;
    assert_eq!(expected.0, decoded.0);
    let parent = decoded.1["collection_binary_id"].as_str().unwrap();
    let saved = zword::store::open_snapshot(&store, parent)?;
    assert_eq!(fs::read(&saved)?, raw);
    assert!(!store.join("objects").join(parent).is_file());
    let opened = kernel_query::open(&store, &input)?;
    assert_eq!(opened.raw_path.canonicalize()?, saved.canonicalize()?);
    assert_eq!(opened.img4.unwrap()["reused"], true);
    let reopened = kernel_query::kext_binary_id(&store, &input, KEXT_ID, max)?;
    assert_eq!(reopened.0, decoded.0);
    assert!(kernel_query::kext_binary_id(&store, &input, KEXT_ID, max - 1).is_err());

    let legacy = scratch.0.join("legacy");
    let prior = kernel_query::open(&legacy, &input)?;
    assert!(prior.raw_path.is_file());
    assert_eq!(
        kernel_query::kext_binary_id(&legacy, &input, KEXT_ID, max)?.0,
        decoded.0
    );
    Ok(())
}

#[test]
fn selecting_a_kernel_with_empty_reservations_keeps_the_whole_image() {
    let scratch = Scratch::new("kernel-reservations");
    let store = scratch.store();
    let mut bytes = mach_header(
        2,
        &[
            segment_command("__TEXT", va(0), 0x1000, 0, 0x1000, 5, &[]),
            segment_command("__PRELINK_TEXT", va(0x1000), 0, 0x1000, 0, 1, &[]),
            segment_command("__PRELINK_INFO", va(0x1000), 0, 0x1000, 0, 1, &[]),
        ],
    );
    bytes.resize(0x1000, 0);
    for (name, input, note) in [
        (
            "kernel",
            bytes,
            "the standalone kernel is analyzed as one image",
        ),
        (
            "prelinked",
            prelinked_kernelcache(),
            "a prelinked kernelcache is analyzed as one image; addresses of every kext are valid",
        ),
    ] {
        let path = scratch.write(name, &input);
        let select = || kernel_query::kext_binary_id(&store, &path, "com.apple.kernel", 1 << 30);
        let first = select().unwrap();
        assert_eq!(first, select().unwrap());
        let (id, view) = first;
        assert_eq!(view["collection_binary_id"], id);
        assert_eq!(view["kext"], "com.apple.kernel");
        assert_eq!(view["note"], note);
        assert!(view.get("fileset_view").is_none());
        let snapshot = store::open_snapshot(&store, &id).unwrap();
        assert_eq!(fs::read(snapshot).unwrap(), input);
    }
}

/// The kernel member opens although its LC_UNIXTHREAD pc lies outside the
/// collection, and its function index carries the kernelcache names with
/// their confidence and source.
#[test]
fn kernel_member_index_carries_inferred_names() {
    let scratch = Scratch::new("kernel-index");
    let path = scratch.write("kc", &fileset_kernelcache());
    let store = scratch.store();
    let (binary_id, _) =
        kernel_query::kext_binary_id(&store, &path, "com.apple.kernel", 1 << 30).unwrap();
    let snapshot = zword::store::open_snapshot(&store, &binary_id).unwrap();
    let zword::lookup::OpenedImage::Image(image) = zword::lookup::open_image(&snapshot, |path| {
        zword::native_view::ImageSource::resolve_in_store(&store, path)
    })
    .unwrap() else {
        panic!("kernel member is a native image");
    };
    assert_eq!(image.info.entry, None);
    let index = zword::function_index::build(&store, &binary_id, &snapshot, &image).unwrap();
    let names = index.names_exact("_mach_msg_trap");
    assert_eq!(names.len(), 1);
    let name = index.name(names.start);
    assert_eq!(name.address, va(TRAP_HANDLERS + 31 * 4));
    // Confidence and source are kept apart from the detail (demangled
    // text), which name queries match.
    assert_eq!(name.detail, None);
    assert_eq!(name.inferred_from, Some("inferred_high; mach_trap_table"));
    for (contains, text) in [
        (false, "inferred_high; mach_trap_table"),
        (true, "; mach_trap_table"),
        (true, "inferred_high"),
    ] {
        let query = zword::function_index::NameQuery {
            text: text.to_owned(),
            contains,
            ignore_case: false,
        };
        assert!(
            index.search(&query).is_empty(),
            "{text:?} matches a name's provenance"
        );
    }
    assert!(index.at_entry(va(TRAP_HANDLERS + 31 * 4)).is_some());
    // Names of the kext are not in the kernel's index.
    assert!(index.names_exact("MyDriver::start").is_empty());
}

#[test]
fn hostile_kernelcache_mutations_fail_explicitly() {
    let scratch = Scratch::new("hostile");
    let good = fileset_kernelcache();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..96 {
        let mut bytes = good.clone();
        match round % 4 {
            // Truncation anywhere.
            0 => bytes.truncate((next() % bytes.len() as u64) as usize),
            // Corrupt load commands.
            1 => {
                for _ in 0..8 {
                    let at = 32 + (next() % 0x600) as usize;
                    bytes[at] = next() as u8;
                }
            }
            // Corrupt the fixup chains and their starts.
            2 => {
                for _ in 0..16 {
                    let at = (LINKEDIT + next() % 0x80) as usize;
                    bytes[at] = next() as u8;
                    let at = (DATA_CONST + next() % 0x10000) as usize;
                    bytes[at] = next() as u8;
                }
            }
            // Corrupt the plist.
            _ => {
                for _ in 0..16 {
                    let at = (PRELINK_INFO + next() % 0x300) as usize;
                    bytes[at] = next() as u8;
                }
            }
        }
        let path = scratch.write("mutated", &bytes);
        if let Ok(cache) = Kernelcache::open(&path) {
            let analysis = kernel_symbols::analyze(&cache);
            assert!(analysis.names.len() < 1 << 20);
        }
    }
}

#[test]
fn a_panic_name_printed_by_two_functions_names_neither() {
    // A copy of the panic-site function 0x40 bytes later, in the same page
    // (so its ADRP/ADD pairs still address the same strings) with its BL
    // re-encoded: two functions now print `vm_object_lock_fail`, as an
    // inlined helper's panic does in each function it was inlined into.
    // The name says which helper panicked, not which function holds the
    // call, so neither function is named from it.
    const COPY: u64 = PANIC_SITE + 0x40;
    let mut bytes = fileset_kernelcache();
    let site = PANIC_SITE as usize;
    let words: Vec<u32> = bytes[site..site + 8 * 4]
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    assert_eq!(words[7], RETAB, "the panic-site function is eight words");
    assert!(
        bytes[COPY as usize..COPY as usize + 0x20]
            .iter()
            .all(|&byte| byte == 0)
    );
    for (index, word) in words.iter().enumerate() {
        let pc = COPY + index as u64 * 4;
        let word = if index == 6 {
            bl(va(pc), va(PANIC))
        } else {
            *word
        };
        bytes[pc as usize..pc as usize + 4].copy_from_slice(&word.to_le_bytes());
    }
    let scratch = Scratch::new("shared-panic");
    let path = scratch.write("kc", &bytes);
    let analysis = kernel_symbols::analyze(&open(&path));
    for function in [PANIC_SITE, COPY] {
        assert!(
            !names_at(&analysis, va(function)).contains(&"vm_object_lock_fail"),
            "{function:#x}: {:?}",
            names_at(&analysis, va(function))
        );
    }
    assert!(
        !analysis
            .names
            .iter()
            .any(|name| name.source == NameSource::PanicString),
        "no panic-string name is given"
    );
    let part = analysis
        .parts
        .iter()
        .find(|part| part.name == "panic_strings")
        .unwrap();
    assert_eq!(
        part.detail.as_deref(),
        Some("0 low-confidence names; 1 names left out because several functions print them")
    );
}

/// Security review H4: `__PRELINK_TEXT` declaring 2^62 bytes and no prelink
/// plist. The header scan stepped 4 KiB at a time over the declared size
/// (2^50 steps), every address counted as file-backed and read errors were
/// ignored, so `open` never returned. The mapping is now clamped to the
/// file and the scan stops at the first address the file does not hold.
#[test]
fn prelink_text_declaring_more_than_the_file_is_scanned_to_the_file_end() {
    let scratch = Scratch::new("huge-prelink-text");
    let mut bytes = mach_header(
        2,
        &[segment_command(
            "__PRELINK_TEXT",
            BASE,
            1 << 62,
            0,
            1 << 62,
            5,
            &[],
        )],
    );
    bytes.resize(0x8000, 0);
    let path = scratch.write("kc", &bytes);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let opened = Kernelcache::open(&path).map(|cache| {
            (
                cache.status,
                cache.images.len(),
                cache.file_offset(BASE + 0x7ff0),
                cache.file_offset(BASE + 0x8000),
            )
        });
        let _ = sender.send(opened.map_err(|error| format!("{error:#}")));
    });
    let opened = receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the header scan ends with the file, not with the declared size");
    let (status, images, inside, outside) = opened.expect("opens");
    assert_eq!(status, Status::Partial);
    assert_eq!(images, 1, "only the kernel itself");
    assert_eq!(inside, Some(0x7ff0));
    assert_eq!(outside, None, "an address past the file is not file-backed");
}

/// Security review H9: fileset entries that all name one embedded Mach-O
/// with large load commands. Each image is bounded on its own (16 MiB of
/// commands); the collection had no total, so 16,384 entries retained that
/// many copies of the parsed segments. 48 entries of about 1 MiB here: the
/// images inside the 32 MiB budget are read, the others are listed as
/// failed with the reason, and the collection is partial.
#[test]
fn fileset_entries_sharing_one_large_header_stop_at_the_command_budget() {
    let scratch = Scratch::new("shared-header");
    let embedded_at = 0x10000u64;
    let entries = 48usize;
    let sections: Vec<(&str, u64, u64)> = vec![("__s", BASE, 0); 4096];
    let big_segment = segment_command("__BIG", BASE, 0x1000, 0, 0x1000, 1, &sections);
    let embedded = mach_header(
        0xb,
        &[big_segment.clone(), big_segment.clone(), big_segment],
    );
    let embedded_commands = embedded.len() as u64 - 32;
    assert!(embedded_commands > 900_000);

    let mut commands = vec![segment_command(
        "__TEXT",
        BASE,
        0x200000,
        0,
        0x200000,
        1,
        &[],
    )];
    for index in 0..entries {
        commands.push(fileset_entry(
            &format!("com.example.kext{index}"),
            BASE + embedded_at,
            embedded_at,
        ));
    }
    let mut bytes = mach_header(0xc, &commands);
    assert!(bytes.len() < embedded_at as usize);
    bytes.resize(embedded_at as usize, 0);
    bytes.extend(embedded);
    bytes.resize(0x200000, 0);
    let path = scratch.write("kc", &bytes);

    let cache = open(&path);
    assert_eq!(cache.images.len(), entries, "every entry is listed");
    let read = cache
        .images
        .iter()
        .filter(|image| image.status == Status::Complete)
        .count();
    let expected = ((32u64 << 20) / embedded_commands) as usize;
    assert_eq!(read, expected, "images read inside the 32 MiB budget");
    assert!(read < entries);
    let refused = &cache.images[entries - 1];
    assert_eq!(refused.status, Status::Failed);
    assert!(refused.segments.is_empty());
    assert!(
        refused.warnings.iter().any(|w| w.contains("budget")),
        "{:?}",
        refused.warnings
    );
    assert_eq!(cache.status, Status::Partial);
    assert!(
        cache
            .warnings
            .iter()
            .any(|w| w.contains("load commands in total")),
        "{:?}",
        cache.warnings
    );
}
