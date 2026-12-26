use std::{
    fs::{self, File},
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result};
use zip::{ZipWriter, write::SimpleFileOptions};
use zword::artifact::{ArtifactKind, inspect_page, kind, materialize_zip_entry};

#[test]
fn interrupted_zip_is_rejected_without_changing_saved_members() -> Result<()> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "zword-parser-inputs-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&root)?;
    let scratch = Scratch(root);

    let archive = scratch.0.join("sample.zip");
    let truncated = scratch.0.join("unfinished.zip");
    let saved = scratch.0.join("saved");
    let payload = b"sample archive note\n";
    let mut zip = ZipWriter::new(File::create(&archive)?);
    zip.start_file("note.txt", SimpleFileOptions::default())?;
    zip.write_all(payload)?;
    drop(zip.finish()?);

    let complete = inspect_page(&archive, 0, 1)?
        .archive
        .context("expected archive inventory")?;
    assert_eq!(complete.total_entries, 1);
    assert_eq!(complete.entries[0].name, "note.txt");
    let member = materialize_zip_entry(&archive, 0, &saved, 64)?;
    assert_eq!(fs::read(&member.path)?, payload);

    // Model a truncated copy of this ordinary ZIP. The leading member remains
    // intact, but the final end-of-central-directory record is incomplete.
    let bytes = fs::read(&archive)?;
    fs::write(&truncated, &bytes[..bytes.len() - 4])?;
    assert_eq!(kind(&truncated)?, ArtifactKind::Zip);
    assert!(inspect_page(&truncated, 0, 1).is_err());
    assert!(materialize_zip_entry(&truncated, 0, &saved, 64).is_err());

    let staging = saved.join(".zword-generated-tmp");
    let mut published = 0;
    for entry in fs::read_dir(&saved)? {
        let entry = entry?;
        if entry.path() == staging {
            assert!(entry.file_type()?.is_dir());
        } else {
            assert_eq!(
                fs::canonicalize(entry.path())?,
                fs::canonicalize(&member.path)?
            );
            assert!(entry.file_type()?.is_file());
            published += 1;
        }
    }
    assert_eq!(published, 1);
    assert!(staging.is_dir());
    let staged: Vec<_> = fs::read_dir(&staging)?.collect::<std::io::Result<_>>()?;
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].file_name(), ".generated-admission.lock");
    assert!(staged[0].file_type()?.is_file());
    assert_eq!(fs::read(&member.path)?, payload);
    let reopened = materialize_zip_entry(&archive, 0, &saved, 64)?;
    assert_eq!(reopened.sha256, member.sha256);
    assert_eq!(reopened.path, member.path);
    Ok(())
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

mod common;

use common::corpus;
use zword::{
    analysis::{self, Limits},
    discovery::{self, DiscoveryLimits, DiscoveryStatus},
    image::Image,
};

fn scratch(label: &str) -> Scratch {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "zword-parser-inputs-{label}-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&root).unwrap();
    Scratch(root)
}

const SMALL_DISCOVERY: DiscoveryLimits = DiscoveryLimits {
    max_candidates: 64,
    max_instructions: 2_000,
    max_scan_bytes: 4_096,
};

/// `LC_ENCRYPTION_INFO_64` with a nonzero `cryptid` marks `cryptsize` file
/// bytes at `cryptoff` as FairPlay ciphertext (mach-o/loader.h). Those bytes
/// must never be decoded as instructions.
#[test]
fn fairplay_encrypted_macho_text_is_unsupported_and_never_decoded() -> Result<()> {
    let scratch = scratch("fairplay");
    let entry = corpus::MACHO_TEXT_VM + corpus::MACHO_CODE_OFFSET as u64;

    // The fixture encrypts file bytes 0x400..0x800, which hold `__text`.
    let encrypted = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, Some(1));
    let command = encrypted
        .encryption_command
        .context("fixture has no command")?;
    assert_eq!(
        &encrypted.bytes[command..command + 4],
        &0x2c_u32.to_le_bytes()
    );
    let path = scratch.0.join("encrypted.macho");
    fs::write(&path, &encrypted.bytes)?;

    let image = Image::open(&path)?;
    let encryption = image
        .info
        .encryption
        .clone()
        .context("no encryption state")?;
    assert_eq!(encryption.status, "unsupported");
    assert_eq!(encryption.cryptid, 1);
    assert_eq!((encryption.file_offset, encryption.size), (0x400, 0x400));
    assert_eq!(image.info.entry, Some(entry));
    assert!(image.is_encrypted_address(entry));
    assert!(image.is_encrypted_address(corpus::MACHO_TEXT_VM + 0x7ff));
    // The Mach-O header and load commands precede `cryptoff` and stay clear.
    assert!(!image.is_encrypted_address(corpus::MACHO_TEXT_VM));
    assert!(!image.is_encrypted_address(corpus::MACHO_TEXT_VM + 0x3ff));
    assert!(!image.is_encrypted_address(corpus::MACHO_TEXT_VM + 0x800));
    assert!(!image.is_executable_address(entry));
    let error = image.read_code(entry, 16).unwrap_err().to_string();
    assert!(
        error.contains("unsupported") && error.contains("encrypted"),
        "{error}"
    );
    // The ciphertext is still observable as raw mapped bytes.
    assert_eq!(
        image.read_mapped_bytes(entry, 4)?.bytes,
        corpus::AARCH64_CODE[..4]
    );
    assert!(
        analysis::analyze_function(
            &image,
            entry,
            Limits {
                max_instructions: 64,
                max_blocks: 16
            }
        )
        .is_err()
    );
    let found = discovery::discover(&image, SMALL_DISCOVERY);
    assert_ne!(found.status, DiscoveryStatus::Complete);
    assert_eq!(found.decoded_instructions, 0, "{found:?}");
    assert!(
        found
            .warnings
            .iter()
            .any(|warning| warning.contains("cryptid 1")),
        "{:?}",
        found.warnings
    );

    // `inspect` reports the same state without failing the request.
    let info = inspect_page(&path, 0, 1)?;
    assert_eq!(info.kind, ArtifactKind::MachO);
    let status = info
        .image_status
        .context("inspect has no explicit image state")?;
    assert_eq!(status.status, "unsupported");
    assert!(status.reason.contains("cryptid 1"), "{}", status.reason);
    let json = serde_json::to_value(info.image.context("no image layout")?)?;
    assert_eq!(json["encryption"]["status"], "unsupported");

    // A zero `cryptid` means the range is not encrypted: nothing changes.
    let clear = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, Some(0));
    let path = scratch.0.join("clear.macho");
    fs::write(&path, &clear.bytes)?;
    let image = Image::open(&path)?;
    assert!(image.info.encryption.is_none());
    assert!(image.is_executable_address(entry));
    assert_eq!(image.read_code(entry, 4)?, corpus::AARCH64_CODE[..4]);
    let json = serde_json::to_value(&image.info)?;
    assert!(json.get("encryption").is_none());
    let found = discovery::discover(&image, SMALL_DISCOVERY);
    assert!(found.decoded_instructions > 0);
    assert!(inspect_page(&path, 0, 1)?.image_status.is_none());

    // Inside a universal binary the range moves with the slice offset.
    let x86 = corpus::macho(corpus::CPU_X86_64, 3, &corpus::X86_64_CODE, None).bytes;
    let fat = corpus::fat_macho(&[
        (corpus::CPU_X86_64, 3, &x86),
        (corpus::CPU_ARM64, 0, &encrypted.bytes),
    ]);
    let path = scratch.0.join("encrypted.fat");
    fs::write(&path, fat)?;
    let (image, slice) = Image::open_macho_slice(&path, 1)?;
    assert_eq!(slice.offset, 0x2000);
    let encryption = image
        .info
        .encryption
        .clone()
        .context("no slice encryption")?;
    assert_eq!((encryption.file_offset, encryption.size), (0x2400, 0x400));
    assert!(image.read_code(entry, 16).is_err());
    let (clear_slice, _) = Image::open_macho_slice(&path, 0)?;
    assert!(clear_slice.info.encryption.is_none());
    assert_eq!(clear_slice.read_code(entry, 4)?, corpus::X86_64_CODE[..4]);
    Ok(())
}

#[test]
fn selected_encrypted_macho_address_is_unsupported_without_publishing_code() -> Result<()> {
    use std::path::Path;
    use zword::{
        decompile::DecompilationStatus,
        lookup,
        native_preview::{PreviewLimits, preview_native_entry, preview_native_function},
        native_view,
        onecall::{self, DecompileOptions, Session, Subject},
        store,
    };

    let scratch = scratch("selected-encrypted-macho");
    let entry = corpus::MACHO_TEXT_VM + corpus::MACHO_CODE_OFFSET as u64;
    let encrypted = scratch.0.join("encrypted.macho");
    let clear = scratch.0.join("clear.macho");
    for (path, cryptid) in [(&encrypted, 1), (&clear, 0)] {
        let layout = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, Some(cryptid));
        fs::write(path, &layout.bytes)?;
    }

    let decompile = |path: &Path,
                     root: &Path,
                     options: DecompileOptions|
     -> Result<(serde_json::Value, String)> {
        let snapshot = store::snapshot_input(path, root, 4096)?;
        let open = || {
            let image = lookup::open_image(&snapshot.path, |path| {
                native_view::ImageSource::resolve_in_store(root, path)
            })?;
            Ok((snapshot.path.clone(), image))
        };
        // The tests ask what one call says of the range, not how long it takes.
        let mut session = Session::new(root, &snapshot.binary_id, &open);
        session.budget = onecall::Budget::unbounded();
        let result = onecall::decompile(&session, &Subject::Address(entry), options)?;
        Ok((result, snapshot.binary_id))
    };
    let assert_encryption_reason = |reason: &str| {
        assert!(reason.contains("encrypted Mach-O range"), "{reason}");
        assert!(reason.contains("cryptid 1"), "{reason}");
        assert!(
            reason.contains("0x400") && reason.contains("1024"),
            "{reason}"
        );
    };

    for (name, options) in [
        ("indexed", DecompileOptions::default()),
        (
            "table-first",
            DecompileOptions {
                tables_first: true,
                ..DecompileOptions::default()
            },
        ),
        (
            "assumed",
            DecompileOptions {
                assume_entry: true,
                ..DecompileOptions::default()
            },
        ),
    ] {
        let root = scratch.0.join(name);
        let (result, binary_id) = decompile(&encrypted, &root, options)?;
        assert_eq!(result["status"], "unsupported", "{name}: {result}");
        assert_encryption_reason(result["message"].as_str().context("missing reason")?);
        for key in ["graph", "decompilation", "pseudocode", "lines"] {
            assert!(result[key].is_null(), "{name}: {key}: {result}");
        }
        assert_eq!(
            store::saved_function_count(&root, &binary_id, 8)?,
            (0, false)
        );
    }

    let clear_store = scratch.0.join("clear");
    let (result, binary_id) = decompile(
        &clear,
        &clear_store,
        DecompileOptions {
            assume_entry: true,
            ..DecompileOptions::default()
        },
    )?;
    assert!(
        matches!(result["status"].as_str(), Some("complete" | "partial")),
        "{result}"
    );
    assert_eq!(result["address_match"], "assumed_entry");
    assert!(
        result["pseudocode"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "{result}"
    );
    let pin = result["graph"]["artifact_id"]
        .as_str()
        .context("missing clear graph pin")?;
    let page =
        store::read_function_page_artifact(&clear_store, &binary_id, entry, 0, 1, Some(pin))?;
    assert_eq!(page.address, entry);
    assert_eq!(page.blocks[0].instructions[0].bytes, "fd7bbfa9");

    let preview_store = scratch.0.join("preview");
    let limits = PreviewLimits::default();
    for preview in [
        preview_native_entry(&encrypted, &preview_store, 4096, limits)?,
        preview_native_function(&encrypted, &preview_store, 4096, entry, limits)?,
    ] {
        assert_eq!(preview.status, DecompilationStatus::Unsupported);
        assert_encryption_reason(
            preview
                .message
                .as_deref()
                .context("missing preview reason")?,
        );
        assert!(preview.graph_status.is_none());
        assert!(preview.lines.is_empty());
        assert!(preview.observed.is_empty());
    }
    let preview = preview_native_function(&clear, &preview_store, 4096, entry, limits)?;
    assert!(matches!(
        preview.status,
        DecompilationStatus::Complete | DecompilationStatus::Partial
    ));
    assert_eq!(
        preview
            .observed
            .first()
            .context("missing instruction")?
            .address,
        entry
    );
    assert!(!preview_store.join("objects").exists());
    Ok(())
}

/// The ELF reader loads each section, symbol and string table with one read
/// of at most 8 MiB. A larger string table used to surface as an "invalid ELF
/// string section" diagnostic that blamed the image. It is a limit of the
/// reader and must be reported as one, with the result marked partial.
#[test]
fn elf_symbol_metadata_budget_exhaustion_is_reported_as_partial() -> Result<()> {
    let scratch = scratch("symbol-budget");
    let limits = DiscoveryLimits {
        max_candidates: 64,
        max_instructions: 2_000,
        max_scan_bytes: 0,
    };
    let code = [0xc3_u8; 16];
    let base = corpus::ELF_BASE + corpus::ELF_TEXT_OFFSET as u64;

    // Nine function symbols whose names total nine mebibytes of `.strtab`.
    let long: Vec<_> = (0..9_u64)
        .map(|index| (format!("{index}{}", "n".repeat(1 << 20)), index, 1))
        .collect();
    let layout = corpus::elf64(62, &code, &long, Vec::new(), false);
    assert!(layout.bytes.len() > 9 << 20);
    let path = scratch.0.join("large-strtab.elf");
    fs::write(&path, &layout.bytes)?;
    let found = discovery::discover(&Image::open(&path)?, limits);
    assert_eq!(found.status, DiscoveryStatus::Partial);
    let diagnostic = found
        .warnings
        .iter()
        .find(|warning| warning.contains("metadata read budget"))
        .with_context(|| format!("no budget diagnostic in {:?}", found.warnings))?;
    assert!(diagnostic.contains("8 MiB per table"), "{diagnostic}");
    // No name was read, and none is invented.
    assert!(
        found
            .candidates
            .iter()
            .all(|candidate| candidate.name.is_none())
    );

    // The same symbols with short names are all read and nothing is reported.
    let short: Vec<_> = (0..9_u64)
        .map(|index| (format!("function_{index}"), index, 1))
        .collect();
    let layout = corpus::elf64(62, &code, &short, Vec::new(), false);
    let path = scratch.0.join("small-strtab.elf");
    fs::write(&path, &layout.bytes)?;
    let found = discovery::discover(&Image::open(&path)?, limits);
    let names: Vec<_> = found
        .candidates
        .iter()
        .filter_map(|candidate| candidate.name.clone())
        .collect();
    assert_eq!(
        names,
        short
            .iter()
            .map(|symbol| symbol.0.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        !found
            .warnings
            .iter()
            .any(|warning| warning.contains("ELF symbol")),
        "{:?}",
        found.warnings
    );

    // A function symbol whose `st_name` points past `.strtab` keeps its
    // observed address, has no name, and is counted in a diagnostic.
    let mut damaged = layout.bytes.clone();
    let third = layout.symtab + 3 * 24; // Elf64_Sym is 24 bytes; entry 0 is null
    damaged[third..third + 4].copy_from_slice(&0x00ff_ffff_u32.to_le_bytes());
    let path = scratch.0.join("bad-name-offset.elf");
    fs::write(&path, &damaged)?;
    let found = discovery::discover(&Image::open(&path)?, limits);
    assert_eq!(found.status, DiscoveryStatus::Partial);
    assert!(
        found.warnings.iter().any(|warning| warning
            == "ELF symbol names are partial: 1 function symbol name(s) were not read because their string table offsets are invalid"),
        "{:?}",
        found.warnings
    );
    let unnamed: Vec<_> = found
        .candidates
        .iter()
        .filter(|candidate| candidate.name.is_none())
        .map(|candidate| candidate.address)
        .collect();
    assert_eq!(unnamed, [base + 2]);
    assert_eq!(found.candidates.len(), 9);
    Ok(())
}

/// A file with a native executable magic and unparseable headers is an
/// unsupported artifact, not a failed inspection request.
#[test]
fn inspect_reports_unparseable_native_images_as_unsupported() -> Result<()> {
    let scratch = scratch("unparseable");
    let elf = corpus::elf_sectionless(true, false, 62, &corpus::X86_64_CODE);
    let pe = corpus::pe(true, 0x8664, &corpus::X86_64_CODE).bytes;
    let macho = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, None).bytes;
    let mut bad_class = elf.clone();
    bad_class[4] = 9; // EI_CLASS is neither ELFCLASS32 nor ELFCLASS64
    let mut far_load = elf.clone();
    far_load[72..80].copy_from_slice(&u64::MAX.to_le_bytes()); // p_offset
    let mut bad_pe = pe.clone();
    bad_pe[0x3c..0x40].copy_from_slice(&0xffff_fff0_u32.to_le_bytes()); // e_lfanew
    let mut bad_macho = macho.clone();
    bad_macho[20..24].copy_from_slice(&u32::MAX.to_le_bytes()); // sizeofcmds
    let mut bad_fat = corpus::fat_macho(&[(corpus::CPU_ARM64, 0, &macho)]);
    bad_fat[4..8].copy_from_slice(&3000_u32.to_be_bytes()); // nfat_arch past EOF
    let cases: [(&str, Vec<u8>, ArtifactKind); 9] = [
        ("elf-magic-only", b"\x7fELF".to_vec(), ArtifactKind::Elf),
        (
            "elf-truncated-header",
            elf[..40].to_vec(),
            ArtifactKind::Elf,
        ),
        ("elf-bad-class", bad_class, ArtifactKind::Elf),
        ("elf-load-past-eof", far_load, ArtifactKind::Elf),
        ("pe-magic-only", b"MZ".to_vec(), ArtifactKind::Pe),
        ("pe-bad-lfanew", bad_pe, ArtifactKind::Pe),
        (
            "macho-magic-only",
            b"\xcf\xfa\xed\xfe".to_vec(),
            ArtifactKind::MachO,
        ),
        ("macho-bad-commands", bad_macho, ArtifactKind::MachO),
        ("fat-table-past-eof", bad_fat, ArtifactKind::MachO),
    ];
    for (name, bytes, expected_kind) in cases {
        let path = scratch.0.join(name);
        fs::write(&path, bytes)?;
        assert!(
            name.starts_with("fat") || Image::open(&path).is_err(),
            "{name} is unexpectedly parseable"
        );
        let info =
            inspect_page(&path, 0, 4).with_context(|| format!("inspect failed hard for {name}"))?;
        assert_eq!(info.kind, expected_kind, "{name}");
        assert!(info.image.is_none() && info.fat.is_none(), "{name}");
        let status = info
            .image_status
            .with_context(|| format!("{name} has no explicit state"))?;
        assert_eq!(status.status, "unsupported", "{name}");
        assert!(!status.reason.is_empty(), "{name}");
    }

    // A parseable image reports its layout and no unavailable state.
    let path = scratch.0.join("valid.elf");
    fs::write(&path, &elf)?;
    let info = inspect_page(&path, 0, 4)?;
    assert!(info.image.is_some() && info.image_status.is_none());
    // A missing file is still a request error, not an artifact state.
    assert!(inspect_page(&scratch.0.join("absent"), 0, 4).is_err());
    Ok(())
}

/// A code read that starts in clear bytes just before `cryptoff` must stop at
/// the first ciphertext byte. Callers decode whole chunks, so a read that ran
/// on would hand ciphertext to the instruction decoder.
#[test]
fn code_reads_stop_at_the_first_encrypted_byte() -> Result<()> {
    let scratch = scratch("fairplay-boundary");
    let encrypted = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, Some(1));
    let path = scratch.0.join("encrypted.macho");
    fs::write(&path, &encrypted.bytes)?;
    let image = Image::open(&path)?;
    // `__TEXT` maps file offset 0 at MACHO_TEXT_VM and the fixture encrypts
    // file bytes 0x400..0x800, so 0x3f0 is 16 clear bytes before `cryptoff`.
    let before = corpus::MACHO_TEXT_VM + 0x3f0;
    assert!(image.is_executable_address(before));
    let clear = image.read_code(before, 64)?;
    assert_eq!(clear, encrypted.bytes[0x3f0..0x400]);
    assert_eq!(image.read_code(before + 15, 4_096)?.len(), 1);
    // Clear bytes after the range are read in full, up to the segment end.
    let after = corpus::MACHO_TEXT_VM + 0x800;
    assert!(!image.is_encrypted_address(after));
    assert!(image.read_code(after - 1, 4).is_err());

    // The same read in the unencrypted fixture is not shortened.
    let plain = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, Some(0));
    let path = scratch.0.join("clear.macho");
    fs::write(&path, &plain.bytes)?;
    let image = Image::open(&path)?;
    assert_eq!(image.read_code(before, 64)?, plain.bytes[0x3f0..0x430]);

    // Inside a universal binary the boundary moves with the slice.
    let fat = corpus::fat_macho(&[(corpus::CPU_ARM64, 0, &encrypted.bytes)]);
    let path = scratch.0.join("encrypted.fat");
    fs::write(&path, fat)?;
    let (image, _) = Image::open_macho_slice(&path, 0)?;
    assert_eq!(image.read_code(before, 64)?, encrypted.bytes[0x3f0..0x400]);

    // A command with a nonzero `cryptid` and an empty range encrypts nothing.
    let mut empty = encrypted.bytes.clone();
    let command = encrypted
        .encryption_command
        .context("fixture has no command")?;
    empty[command + 12..command + 16].copy_from_slice(&0_u32.to_le_bytes()); // cryptsize
    let path = scratch.0.join("empty-range.macho");
    fs::write(&path, &empty)?;
    let image = Image::open(&path)?;
    assert!(image.info.encryption.is_none());
    assert!(inspect_page(&path, 0, 1)?.image_status.is_none());
    Ok(())
}

/// A Mach-O fileset or dyld shared cache with a recognized magic and
/// unparseable headers must come back from `inspect` with an explicit state
/// in its own report (or an unavailable image state), never as a failed
/// request. The container readers already behave this way. This pins it.
#[test]
fn inspect_reports_unparseable_filesets_and_dyld_caches_explicitly() -> Result<()> {
    let scratch = scratch("unparseable-containers");
    let fileset = corpus::macho_fileset();
    let cache = corpus::dyld_cache();
    let mut bad_commands = fileset.clone();
    bad_commands[20..24].copy_from_slice(&u32::MAX.to_le_bytes()); // sizeofcmds
    let mut bad_mapping = cache.clone();
    bad_mapping[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // mappingOffset
    let cases: [(&str, Vec<u8>, ArtifactKind); 4] = [
        (
            "fileset-header-only",
            fileset[..32].to_vec(),
            ArtifactKind::MachOFileset,
        ),
        (
            "fileset-bad-commands",
            bad_commands,
            ArtifactKind::MachOFileset,
        ),
        (
            "dyld-magic-only",
            cache[..16].to_vec(),
            ArtifactKind::DyldCache,
        ),
        ("dyld-bad-mapping", bad_mapping, ArtifactKind::DyldCache),
    ];
    for (name, bytes, expected_kind) in cases {
        let path = scratch.0.join(name);
        fs::write(&path, bytes)?;
        assert_eq!(kind(&path)?, expected_kind, "{name}");
        let info =
            inspect_page(&path, 0, 4).with_context(|| format!("inspect failed hard for {name}"))?;
        assert_eq!(info.kind, expected_kind, "{name}");
        let json = serde_json::to_value(&info)?;
        // A partial report must say what is missing.
        let reported = ["macho_fileset", "dyld_cache"].iter().any(|field| {
            match json[field]["status"].as_str() {
                Some("failed" | "unsupported") => true,
                Some("partial") => json[field]["warnings"]
                    .as_array()
                    .is_some_and(|warnings| !warnings.is_empty()),
                _ => false,
            }
        });
        match &info.image_status {
            Some(status) => {
                assert_eq!(status.status, "unsupported", "{name}");
                assert!(!status.reason.is_empty(), "{name}");
                assert!(
                    info.macho_fileset.is_none() && info.dyld_cache.is_none(),
                    "{name}"
                );
            }
            None => assert!(reported, "{name} has no explicit state: {json}"),
        }
    }

    // The intact containers keep their reports and gain no unavailable state.
    for (name, bytes) in [("fileset", &fileset), ("cache", &cache)] {
        let path = scratch.0.join(name);
        fs::write(&path, bytes)?;
        let info = inspect_page(&path, 0, 4)?;
        assert!(info.image_status.is_none(), "{name}");
        assert!(
            info.macho_fileset.is_some() || info.dyld_cache.is_some(),
            "{name}"
        );
    }
    Ok(())
}

/// Grow the fixture's `__LINKEDIT` and declare a string table of
/// `declared` bytes, of which `present` exist in the file.
fn macho_with_string_table(declared: usize, present: usize) -> Vec<u8> {
    let mut bytes = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, None).bytes;
    let original = bytes.len();
    bytes.resize(original + present, 0);
    let commands = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let mut cursor = 32;
    for _ in 0..commands {
        let command = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
        if command == 2 {
            // LC_SYMTAB: strsize follows stroff.
            bytes[cursor + 20..cursor + 24].copy_from_slice(&(declared as u32).to_le_bytes());
        }
        if command == 0x19 && bytes[cursor + 8..cursor + 18] == *b"__LINKEDIT" {
            // LC_SEGMENT_64: vmsize at +32, fileoff at +40, filesize at +48.
            let offset = u64::from_le_bytes(bytes[cursor + 40..cursor + 48].try_into().unwrap());
            let file_size = (original + present) as u64 - offset;
            bytes[cursor + 48..cursor + 56].copy_from_slice(&file_size.to_le_bytes());
            let vm_size = (file_size + 0x3fff) & !0x3fff;
            bytes[cursor + 32..cursor + 40].copy_from_slice(&vm_size.to_le_bytes());
        }
        cursor += size;
    }
    bytes
}

/// The object parser loads a Mach-O string table with one read, and the
/// metadata reader refuses reads above 8 MiB. A well-formed image with a
/// larger table used to be reported as having unparseable headers. The
/// refusal is a limit of the reader and must be named as one. A table that
/// merely claims to be large and runs past the end of the file is a defect
/// of the image and must not be described as a reader limit.
#[test]
fn metadata_budget_refusals_are_not_blamed_on_the_image() -> Result<()> {
    let scratch = scratch("budget-diagnostic");
    let large = 9 << 20;

    // Such an image used to be refused whole as unsupported. It now opens
    // with the oversized table left unread, and says which part is missing
    // and that the reader, not the image, is the cause.
    let path = scratch.0.join("large-strtab.macho");
    fs::write(&path, macho_with_string_table(large, large))?;
    let image = Image::open(&path)?;
    let warning = image
        .dyld_warnings()
        .iter()
        .find(|warning| warning.contains("metadata read budget"))
        .context("the unread table is not reported")?;
    assert!(warning.contains("symbol names"), "{warning}");
    assert!(warning.contains("limit of the reader"), "{warning}");
    // The fixture's entry and segments are those of the same image with a
    // small string table.
    let small = scratch.0.join("reference-strtab.macho");
    fs::write(&small, macho_with_string_table(1 << 20, 1 << 20))?;
    let reference = Image::open(&small)?;
    assert_eq!(image.info.entry, reference.info.entry);
    assert_eq!(image.info.architecture, reference.info.architecture);
    assert_eq!(
        image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| (segment.address, segment.file_offset))
            .collect::<Vec<_>>(),
        reference
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| (segment.address, segment.file_offset))
            .collect::<Vec<_>>()
    );
    let info = inspect_page(&path, 0, 1)?;
    assert_eq!(info.kind, ArtifactKind::MachO);
    assert!(info.image.is_some());
    // Its code is analyzed, and the missing table keeps discovery partial.
    let limits = DiscoveryLimits {
        max_candidates: 64,
        max_instructions: 2_000,
        max_scan_bytes: 0,
    };
    let found = discovery::discover(&image, limits);
    assert_eq!(found.status, DiscoveryStatus::Partial);
    assert!(!found.candidates.is_empty());
    assert!(
        found
            .warnings
            .iter()
            .any(|warning| warning.contains("metadata read budget")),
        "{:?}",
        found.warnings
    );

    // The same declared size without the bytes behind it is malformed.
    let path = scratch.0.join("lying-strtab.macho");
    fs::write(&path, macho_with_string_table(large, 0))?;
    let error = format!("{:#}", Image::open(&path).err().context("opened")?);
    assert!(!error.contains("limit of the reader"), "{error}");
    assert!(!error.contains("metadata read budget (8 MiB"), "{error}");
    let status = inspect_page(&path, 0, 1)?
        .image_status
        .context("no explicit state")?;
    assert_eq!(status.status, "unsupported");
    assert!(
        !status.reason.contains("limit of the reader"),
        "{}",
        status.reason
    );

    // A string table inside the budget still opens and is not flagged.
    let path = scratch.0.join("small-strtab.macho");
    fs::write(&path, macho_with_string_table(1 << 20, 1 << 20))?;
    assert!(Image::open(&path).is_ok());
    assert!(inspect_page(&path, 0, 1)?.image_status.is_none());

    // ELF: a `.strtab` whose declared size runs past the end of the file is
    // an image defect, so the symbol diagnostic must not cite the budget.
    let symbols: Vec<_> = (0..3_u64)
        .map(|index| (format!("function_{index}"), index, 1))
        .collect();
    let layout = corpus::elf64(62, &[0xc3_u8; 16], &symbols, Vec::new(), false);
    let mut lying = layout.bytes.clone();
    // Find the SHT_STRTAB header that follows `.symtab` through sh_link and
    // overwrite its sh_size (Elf64_Shdr: sh_type +4, sh_link +40, sh_size +32).
    let table = u64::from_le_bytes(lying[40..48].try_into()?) as usize;
    let count = u16::from_le_bytes(lying[60..62].try_into()?) as usize;
    let symtab = (0..count)
        .map(|index| table + index * 64)
        .find(|&header| u32::from_le_bytes(lying[header + 4..header + 8].try_into().unwrap()) == 2)
        .context("fixture has no SHT_SYMTAB")?;
    let link = u32::from_le_bytes(lying[symtab + 40..symtab + 44].try_into()?) as usize;
    let strtab = table + link * 64;
    lying[strtab + 32..strtab + 40].copy_from_slice(&(64_u64 << 20).to_le_bytes());
    let path = scratch.0.join("lying-strtab.elf");
    fs::write(&path, &lying)?;
    let limits = DiscoveryLimits {
        max_candidates: 64,
        max_instructions: 2_000,
        max_scan_bytes: 0,
    };
    let found = discovery::discover(&Image::open(&path)?, limits);
    assert_eq!(found.status, DiscoveryStatus::Partial);
    let skipped = found
        .warnings
        .iter()
        .find(|warning| warning.contains("ELF symbol table skipped"))
        .with_context(|| format!("no symbol diagnostic in {:?}", found.warnings))?;
    assert!(!skipped.contains("metadata read budget"), "{skipped}");
    Ok(())
}

/// The encryption check must not make a Mach-O with a damaged load-command
/// tail unopenable. The object parser keeps the commands before the damage,
/// and such images opened before the check existed. A recognized encryption
/// command that is too short to hold its `cryptid` is refused, because the
/// state of the range it names is unknown.
#[test]
fn damaged_macho_command_tail_still_opens_with_its_encryption_state() -> Result<()> {
    let scratch = scratch("command-tail");
    for (label, cryptid) in [("plain", None), ("fairplay", Some(1_u32))] {
        let layout = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, cryptid);
        let path = scratch.0.join(format!("{label}.macho"));
        fs::write(&path, &layout.bytes)?;
        let intact = serde_json::to_value(&Image::open(&path)?.info)?;

        // `ncmds` counts one command more than `sizeofcmds` holds.
        let count = u32::from_le_bytes(layout.bytes[16..20].try_into()?);
        let mut extra = layout.bytes.clone();
        extra[16..20].copy_from_slice(&(count + 1).to_le_bytes());
        // A trailing LC_UUID whose `cmdsize` is below the 8-byte header.
        let mut short = extra.clone();
        let end = layout.commands_end;
        let size = u32::from_le_bytes(short[20..24].try_into()?);
        short[20..24].copy_from_slice(&(size + 8).to_le_bytes());
        short[end..end + 4].copy_from_slice(&0x1b_u32.to_le_bytes());
        short[end + 4..end + 8].copy_from_slice(&4_u32.to_le_bytes());
        for (name, bytes) in [("extra-ncmds", extra), ("short-command", short)] {
            let path = scratch.0.join(format!("{label}-{name}.macho"));
            fs::write(&path, bytes)?;
            let image =
                Image::open(&path).with_context(|| format!("{label}-{name} no longer opens"))?;
            // Layout and encryption state equal those of the intact image.
            assert_eq!(serde_json::to_value(&image.info)?, intact, "{label}-{name}");
            assert_eq!(image.info.encryption.is_some(), cryptid.is_some());
            assert_eq!(
                inspect_page(&path, 0, 1)?.image_status.is_some(),
                cryptid.is_some(),
                "{label}-{name}"
            );
        }
    }

    // LC_ENCRYPTION_INFO_64 cut to 16 bytes: cryptoff and cryptsize remain,
    // `cryptid` does not.
    let layout = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, Some(1));
    let command = layout
        .encryption_command
        .context("fixture has no command")?;
    let mut truncated = layout.bytes.clone();
    truncated[command + 4..command + 8].copy_from_slice(&16_u32.to_le_bytes());
    let path = scratch.0.join("short-encryption-command.macho");
    fs::write(&path, truncated)?;
    assert!(Image::open(&path).is_err());
    let info = inspect_page(&path, 0, 1)?;
    assert!(info.image.is_none());
    assert_eq!(
        info.image_status.context("no explicit state")?.status,
        "unsupported"
    );
    Ok(())
}
