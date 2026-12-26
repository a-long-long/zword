//! PlayStation Vita modules (src/vita.rs): SCE ELF and unencrypted SELF.
//!
//! The modules in tests/fixtures/vita are built from its sources by its
//! build.sh: GNU ld links the program, and mkvita.py, which shares no code
//! with zword, blanks every relocation site and writes the SCE relocations
//! and the SELF. `linked.bin` holds the segments as ld linked them, and
//! linked.txt ld's function symbols with their instruction set; expected
//! values come from those and from tables.S.

use std::path::{Path, PathBuf};

use serde_json::Value;
use zword::image::Image;
use zword::vita::layout::{LAYOUT_POINTER, Module, layout};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

mod common;

#[global_allocator]
static ALLOCATOR: common::CountingAllocator = common::CountingAllocator;

const TEXT: u32 = 0x8100_0000;
const DATA: u32 = 0x8100_1000;
const DATA_BYTES: usize = 17;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vita")
        .join(name);
    std::fs::read(path).unwrap()
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        #[cfg(windows)]
        let parent = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"));
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let dir = parent.join(format!("zword-vita-{name}-{}", std::process::id()));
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

    fn output(&self, arguments: &[&str]) -> std::process::Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(arguments)
            .answer()
            .unwrap()
    }

    fn run(&self, arguments: &[&str]) -> (bool, String) {
        let output = self.output(arguments);
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        (output.status.success(), text)
    }

    /// The reply on standard output. Notes about the machine, such as who
    /// can change a folder above the store, are on standard error.
    fn json(&self, arguments: &[&str]) -> Value {
        let output = self.output(arguments);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{arguments:?}: {text}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_str(&text).unwrap_or_else(|error| panic!("{error}: {text}"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Function symbols of ld: (address, Thumb, name).
fn linked_functions() -> Vec<(u32, bool, String)> {
    String::from_utf8(fixture("linked.txt"))
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut fields = line.strip_prefix("F ")?.split(' ');
            let address = u32::from_str_radix(fields.next()?, 16).unwrap();
            let thumb = fields.next()? == "T";
            Some((address, thumb, fields.last()?.to_owned()))
        })
        .collect()
}

fn function(name: &str) -> u32 {
    let all = linked_functions();
    all.iter().find(|row| row.2 == name).unwrap().0
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// `bytes` with zeros where the module uses an imported variable: ld puts
/// it at 0, and zword at an address of its own.
fn without_variables(module: &Module, address: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for site in module.tables.uses.iter().flat_map(|(_, uses)| uses) {
        let place = module.memory.address_of(site.segment, site.offset).unwrap();
        if let Some(at) = place.checked_sub(address).map(|at| at as usize)
            && at < out.len()
        {
            out[at..at + 4].fill(0);
        }
    }
    out
}

/// Every form of the module relocates to the bytes ld linked: the short and
/// long entries, the pairs of one long entry, at the linked addresses and
/// moved there from 0, plain and inflated.
#[test]
fn relocated_segments_are_the_linked_ones() {
    let linked = fixture("linked.bin");
    let text = linked.len() - DATA_BYTES;
    for name in ["module.velf", "zero.velf", "module.self", "exec.velf"] {
        let mut bytes = fixture(name);
        if name == "zero.velf" {
            // Its data as linked at 0x1000: a moved segment keeps the low 16
            // bits of its address.
            bytes[52 + 32 + 8..][..4].copy_from_slice(&(DATA - TEXT).to_le_bytes());
        }
        let module = Module::load(&bytes).unwrap();
        assert!(module.complete(), "{name}: {:?}", module.tables.gaps);
        assert_eq!(module.rebased, name == "zero.velf");
        let segments: Vec<_> = module.memory.segments.iter().flatten().collect();
        assert_eq!(segments.len(), 2);
        assert_eq!((segments[0].address, segments[1].address), (TEXT, DATA));
        let expected = |segment: usize, address, bytes| {
            let ours = without_variables(&module, address, &segments[segment].data);
            ours == without_variables(&module, address, bytes)
        };
        assert!(expected(0, TEXT, &linked[..text]), "{name}: text differs");
        assert!(expected(1, DATA, &linked[text..]), "{name}: data differs");
        let uses: usize = module.tables.uses.iter().map(|(_, uses)| uses.len()).sum();
        assert_eq!(uses, 3);
        let relocations = &module.relocations;
        if name == "exec.velf" {
            assert_eq!(relocations.applied, 0);
            continue;
        }
        // linked.txt counts what mkvita.py wrote.
        assert!(relocations.short_entries > 20 && relocations.long_entries > 10);
        let counts = String::from_utf8(fixture("linked.txt")).unwrap();
        let expected = counts.lines().next().unwrap();
        let types: Vec<String> = relocations
            .by_type
            .iter()
            .map(|(kind, count)| format!("{kind}: {count}"))
            .collect();
        assert!(
            expected.contains(&types.join(", ")),
            "{expected}: {types:?}"
        );
        assert_eq!(relocations.unapplied, 0);
    }
}

/// The blanked sites are really blank: without them the test above would
/// pass for a loader that relocates nothing.
#[test]
fn the_fixture_does_not_hold_the_linked_values() {
    let module = fixture("module.velf");
    let linked = fixture("linked.bin");
    let text = &module[0x1000..0x1000 + linked.len() - DATA_BYTES];
    let changed = text
        .chunks(4)
        .zip(linked.chunks(4))
        .filter(|(a, b)| a != b)
        .count();
    assert!(changed > 60, "{changed}");
}

#[test]
fn module_information_libraries_and_modes_are_read() {
    let module = Module::load(&fixture("module.self")).unwrap();
    let info = module.tables.info.as_ref().unwrap();
    assert_eq!(info.name, "zword_test_module");
    assert_eq!(info.nid, 0xdead_beef);
    assert_eq!(info.module_start, Some(function("module_start") | 1));
    assert_eq!(info.module_stop, Some(function("module_stop") | 1));
    let names: Vec<_> = module
        .tables
        .libraries
        .iter()
        .map(|l| l.name.as_deref())
        .collect();
    let expected = [
        None,
        Some("ZwordTest"),
        Some("SceLibKernel"),
        Some("SceOther"),
    ];
    assert_eq!(names, expected);
    let row = |linked: &zword::vita::module::Linked| {
        let library = &module.tables.libraries[linked.library];
        (library.symbol_name(linked.nid), linked.address)
    };
    let imports: Vec<_> = module.tables.imports.iter().map(row).collect();
    assert_eq!(
        imports[0],
        (
            "SceLibKernel_0x12345678".to_owned(),
            function("sceImportArm")
        )
    );
    assert_eq!(imports[1].0, "SceLibKernel_0x0BADF00D");
    assert_eq!(
        imports[2],
        (
            "SceOther_0x87654321".to_owned(),
            function("sceImportThumb") | 1
        )
    );
    assert_eq!(imports.len(), 3);
    let exports: Vec<_> = module.tables.exports.iter().map(row).collect();
    assert_eq!(
        exports[0],
        ("module_start".to_owned(), function("module_start") | 1)
    );
    assert_eq!(exports[2], ("module_info".to_owned(), info.address));
    assert_eq!(
        exports[3],
        ("ZwordTest_0xA0000001".to_owned(), function("exported_arm"))
    );
    assert_eq!(
        exports[4],
        ("ZwordTest_0xA0000002".to_owned(), function("classify") | 1)
    );
    assert_eq!(exports[5].0, "ZwordTest_0xA0000003");
    assert_eq!(exports.len(), 6);
}

/// The derived image: stubs jump through slots in their own instruction
/// set, and the module's bytes are at their addresses.
#[test]
fn the_derived_image_is_a_linked_elf() {
    let scratch = Scratch::new("image");
    let built = layout(&fixture("module.self"), "test").unwrap();
    assert_eq!(built.report.format, "vita_module");
    // The unwind table names functions no other table does; each start zword
    // takes from it is a function of ld's symbol table, in the same mode.
    let linked = linked_functions();
    let module = Module::load(&fixture("module.self")).unwrap();
    let (starts, _) = module.unnamed_starts();
    assert!(starts.contains(&function("leaf_b")) && starts.contains(&(function("triple") | 1)));
    for start in starts {
        let row = (start & !1, start & 1 == 1);
        assert!(linked.iter().any(|f| (f.0, f.1) == row), "0x{start:x}");
    }
    let path = scratch.file("image", &built.bytes);
    let image = Image::open(&path).unwrap();
    assert_eq!(
        (image.info.format.as_str(), image.info.architecture.as_str()),
        ("elf", "arm")
    );
    let bytes = |address: u32, length| {
        image
            .read_mapped_bytes(u64::from(address), length)
            .unwrap()
            .bytes
    };
    let linked = fixture("linked.bin");
    let (arm, thumb) = (function("sceImportArm"), function("sceImportThumb"));
    let text = without_variables(&module, TEXT, &bytes(TEXT, linked.len() - DATA_BYTES));
    let linked = without_variables(&module, TEXT, &linked);
    for (at, (ours, theirs)) in text.iter().zip(&linked).enumerate() {
        let address = TEXT + at as u32;
        let stub = [arm, thumb]
            .iter()
            .any(|s| (*s..*s + 12).contains(&address));
        assert!(stub || ours == theirs, "0x{address:x}");
    }
    let slot = |name: &str| {
        let row = built
            .report
            .externs
            .iter()
            .find(|row| row.name == name)
            .unwrap();
        assert_eq!(row.kind, "code");
        row.slot as u32
    };
    // add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!
    let code = bytes(arm, 12);
    assert_eq!(word(&code, 0) & 0xffff_ff00, 0xe28f_c600);
    let offset =
        (word(&code, 0) & 0xff) << 20 | (word(&code, 4) & 0xff) << 12 | word(&code, 8) & 0xfff;
    assert_eq!(arm + 8 + offset, slot("SceLibKernel_0x12345678"));
    // movw ip, #lo; movt ip, #hi; ldr.w pc, [ip]
    let code = bytes(thumb, 12);
    let imm = |at: usize| {
        let (a, b) = (word(&code, at) & 0xffff, word(&code, at) >> 16);
        (a & 15) << 12 | (a >> 10 & 1) << 11 | (b >> 12 & 7) << 8 | b & 0xff
    };
    assert_eq!(imm(4) << 16 | imm(0), slot("SceOther_0x87654321"));
    assert_eq!(word(&code, 8), 0xf000_f8dc);
    // Bytes of a segment stored in the SELF as it is keep their offset.
    let stored = built
        .report
        .sections
        .iter()
        .find(|s| s.name == ".data")
        .unwrap();
    let input = fixture("module.self");
    let counter = Module::load(&input).unwrap().tables.exports[5].address;
    let at = stored.object_file_offset.unwrap() as usize + (counter - DATA) as usize;
    assert_eq!(input[at..at + 4], 7_u32.to_le_bytes()); // int counter = 7
    let inflated = built
        .report
        .sections
        .iter()
        .find(|s| s.name == ".text")
        .unwrap();
    assert_eq!(inflated.object_file_offset, None);
}

#[test]
fn an_encrypted_self_is_recognized_and_unsupported() {
    let scratch = Scratch::new("encrypted");
    let path = scratch.file("eboot.bin", &fixture("encrypted.self"));
    let page = scratch.json(&["inspect", path.to_str().unwrap()]);
    assert_eq!(page["kind"], "vita_self");
    assert_eq!(page["vita"]["encrypted"], true);
    assert_eq!(page["vita"]["status"], "unsupported");
    assert_eq!(page["image_status"]["status"], "unsupported");
    let reason = page["image_status"]["reason"].as_str().unwrap();
    assert!(reason.contains("encrypted"), "{reason}");
    assert!(page["vita"].get("module").is_none());
    let error = layout(&fixture("encrypted.self"), "test").err().unwrap();
    assert!(format!("{error:#}").contains("encrypted"));
}

/// Damage that a loader must name: each leaves an explicit partial state or
/// an error, never a value that is quietly wrong.
#[test]
fn damaged_modules_say_what_is_missing() {
    let whole = fixture("module.velf");
    // Program header 2 is the relocation segment (mkvita.py).
    let table = word(&whole, 52 + 64 + 4) as usize;
    let edit = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = whole.clone();
        change(&mut bytes);
        bytes
    };
    // An entry format the specification does not describe.
    let bytes = edit(&|bytes| bytes[table] = bytes[table] & 0xf0 | 3);
    let module = Module::load(&bytes).unwrap();
    assert!(!module.complete());
    assert_eq!(module.relocations.applied, 0);
    assert!(module.relocations.broken[0].contains("entry format 3"));
    let built = layout(&bytes, "test").unwrap();
    assert!(
        built
            .report
            .warnings
            .iter()
            .any(|w| w.contains("every function"))
    );
    // A type it does not list, and a segment that does not exist.
    for (at, value) in [(1, 200_u8), (0, 0x91 & 0xf0 | whole[table] & 15)] {
        let bytes = edit(&|bytes| bytes[table + at] = value);
        let module = Module::load(&bytes).unwrap();
        assert!(!module.complete());
        assert!(module.relocations.unapplied >= 1);
        assert!(!module.relocations.examples.is_empty());
    }
    // No module information where e_entry points.
    let bytes = edit(&|bytes| bytes[24..28].copy_from_slice(&0x3fff_ff00_u32.to_le_bytes()));
    let module = Module::load(&bytes).unwrap();
    assert!(module.tables.info.is_none() && !module.complete());
    assert!(layout(&bytes, "test").is_ok());
    // An import row of a form that does not exist: the stubs of its library are not known,
    // so no function may read as whole.
    let info = Module::load(&whole).unwrap().tables.info.unwrap();
    let row = (info.imports.0 - TEXT) as usize + word(&whole, 52 + 4) as usize;
    let bytes = edit(&|bytes| bytes[row] = 0x30);
    let module = Module::load(&bytes).unwrap();
    assert!(module.tables.unread_imports.is_some());
    assert!(module.relocations.broken[0].contains("imports"));
    let built = layout(&bytes, "test").unwrap();
    let warnings = built.report.warnings.join("\n");
    assert!(warnings.contains("every function"), "{warnings}");
    // Rows without end, of a size that is not read.
    let bytes = edit(&|bytes| {
        let table = word(bytes, 52 + 4) as usize;
        let length = word(bytes, 52 + 16);
        let info = (info.address - TEXT) as usize + table;
        bytes[info + 44..info + 48].fill(0);
        bytes[info + 48..info + 52].copy_from_slice(&(length & !3).to_le_bytes());
    });
    let module = Module::load(&bytes).unwrap();
    assert!(module.tables.gaps.len() <= 33 && module.tables.unread_imports.is_some());
    // Overlapping segments without relocations cannot be placed.
    let bytes = edit(&|bytes| {
        bytes[52 + 32 + 8..52 + 32 + 12].copy_from_slice(&TEXT.to_le_bytes());
        bytes[52 + 64..52 + 68].fill(0);
    });
    assert!(Module::load(&bytes).is_err());
}

/// The layout recorded beside a module is used only when it was made from
/// that module, and a file that is such an image itself is not one of a
/// module.
#[test]
fn a_recorded_layout_belongs_to_its_module() {
    use sha2::{Digest, Sha256};
    let scratch = Scratch::new("owner");
    let store = scratch.0.join("store");
    let store_name = store.to_str().unwrap().to_owned();
    let import = |name: &str, bytes: &[u8]| {
        let path = scratch.file(name, bytes);
        scratch.json(&["import", path.to_str().unwrap(), "--store", &store_name]);
        format!("{:x}", Sha256::digest(bytes))
    };
    let start = format!("0x{:x}", function("module_start"));
    let base = |id: &str| {
        let page = scratch.json(&["read-native-bytes", id, &start, "--store", &store_name]);
        page["file_offset_base"].as_str().map(str::to_owned)
    };
    let module = import("a.self", &fixture("module.self"));
    let other = import("b.velf", &fixture("module.velf"));
    for id in [&module, &other] {
        assert_eq!(base(id).as_deref(), Some("vita_module_layout"));
    }
    let pointer = |id: &str| {
        store
            .join("objects")
            .join(&id[..2])
            .join(id)
            .join(LAYOUT_POINTER)
    };
    let wrong = std::fs::read(pointer(&other)).unwrap();
    assert_ne!(std::fs::read(pointer(&module)).unwrap(), wrong);
    std::fs::write(pointer(&module), wrong).unwrap();
    assert_eq!(base(&module).as_deref(), Some("vita_module_layout"));

    let image = layout(&fixture("module.self"), &module).unwrap().bytes;
    // Such an image, imported by itself, has the same offsets and says so.
    let image = import("image.elf", &image);
    assert_eq!(base(&image).as_deref(), Some("vita_module_layout"));
}

/// A segment that inflates past its declared size, or short of it.
#[test]
fn compressed_segments_are_held_to_their_declared_size() {
    let whole = fixture("module.self");
    let size = 0xe0 + 16; // p_filesz of segment 0
    let declared = word(&whole, size);
    for wrong in [declared - 1, declared + 1, 1 << 27] {
        let mut bytes = whole.clone();
        bytes[size..size + 4].copy_from_slice(&wrong.to_le_bytes());
        bytes[size + 4..size + 8].copy_from_slice(&wrong.max(declared).to_le_bytes());
        let error = Module::load(&bytes).err().unwrap();
        assert!(
            format!("{error:#}").contains("zlib stream holds"),
            "{error:#}"
        );
    }
    let mut bytes = whole.clone();
    bytes[size..size + 8].fill(0xff);
    assert!(format!("{:#}", Module::load(&bytes).err().unwrap()).contains("zword loads"));
}

/// Mutated headers, tables and relocations through the loader, the layout
/// and the image reader: no panic, bounded output.
#[test]
fn vita_modules_survive_hostile_mutation() {
    let mut seeds = Vec::new();
    for name in ["module.velf", "zero.velf", "exec.velf", "module.self"] {
        let bytes = fixture(name);
        let length = bytes.len();
        let mut seed = common::Seed::new(name, bytes.clone());
        if name == "module.self" {
            seed = seed
                .words(0..0x60, 4, false)
                .words(0xa0..0xe0 + 96, 4, false)
                .words(0x200..0x260, 4, false)
                .words(0x1000..length, 4, false);
        } else {
            // The headers; the module's tables; the relocations.
            seed = seed
                .words(16..52, 2, false)
                .words(52..148, 4, false)
                .words(0x1364..0x14d0, 4, false)
                .words(0x1364..0x14d0, 2, false);
            if name != "exec.velf" {
                seed = seed.words(word(&bytes, 52 + 64 + 4) as usize..length, 4, false);
            }
        }
        seeds.push(seed.cuts(&[19, 51, 52, 0x80, 0x1000, length / 2, length - 1]));
    }
    let scratch = Scratch::new("hostile");
    let target = common::Target::new("vita_modules", seeds, 1_500);
    common::run_target(target, move |input| {
        let Ok(built) = layout(input, "hostile") else {
            return Ok(common::Outcome::Rejected);
        };
        common::bounded(&built.report)?;
        // Segments are at most the declared 256 MiB; the tables zword adds
        // come from at most 50,000 symbols.
        if built.bytes.len() > (256 << 20) + (32 << 20) {
            return Err(format!("{} bytes laid out", built.bytes.len()));
        }
        let path = scratch.0.join("hostile");
        std::fs::write(&path, &built.bytes).map_err(|error| error.to_string())?;
        let opened = Image::open(&path);
        let _ = std::fs::remove_file(&path);
        match opened {
            Ok(_) => Ok(common::Outcome::Accepted),
            Err(error) => Err(format!("the derived image does not open: {error:#}")),
        }
    });
}

/// The image's own symbol table carries the unwind starts: the sweep reads
/// that, not the module.
fn image_function_symbols(image: &[u8]) -> Vec<(u32, bool)> {
    use object::{Object, ObjectSymbol};
    object::File::parse(image)
        .unwrap()
        .symbols()
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text)
        .map(|symbol| (symbol.address() as u32 & !1, symbol.address() & 1 == 1))
        .collect()
}

#[test]
fn function_symbols_of_the_image_match_the_linker() {
    let linked = linked_functions();
    for name in ["module.velf", "zero.velf", "module.self", "exec.velf"] {
        let built = layout(&fixture(name), "test").unwrap();
        let symbols = image_function_symbols(&built.bytes);
        // exec.velf has no relocations, so nothing gives an unwind start's mode.
        let found = symbols.contains(&(function("triple"), true));
        assert_eq!(found, name != "exec.velf", "{name}");
        for row in symbols {
            assert!(linked.iter().any(|f| (f.0, f.1) == row), "{name} {row:x?}");
        }
    }
}

/// A VPK is a ZIP: its eboot.bin is extracted, swept, and named by a NID
/// database, through the command line.
#[test]
fn a_module_of_a_vpk_is_swept_and_named() {
    use std::io::Write;
    let scratch = Scratch::new("vpk");
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in [
        ("sce_sys/param.sfo", b"\0PSF".to_vec()),
        ("eboot.bin", fixture("module.self")),
        ("sce_module/locked.suprx", fixture("encrypted.self")),
    ] {
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file(name, options).unwrap();
        zip.write_all(&bytes).unwrap();
    }
    let vpk = scratch.file("app.vpk", &zip.finish().unwrap().into_inner());
    let objects = scratch.0.join("extracted");
    let child = |index: &str| {
        let row = scratch.json(&[
            "materialize",
            vpk.to_str().unwrap(),
            index,
            "--output-dir",
            objects.to_str().unwrap(),
        ]);
        assert_eq!(row["kind"], "vita_self");
        row["path"].as_str().unwrap().to_owned()
    };
    let (eboot, locked) = (child("1"), child("2"));
    let store = scratch.0.join("store");
    let store = store.to_str().unwrap();

    let table = scratch.0.join("sweep.tsv");
    let table = table.to_str().unwrap();
    let (ok, text) = scratch.run(&["sweep-export", &eboot, "--store", store, "--output", table]);
    assert!(ok, "{text}");
    let linked = linked_functions();
    let rows = std::fs::read_to_string(table).unwrap();
    let starts: Vec<u32> = rows
        .lines()
        .map(|line| u32::from_str_radix(&line[2..10], 16).unwrap())
        .collect();
    assert!(starts.contains(&function("triple")), "{starts:x?}");
    for start in &starts {
        assert!(linked.iter().any(|f| f.0 == *start), "0x{start:x}");
    }

    let database = scratch.file(
        "db.yml",
        b"modules:\n  SceLibKernel:\n    nid: 0x1\n    libraries:\n      SceLibKernel:\n        \
          nid: 0xCAE9ACE6\n        functions:\n          sceTestArm: 0x12345678\n",
    );
    let database = database.to_str().unwrap();
    let named = scratch.json(&["annotations-import", &eboot, database, "--store", store]);
    assert_eq!(
        (named["status"].as_str(), named["names"].as_u64()),
        (Some("complete"), Some(1))
    );
    let start = format!("0x{:x}", function("module_start"));
    let bytes = scratch.json(&[
        "read-native-bytes",
        named["binary_id"].as_str().unwrap(),
        &start,
        "--store",
        store,
    ]);
    assert_eq!(bytes["file_offset_base"], "vita_module_layout", "{bytes}");
    let callers = scratch.json(&["callers", &eboot, "sceTestArm", "--store", store]);
    let sources = callers["callers"].as_array().unwrap();
    assert!(
        sources
            .iter()
            .any(|row| row["name"] == "ZwordTest_0xA0000001"),
        "{callers}"
    );

    let refused = scratch
        .run(&["decompile", &locked, "module_start", "--store", store])
        .1;
    assert!(
        refused.contains("\"unsupported\"") && refused.contains("encrypted"),
        "{refused}"
    );
}
