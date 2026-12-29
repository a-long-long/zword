use super::*;
use crate::image::input::ImageInput;
use fixture::{Body, Image, Import, Library, image, kernel32, libraries};
use std::time::{Duration, Instant};

#[path = "../../tests/pe_import_fixture.rs"]
mod fixture;

fn input(bytes: &[u8]) -> ImageInput {
    ImageInput::from_bytes(std::sync::Arc::from(bytes))
}

fn index(wide: bool, bytes: &[u8]) -> Result<Option<PeImportIndex>> {
    read(input(bytes), if wide { 8 } else { 4 }, Layout::Declared)
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn get32(bytes: &[u8], at: usize) -> u32 {
    dword(bytes, at)
}

/// Every import of `libraries` is at its slot, with its library, name or
/// ordinal, table and file offsets.
fn assert_named(image: &Image, libraries: &[Library], index: &PeImportIndex) {
    let mut slots = image.slots.iter();
    let (file, rva) = image.tables;
    let offset = |address: u64| address - image.base - u64::from(rva) + file as u64;
    for library in libraries {
        for import in &library.imports {
            let slot = *slots.next().unwrap();
            let target = index.get(&slot).unwrap();
            assert_eq!(target.slot_address, slot);
            assert_eq!(target.iat_file_offset, offset(slot));
            assert_eq!(target.library.text, library.name);
            match import {
                Import::Name(name) => {
                    assert_eq!(target.name.unwrap().text, *name);
                    assert_eq!(target.ordinal, None);
                    assert_eq!(index.name(slot), Some(name.as_str()));
                }
                Import::Ordinal(ordinal) => {
                    assert_eq!(target.ordinal, Some(*ordinal));
                    assert_eq!(target.name, None);
                    assert_eq!(index.name(slot), None);
                }
            }
            let table = match library.delay {
                true => PeImportTable::DelayLoad,
                false => PeImportTable::Ordinary,
            };
            assert_eq!(target.table, table);
            assert!(!index.unread(slot));
        }
    }
}

/// PR #65. Up to 0.2.4 the images past 8,192 slots had no index at all.
#[test]
fn every_import_is_named_on_both_sides_of_the_earlier_bound() -> Result<()> {
    for wide in [true, false] {
        for delay in [false, true] {
            for ordinal in [false, true] {
                for count in [8_191, 8_192, 8_193, 50_000] {
                    for spread in [1, 7, 500] {
                        let libraries = libraries(count, spread, delay, ordinal);
                        let image = image(wide, &libraries, &[]);
                        let index = index(wide, &image.bytes)?.context("no index")?;
                        assert_eq!(index.len(), count);
                        assert_eq!(index.incomplete(), None);
                        assert_named(&image, &libraries, &index);
                        assert_eq!(
                            exceeds_earlier_bounds(input(&image.bytes)),
                            count > EARLIER_MAX_SLOTS,
                            "{count} {spread}"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// The 3,472 ordinary and 6,325 delay slots PR #65 reports for wwlib.dll:
/// neither table is over the earlier bound, both are.
#[test]
fn the_bound_was_shared_by_the_two_tables() -> Result<()> {
    let mut all = libraries(3_472, 40, false, false);
    all.extend(libraries(6_325, 90, true, false));
    let image = image(true, &all, &[]);
    let index = index(true, &image.bytes)?.context("no index")?;
    assert_eq!(index.len(), 9_797);
    assert_named(&image, &all, &index);
    assert!(exceeds_earlier_bounds(input(&image.bytes)));
    Ok(())
}

/// Many small libraries meet the bound on entries before the one on slots.
#[test]
fn an_image_over_the_earlier_entry_bound_is_named() -> Result<()> {
    let libraries: Vec<_> = (0..11_000)
        .map(|library| Library {
            name: format!("l{library}.dll"),
            delay: library % 2 == 0,
            imports: vec![Import::Ordinal(1)],
        })
        .collect();
    let image = image(true, &libraries, &[]);
    let index = index(true, &image.bytes)?.context("no index")?;
    assert_eq!(index.len(), 11_000);
    assert_named(&image, &libraries, &index);
    // Alone, 8,000 slots of 8,000 libraries fit both earlier bounds.
    let fits = image_of(&libraries[..8_000]);
    assert!(!exceeds_earlier_bounds(input(&fits.bytes)));
    Ok(())
}

fn image_of(libraries: &[Library]) -> Image {
    image(true, libraries, &[])
}

/// The rows of a large image are those of a small one: both readers agree
/// wherever the earlier one answers.
#[test]
fn both_readers_make_the_same_index() -> Result<()> {
    for wide in [true, false] {
        let mut all = libraries(300, 9, false, false);
        all.extend(libraries(200, 5, true, true));
        all.push(kernel32());
        let image = image(wide, &all, &[]);
        let mut pe = Pe::parse(input(&image.bytes), Layout::Declared)?.unwrap();
        let earlier = read_within_earlier_bounds(&mut pe)?;
        let mut pe = Pe::parse(input(&image.bytes), Layout::Declared)?.unwrap();
        let later = read_beyond_earlier_bounds(&mut pe)?;
        assert_eq!(later.incomplete(), None);
        assert_eq!(
            earlier.iter().collect::<Vec<_>>(),
            later.iter().collect::<Vec<_>>()
        );
    }
    Ok(())
}

/// A large image with two libraries of 5,000 names and one of 10, damaged
/// by `damage`, and what its index then says.
fn damaged(damage: impl FnOnce(&mut Image)) -> Result<(Image, PeImportIndex)> {
    let mut all = libraries(10_000, 2, false, false);
    all.extend(libraries(10, 1, true, false));
    let mut image = image_of(&all);
    damage(&mut image);
    let index = index(true, &image.bytes)?.context("no index")?;
    Ok((image, index))
}

/// The file offset of the lookup table of an ordinary descriptor.
fn lookup_of(image: &Image, descriptor: usize) -> usize {
    let (file, rva) = image.tables;
    (get32(&image.bytes, image.descriptors[0] + descriptor * 20) - rva) as usize + file
}

#[test]
fn rows_of_a_damaged_large_table_are_kept_and_the_gap_is_stated() -> Result<()> {
    // A name outside the file.
    let (image, index) = damaged(|image| {
        let at = lookup_of(image, 0) + 8 * 7;
        put32(&mut image.bytes, at, 0x7000_0000);
    })?;
    assert_eq!(index.len(), 10_009);
    assert_eq!(
        index.incomplete(),
        Some("1 import has no readable name or ordinal")
    );
    assert!(index.unread(image.slots[7]));
    assert!(!index.unread(image.slots[8]));
    assert_eq!(index.name(image.slots[8]), Some("Import000008"));

    // Reserved ordinal bits, and a name that never ends. The names behind it
    // run into each other, and all together are longer than the tables.
    let (_, index) = damaged(|image| {
        image.bytes.resize(image.bytes.len() + (1 << 20), 0);
        let at = lookup_of(image, 0);
        put32(&mut image.bytes, at + 4, 0x8000_0001);
        let (file, rva) = image.tables;
        let name = (get32(&image.bytes, at + 8) - rva) as usize + file;
        image.bytes[name + 2..name + 2 + MAX_NAME].fill(b'a');
    })?;
    assert!(
        index
            .incomplete()
            .unwrap()
            .ends_with("imports have no readable name or ordinal")
    );
    assert!(index.len() > 9_600);

    // A library name outside the file: its rows are lost, not the others.
    let (_, index) = damaged(|image| {
        let at = image.descriptors[0] + 12;
        put32(&mut image.bytes, at, 0x7000_0000);
    })?;
    assert_eq!(index.len(), 5_010);
    assert_eq!(index.incomplete(), Some("1 library entry is not readable"));

    // A directory without its null descriptor.
    let (_, index) = damaged(|image| {
        let at = image.directory + 4;
        put32(&mut image.bytes, at, 40);
    })?;
    assert_eq!(index.len(), 10_010);
    assert_eq!(
        index.incomplete(),
        Some("1 import directory has no end mark")
    );
    Ok(())
}

#[test]
fn a_slot_two_imports_claim_has_no_name() -> Result<()> {
    // The second library writes its first slots over those of the first.
    let (image, index) = damaged(|image| {
        let iat = get32(&image.bytes, image.descriptors[0] + 16);
        let at = image.descriptors[0] + 20 + 16;
        put32(&mut image.bytes, at, iat);
    })?;
    assert_eq!(index.len(), 10);
    assert_eq!(
        index.incomplete(),
        Some("10000 entries conflict with others for their slots")
    );
    assert!(index.unread(image.slots[0]));

    // Slots that overlap by half.
    let (_, index) = damaged(|image| {
        let iat = get32(&image.bytes, image.descriptors[0] + 16);
        let at = image.descriptors[0] + 20 + 16;
        put32(&mut image.bytes, at, iat + 4);
    })?;
    assert!(index.incomplete().unwrap().contains("entries conflict"));

    // The delay table shares the slots of the first library.
    let (image, index) = damaged(|image| {
        let iat = get32(&image.bytes, image.descriptors[0] + 16);
        let at = image.descriptors[1] + 12;
        put32(&mut image.bytes, at, iat);
    })?;
    assert_eq!(index.len(), 9_990);
    assert!(index.unread(image.slots[3]));
    assert!(index.incomplete().unwrap().contains("20 entries conflict"));
    Ok(())
}

#[test]
fn a_library_listed_twice_says_nothing_new() -> Result<()> {
    let mut all = libraries(10_000, 2, false, false);
    all.push(kernel32());
    let mut image = image_of(&all);
    // The last descriptor repeats the first.
    let first = image.descriptors[0];
    image.bytes.copy_within(first..first + 20, first + 40);
    let index = index(true, &image.bytes)?.context("no index")?;
    assert_eq!(index.len(), 10_000);
    assert_eq!(index.incomplete(), None);
    Ok(())
}

/// One entry that cannot be read costs that entry, in a small table as in a
/// large one. Releases up to 0.2.6 refused such a table, and what they
/// stored about the image is known by that.
#[test]
fn a_damaged_entry_of_a_small_table_costs_that_entry() -> Result<()> {
    let sound = image_of(&libraries(100, 2, false, false));
    assert!(!refused_by_earlier_readers(input(&sound.bytes)));
    let mut image = sound;
    let at = lookup_of(&image, 0);
    put32(&mut image.bytes, at, 0x7000_0000);
    let index = index(true, &image.bytes)?.unwrap();
    assert_eq!(index.len(), 99);
    assert!(index.incomplete().is_some());
    assert!(index.unread(image.slots[0]));
    assert_eq!(index.name(image.slots[1]), Some("Import000001"));
    assert_eq!(index.name(image.slots[99]), Some("Import000099"));
    assert!(refused_by_earlier_readers(input(&image.bytes)));
    assert!(!exceeds_earlier_bounds(input(&image.bytes)));

    // Reserved bits of an ordinal.
    let mut image = image_of(&libraries(100, 2, false, false));
    let at = lookup_of(&image, 0) + 8 * 3;
    put32(&mut image.bytes, at + 4, 0x8000_0001);
    let read = self::index(true, &image.bytes)?.unwrap();
    assert_eq!(read.len(), 99);
    assert!(read.unread(image.slots[3]));
    assert!(refused_by_earlier_readers(input(&image.bytes)));

    // A table that is itself broken stays refused, also with such an entry:
    // the second library writes over the slots of the first.
    let iat = get32(&image.bytes, image.descriptors[0] + 16);
    let at = image.descriptors[0] + 20 + 16;
    put32(&mut image.bytes, at, iat);
    let error = self::index(true, &image.bytes).unwrap_err();
    assert!(format!("{error:#}").contains("duplicate or overlapping"));
    assert!(!refused_by_earlier_readers(input(&image.bytes)));
    Ok(())
}

/// Names up to 4,096 bytes are read; a longer one costs itself.
#[test]
fn a_long_name_does_not_cost_the_others() -> Result<()> {
    for (wide, delay) in [(true, false), (true, true), (false, false), (false, true)] {
        for (bytes, refused, read) in [
            (1023, false, true),
            (1024, true, true),
            (4096, true, true),
            (4097, true, false),
        ] {
            let mut library = kernel32();
            library.delay = delay;
            library.imports.insert(1, Import::Name("n".repeat(bytes)));
            let image = image(wide, &[library], &[(Body::Call, 0)]);
            let index = index(wide, &image.bytes)?.unwrap();
            let case = format!("{bytes} bytes, wide {wide}, delay {delay}");
            let named = |slot: usize| index.name(image.slots[slot]).map(str::len);
            assert_eq!(named(0), Some("Sleep".len()), "{case}");
            assert_eq!(named(1), read.then_some(bytes), "{case}");
            assert_eq!(named(2), Some("ExitProcess".len()), "{case}");
            assert_eq!(index.incomplete().is_none(), read, "{case}");
            assert_eq!(index.unread(image.slots[1]), !read, "{case}");
            assert_eq!(
                refused_by_earlier_readers(input(&image.bytes)),
                refused,
                "{case}"
            );
        }
    }
    Ok(())
}

/// How long one hostile image may take, in an unoptimized build too.
const HOSTILE: Duration = Duration::from_secs(60);

fn hostile(bytes: &[u8]) -> PeImportIndex {
    let started = Instant::now();
    assert!(exceeds_earlier_bounds(input(bytes)));
    let index = index(true, bytes).unwrap().unwrap();
    assert!(started.elapsed() < HOSTILE, "{:?}", started.elapsed());
    assert!(index.len() <= MAX_SLOTS);
    assert!(index.text.len() as u64 <= MAX_TEXT);
    assert!(index.tables.len() <= MAX_SLOTS);
    index
}

#[test]
fn hostile_tables_end_at_a_bound() {
    // 300,000 slots: more than are kept.
    let image = image_of(&libraries(300_000, 1, false, true));
    let index = hostile(&image.bytes);
    assert_eq!(index.len(), MAX_SLOTS);
    assert_eq!(
        index.incomplete(),
        Some("the image has more import slots than are read")
    );
    assert!(index.unread(image.slots[299_999]));

    // 10,000 descriptors that share one lookup table of 9,000 entries, each
    // with slots of its own: 90 million rows are claimed.
    let mut all = libraries(9_000, 1, false, false);
    all.extend((0..10_000).map(|library| Library {
        name: format!("x{library}.dll"),
        delay: false,
        imports: Vec::new(),
    }));
    let mut image = image_of(&all);
    let first = image.descriptors[0];
    let lookup = get32(&image.bytes, first);
    let iat = get32(&image.bytes, first + 16);
    for library in 1..=10_000 {
        put32(&mut image.bytes, first + library * 20, lookup);
        put32(
            &mut image.bytes,
            first + library * 20 + 16,
            iat + 8 * library as u32,
        );
    }
    let index = hostile(&image.bytes);
    assert!(index.incomplete().is_some());

    // 40,000 names of 1,023 bytes and 10,000 of the greatest length: 40 MiB of
    // text.
    for (bytes, names, read) in [(1023, 40_000, 30_000), (MAX_NAME - 1, 10_000, 8_000)] {
        let image = image_of(&[Library {
            name: "long.dll".to_owned(),
            delay: false,
            imports: vec![Import::Name("n".repeat(bytes)); names],
        }]);
        let index = hostile(&image.bytes);
        assert_eq!(
            index.incomplete(),
            Some("the names are longer than are read")
        );
        assert!(index.len() > read);
    }

    // A directory that claims every descriptor its section can hold.
    let mut image = image_of(&libraries(200_000, 1, false, true));
    let (file, _) = image.tables;
    let size = (image.bytes.len() - file) as u32;
    let at = image.directory + 4;
    put32(&mut image.bytes, at, size);
    let first = image.descriptors[0];
    image.bytes.copy_within(first..first + 20, first + 20);
    image.bytes[first + 40..first + 80].fill(0x11);
    let index = hostile(&image.bytes);
    assert!(index.incomplete().is_some());
}

/// The index costs what the rows and their text need, not a map of strings.
#[test]
fn the_index_is_compact() -> Result<()> {
    let image = image_of(&libraries(50_000, 20, false, false));
    let index = index(true, &image.bytes)?.context("no index")?;
    let bytes = index.rows.capacity() * size_of::<Row>()
        + index.names.capacity() * size_of::<Text>()
        + index.tables.capacity() * size_of::<Table>()
        + index.text.capacity();
    assert!(bytes <= 50_000 * (12 + 16 + 12) + 4096, "{bytes}");
    Ok(())
}

#[test]
fn a_transfer_through_an_unread_slot_says_so() {
    let mut index = PeImportIndex::new();
    assert!(!index.unread(0x1000));
    index.mark_incomplete("a reason");
    assert!(index.unread(0x1000));
    assert_eq!(index.unread_warning(&[]), None);
    assert_eq!(
        index
            .unread_warning(&[(0x40, 0x1000), (0x50, 0x1008)])
            .unwrap(),
        "PE import attribution is partial: the transfer at 0x40 goes through the slot at \
         0x1000, which is not in the readable part of the import table, and 1 more like it"
    );
}

/// A call through a slot of the part that was not read is a gap of the
/// function, never a call through a plain pointer.
#[test]
fn an_unread_slot_is_a_gap_of_the_function_that_calls_it() -> Result<()> {
    for wide in [true, false] {
        let mut all = libraries(9_000, 1, false, false);
        all.push(kernel32());
        let mut image = image(wide, &all, &[(Body::Call, 9_000), (Body::Call, 5)]);
        // The library name of KERNEL32.dll is lost.
        let at = image.descriptors[0] + 20 + 12;
        put32(&mut image.bytes, at, 0x7000_0000);
        let path = std::env::temp_dir().join(format!(
            "zword-unread-import-{}-{wide}.bin",
            std::process::id()
        ));
        std::fs::write(&path, &image.bytes)?;
        let opened = crate::image::Image::open(&path);
        std::fs::remove_file(&path)?;
        let opened = opened?;
        let graph = |address| {
            crate::analysis::analyze_function(
                &opened,
                address,
                crate::analysis::Limits {
                    max_instructions: 4096,
                    max_blocks: 512,
                },
            )
        };
        let lost = graph(image.functions[0])?;
        let warning = lost
            .warnings
            .iter()
            .find(|warning| warning.starts_with(UNREAD_IMPORT_WARNING_PREFIX));
        assert!(
            warning.is_some_and(|text| text.contains("not in the readable part")),
            "{wide}: {:?}",
            lost.warnings
        );
        let named = graph(image.functions[1])?;
        assert!(
            named
                .warnings
                .iter()
                .all(|warning| !warning.starts_with(UNREAD_IMPORT_WARNING_PREFIX)),
            "{:?}",
            named.warnings
        );
    }
    Ok(())
}
