//! The census kept in a store: a second process reads no names, the text
//! and the callee logs are the ones a census read anew gives, and a file
//! that is not this image's census is ignored and written again.

use super::super::{CENSUS_READS, CalleeNames, ItaniumCensus, build_stored};
use super::{LEAF, LOADED, encode, file_name, path_of};
use crate::classes::persist;
use crate::decomp_store::Recording;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;
use crate::image::Image;
use crate::strings::fixtures::Scratch;
use std::path::{Path, PathBuf};

/// A store that holds the C++ names fixture, and the fixture's image.
fn stored(tag: &str) -> (Scratch, String, Image) {
    stored_fixture(tag, "itanium_names/names-gcc-O2.so")
}

/// A store that holds the fixture `name`, and the fixture's image.
fn stored_fixture(tag: &str, name: &str) -> (Scratch, String, Image) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let scratch = Scratch::new(tag);
    let id = crate::store::snapshot_input(&path, &scratch.0, 1 << 30)
        .unwrap()
        .binary_id;
    let snapshot = crate::store::open_snapshot(&scratch.0, &id).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let image = Image::open_snapshot_bytes(&snapshot, bytes.into()).unwrap();
    (scratch, id, image)
}

/// The names a process that opens the store anew holds for the binary.
fn fresh(root: &Path, id: &str) -> CalleeNames {
    let (names, opened) = build_stored(root, id, None, None);
    assert!(opened);
    assert!(names.census_store.is_some());
    names
}

/// The censuses this thread read from names, and took from a store.
fn work() -> (usize, usize) {
    (
        CENSUS_READS.with(|reads| reads.get()),
        LOADED.with(|loaded| loaded.get()),
    )
}

/// The file the census of `names` is kept in.
fn file_of(names: &CalleeNames) -> PathBuf {
    path_of(names, false).expect("the census directory").1
}

/// Whether two censuses of `names` decide the same: all of a census but
/// the steps its comparison took, which follow the order of a hash table.
#[track_caller]
fn assert_same(names: &CalleeNames, one: &ItaniumCensus, other: &ItaniumCensus, what: &str) {
    let steps = |census: &ItaniumCensus| {
        format!("{census:?}")
            .split("table_steps")
            .next()
            .map(str::to_owned)
    };
    assert_eq!(steps(one), steps(other), "{what}");
    assert_eq!(encode(names, one), encode(names, other), "{what}");
}

/// The pseudocode and the callee log of every function the tables name
/// and of every PLT stub, under the current profile.
fn texts(names: &CalleeNames, image: &Image) -> Vec<(u64, String, Vec<u8>)> {
    let limits = crate::analysis::Limits {
        max_instructions: 250_000,
        max_blocks: 20_000,
    };
    let mut entries: Vec<u64> = names
        .table_rows()
        .iter()
        .filter(|row| row.0 == 0)
        .map(|row| row.1)
        .chain(names.plt_stubs.iter().map(|stub| stub.0))
        .collect();
    entries.sort_unstable();
    entries.dedup();
    let now = profile::current();
    let mut texts = Vec::new();
    for entry in entries {
        let Ok(graph) = crate::analysis::analyze_function(image, entry, limits) else {
            continue;
        };
        let selected = profile::for_graph(now, &graph);
        assert!(selected.has_itanium_names());
        let recording = Recording::for_graph(names, selected, &graph);
        let output = pipeline::run_with(&graph, &Context::for_profile(now), &recording);
        let log = recording.into_log().encode(entry).unwrap();
        texts.push((entry, output.decompilation.text(), log));
    }
    assert!(texts.len() > 40, "{}", texts.len());
    texts
}

#[test]
fn a_second_process_reads_the_census_from_the_store() {
    let (scratch, id, image) = stored("itanium-census-kept");
    let root = &scratch.0;
    let before = work();
    // The first process reads the names and keeps what it read.
    let first = fresh(root, &id);
    assert!(path_of(&first, false).is_none_or(|kept| !kept.1.exists()));
    let cold = texts(&first, &image);
    assert_eq!(work(), (before.0 + 1, before.1));
    let file = file_of(&first);
    assert!(file.is_file());
    assert_eq!(file.file_name().unwrap().to_str(), Some(&*file_name(&id)));
    assert!(
        file.parent()
            .unwrap()
            .ends_with(Path::new(LEAF[0]).join(LEAF[1]))
    );
    let kept = std::fs::read(&file).unwrap();
    // A process that opens the store anew reads no name for the census:
    // every text and every callee log is the first one's, byte for byte.
    let second = fresh(root, &id);
    let warm = texts(&second, &image);
    assert_eq!(work(), (before.0 + 1, before.1 + 1));
    assert_same(
        &second,
        second.itanium_census(),
        first.itanium_census(),
        "kept",
    );
    assert_eq!(warm, cold);
    assert_eq!(std::fs::read(&file).unwrap(), kept);
    // So are the ones of names that keep no census and read it anew.
    let mut anew = fresh(root, &id);
    anew.census_store = None;
    assert_eq!(texts(&anew, &image), cold);
    assert_eq!(work(), (before.0 + 2, before.1 + 1));
    assert_same(
        &first,
        anew.itanium_census(),
        first.itanium_census(),
        "anew",
    );
    // The census is of some substance here: decoded and tagged names,
    // respelled released ones and stubs with a name of their own.
    let census = first.itanium_census();
    assert!(!census.spelled[0].is_empty() && !census.tagged[0].is_empty());
    assert!(!census.released[0].is_empty() && !census.stub_names.is_empty());
    // A search by a printed name is answered from the kept census too.
    let third = fresh(root, &id);
    let mut work_left = crate::classes::demangle::Work::new(crate::symbols::NameWork::SEARCH);
    assert_eq!(
        third.itanium_spelled("pick_int", &mut work_left),
        (vec!["_Z4pickIiET_S0_S0_"], false)
    );
    assert_eq!(third.itanium_stubs_named("pick_int_plt").len(), 1);
    assert_eq!(work(), (before.0 + 2, before.1 + 2));
}

#[test]
fn a_file_that_is_not_the_image_s_census_is_ignored_and_written_again() {
    let (scratch, id, _image) = stored("itanium-census-damaged");
    let root = &scratch.0;
    let first = fresh(root, &id);
    let census = first.itanium_census();
    let file = file_of(&first);
    let whole = std::fs::read(&file).unwrap();
    let directory = file.parent().unwrap().to_path_buf();
    // A body that is framed as the store frames it and is not this
    // image's census: read from other tables, of another version, with a
    // list out of order, with a word too many.
    let framed = |body: &[u8]| persist::publish(&directory, &file, body).unwrap();
    let body = encode(&first, census);
    let mut other_tables = fresh(root, &id);
    other_tables.plt_stubs.pop().expect("a stub");
    let mut other_version = body.clone();
    other_version[8] ^= 1;
    let mut unordered = body.clone();
    // The first list that holds two keys: swap them.
    let mut at = 6 * 8;
    loop {
        let count = u64::from_le_bytes(unordered[at..at + 8].try_into().unwrap()) as usize;
        if count >= 2 {
            let (first, second) = unordered[at + 8..at + 24].split_at_mut(8);
            first.swap_with_slice(second);
            break;
        }
        at += 8 + 8 * count;
    }
    let mut longer = body.clone();
    longer.extend_from_slice(&[0; 8]);
    let damages: Vec<(&str, Box<dyn Fn()>)> = vec![
        (
            "cut short",
            Box::new(|| std::fs::write(&file, &whole[..whole.len() / 2]).unwrap()),
        ),
        ("empty", Box::new(|| std::fs::write(&file, b"").unwrap())),
        (
            "a byte of the body changed",
            Box::new(|| {
                let mut bytes = whole.clone();
                bytes[80] ^= 0x40;
                std::fs::write(&file, bytes).unwrap();
            }),
        ),
        (
            "a byte of the digest changed",
            Box::new(|| {
                let mut bytes = whole.clone();
                let last = bytes.len() - 2;
                bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
                std::fs::write(&file, bytes).unwrap();
            }),
        ),
        ("missing", Box::new(|| std::fs::remove_file(&file).unwrap())),
        (
            "other tables",
            Box::new(|| framed(&encode(&other_tables, census))),
        ),
        ("another version", Box::new(|| framed(&other_version))),
        ("a list out of order", Box::new(|| framed(&unordered))),
        ("a word too many", Box::new(|| framed(&longer))),
    ];
    for (what, damage) in &damages {
        damage();
        let before = work();
        let names = fresh(root, &id);
        assert_same(&names, names.itanium_census(), census, what);
        assert_eq!(work(), (before.0 + 1, before.1), "{what}");
        // The census read anew is kept: the file is whole again.
        assert_eq!(std::fs::read(&file).unwrap(), whole, "{what}");
        let names = fresh(root, &id);
        assert_same(&names, names.itanium_census(), census, what);
        assert_eq!(work(), (before.0 + 1, before.1 + 1), "{what}");
    }
}

#[test]
fn names_without_a_store_to_write_keep_nothing() {
    let (scratch, id, _image) = stored("itanium-census-unkept");
    let root = &scratch.0;
    let kept = fresh(root, &id);
    let census = kept.itanium_census();
    // A store that is not there: the census is read and nothing is made.
    let gone = root.join("no-such-store");
    let mut names = fresh(root, &id);
    names.census_store = Some((gone.clone(), id.clone()));
    let before = work();
    assert_same(&names, names.itanium_census(), census, "unkept");
    assert_eq!(work(), (before.0 + 1, before.1));
    assert!(!gone.exists());
    // A binary the store does not hold gets no directory.
    let other = "0".repeat(64);
    let mut names = fresh(root, &id);
    names.census_store = Some((root.clone(), other.clone()));
    assert_same(&names, names.itanium_census(), census, "unkept");
    assert!(!crate::store::object_directory(root, &other, false).is_ok_and(|path| path.exists()));
    // Names of an image that prints no decoded name keep no store.
    let mut pe = CalleeNames::of_table_names(&[(0x1000, "_ZN3fooIiE3barEv")], &[], &[]);
    pe.format = "pe".to_owned();
    pe.keep_census_in(root, &id);
    assert!(pe.census_store.is_none());
}

#[test]
fn an_image_without_cpp_names_keeps_no_census_file() {
    // A C library: its census names PLT stubs and nothing else.
    let (scratch, id, _image) = stored_fixture("itanium-census-c", "elf_plt/libplt-gcc-O2.x64.so");
    let root = &scratch.0;
    let first = fresh(root, &id);
    assert!(!first.census_names_cpp());
    let before = work();
    let stubs = first.plt_stub_names();
    assert!(stubs.iter().any(|stub| stub.1.is_some()), "{stubs:?}");
    assert_eq!(work(), (before.0 + 1, before.1));
    assert!(path_of(&first, false).is_none_or(|kept| !kept.1.exists()));
    // A second process reads the stubs again and names them as the first.
    let second = fresh(root, &id);
    assert_eq!(second.plt_stub_names(), stubs);
    assert_eq!(work(), (before.0 + 2, before.1));
    assert!(path_of(&second, false).is_none_or(|kept| !kept.1.exists()));
    // The texts the census keeps are the ones worked out from the tables.
    let census = second.itanium_census();
    let texts = census.stub_texts.as_ref().expect("the census was read");
    assert!(!texts.is_empty());
    for (stub, text) in texts {
        assert_eq!(
            second.worked_stub_text(census, *stub).as_deref(),
            Some(&**text)
        );
    }
}
