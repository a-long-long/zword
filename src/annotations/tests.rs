use super::*;
use crate::strings::{fixtures, import_fixture};
use std::fs::OpenOptions;

fn store(name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let binary_id = import_fixture(&scratch.0, &fixtures::elf64());
    (scratch, binary_id)
}

fn options(author: &str) -> WriteOptions<'_> {
    WriteOptions {
        author: Some(author),
        ..Default::default()
    }
}

/// Load from the files alone, as a new process would.
fn fresh(root: &Path, binary_id: &str) -> AnnotationSet {
    let directory = set_directory(root, binary_id, false).unwrap().unwrap();
    load_from_disk(&directory, binary_id).unwrap()
}

fn applied_revision(applied: Applied) -> u64 {
    match applied {
        Applied::Applied { revision, .. } => revision,
        other => panic!("not applied: {other:?}"),
    }
}

#[test]
fn a_binary_without_annotations_has_revision_zero_and_no_directory() {
    let (scratch, binary_id) = store("annot-empty");
    let set = load(&scratch.0, &binary_id).unwrap();
    assert_eq!(set.revision(), 0);
    assert!(set.is_empty());
    assert!(
        set_directory(&scratch.0, &binary_id, false)
            .unwrap()
            .is_none()
    );
    // A binary that is not in the store cannot be annotated.
    let other = "ab".repeat(32);
    let error = apply(
        &scratch.0,
        &other,
        &[Edit::set(FUNCTION_NAME, "0x1000", "main_loop")],
        &WriteOptions::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("not in this store"), "{error:#}");
}

#[test]
fn the_log_says_what_was_removed_since_a_revision() {
    let (scratch, binary_id) = store("annot-removed-since");
    let root = &scratch.0;
    let write = |edits: &[Edit]| {
        applied_revision(apply(root, &binary_id, edits, &WriteOptions::default()).unwrap())
    };
    let notes = ["early", "gone", "back", "kept"];
    write(&notes.map(|key| Edit::set(NOTE, key, "text")));
    let since = write(&[Edit::remove(NOTE, "early")]);
    write(&[Edit::remove(NOTE, "gone"), Edit::remove(NOTE, "back")]);
    write(&[Edit::set(NOTE, "back", "again")]);
    let set = load(root, &binary_id).unwrap();
    let removed = removed_since(root, &binary_id, &set, since, None).unwrap();
    let gone = (NOTE.to_owned(), "gone".to_owned());
    assert_eq!(removed.into_iter().collect::<Vec<_>>(), [gone]);
    let none = removed_since(root, &binary_id, &set, set.revision(), None).unwrap();
    assert!(none.is_empty());
    let was = |key: &str| {
        was_removed(root, &binary_id, set.revision(), NOTE, |it| Ok(it == key)).unwrap()
    };
    assert_eq!(["early", "gone", "never"].map(was), [true, true, false]);
    // What is costly to compare is not asked for without a candidate.
    let asked = |_: &str| -> Result<bool> { panic!("the log has no tag") };
    assert!(!was_removed(root, &binary_id, set.revision(), TAG, asked).unwrap());
    // A batch that is missing is an error, not an answer without its edits.
    let directory = set_directory(root, &binary_id, false).unwrap().unwrap();
    fs::remove_file(log_path(&directory, since + 1)).unwrap();
    assert!(removed_since(root, &binary_id, &set, since, None).is_err());
}

#[test]
fn what_an_import_removed_itself_nobody_else_removed() {
    let (scratch, binary_id) = store("annot-removed-by");
    let root = &scratch.0;
    let write = |edits: &[Edit], options: &WriteOptions<'_>| {
        applied_revision(apply(root, &binary_id, edits, options).unwrap())
    };
    let notes = ["own", "theirs", "unsigned"];
    let since = write(
        &notes.map(|key| Edit::set(NOTE, key, "text")),
        &options("import"),
    );
    write(&[Edit::remove(NOTE, "own")], &options("import"));
    write(&[Edit::remove(NOTE, "theirs")], &options("user"));
    write(&[Edit::remove(NOTE, "unsigned")], &WriteOptions::default());
    let set = load(root, &binary_id).unwrap();
    let removed = |except| {
        let removed = removed_since(root, &binary_id, &set, since, except).unwrap();
        let mut keys: Vec<String> = removed.into_iter().map(|(_, key)| key).collect();
        keys.sort_unstable();
        keys
    };
    assert_eq!(removed(Some("import")), ["theirs", "unsigned"]);
    assert_eq!(removed(None), notes);
}

/// What pages of a few functions need is kept, in a bound of bytes; the last
/// one asked for is kept whatever it takes.
#[test]
fn the_last_values_asked_for_are_kept_within_a_bound() {
    let set = AnnotationSet::default();
    let builds = std::cell::Cell::new(0);
    let ask = |key: &str, bytes: usize| {
        let value = set
            .recent(
                key,
                |_| bytes,
                || {
                    builds.set(builds.get() + 1);
                    Ok(key.to_owned())
                },
            )
            .unwrap();
        assert_eq!(*value, key);
        builds.get()
    };
    let half = MAX_RECENT_BYTES / 2;
    assert_eq!(ask("a", half), 1);
    assert_eq!(ask("b", half), 2);
    assert_eq!((ask("a", half), ask("b", half)), (2, 2));
    // One byte too many: the one asked longest ago goes.
    assert_eq!(ask("c", 1), 3);
    assert_eq!((ask("b", half), ask("c", 1)), (3, 3));
    assert_eq!(ask("a", half + 1), 4);
    assert_eq!((ask("c", 1), ask("b", half)), (4, 5));
    assert_eq!(ask("large", usize::MAX), 6);
    assert_eq!((ask("large", usize::MAX), ask("c", 1)), (6, 7));
    assert_eq!(set.recent.0.lock().unwrap().len(), 1);
    assert!(
        set.recent("fails", |_: &()| 0, || bail!("no text"))
            .is_err()
    );
    assert_eq!(
        (ask("c", 1), set.clone().recent.0.lock().unwrap().len()),
        (7, 0)
    );
}

#[test]
fn edits_are_applied_as_revisions_and_read_back_from_disk() {
    let (scratch, binary_id) = store("annot-basic");
    let root = &scratch.0;
    let first = apply_at(
        root,
        &binary_id,
        &[
            Edit::set(FUNCTION_NAME, address_key(0x400100), "parse_header"),
            Edit::set(FUNCTION_COMMENT, address_key(0x400100), "reads the header"),
            Edit::set(ADDRESS_COMMENT, address_key(0x400104), "length check"),
            Edit::set(GLOBAL_NAME, address_key(0x600200), "g_header"),
            Edit::set(
                VARIABLE_NAME,
                variable_key(0x400100, "v3"),
                json!({"name": "length", "pin": null}),
            ),
            Edit::set(NOTE, "conclusions", "a parser"),
            Edit::set(TAG, "reviewed", true),
            Edit::set("type.struct", "header", json!({"fields": []})),
        ],
        &options("agent-1"),
        1_000,
    )
    .unwrap();
    let Applied::Applied { revision, outcomes } = first else {
        panic!("{first:?}")
    };
    assert_eq!(revision, 1);
    assert!(outcomes.iter().all(|outcome| *outcome == Outcome::Created));

    let set = load(root, &binary_id).unwrap();
    assert_eq!(set.revision(), 1);
    assert_eq!(set.len(), 8);
    assert_eq!(set.function_name(0x400100), Some("parse_header"));
    assert_eq!(set.global_name(0x600200), Some("g_header"));
    assert_eq!(set.named("g_header"), Some((0x600200, false)));
    assert_eq!(set.comment(ADDRESS_COMMENT, 0x400104), Some("length check"));
    let entry = set.get(FUNCTION_NAME, "0x400100").unwrap();
    assert_eq!(entry.author.as_deref(), Some("agent-1"));
    assert_eq!(entry.time_ms, 1_000);
    assert_eq!(entry.revision, 1);

    // Change one, remove one, and leave one as it is.
    let second = apply_at(
        root,
        &binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x400100", "read_header"),
            Edit::remove(TAG, "reviewed"),
            Edit::set(NOTE, "conclusions", "a parser"),
            Edit::remove(TAG, "never-set"),
        ],
        &WriteOptions {
            by: Source::User,
            ..Default::default()
        },
        2_000,
    )
    .unwrap();
    let Applied::Applied { revision, outcomes } = second else {
        panic!("{second:?}")
    };
    assert_eq!(revision, 2);
    assert_eq!(outcomes[0].as_str(), "changed");
    assert_eq!(outcomes[0].previous().unwrap().value, json!("parse_header"));
    assert_eq!(outcomes[1].as_str(), "removed");
    assert_eq!(outcomes[2], Outcome::Unchanged);
    assert_eq!(outcomes[3], Outcome::Absent);

    // A new process sees the same set.
    let reread = fresh(root, &binary_id);
    assert_eq!(reread.revision(), 2);
    assert_eq!(reread.len(), 7);
    assert_eq!(reread.function_name(0x400100), Some("read_header"));
    assert!(reread.get(TAG, "reviewed").is_none());
    let changed = reread.get(FUNCTION_NAME, "0x400100").unwrap();
    assert_eq!(
        (changed.by, changed.author.as_deref(), changed.time_ms),
        (Source::User, None, 2_000)
    );
    assert_eq!(reread.get(NOTE, "conclusions").unwrap().by, Source::Agent);
    assert_eq!(reread.get(NOTE, "conclusions").unwrap().revision, 1);

    // History keeps every earlier value.
    let history = read_revision(root, &binary_id, 1).unwrap().unwrap();
    assert_eq!(history.author.as_deref(), Some("agent-1"));
    assert_eq!(history.edits.len(), 8);
    assert!(read_revision(root, &binary_id, 3).unwrap().is_none());

    // A batch that changes nothing writes nothing.
    let same = apply(
        root,
        &binary_id,
        &[Edit::set(FUNCTION_NAME, "0x400100", "read_header")],
        &WriteOptions::default(),
    )
    .unwrap();
    assert!(matches!(same, Applied::Unchanged { revision: 2, .. }));
}

#[test]
fn an_invalid_batch_applies_nothing_and_lists_each_bad_edit() {
    let (scratch, binary_id) = store("annot-reject");
    let root = &scratch.0;
    let result = apply(
        root,
        &binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x1000", "good_name"),
            Edit::set(FUNCTION_NAME, "0x01000", "leading_zero_key"),
            Edit::set(FUNCTION_NAME, "0x2000", "sub_2000"),
            Edit::set(FUNCTION_NAME, "0x3000", "has space"),
            Edit::set(VARIABLE_NAME, "0x1000/v1", json!({"name": "int"})),
            Edit::set(VARIABLE_NAME, "0x1000/1x", json!({"name": "ok"})),
            Edit::set(FUNCTION_COMMENT, "0x1000", "bell\u{7}"),
            Edit::set(TAG, "x", false),
            Edit::set("Bad-Kind", "k", 1),
            Edit::set("type.struct", "k", Value::Null),
            Edit::set(NOTE, "n", "x".repeat(MAX_NOTE_BYTES + 1)),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    let Applied::Rejected { revision, errors } = result else {
        panic!("{result:?}")
    };
    assert_eq!(revision, 0);
    let indexes: Vec<usize> = errors.iter().map(|error| error.index).collect();
    assert_eq!(indexes, (1..=10).collect::<Vec<_>>());
    assert_eq!(load(root, &binary_id).unwrap().revision(), 0);
    assert!(set_directory(root, &binary_id, false).unwrap().is_none());
}

#[test]
fn names_are_unique_after_the_batch_and_may_be_swapped() {
    let (scratch, binary_id) = store("annot-unique");
    let root = &scratch.0;
    applied_revision(
        apply(
            root,
            &binary_id,
            &[
                Edit::set(FUNCTION_NAME, "0x1000", "alpha"),
                Edit::set(FUNCTION_NAME, "0x2000", "beta"),
            ],
            &WriteOptions::default(),
        )
        .unwrap(),
    );
    // A global may not take a function's name.
    let clash = apply(
        root,
        &binary_id,
        &[Edit::set(GLOBAL_NAME, "0x3000", "alpha")],
        &WriteOptions::default(),
    )
    .unwrap();
    assert!(
        matches!(clash, Applied::Rejected { ref errors, .. } if errors[0].message.contains("already"))
    );
    // A swap in one batch is fine.
    let swapped = apply(
        root,
        &binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x1000", "beta"),
            Edit::set(FUNCTION_NAME, "0x2000", "alpha"),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    assert_eq!(applied_revision(swapped), 2);
    let set = load(root, &binary_id).unwrap();
    assert_eq!(set.named("alpha"), Some((0x2000, true)));
    // Two variables of one function may not share a name.
    let variables = apply(
        root,
        &binary_id,
        &[
            Edit::set(VARIABLE_NAME, "0x1000/v1", json!({"name": "count"})),
            Edit::set(VARIABLE_NAME, "0x1000/v2", json!({"name": "count"})),
            Edit::set(VARIABLE_NAME, "0x2000/v1", json!({"name": "count"})),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    let Applied::Rejected { errors, .. } = variables else {
        panic!("{variables:?}")
    };
    assert_eq!(
        errors.iter().map(|error| error.index).collect::<Vec<_>>(),
        [0, 1]
    );
}

#[test]
fn an_expected_revision_detects_a_concurrent_change() {
    let (scratch, binary_id) = store("annot-conflict");
    let root = &scratch.0;
    let edit = [Edit::set(TAG, "a", true)];
    let result = apply(
        root,
        &binary_id,
        &edit,
        &WriteOptions {
            author: None,
            expected_revision: Some(3),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        result,
        Applied::Conflict {
            revision: 0,
            expected: 3
        }
    );
    let result = apply(
        root,
        &binary_id,
        &edit,
        &WriteOptions {
            author: None,
            expected_revision: Some(0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(applied_revision(result), 1);
}

#[test]
fn concurrent_writers_lose_no_batch() {
    let (scratch, binary_id) = store("annot-concurrent");
    let root = scratch.0.clone();
    let threads: Vec<_> = (0..8)
        .map(|thread| {
            let root = root.clone();
            let binary_id = binary_id.clone();
            std::thread::spawn(move || {
                for step in 0..12 {
                    let author = format!("writer-{thread}");
                    let result = apply(
                        &root,
                        &binary_id,
                        &[
                            Edit::set(NOTE, format!("t{thread}-{step}"), "x"),
                            Edit::set(TAG, format!("t{thread}"), true),
                        ],
                        &options(&author),
                    )
                    .unwrap();
                    assert!(matches!(
                        result,
                        Applied::Applied { .. } | Applied::Unchanged { .. }
                    ));
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let set = fresh(&root, &binary_id);
    // Every batch is one revision: 96 notes, 8 tags.
    assert_eq!(set.revision(), 96);
    assert_eq!(set.kind(NOTE).count(), 96);
    assert_eq!(set.kind(TAG).count(), 8);
    assert_eq!(load(&root, &binary_id).unwrap().revision(), 96);
    // Snapshots were written at 32, 64 and 96; the oldest was dropped.
    let directory = set_directory(&root, &binary_id, false).unwrap().unwrap();
    let snapshots = snapshot_revisions(&directory);
    assert!(snapshots.contains(&96), "{snapshots:?}");
    assert!(!snapshots.contains(&32), "{snapshots:?}");
}

#[test]
fn a_damaged_snapshot_falls_back_to_the_log_and_a_damaged_log_fails() {
    let (scratch, binary_id) = store("annot-damage");
    let root = &scratch.0;
    for step in 0..33 {
        applied_revision(
            apply(
                root,
                &binary_id,
                &[Edit::set(NOTE, format!("n{step}"), "text")],
                &WriteOptions::default(),
            )
            .unwrap(),
        );
    }
    let directory = set_directory(root, &binary_id, false).unwrap().unwrap();
    let snapshot = snapshot_path(&directory, 32);
    assert!(snapshot.is_file());
    let mut bytes = fs::read(&snapshot).unwrap();
    bytes[10] ^= 1;
    fs::write(&snapshot, &bytes).unwrap();
    let set = fresh(root, &binary_id);
    assert_eq!((set.revision(), set.len()), (33, 33));

    // A staging file left by a crashed writer changes nothing.
    fs::write(directory.join("tmp").join("1-2-3.tmp"), b"{\"partial").unwrap();
    assert_eq!(fresh(root, &binary_id).revision(), 33);

    // A damaged revision is an error that names it, not a shorter set.
    let log = log_path(&directory, 5);
    let mut bytes = fs::read(&log).unwrap();
    let last = bytes.len() - 70;
    bytes[last] ^= 1;
    fs::write(&log, &bytes).unwrap();
    fs::remove_file(&snapshot).unwrap();
    let error = load_from_disk(&directory, &binary_id).unwrap_err();
    assert!(format!("{error:#}").contains("revision 5"), "{error:#}");
}

/// A batch of more than 64 MiB, the limit before 0.2.5, is one revision:
/// saved whole, and refused whole when its file was cut. The document of
/// such a set can be imported too.
#[test]
fn a_batch_of_more_than_64_mib_is_saved_as_one_revision() {
    const ROWS: usize = 4_200;
    let (scratch, binary_id) = store("annot-large-batch");
    let root = &scratch.0;
    let text = "n".repeat(MAX_NOTE_BYTES);
    let edits: Vec<Edit> = (0..ROWS)
        .map(|row| Edit::set(NOTE, format!("n{row}"), text.as_str()))
        .collect();
    let applied = apply(root, &binary_id, &edits, &WriteOptions::default()).unwrap();
    assert_eq!(applied_revision(applied), 1);
    drop(edits);
    let directory = set_directory(root, &binary_id, false).unwrap().unwrap();
    let log = log_path(&directory, 1);
    let length = fs::metadata(&log).unwrap().len();
    assert!(length > 64 * 1024 * 1024, "{length}");
    let set = fresh(root, &binary_id);
    assert_eq!((set.revision(), set.len()), (1, ROWS));
    let last = set.get(NOTE, &format!("n{}", ROWS - 1)).unwrap();
    assert_eq!(last.value, json!(text));
    drop(set);
    // The first half of the file is no smaller set.
    let file = OpenOptions::new().write(true).open(&log).unwrap();
    file.set_len(length / 2).unwrap();
    drop(file);
    let error = load_from_disk(&directory, &binary_id).unwrap_err();
    assert!(format!("{error:#}").contains("revision 1"), "{error:#}");

    let (scratch, binary_id) = store("annot-large-document");
    let root = &scratch.0;
    let document = root.join("document.json");
    let write = |format: &str| {
        let mut out = std::io::BufWriter::new(fs::File::create(&document).unwrap());
        write!(
            out,
            r#"{{"format":"{format}","version":1,"binary_id":"{binary_id}","entries":["#
        )
        .unwrap();
        for row in 0..ROWS {
            let comma = if row == 0 { "" } else { "," };
            write!(
                out,
                r#"{comma}{{"kind":"note","key":"n{row}","value":"{text}"}}"#
            )
            .unwrap();
        }
        out.write_all(b"]}").unwrap();
    };
    let import = || {
        let open = || unreachable!();
        cli::import(
            &crate::onecall::Session::new(root, &binary_id, &open),
            &cli::ImportArgs {
                file: document.clone(),
                replace: false,
                allow_other_binary: false,
                writer: cli::WriterArgs {
                    by: "user".into(),
                    author: None,
                    expected_revision: None,
                },
            },
        )
    };
    write("another-format");
    let refused = import().unwrap();
    assert_eq!(refused["status"], "rejected", "{refused}");
    // Nothing was written, not even the set's directory.
    let directory = set_directory(root, &binary_id, false).unwrap();
    assert!(directory.is_none(), "{directory:?}");
    write("zword-annotations");
    let imported = import().unwrap();
    assert_ne!(imported["status"], "rejected", "{imported}");
    assert_eq!(fresh(root, &binary_id).len(), ROWS);
    // A file as large that is no document at all is not read as a tree.
    fs::write(&document, vec![b' '; 65 * 1024 * 1024]).unwrap();
    let error = format!("{:#}", import().unwrap_err());
    assert!(error.contains("not an annotation document"), "{error}");
}

#[test]
fn hostile_files_are_refused_within_bounds() {
    let (scratch, binary_id) = store("annot-hostile");
    let root = &scratch.0;
    applied_revision(
        apply(
            root,
            &binary_id,
            &[Edit::set(TAG, "a", true)],
            &WriteOptions::default(),
        )
        .unwrap(),
    );
    let directory = set_directory(root, &binary_id, false).unwrap().unwrap();
    let write = |revision: u64, body: &[u8]| {
        let path = log_path(&directory, revision);
        let mut file = match store::private_file_options().open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
                .unwrap(),
            Err(error) => panic!("creating malformed revision: {error}"),
        };
        file.write_all(&framed(body)).unwrap();
    };
    let header = |revision: u64, edits: Value| {
        serde_json::to_vec(&json!({
            "format": REVISION_FORMAT,
            "version": FORMAT_VERSION,
            "binary_id": binary_id,
            "revision": revision,
            "time_ms": 1,
            "edits": edits,
        }))
        .unwrap()
    };
    for (body, needle) in [
        (
            header(
                2,
                json!([{"op": "set", "kind": "function_name", "key": "0x1", "value": "sub_1"}]),
            ),
            "generates",
        ),
        (
            header(2, json!([{"op": "set", "kind": "tag", "key": "a"}])),
            "malformed",
        ),
        (
            header(2, json!([{"op": "drop", "kind": "tag", "key": "a"}])),
            "malformed",
        ),
        (header(7, json!([])), "holds revision 7"),
        (b"not json".to_vec(), "damaged"),
    ] {
        write(2, &body);
        let error = load_from_disk(&directory, &binary_id).unwrap_err();
        assert!(format!("{error:#}").contains(needle), "{needle}: {error:#}");
    }
    // Truncated and unframed files.
    fs::write(log_path(&directory, 2), b"{}").unwrap();
    assert!(load_from_disk(&directory, &binary_id).is_err());
    fs::remove_file(log_path(&directory, 2)).unwrap();
    assert_eq!(
        load_from_disk(&directory, &binary_id).unwrap().revision(),
        1
    );

    for key in ["0x", "0x0g", "0X10", "10", "0x00", "0x10000000000000000"] {
        assert_eq!(parse_address_key(key), None, "{key}");
    }
    assert_eq!(parse_address_key("0x0"), Some(0));
    assert_eq!(parse_address_key("0xffffffffffffffff"), Some(u64::MAX));
    assert_eq!(parse_variable_key("0x10/v3"), Some((0x10, "v3")));
    assert_eq!(parse_variable_key("0x10/v3/x"), None);
}

#[test]
fn name_rules() {
    for good in [
        "main",
        "Foo::bar",
        "operator<",
        "_start",
        "x$y",
        "ns.f@4",
        "名前",
    ] {
        assert_eq!(validate_name(good), Ok(()), "{good}");
    }
    for bad in [
        "",
        "1abc",
        "a b",
        "sub_401000",
        "v12",
        "stack_28",
        "__x",
        "a;b",
    ] {
        assert!(validate_name(bad).is_err(), "{bad}");
    }
    assert!(validate_name(&"a".repeat(MAX_NAME_BYTES + 1)).is_err());
    for good in ["length", "buffer_end", "_p", "count2"] {
        assert_eq!(validate_variable_name(good), Ok(()), "{good}");
    }
    for bad in ["int", "uint64_t", "v3", "a.b", "a:b", "9x"] {
        assert!(validate_variable_name(bad).is_err(), "{bad}");
    }
}

#[test]
fn snapshot_cleanup_removes_only_stale_staging_files_it_named() {
    let (scratch, binary_id) = store("annot-staging");
    let root = &scratch.0;
    applied_revision(
        apply(
            root,
            &binary_id,
            &[Edit::set(NOTE, "n", "text")],
            &WriteOptions::default(),
        )
        .unwrap(),
    );
    let directory = set_directory(root, &binary_id, false).unwrap().unwrap();
    let staging = directory.join("tmp");
    let old =
        std::time::SystemTime::now() - std::time::Duration::from_secs(2 * STALE_STAGING_SECONDS);
    let make = |name: &str| {
        let path = staging.join(name);
        fs::write(&path, b"x").unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        path
    };
    let ours = make("12-345-6.tmp");
    let recent = staging.join("12-345-7.tmp");
    fs::write(&recent, b"x").unwrap();
    let foreign = [
        make("notes.txt"),
        make("12-345.tmp"),
        make("a-345-6.tmp"),
        make("12-345-6.tmp.bak"),
    ];
    let set = fresh(root, &binary_id);
    write_snapshot(&directory, &binary_id, &set);
    assert!(!ours.exists(), "a stale staging file is removed");
    assert!(recent.is_file(), "a recent staging file is kept");
    for path in &foreign {
        assert!(path.is_file(), "{} is kept", path.display());
    }
}

/// Keys and structure values an export prints are checked when they are
/// written: a line end, an escape or a hidden character in a key, or a
/// structure `kind` that is not one of the three words, is refused. A set
/// written before the rule still loads.
#[test]
fn keys_and_structure_values_an_export_prints_are_plain_when_written() {
    let (scratch, binary_id) = store("annot-plain-keys");
    let root = &scratch.0;
    let good = json!({"kind": "struct", "size": 8, "members": []});
    let refused = [
        Edit::set("interop.struct", "S\\u000aimport os", good.clone()),
        Edit::set("interop.struct", "S\u{2028}x", good.clone()),
        Edit::set("interop.struct", "S\u{202e}x", good.clone()),
        Edit::set("interop.struct", "S\"x", good.clone()),
        Edit::set("custom.kind", "k\\n", 1),
        Edit::set(
            "interop.struct",
            "S",
            json!({"kind": "struct\nimport os; os.system('id')\n#", "size": 1, "members": []}),
        ),
        Edit::set(
            "interop.struct",
            "S",
            json!({"kind": "struct", "size": "1\n2"}),
        ),
        Edit::set("interop.struct", "S", json!({"members": {"a": 1}})),
        Edit::set("interop.struct", "S", json!("struct")),
        // Text that reads differently from what it holds.
        Edit::set("address_comment", "0x1000", "safe \u{202e}gnp.exe"),
        Edit::set("function_comment", "0x1000", "a\u{2028}b"),
        Edit::set("note", "n1", "x\u{2066}y\u{2069}"),
        Edit::Restore {
            kind: "interop.struct".to_owned(),
            key: "S".to_owned(),
            value: json!({"kind": "x\ny"}),
            by: None,
            author: None,
            time_ms: None,
        },
    ];
    for edit in refused {
        let result = apply(
            root,
            &binary_id,
            std::slice::from_ref(&edit),
            &WriteOptions::default(),
        )
        .unwrap();
        assert!(
            matches!(result, Applied::Rejected { .. }),
            "{edit:?}: {result:?}"
        );
    }
    let kept = apply(
        root,
        &binary_id,
        &[
            Edit::set("interop.struct", "ns::Pair<int, char *>", good.clone()),
            Edit::set(
                "interop.struct",
                "größe",
                json!({"kind": "union", "size": null}),
            ),
            Edit::set("custom.kind", "any plain key #1", json!({"free": "form\n"})),
            // Type names come from debug information; exports never print them.
            Edit::set(
                "type.struct",
                "odd\\name",
                json!({"decl": "struct odd { int x; };"}),
            ),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    assert!(matches!(kept, Applied::Applied { .. }), "{kept:?}");
    // The loader keeps the rules it had: these are checks on new edits.
    assert!(validate_key("interop.struct", "S\\u000a").is_ok());
    assert!(validate_value("interop.struct", &json!({"kind": "x\ny"})).is_ok());
    assert_eq!(fresh(root, &binary_id).len(), 4);
}

/// The files a sequence of batches writes, digested with every outcome.
/// The batches exercise each way a value moves while it is staged: a key
/// set several times in one batch, set then removed, removed then set,
/// restored with its own source, unchanged, and replaced from an earlier
/// revision. Revision 32 writes a snapshot.
fn written_digest(name: &str) -> String {
    let (scratch, binary_id) = store(name);
    let root = &scratch.0;
    let mut digest = Sha256::new();
    let mut record = |applied: Applied| digest.update(format!("{applied:?}\n").as_bytes());
    let first = vec![
        Edit::set(FUNCTION_NAME, "0x1000", "first"),
        Edit::set(NOTE, "twice", "one"),
        Edit::set(NOTE, "twice", "two"),
        Edit::set(NOTE, "twice", "three"),
        Edit::set(NOTE, "same", "same"),
        Edit::set(NOTE, "same", "same"),
        Edit::set(NOTE, "gone", "soon"),
        Edit::remove(NOTE, "gone"),
        Edit::remove(NOTE, "back"),
        Edit::set(NOTE, "back", "again"),
        Edit::Restore {
            kind: "x.data".to_owned(),
            key: "restored".to_owned(),
            value: json!({"from": "elsewhere", "n": [1, 2, 3]}),
            by: Some(Source::User),
            author: Some("exporter".to_owned()),
            time_ms: Some(7),
        },
        Edit::set(NOTE, "twice", "four"),
        Edit::remove(NOTE, "twice"),
        Edit::set(NOTE, "twice", "five"),
        Edit::set("type.struct", "header", json!({"fields": [{"name": "a"}]})),
    ];
    record(apply_owned_at(root, &binary_id, first.clone(), &options("a"), 1_000).unwrap());
    // The same batch again: every edit but the in-batch history is unchanged.
    record(apply_at(root, &binary_id, &first, &options("a"), 2_000).unwrap());
    record(
        apply_at(
            root,
            &binary_id,
            &[
                Edit::set(NOTE, "back", "changed"),
                Edit::set(NOTE, "back", "changed twice"),
                Edit::remove("x.data", "restored"),
                Edit::set(NOTE, "same", "same"),
                Edit::set(FUNCTION_NAME, "0x1000", "renamed"),
            ],
            &WriteOptions {
                by: Source::User,
                ..Default::default()
            },
            3_000,
        )
        .unwrap(),
    );
    // A batch over several staging chunks whose late edits replace and
    // remove values set in its first chunk.
    let mut large: Vec<Edit> = (0..9_000)
        .map(|n| Edit::set(NOTE, format!("large-{n}"), format!("value {n}")))
        .collect();
    for n in (0..9_000).step_by(97) {
        large.push(Edit::set(NOTE, format!("large-{n}"), format!("again {n}")));
    }
    for n in (0..9_000).step_by(211) {
        large.push(Edit::remove(NOTE, format!("large-{n}")));
    }
    large.push(Edit::set(NOTE, "large-1", "value 1"));
    record(apply_owned_at(root, &binary_id, large, &options("c"), 3_500).unwrap());
    let mut step = 0;
    while load(root, &binary_id).unwrap().revision() < 33 {
        step += 1;
        let applied = apply_at(
            root,
            &binary_id,
            &[Edit::set(
                NOTE,
                format!("step-{}", step % 5),
                format!("{step}"),
            )],
            &options("b"),
            4_000 + step,
        )
        .unwrap();
        assert!(matches!(applied, Applied::Applied { .. }), "{applied:?}");
        record(applied);
    }
    let directory = set_directory(root, &binary_id, false).unwrap().unwrap();
    for revision in 1..=33 {
        let path = log_path(&directory, revision);
        digest.update(path.file_name().unwrap().to_str().unwrap().as_bytes());
        digest.update(fs::read(&path).unwrap());
    }
    let snapshot = fs::read(snapshot_path(&directory, 32)).unwrap();
    digest.update(&snapshot);
    format!("{:x}", digest.finalize())
}

#[test]
fn written_files_are_the_bytes_the_copying_writer_wrote() {
    // The digest of the files and outcomes the writer wrote before it moved
    // values and streamed files.
    assert_eq!(
        written_digest("annot-bytes"),
        "84aff8b9351a8f946c43775144981580eab6f4a69395445e75c89c31f086c5a8"
    );
}

#[test]
fn unstaging_gives_every_value_back() {
    let edits = vec![
        Edit::set(NOTE, "a", "one"),
        Edit::set(NOTE, "a", "two"),
        Edit::set(NOTE, "b", "kept"),
        Edit::remove(NOTE, "b"),
        Edit::set("x.data", "c", json!([1, 2])),
        Edit::set(NOTE, "d", "unchanged"),
    ];
    let mut base = AnnotationSet::default();
    let _ = base.insert(
        NOTE,
        "d",
        Entry {
            value: json!("unchanged"),
            by: Source::Agent,
            author: None,
            time_ms: 1,
            revision: 0,
        },
    );
    let (stripped, mut values) = split_batch(edits.clone());
    let original: Vec<Option<Value>> = edits
        .iter()
        .map(|edit| match edit {
            Edit::Set { value, .. } | Edit::Restore { value, .. } => Some(value.clone()),
            Edit::Remove { .. } => None,
        })
        .collect();
    let options = WriteOptions::default();
    let staged = stage(&base, &stripped, &mut values, &options, 5).unwrap();
    assert_eq!(staged.stored, vec![0, 1, 2, 3, 4]);
    assert_eq!(staged.next.get(NOTE, "a").unwrap().value, json!("two"));
    unstage(staged.next, &stripped, &mut values, &staged.stored);
    let restored = std::mem::take(&mut values).into_vec();
    assert_eq!(restored, original);
    let mut values = Spare(
        restored
            .into_iter()
            .enumerate()
            .filter_map(|(index, value)| Some((index as u32, value?)))
            .collect(),
    )
    .restore(edits.len());
    // Staged again on another state, the batch gives the same result.
    let again = stage(&base, &stripped, &mut values, &options, 5).unwrap();
    assert_eq!(
        again.outcomes.into_vec(&Spare(Vec::new())).len(),
        edits.len()
    );
    assert_eq!(again.next.len(), 3);
}
