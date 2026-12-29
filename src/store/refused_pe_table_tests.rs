//! What a store holds about a PE image whose export or import table releases
//! up to 0.2.6 refused for one entry is built again, once (issue #188). Every
//! other image keeps what it has.

use super::*;
use imports::{Body, Import, image, kernel32, libraries};

#[path = "../../tests/pe_export_fixture.rs"]
mod exports;
#[path = "../../tests/pe_import_fixture.rs"]
mod imports;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "zword-refused-tables-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Case {
    name: String,
    bytes: Vec<u8>,
    /// Whether an earlier release refused a table that is read now.
    again: bool,
    /// What such a release said of the table.
    said: &'static str,
}

fn cases() -> Vec<Case> {
    const EXPORTS: &str = "PE exports were not read: invalid or overlong PE string";
    const IMPORTS: &str = "PE imports were not read: reading PE ordinary import index: \
                           invalid or overlong PE string";
    let mut all = Vec::new();
    for (length, again) in [(30, false), (1341, true), (5000, true)] {
        let long = "n".repeat(length);
        let names = [
            ("First", exports::Leads::Code),
            (long.as_str(), exports::Leads::Code),
        ];
        all.push(Case {
            name: format!("exports-{length}"),
            bytes: exports::library(&names),
            again,
            said: EXPORTS,
        });
        let mut library = kernel32();
        library.imports.push(Import::Name(long));
        all.push(Case {
            name: format!("imports-{length}"),
            bytes: image(true, &[library], &[(Body::Call, 0)]).bytes,
            again,
            said: IMPORTS,
        });
    }
    // Two libraries for the same slots: refused then and now.
    let mut broken = image(true, &libraries(20, 2, false, false), &[(Body::Call, 0)]);
    let first = broken.descriptors[0];
    broken.bytes.copy_within(first + 16..first + 20, first + 36);
    all.push(Case {
        name: "broken".to_owned(),
        bytes: broken.bytes,
        again: false,
        said: IMPORTS,
    });
    all
}

#[test]
fn a_code_index_without_the_names_of_a_table_is_built_again() -> Result<()> {
    use crate::references::code_index::{build_or_open, store_without_pe_names_version};
    for case in cases() {
        let scratch = Scratch::new(&format!("code-{}", case.name));
        let root = scratch.0.join("store");
        let path = scratch.0.join("input.bin");
        fs::write(&path, &case.bytes)?;
        let binary_id = hash_file(&path)?;
        snapshot_input(&path, &root, u64::MAX)?;
        let new = build_or_open(&root, &binary_id)?;
        assert!(new.built, "{}", case.name);
        assert!(!build_or_open(&root, &binary_id)?.built, "{}", case.name);
        let old = store_without_pe_names_version(&root, &new)?;
        let opened = build_or_open(&root, &binary_id)?;
        assert_eq!(opened.built, case.again, "{}", case.name);
        let expected = if case.again { &new.index_id } else { &old };
        assert_eq!(opened.index_id, *expected, "{}", case.name);
        assert!(!build_or_open(&root, &binary_id)?.built, "{}", case.name);
    }
    Ok(())
}

#[test]
fn a_function_index_without_the_names_of_a_table_is_built_again() -> Result<()> {
    use crate::function_index::{Stored, build, lacks_refused_pe_tables, load};
    for case in cases() {
        let scratch = Scratch::new(&format!("functions-{}", case.name));
        let root = scratch.0.join("store");
        let path = scratch.0.join("input.bin");
        fs::write(&path, &case.bytes)?;
        let binary_id = hash_file(&path)?;
        let snapshot = snapshot_input(&path, &root, u64::MAX)?;
        let image = crate::image::Image::open(&snapshot.path)?;
        let index = build(&root, &binary_id, &snapshot.path, &image)?;
        // What this release builds is kept.
        assert!(
            matches!(load(&root, &binary_id)?, Stored::Ready(_)),
            "{}",
            case.name
        );
        let stored = object_directory(&root, &binary_id, false)?.join("functions");
        let mut header = index.header.clone();
        assert!(!lacks_refused_pe_tables(&stored, &header), "{}", case.name);
        header.warnings = vec![case.said.to_owned()];
        let read_now = case.name != "broken";
        assert_eq!(
            lacks_refused_pe_tables(&stored, &header),
            read_now,
            "{}",
            case.name
        );
    }
    Ok(())
}
