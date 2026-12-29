//! `firmware inspect` and `firmware select` for DOS .COM programs.
//!
//! A .COM file has no header: nothing in its bytes says what it is, so
//! zword takes a file for one only where the user says so (`--arch com`).
//! DOS copies the file to offset 0x100 of one segment, behind the 256 bytes
//! it fills itself, starts it there and lets CS, DS, ES and SS name that
//! segment.

use std::{fs::File, io::Read, path::Path};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::{
    mz::{self, Header, LOAD_PARAGRAPH},
    raw_firmware::{RawFirmwareView, ViewSegment, publish_view},
};

/// The value of `--arch`.
pub(crate) const ARCH: &str = "com";
/// Where DOS puts the first byte of the file in its segment.
const ENTRY: u16 = 0x100;
/// The segment, counted from the first byte of the file.
const PARAGRAPH: u16 = 0xfff0;
/// DOS loads no longer file: the segment also holds the 256 bytes before it
/// and one word of stack.
const MAX_BYTES: u64 = 0x1_0000 - ENTRY as u64 - 2;

const WARNING: &str = "the user declared this file a DOS .COM program: its bytes do not say so. It \
     is one segment, in which code and data are not told apart; functions start only at the entry \
     and where known code leads";

/// The program as [`mz::Program`] reads it: no relocations, all of the file
/// in one segment that runs on to 64 KiB.
pub(crate) fn header(length: u64) -> Result<Header> {
    ensure!(
        (1..=MAX_BYTES).contains(&length),
        "a DOS .COM program holds 1 to {MAX_BYTES} bytes; this file has {length}"
    );
    let rest = 0x1_0000 - u32::from(ENTRY) - length as u32;
    Ok(Header {
        image_offset: 0,
        declared: length as u32,
        extra: rest.div_ceil(16) as u16,
        relocations: 0,
        relocation_table: 0,
        cs: PARAGRAPH,
        ip: ENTRY,
        ss: PARAGRAPH,
        sp: 0xfffe,
    })
}

/// Inspect a file as a .COM program and, with a `selection` (the store and
/// the file's binary ID), pin a view of it.
pub(crate) fn firmware(path: &Path, selection: Option<(&Path, &str)>) -> Result<Value> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let length = file.metadata()?.len();
    let header = header(length)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut bytes)?;
    ensure!(
        !matches!(bytes.get(..2), Some(b"MZ" | b"ZM")),
        "this file starts with an MZ header, which DOS follows whatever the file is called: it is \
         no .COM program. Open it without --arch com"
    );
    // A packed program is refused here, before there is a view of it.
    mz::Program::read(&mut std::io::Cursor::new(bytes), header)?;
    let entry = mz::address(PARAGRAPH, ENTRY);
    let report = json!({
        "status": "complete",
        "payload_kind": "dos_com_program",
        "input_size": length,
        "payload_size": length,
        "origin": {"container": "raw", "transform": "none"},
        "format_state": "user_supplied",
        "load_address": {
            "address": entry,
            "entry": entry,
            "state": "platform",
            "note": format!(
                "offset 0x{ENTRY:x} of the one segment. The file's first byte is at paragraph \
                 0x{LOAD_PARAGRAPH:x}, which is zword's choice: DOS picks it when it runs the \
                 program"
            ),
        },
        "warnings": [WARNING],
    });
    let Some((root, parent_id)) = selection else {
        return Ok(report);
    };
    let view = RawFirmwareView {
        version: 1,
        parent_binary_id: parent_id.to_ascii_lowercase(),
        label: "DOS .COM program".to_owned(),
        architecture: crate::ne::ARCHITECTURE.to_owned(),
        entry: Some(entry),
        entry_mode: None,
        base: Some(entry),
        base_state: "platform".to_owned(),
        base_confidence: "platform".to_owned(),
        layout_state: "platform".to_owned(),
        segments: vec![ViewSegment {
            name: "com".to_owned(),
            address: entry,
            file_offset: 0,
            file_size: length,
            memory_size: 0x1_0000 - u64::from(ENTRY),
            executable: true,
            writable: true,
        }],
        entries: Vec::new(),
        abi: None,
        platform: Some(mz::FORMAT.to_owned()),
        container: None,
    };
    let mut published = publish_view(root, view, report)?.2;
    published["next_steps"] =
        json!(["Use this binary_id with find/decompile/xrefs/callers/sweep like any other image."]);
    Ok(published)
}

/// Whether the segment and the entry of a view are those of a .COM file.
pub(crate) fn valid(view: &RawFirmwareView) -> bool {
    let entry = mz::address(PARAGRAPH, ENTRY);
    view.architecture == crate::ne::ARCHITECTURE
        && view.entry == Some(entry)
        && matches!(
            view.segments.as_slice(),
            [segment] if segment.address == entry
                && segment.file_offset == 0
                && (1..=MAX_BYTES).contains(&segment.file_size)
                && segment.memory_size == 0x1_0000 - u64::from(ENTRY)
        )
}

/// What an analysis of a view says about it.
pub(crate) fn warnings() -> Vec<String> {
    vec![WARNING.to_owned()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strings::fixtures;

    #[test]
    fn a_dos_program_has_no_pe_tables() {
        let scratch = fixtures::Scratch::new("dos-pe-tables");
        let path = fixtures::write(&scratch.0, &crate::mz::tests::sample().file());
        let page = crate::pe_metadata::delay_imports(&path, 0, 1).unwrap();
        assert_eq!(page.status, "unsupported");
        assert!(page.diagnostic.unwrap().contains("plain DOS program"));
    }

    #[test]
    fn a_com_program_is_declared_and_has_the_size_dos_loads() {
        for (length, fits) in [(0, false), (1, true), (65_278, true), (65_279, false)] {
            assert_eq!(header(length).is_ok(), fits, "{length}");
        }
        let scratch = fixtures::Scratch::new("dos-com");
        // An .EXE program is one whatever it is called, in both byte orders.
        for first in [b"MZ", b"ZM"] {
            let path = fixtures::write(&scratch.0, &[&first[..], &[0; 64]].concat());
            let error = firmware(&path, None).unwrap_err().to_string();
            assert!(error.contains("no .COM program"), "{error}");
        }
        let path = fixtures::write(&scratch.0, &[0xb4, 0x4c, 0xcd, 0x21]);
        let report = firmware(&path, None).unwrap();
        assert_eq!(report["load_address"]["entry"], 0x0ff0_0100_u64);
        assert_eq!(report["format_state"], "user_supplied");
        // Nobody takes it for one without being told.
        let known = crate::artifact::inspect(&path, 1).unwrap().kind;
        assert_ne!(known, crate::artifact::ArtifactKind::Mz);
    }
}
