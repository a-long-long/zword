use super::*;
use fixture::{BASE, CODE, Leads, STEP, library};

#[path = "../../tests/pe_export_fixture.rs"]
mod fixture;

fn input(bytes: &[u8]) -> ImageInput {
    ImageInput::from_bytes(std::sync::Arc::from(bytes))
}

fn page(bytes: &[u8]) -> PeExportPage {
    let (base, page) = read_exports_for_discovery(input(bytes), 100).unwrap();
    assert_eq!(base, BASE);
    page
}

/// One name longer than is read costs that name; the function it names is
/// still exported, and the exports after it keep their names.
#[test]
fn a_long_export_name_does_not_cost_the_others() {
    for (bytes, refused, read) in [
        (1023, false, true),
        (1024, true, true),
        (4096, true, true),
        (4097, true, false),
    ] {
        let long = "n".repeat(bytes);
        let made = library(&[
            ("First", Leads::Code),
            (&long, Leads::Code),
            ("Last", Leads::Code),
        ]);
        let page = page(&made);
        let names: Vec<_> = (page.records.iter())
            .map(|row| row.name.as_ref().map(|name| name.text.as_str()))
            .collect();
        let want = [Some("First"), read.then_some(long.as_str()), Some("Last")];
        assert_eq!(names, want, "{bytes}");
        let targets: Vec<_> = page.records.iter().map(|row| row.target_rva).collect();
        assert_eq!(targets, [CODE, CODE + STEP, CODE + 2 * STEP], "{bytes}");
        assert_eq!(page.records[1].name_error.is_some(), !read, "{bytes}");
        assert_eq!(page.status, if read { "complete" } else { "partial" });
        assert_eq!(page.diagnostic.as_deref(), (!read).then_some(UNREAD_NAME));
        assert_eq!(refused_by_earlier_readers(input(&made)), refused, "{bytes}");
        assert!(exports_are_read(input(&made)));
    }
}

/// A forwarder whose text cannot be read must not look like an export of the
/// code or data at its address.
#[test]
fn an_unread_forwarder_is_left_out() {
    let made = library(&[
        ("First", Leads::Code),
        ("Sound", Leads::On("other.dll.Function")),
        ("Broken", Leads::On("oth\u{e9}r.dll.Function")),
        ("Last", Leads::Code),
    ]);
    let page = page(&made);
    let rows: Vec<_> = (page.records.iter())
        .map(|row| {
            (
                row.name.as_ref().unwrap().text.as_str(),
                row.forwarder.as_ref().map(|text| text.text.as_str()),
                row.target_address,
            )
        })
        .collect();
    let code = |index: u64| Some(BASE + u64::from(CODE) + index * u64::from(STEP));
    assert_eq!(
        rows,
        [
            ("First", None, code(0)),
            ("Sound", Some("other.dll.Function"), None),
            ("Last", None, code(3)),
        ]
    );
    assert_eq!(page.status, "partial");
    assert_eq!(page.diagnostic.as_deref(), Some(UNREAD_FORWARDER));
    assert!(refused_by_earlier_readers(input(&made)));
}
