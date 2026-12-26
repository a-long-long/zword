use super::*;
use std::path::Path;

const BASE: u64 = 0xffff_fff0_0700_4000;
const COMMAND: usize = 152;
const MEMBER: usize = 0x2000;
const CODE: usize = 0x3000;
const CHILD_COMMAND: usize = MEMBER + HEADER + COMMAND;

fn word(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn qword(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn header(bytes: &mut [u8], kind: u32, commands: u32) {
    word(bytes, 0, MH_MAGIC_64);
    word(bytes, 4, CPU_TYPE_ARM64.0);
    word(bytes, 12, kind);
    word(bytes, 16, commands);
    word(bytes, 20, commands * COMMAND as u32);
}

fn segment(bytes: &mut [u8], index: usize, name: &str, offset: u32, prot: u32, parent: u32) {
    let at = HEADER + index * COMMAND;
    let cmd = &mut bytes[at..at + COMMAND];
    let addr = BASE + u64::from(offset + parent);
    let flags = if name == "__TEXT_EXEC" {
        0x8000_0400
    } else {
        0
    };
    let size = if flags == 0 { 0x1000 } else { 4 };
    word(cmd, 0, LC_SEGMENT_64.0);
    word(cmd, 4, COMMAND as u32);
    cmd[8..8 + name.len()].copy_from_slice(name.as_bytes());
    qword(cmd, 24, addr);
    qword(cmd, 32, size);
    qword(cmd, 40, u64::from(offset));
    qword(cmd, 48, size);
    word(cmd, 56, prot);
    word(cmd, 60, prot);
    word(cmd, 64, 1);
    if name.starts_with("__PLK_") || name.starts_with("__PRELINK_") {
        word(cmd, 68, SG_NORELOC.0);
    }
    let section = &mut cmd[72..];
    let leaf = match name {
        "__PRELINK_INFO" => "__info",
        "__TEXT" => "__const",
        _ => "__text",
    };
    section[..leaf.len()].copy_from_slice(leaf.as_bytes());
    section[16..16 + name.len()].copy_from_slice(name.as_bytes());
    qword(section, 32, addr);
    qword(section, 40, size);
    word(section, 48, offset);
    word(section, 64, flags);
}

pub(crate) fn fixture() -> Vec<u8> {
    let mut bytes = vec![0; 0x5000];
    header(&mut bytes, MH_EXECUTE.0, 5);
    segment(&mut bytes, 0, "__TEXT", 0, 5, 0);
    segment(&mut bytes, 1, "__TEXT_EXEC", 0x1000, 5, 0);
    segment(&mut bytes, 2, "__PRELINK_TEXT", 0x2000, 1, 0);
    segment(&mut bytes, 3, "__PLK_TEXT_EXEC", 0x3000, 5, 0);
    segment(&mut bytes, 4, "__PRELINK_INFO", 0x4000, 3, 0);
    let child = &mut bytes[MEMBER..];
    header(child, MH_KEXT_BUNDLE.0, 2);
    segment(child, 0, "__TEXT", 0, 1, MEMBER as u32);
    segment(child, 1, "__TEXT_EXEC", 0x1040, 5, MEMBER as u32);
    // A ret in the kernel, one in the member and two next to it. Only
    // the two in declared instruction sections count.
    for at in [0x1000, CODE, CODE + 64, CODE + 68] {
        word(&mut bytes, at, 0xd65f_03c0);
    }
    let xml = format!(
        "<dict><key>_PrelinkInfoDictionary</key><array><dict>\
         <key>CFBundleIdentifier</key><string>com.example.fixture</string>\
         <key>_PrelinkExecutableLoadAddr</key><integer>0x{:x}</integer>\
         </dict></array></dict>",
        BASE + MEMBER as u64,
    );
    bytes[0x4000..0x4000 + xml.len()].copy_from_slice(xml.as_bytes());
    bytes
}

fn image(bytes: Vec<u8>) -> Image {
    Image::open_snapshot_bytes(Path::new("split"), bytes.into()).unwrap()
}

#[test]
fn split_sections_require_agreeing_vm_and_file_offsets_and_instruction_flags() {
    let bytes = fixture();
    assert!(is_split(&bytes[..]));
    assert!(!is_split(&bytes[..HEADER + 10]));
    let (ranges, skipped) = sections(&image(bytes.clone())).unwrap();
    assert_eq!(skipped, 0);
    let start = BASE + CODE as u64 + 64;
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0], start..start + 4);

    let mut empty = bytes.clone();
    qword(&mut empty, HEADER + COMMAND * 3 + 48, 0);
    assert!(!is_split(&empty[..]));

    for (at, value) in [
        (MEMBER + 4, CPU_TYPE_X86_64.0),
        (MEMBER + 12, MH_EXECUTE.0),
        (MEMBER + 20, u32::MAX),
        (MEMBER + HEADER + 48, 0x1004),
        (MEMBER + HEADER + 64, 2),
        (CHILD_COMMAND + 40, 0x1044),
        (CHILD_COMMAND + 60, 7),
        (CHILD_COMMAND + 72 + 48, 0x1044),
        (CHILD_COMMAND + 72 + 60, 1),
        (CHILD_COMMAND + 72 + 64, 0),
        (CHILD_COMMAND + 72 + 64, 0x8000_0401),
        (CHILD_COMMAND + 72 + 40, u32::MAX),
        (CHILD_COMMAND + 4, 72),
        (HEADER + COMMAND * 3 + 60, 1),
        (HEADER + COMMAND * 3 + 68, SG_HIGHVM.0),
        // The aggregate's own flags must never admit the padding.
        (HEADER + COMMAND * 3 + 72 + 64, 0x8000_0400),
    ] {
        let mut malformed = bytes.clone();
        word(&mut malformed, at, value);
        let image = image(malformed);
        let allowed = crate::discovery::user_start_code_ranges(&image).unwrap();
        assert_eq!(allowed.len(), 1, "{at:#x}");
        assert_eq!(
            (allowed[0].start, allowed[0].end),
            (BASE + 0x1000, BASE + 0x1004)
        );
        let mut metadata = image.macho_discovery_metadata(16).unwrap();
        let mut warnings = Vec::new();
        extend(&image, &mut metadata, &mut warnings);
        let ranges = metadata.unwrap().code_ranges.unwrap();
        assert_eq!(ranges.len(), 1, "{at:#x}");
        assert_eq!(ranges[0], BASE + 0x1000..BASE + 0x1004);
        assert!(
            warnings.iter().any(|warning| warning.contains("skipped")),
            "{at:#x}"
        );
    }
}

#[test]
fn split_index_checks_inner_starts_and_reports_skipped_members_from_captured_bytes() {
    use crate::discovery::{
        CandidateConfidence, DiscoveryLimits, DiscoveryStatus, UserStart,
        discover_for_function_index,
    };
    let start = BASE + CODE as u64 + 64;
    let mut bytes = fixture();
    // The second instruction has no incoming call. Only the user seed
    // supplies this entry, and neither adjacent padding word is in scope.
    for offset in [32, 48, 72 + 40] {
        qword(&mut bytes, CHILD_COMMAND + offset, 8);
    }
    let discover = |bytes| {
        let starts = [start - 4, start + 4, start + 8].map(|address| UserStart {
            address,
            arm_mode: None,
        });
        let (discovery, ranges) =
            discover_for_function_index(&image(bytes), DiscoveryLimits::default(), starts.into())
                .unwrap();
        (
            discovery,
            ranges
                .unwrap()
                .into_iter()
                .map(|r| r.start..r.end)
                .collect::<Vec<_>>(),
        )
    };
    let (valid, ranges) = discover(bytes.clone());
    assert_eq!(ranges, [BASE + 0x1000..BASE + 0x1004, start..start + 8]);
    let users = |d: &crate::discovery::Discovery| {
        d.candidates
            .iter()
            .filter(|c| c.confidence == CandidateConfidence::User)
            .map(|c| c.address)
            .collect::<Vec<_>>()
    };
    assert_eq!(users(&valid), [start + 4]);
    word(&mut bytes, CHILD_COMMAND + 72 + 64, 0);
    let (partial, ranges) = discover(bytes);
    assert_eq!(ranges, [BASE + 0x1000..BASE + 0x1004]);
    assert!(users(&partial).is_empty());
    assert_eq!(partial.status, DiscoveryStatus::Partial);
    assert!(
        partial
            .warnings
            .iter()
            .any(|w| w.contains("split kernelcache kext discovery skipped"))
    );
}

#[test]
fn split_index_uses_the_disjoint_ranges_of_traversal() {
    use crate::discovery::{DiscoveryLimits, DiscoveryPolicy, discover_core};

    let image = image(fixture());
    let mut metadata = image.macho_discovery_metadata(16).unwrap();
    let start = BASE + 0x1000;
    // Even a nested outer range cannot hide a later address from an
    // end-based binary search. Adjacent ranges stay distinct.
    metadata.as_mut().unwrap().code_ranges = Some(vec![
        start + 8..start + 12,
        start..start + 8,
        start..start + 4,
    ]);
    let mut warnings = Vec::new();
    extend(&image, &mut metadata, &mut warnings);
    let mut ranges = Vec::new();
    discover_core(
        &image,
        DiscoveryLimits::default(),
        metadata,
        None,
        warnings,
        DiscoveryPolicy::CURRENT,
        Some(&mut ranges),
    );
    assert_eq!(ranges.len(), 3);
    assert_eq!((ranges[0].start, ranges[0].end), (start, start + 8));
    assert_eq!((ranges[1].start, ranges[1].end), (start + 8, start + 12));
    assert_eq!(ranges[2].start, BASE + CODE as u64 + 64);
}

#[test]
fn split_profile_matches_for_snapshot_repairs_and_captures() {
    let scratch = crate::strings::fixtures::Scratch::new("fnidx-split-probe");
    let path = scratch.0.join("input-repaired.bin");
    for (subtype, split) in [(0, true), (0x8000_000c, false)] {
        let mut bytes = fixture();
        word(&mut bytes, 8, subtype);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(split_index_input(&path).unwrap(), split);
        assert_eq!(split_index_image(&image(bytes)).unwrap(), split);
    }
}

#[test]
fn split_plist_distinguishes_missing_addresses_from_invalid_ones() {
    let member = |fields: &str| {
        let xml = format!("<dict><key>CFBundleIdentifier</key><string>x</string>{fields}</dict>");
        member_address(&xnu_plist::parse(xml.as_bytes()).unwrap())
    };
    assert_eq!(member("").unwrap(), None);
    assert!(member("<key>_PrelinkExecutableSize</key><integer>15</integer>").is_err());
    let load = "<key>_PrelinkExecutableLoadAddr</key><integer>32</integer>";
    assert_eq!(member(load).unwrap(), Some(32));
    for extra in [
        "<key>_PrelinkExecutableSourceAddr</key><string>32</string>",
        "<key>_PrelinkExecutableSourceAddr</key><integer>16</integer>",
        "<key>_PrelinkExecutableLoadAddr</key><integer>16</integer>",
    ] {
        assert!(member(&format!("{load}{extra}")).is_err());
    }
}

#[test]
fn split_headers_have_aggregate_limits_and_no_executable_segment_fallback() {
    let mut bytes = fixture();
    qword(&mut bytes, CHILD_COMMAND + 24, u64::MAX - 2);
    assert!(sections(&image(bytes)).is_err());

    let image = image(fixture());
    let headers = unique(&image, "__PRELINK_TEXT").unwrap();
    let code = unique(&image, "__PLK_TEXT_EXEC").unwrap();
    let mut remaining = 2 * COMMAND as u64;
    let read = |budget: &mut u64| member_ranges(&image, headers, code, headers.address, budget);
    assert!(read(&mut remaining).is_ok());
    assert!(read(&mut remaining).is_err());

    let mut metadata = None;
    let mut warnings = Vec::new();
    extend(&image, &mut metadata, &mut warnings);
    assert!(metadata.unwrap().code_ranges.unwrap().is_empty());
    assert_eq!(warnings.len(), 1);
}

fn plist(bytes: &mut [u8], members: &[u64]) {
    let rows: String = members
        .iter()
        .enumerate()
        .map(|(n, offset)| {
            format!(
                "<dict><key>CFBundleIdentifier</key><string>com.example.m{n}</string>\
                 <key>_PrelinkExecutableLoadAddr</key><integer>0x{:x}</integer></dict>",
                BASE + offset
            )
        })
        .collect();
    let xml = format!("<dict><key>_PrelinkInfoDictionary</key><array>{rows}</array></dict>");
    bytes[0x4000..0x5000].fill(0);
    bytes[0x4000..0x4000 + xml.len()].copy_from_slice(xml.as_bytes());
}

/// A kext header at `member` whose one instruction word is at `code`.
fn member(bytes: &mut [u8], member: usize, code: usize) {
    let child = &mut bytes[member..];
    header(child, MH_KEXT_BUNDLE.0, 2);
    segment(child, 0, "__TEXT", 0, 1, member as u32);
    qword(child, HEADER + 32, 0x400);
    qword(child, HEADER + 48, 0x400);
    segment(
        child,
        1,
        "__TEXT_EXEC",
        (code - member) as u32,
        5,
        member as u32,
    );
    word(bytes, code, 0xd65f_03c0);
}

#[test]
fn split_members_that_repeat_or_overlap_do_not_hide_the_other_kexts() {
    let first = BASE + CODE as u64 + 64;
    let mut repeated = fixture();
    plist(&mut repeated, &[MEMBER as u64, MEMBER as u64]);
    let (ranges, skipped) = sections(&image(repeated)).unwrap();
    assert_eq!((ranges, skipped), (vec![first..first + 4], 0));

    // The second member claims the first one's word. Neither can be
    // trusted, but the third keeps its coverage.
    let mut overlapping = fixture();
    member(&mut overlapping, MEMBER + 0x800, CODE + 64);
    member(&mut overlapping, MEMBER + 0xc00, CODE + 0x80);
    plist(
        &mut overlapping,
        &[MEMBER as u64, MEMBER as u64 + 0x800, MEMBER as u64 + 0xc00],
    );
    let third = BASE + CODE as u64 + 0x80;
    let image = image(overlapping);
    let (ranges, skipped) = sections(&image).unwrap();
    assert_eq!((ranges, skipped), (vec![third..third + 4], 2));
    let mut metadata = image.macho_discovery_metadata(16).unwrap();
    let mut warnings = Vec::new();
    extend(&image, &mut metadata, &mut warnings);
    let code = metadata.unwrap().code_ranges.unwrap();
    assert_eq!(code, [BASE + 0x1000..BASE + 0x1004, third..third + 4]);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("skipped 2 member headers")),
        "{warnings:?}"
    );
}

#[test]
fn overlapping_members_are_dropped_together() {
    // 0..10 overlaps 2..4 and 3..5 (members 1-3); 10..12 only touches it.
    let tagged = vec![
        (0..10, 1),
        (2..4, 2),
        (3..5, 3),
        (10..12, 4),
        (20..24, 5),
        (22..26, 5),
        (30..34, 6),
    ];
    let (ranges, dropped) = disjoint_members(tagged);
    assert_eq!(ranges, [10..12, 30..34]);
    assert_eq!(dropped, 4);
}
