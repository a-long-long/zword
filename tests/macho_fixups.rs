//! Mach-O loader fixups decoded from synthetic images.
//!
//! Every image is assembled byte by byte (tests/fixtures/macho_fixups/
//! builder.rs) and every pointer is packed here from the bit layouts of
//! Apple's `<mach-o/fixup-chains.h>` and the opcode encodings of
//! `<mach-o/loader.h>`. The expected rows are the values that were packed,
//! never values read back from zword.

#[path = "fixtures/macho_fixups/builder.rs"]
mod builder;

use std::io::Write as _;

use builder::{
    ARM64E_PAC00, CODE, CPU_TYPE_ARM64, DATA, Fixups, Import, LIBRARIES, SegmentStarts, TEXT_CONST,
    chained, image, slot32, slot64,
};
use zword::{
    dyld_cache,
    image::Image,
    macho_fixups::{
        self, Fixup, FixupSource, FixupStatus, FixupTarget, PacKey, PointerAuth, decode_bytes,
        format,
    },
};

const BASE: u64 = 0x1_0000_0000;

// Packers, one per `<mach-o/fixup-chains.h>` struct. Bit positions are
// those of the struct's bitfields, allocated from bit 0.

/// `dyld_chained_ptr_arm64e_rebase`: target 43, high8 8, next 11, bind 0, auth 0.
fn arm64e_rebase(target: u64, high8: u64, next: u64) -> u64 {
    target | high8 << 43 | next << 51
}

/// `dyld_chained_ptr_arm64e_auth_rebase`: target 32, diversity 16,
/// addrDiv 1, key 2, next 11, bind 0, auth 1.
fn arm64e_auth_rebase(target: u64, diversity: u64, address: u64, key: u64, next: u64) -> u64 {
    target | diversity << 32 | address << 48 | key << 49 | next << 51 | 1 << 63
}

/// `dyld_chained_ptr_arm64e_bind` (16-bit ordinal) and `_bind24`: ordinal,
/// zero, addend 19 at bit 32, next 11, bind 1, auth 0.
fn arm64e_bind(ordinal: u64, addend: i64, next: u64) -> u64 {
    ordinal | ((addend as u64) & 0x7ffff) << 32 | next << 51 | 1 << 62
}

/// `dyld_chained_ptr_arm64e_auth_bind`: ordinal, zero, diversity 16 at 32,
/// addrDiv, key, next, bind 1, auth 1.
fn arm64e_auth_bind(ordinal: u64, diversity: u64, address: u64, key: u64, next: u64) -> u64 {
    ordinal | diversity << 32 | address << 48 | key << 49 | next << 51 | 3 << 62
}

/// `dyld_chained_ptr_64_rebase`: target 36, high8 8, reserved 7, next 12, bind 0.
fn ptr64_rebase(target: u64, high8: u64, next: u64) -> u64 {
    target | high8 << 36 | next << 51
}

/// `dyld_chained_ptr_64_bind`: ordinal 24, addend 8, reserved 19, next 12, bind 1.
fn ptr64_bind(ordinal: u64, addend: u64, next: u64) -> u64 {
    ordinal | addend << 24 | next << 51 | 1 << 63
}

/// `dyld_chained_ptr_64_kernel_cache_rebase`: target 30, cacheLevel 2,
/// diversity 16, addrDiv 1, key 2, next 12, isAuth 1.
fn kernel_cache_rebase(target: u64, level: u64, auth: Option<(u64, u64, u64)>, next: u64) -> u64 {
    let (diversity, address, key) = auth.unwrap_or_default();
    target
        | level << 30
        | diversity << 32
        | address << 48
        | key << 49
        | next << 51
        | u64::from(auth.is_some()) << 63
}

/// `dyld_chained_ptr_arm64e_shared_cache_rebase`: runtimeOffset 34, high8 8,
/// unused 10, next 11, auth 0.
fn shared_cache_rebase(offset: u64, high8: u64, next: u64) -> u64 {
    offset | high8 << 34 | next << 52
}

/// `dyld_chained_ptr_arm64e_shared_cache_auth_rebase`: runtimeOffset 34,
/// diversity 16, addrDiv 1, keyIsData 1, next 11, auth 1.
fn shared_cache_auth_rebase(
    offset: u64,
    diversity: u64,
    address: u64,
    data: u64,
    next: u64,
) -> u64 {
    offset | diversity << 34 | address << 50 | data << 51 | next << 52 | 1 << 63
}

/// `dyld_chained_ptr_arm64e_segmented_rebase` / `_auth_segmented_rebase`:
/// targetSegOffset 28, targetSegIndex 4, then padding 19 or diversity 16,
/// addrDiv 1, key 2; next 12; auth 1.
fn segmented_rebase(offset: u64, index: u64, auth: Option<(u64, u64, u64)>, next: u64) -> u64 {
    let (diversity, address, key) = auth.unwrap_or_default();
    offset
        | index << 28
        | diversity << 32
        | address << 48
        | key << 49
        | next << 51
        | u64::from(auth.is_some()) << 63
}

fn data_starts(format: u16, page_starts: Vec<u16>, page_count: u16) -> SegmentStarts {
    SegmentStarts {
        page_size: 0x4000,
        pointer_format: format,
        segment_offset: DATA,
        max_valid_pointer: 0,
        page_count,
        page_starts,
    }
}

/// The three segment entries: `__TEXT` and `__LINKEDIT` have no fixups.
fn only_data(starts: SegmentStarts) -> Vec<Option<SegmentStarts>> {
    vec![None, Some(starts), None]
}

fn rebase(location: u64, width: u8, format: u16, target: u64, high8: u8) -> Fixup {
    Fixup {
        location,
        width,
        format,
        target: FixupTarget::Rebase { target, high8 },
        auth: None,
    }
}

fn auth(key: PacKey, diversity: u16, address_diversity: bool) -> Option<PointerAuth> {
    Some(PointerAuth {
        key,
        diversity,
        address_diversity,
    })
}

const NAMES: &[u8] = b"\0_first\0_second\0";

#[test]
fn arm64e_chains_decode_every_pointer_kind() {
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0, 0x10], 2)),
        1,
        &[Import::Plain(1, false, 1), Import::Plain(2, true, 8)],
        0,
        NAMES,
    );
    let slots = [
        // Page 0: rebase -> auth rebase -> bind -> (16 bytes on) auth bind.
        slot64(DATA, arm64e_rebase(BASE + 0x1000, 0x12, 1)),
        slot64(DATA + 8, arm64e_auth_rebase(0x1010, 0xbeef, 1, 2, 1)),
        slot64(DATA + 0x10, arm64e_bind(1, -2, 2)),
        slot64(DATA + 0x20, arm64e_auth_bind(0, 0x1234, 0, 0, 0)),
        // Page 1 starts 0x10 into the page.
        slot64(DATA + 0x4010, arm64e_rebase(BASE + 0x2000, 0, 0)),
    ];
    let bytes = image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    );
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    assert_eq!(table.source, Some(FixupSource::ChainedFixups));
    assert_eq!(table.image_base, BASE);
    assert_eq!(table.pointer_formats, [format::ARM64E]);
    let f = format::ARM64E;
    assert_eq!(
        table.fixups,
        [
            // ARM64E: a plain rebase target is a vmaddr...
            rebase(BASE + DATA, 8, f, BASE + 0x1000, 0x12),
            // ...an authenticated one an offset from the header.
            Fixup {
                auth: auth(PacKey::Da, 0xbeef, true),
                ..rebase(BASE + DATA + 8, 8, f, BASE + 0x1010, 0)
            },
            Fixup {
                location: BASE + DATA + 0x10,
                width: 8,
                format: f,
                target: FixupTarget::Bind {
                    import: 1,
                    addend: -2
                },
                auth: None,
            },
            Fixup {
                location: BASE + DATA + 0x20,
                width: 8,
                format: f,
                target: FixupTarget::Bind {
                    import: 0,
                    addend: 0
                },
                auth: auth(PacKey::Ia, 0x1234, false),
            },
            rebase(BASE + DATA + 0x4010, 8, f, BASE + 0x2000, 0),
        ]
    );
    assert_eq!(
        table.fixups[0].static_value(),
        Some((BASE + 0x1000) | 0x12 << 56)
    );
    assert_eq!(table.fixups[2].static_value(), None);
    assert_eq!(table.imports.len(), 2);
    assert_eq!(table.imports[0].name.as_deref(), Some("_first"));
    assert_eq!(table.imports[0].library.as_deref(), Some(LIBRARIES[0]));
    assert_eq!(
        (table.imports[0].library_ordinal, table.imports[0].weak),
        (1, false)
    );
    assert_eq!(table.imports[1].name.as_deref(), Some("_second"));
    assert_eq!(table.imports[1].library.as_deref(), Some(LIBRARIES[1]));
    assert!(table.imports[1].weak);
    // The modifier of an address-diversified slot: the slot address with
    // the discriminator in bits 48..64 (ptrauth_blend_discriminator).
    let signed = table.fixups[1].auth.unwrap();
    assert_eq!(
        signed.modifier(BASE + DATA + 8),
        0xbeef_0000_0000_0000 | (BASE + DATA + 8)
    );
    assert_eq!(
        signed.comment(),
        "/* ptrauth DA, disc 0xbeef, address-diversified */"
    );
    let summary = table.summary();
    assert_eq!(
        (
            summary.rebases,
            summary.auth_rebases,
            summary.binds,
            summary.auth_binds
        ),
        (2, 1, 1, 1)
    );
}

#[test]
fn userland_formats_use_offsets_and_their_ordinal_widths() {
    // 65,538 imports so that ordinal 0x10001 exists.
    let imports: Vec<Import> = (0..0x10002).map(|_| Import::Plain(1, false, 1)).collect();
    let raw_bind = arm64e_bind(0x10001, 0, 0);
    let rebase_raw = arm64e_rebase(0x1000, 0, 1);
    for (pointer_format, ordinal) in [
        (format::ARM64E_USERLAND, 1),
        (format::ARM64E_USERLAND24, 0x10001),
    ] {
        let blob = chained(
            &only_data(data_starts(pointer_format, vec![0], 1)),
            1,
            &imports,
            0,
            NAMES,
        );
        let slots = [slot64(DATA, rebase_raw), slot64(DATA + 8, raw_bind)];
        let table = decode_bytes(&image(
            CPU_TYPE_ARM64,
            ARM64E_PAC00,
            BASE,
            Fixups::Chained(blob),
            &slots,
        ));
        assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
        // USERLAND formats: the plain rebase target is an offset too.
        assert_eq!(
            table.fixups[0].target,
            FixupTarget::Rebase {
                target: BASE + 0x1000,
                high8: 0
            }
        );
        // The 16-bit format reads the low 16 bits; bits 16..24 are its zero field.
        assert_eq!(
            table.fixups[1].target,
            FixupTarget::Bind {
                import: ordinal,
                addend: 0
            },
            "format {pointer_format}"
        );
    }
}

#[test]
fn generic_64_bit_formats_use_four_byte_strides() {
    for (pointer_format, rebase_target) in [
        (format::PTR_64, BASE + 0x1000),
        (format::PTR_64_OFFSET, 0x1000),
    ] {
        let blob = chained(
            &only_data(data_starts(pointer_format, vec![0], 1)),
            1,
            &[Import::Plain(1, false, 1)],
            0,
            NAMES,
        );
        let slots = [
            // next 2 in 4-byte units: the bind is 8 bytes on.
            slot64(DATA, ptr64_rebase(rebase_target, 0x7f, 2)),
            slot64(DATA + 8, ptr64_bind(0, 5, 0)),
        ];
        let table = decode_bytes(&image(
            CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::Chained(blob),
            &slots,
        ));
        assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
        assert_eq!(
            table.fixups,
            [
                rebase(BASE + DATA, 8, pointer_format, BASE + 0x1000, 0x7f),
                Fixup {
                    location: BASE + DATA + 8,
                    width: 8,
                    format: pointer_format,
                    target: FixupTarget::Bind {
                        import: 0,
                        addend: 5
                    },
                    auth: None,
                },
            ]
        );
    }
}

#[test]
fn ptr_32_decodes_non_pointers_and_multi_start_pages() {
    // Base 0: 32-bit targets are vmaddrs below 64 MiB.
    let max_valid_pointer = 0x10_0000_u32;
    // dyld: a target above max_valid_pointer is (target - bias), with
    // bias = (0x04000000 + max_valid_pointer) / 2.
    let bias = (0x0400_0000 + max_valid_pointer) / 2;
    let rebase32 = |target: u32, next: u32| target | next << 26;
    let bind32 =
        |ordinal: u32, addend: u32, next: u32| ordinal | addend << 20 | next << 26 | 1 << 31;
    let starts = SegmentStarts {
        page_size: 0x4000,
        pointer_format: format::PTR_32,
        segment_offset: DATA,
        max_valid_pointer,
        page_count: 2,
        // Page 1 is multi-start: entries 2 and 3, the last marked.
        page_starts: vec![0, 0x8000 | 2, 0x10, 0x8000 | 0x20],
    };
    let blob = chained(
        &only_data(starts),
        1,
        &[Import::Plain(1, false, 1), Import::Plain(1, false, 1)],
        0,
        NAMES,
    );
    let slots = [
        slot32(DATA, rebase32(0x1000, 1)),
        slot32(DATA + 4, bind32(1, 3, 1)),
        slot32(DATA + 8, rebase32(bias + 7, 0)),
        slot32(DATA + 0x4010, rebase32(0x2000, 0)),
        slot32(DATA + 0x4020, rebase32(0x2004, 0)),
    ];
    let table = decode_bytes(&image(CPU_TYPE_ARM64, 0, 0, Fixups::Chained(blob), &slots));
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    let f = format::PTR_32;
    assert_eq!(
        table.fixups,
        [
            rebase(DATA, 4, f, 0x1000, 0),
            Fixup {
                location: DATA + 4,
                width: 4,
                format: f,
                target: FixupTarget::Bind {
                    import: 1,
                    addend: 3
                },
                auth: None,
            },
            Fixup {
                location: DATA + 8,
                width: 4,
                format: f,
                target: FixupTarget::NonPointer { value: 7 },
                auth: None,
            },
            rebase(DATA + 0x4010, 4, f, 0x2000, 0),
            rebase(DATA + 0x4020, 4, f, 0x2004, 0),
        ]
    );
}

#[test]
fn cache_and_firmware_32_bit_formats() {
    let base = 0x10_0000;
    // 32_CACHE: target 30 bits (an offset), next 2. 32_FIRMWARE: target 26
    // bits (a vmaddr), next 6.
    for (pointer_format, raw, next_shift, expected) in [
        (format::PTR_32_CACHE, 0x1000_u32, 30, base + 0x1000),
        (
            format::PTR_32_FIRMWARE,
            base as u32 + 0x1000,
            26,
            base + 0x1000,
        ),
    ] {
        let blob = chained(
            &only_data(data_starts(pointer_format, vec![0], 1)),
            1,
            &[],
            0,
            NAMES,
        );
        let slots = [
            slot32(DATA, raw | 1 << next_shift),
            slot32(DATA + 4, raw + 4),
        ];
        let table = decode_bytes(&image(
            CPU_TYPE_ARM64,
            0,
            base,
            Fixups::Chained(blob),
            &slots,
        ));
        assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
        assert_eq!(
            table.fixups,
            [
                rebase(base + DATA, 4, pointer_format, expected, 0),
                rebase(base + DATA + 4, 4, pointer_format, expected + 4, 0),
            ]
        );
    }
}

#[test]
fn kernel_and_firmware_arm64e_formats_use_four_byte_strides() {
    for (pointer_format, plain_target, expected) in [
        (format::ARM64E_KERNEL, 0x1000, BASE + 0x1000),
        (format::ARM64E_FIRMWARE, BASE + 0x1000, BASE + 0x1000),
    ] {
        let blob = chained(
            &only_data(data_starts(pointer_format, vec![0], 1)),
            1,
            &[],
            0,
            NAMES,
        );
        let slots = [
            // next 3 in 4-byte units: 12 bytes on.
            slot64(DATA, arm64e_rebase(plain_target, 0, 3)),
            slot64(DATA + 12, arm64e_auth_rebase(0x1008, 0x55, 0, 1, 0)),
        ];
        let table = decode_bytes(&image(
            CPU_TYPE_ARM64,
            ARM64E_PAC00,
            BASE,
            Fixups::Chained(blob),
            &slots,
        ));
        assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
        assert_eq!(
            table.fixups,
            [
                rebase(BASE + DATA, 8, pointer_format, expected, 0),
                Fixup {
                    auth: auth(PacKey::Ib, 0x55, false),
                    ..rebase(BASE + DATA + 12, 8, pointer_format, BASE + 0x1008, 0)
                },
            ]
        );
    }
}

#[test]
fn kernel_cache_formats_name_other_cache_levels() {
    for (pointer_format, stride) in [
        (format::PTR_64_KERNEL_CACHE, 4),
        (format::X86_64_KERNEL_CACHE, 1),
    ] {
        let blob = chained(
            &only_data(data_starts(pointer_format, vec![0], 1)),
            1,
            &[],
            0,
            NAMES,
        );
        let slots = [
            slot64(
                DATA,
                kernel_cache_rebase(0x1000, 0, Some((0x77, 1, 3)), 8 / stride),
            ),
            slot64(DATA + 8, kernel_cache_rebase(0x2000, 1, None, 0)),
        ];
        let table = decode_bytes(&image(
            CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::Chained(blob),
            &slots,
        ));
        assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
        assert_eq!(
            table.fixups,
            [
                Fixup {
                    auth: auth(PacKey::Db, 0x77, true),
                    ..rebase(BASE + DATA, 8, pointer_format, BASE + 0x1000, 0)
                },
                Fixup {
                    location: BASE + DATA + 8,
                    width: 8,
                    format: pointer_format,
                    target: FixupTarget::OtherImage {
                        level: 1,
                        offset: 0x2000
                    },
                    auth: None,
                },
            ]
        );
    }
}

#[test]
fn shared_cache_and_segmented_formats() {
    let blob = chained(
        &only_data(data_starts(format::ARM64E_SHARED_CACHE, vec![0], 1)),
        1,
        &[],
        0,
        NAMES,
    );
    let slots = [
        slot64(DATA, shared_cache_rebase(0x1000, 0x9a, 1)),
        // keyIsData: the A data key.
        slot64(DATA + 8, shared_cache_auth_rebase(0x1010, 0x4321, 1, 1, 1)),
        slot64(DATA + 16, shared_cache_auth_rebase(0x1020, 0x0001, 0, 0, 0)),
    ];
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    ));
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    let f = format::ARM64E_SHARED_CACHE;
    assert_eq!(
        table.fixups,
        [
            rebase(BASE + DATA, 8, f, BASE + 0x1000, 0x9a),
            Fixup {
                auth: auth(PacKey::Da, 0x4321, true),
                ..rebase(BASE + DATA + 8, 8, f, BASE + 0x1010, 0)
            },
            Fixup {
                auth: auth(PacKey::Ia, 1, false),
                ..rebase(BASE + DATA + 16, 8, f, BASE + 0x1020, 0)
            },
        ]
    );

    // Segmented: segment index 1 is __DATA_CONST, index 0 __TEXT.
    let blob = chained(
        &only_data(data_starts(format::ARM64E_SEGMENTED, vec![0], 1)),
        1,
        &[],
        0,
        NAMES,
    );
    let slots = [
        slot64(DATA, segmented_rebase(0x10, 1, None, 2)),
        slot64(
            DATA + 8,
            segmented_rebase(0x1000, 0, Some((0xabcd, 0, 1)), 0),
        ),
    ];
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    ));
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    let f = format::ARM64E_SEGMENTED;
    assert_eq!(
        table.fixups,
        [
            rebase(BASE + DATA, 8, f, BASE + DATA + 0x10, 0),
            Fixup {
                auth: auth(PacKey::Ib, 0xabcd, false),
                ..rebase(BASE + DATA + 8, 8, f, BASE + 0x1000, 0)
            },
        ]
    );
}

#[test]
fn import_formats_addends_special_ordinals_and_compressed_names() {
    // DYLD_CHAINED_IMPORT_ADDEND: 8-bit ordinal 0xfe is -2 (flat lookup),
    // the 32-bit addend is signed.
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0], 1)),
        2,
        &[
            Import::Addend(0xfe, false, 1, -16),
            Import::Addend(0xff, false, 8, 3),
        ],
        0,
        NAMES,
    );
    let slots = [slot64(DATA, arm64e_bind(1, 0, 0))];
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    ));
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    let rows: Vec<_> = table
        .imports
        .iter()
        .map(|import| {
            (
                import.library_ordinal,
                import.addend,
                import.name.as_deref(),
                import.library.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (-2, -16, Some("_first"), Some("(dynamic lookup)")),
            (-1, 3, Some("_second"), Some("(main executable)")),
        ]
    );

    // DYLD_CHAINED_IMPORT_ADDEND64 with zlib-compressed names
    // (symbols_format 1): 16-bit ordinal 0xfffd is -3 (weak lookup).
    let mut compressed =
        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    compressed.write_all(NAMES).unwrap();
    let compressed = compressed.finish().unwrap();
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0], 1)),
        3,
        &[
            Import::Addend64(0xfffd, true, 8, (-8_i64) as u64),
            Import::Addend64(2, false, 1, 0),
        ],
        1,
        &compressed,
    );
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    ));
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    let rows: Vec<_> = table
        .imports
        .iter()
        .map(|import| {
            (
                import.library_ordinal,
                import.weak,
                import.addend,
                import.name.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (-3, true, -8, Some("_second")),
            (2, false, 0, Some("_first"))
        ]
    );
    assert_eq!(table.imports[0].library.as_deref(), Some("(weak lookup)"));

    // A symbols_format this reader does not know leaves names unsupported,
    // explicitly, and the table partial.
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0], 1)),
        1,
        &[Import::Plain(1, false, 1), Import::Plain(1, false, 1)],
        7,
        NAMES,
    );
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    ));
    assert_eq!(table.status, FixupStatus::Partial);
    assert_eq!(table.imports[1].name, None);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("symbols_format 7"))
    );
}

/// ULEB128 as `<mach-o/loader.h>` opcodes use it.
fn uleb(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            bytes.push(byte);
            return bytes;
        }
        bytes.push(byte | 0x80);
    }
}

#[test]
fn dyld_info_opcodes_decode_rebases_and_every_bind_table() {
    // REBASE_OPCODE_SET_TYPE_IMM | POINTER, SET_SEGMENT_AND_OFFSET_ULEB
    // segment 1 offset 0, DO_REBASE_IMM_TIMES 2, DONE.
    let rebase_stream = vec![0x11, 0x21, 0x00, 0x52, 0x00];
    // BIND: SET_DYLIB_ORDINAL_IMM 1, SET_SYMBOL "_puts", SET_TYPE_IMM
    // POINTER, SET_SEGMENT_AND_OFFSET_ULEB 1 0x10, DO_BIND, SET_ADDEND_SLEB
    // -4 (0x7c), DO_BIND, DONE.
    let mut bind = vec![0x11, 0x40];
    bind.extend_from_slice(b"_puts\0");
    bind.extend_from_slice(&[0x51, 0x71]);
    bind.extend(uleb(0x10));
    bind.extend_from_slice(&[0x90, 0x60, 0x7c, 0x90, 0x00]);
    // WEAK BIND: SET_SYMBOL "_weak", SET_TYPE_IMM, segment 1 offset 0x20, DO_BIND, DONE.
    let mut weak = vec![0x40];
    weak.extend_from_slice(b"_weak\0");
    weak.extend_from_slice(&[0x51, 0x71, 0x20, 0x90, 0x00]);
    // LAZY BIND: segment 1 offset 0x28, SET_DYLIB_SPECIAL_IMM -2 (0x3e),
    // SET_SYMBOL "_lazy", DO_BIND, DONE (the separator), DONE.
    let mut lazy = vec![0x71, 0x28, 0x3e, 0x40];
    lazy.extend_from_slice(b"_lazy\0");
    lazy.extend_from_slice(&[0x90, 0x00, 0x00]);
    let slots = [slot64(DATA, BASE + 0x1000), slot64(DATA + 8, BASE + 0x1008)];
    let bytes = image(
        CPU_TYPE_ARM64,
        0,
        BASE,
        Fixups::DyldInfo([rebase_stream, bind, weak, lazy]),
        &slots,
    );
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    assert_eq!(table.source, Some(FixupSource::DyldInfoOpcodes));
    let rows: Vec<_> = table
        .fixups
        .iter()
        .map(|fixup| match fixup.target {
            FixupTarget::Rebase { target, .. } => {
                (fixup.location - BASE, format!("rebase {target:x}"))
            }
            FixupTarget::Bind { import, .. } => {
                let import = &table.imports[import as usize];
                (
                    fixup.location - BASE,
                    format!(
                        "bind {} {} {}",
                        import.name.as_deref().unwrap(),
                        import.library_ordinal,
                        import.addend
                    ),
                )
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    let expected: Vec<(u64, String)> = vec![
        (DATA, format!("rebase {:x}", BASE + 0x1000)),
        (DATA + 8, format!("rebase {:x}", BASE + 0x1008)),
        (DATA + 0x10, "bind _puts 1 0".into()),
        (DATA + 0x18, "bind _puts 1 -4".into()),
        (DATA + 0x20, "bind _weak -3 0".into()),
        (DATA + 0x28, "bind _lazy -2 0".into()),
    ];
    assert_eq!(rows, expected);
}

#[test]
fn threaded_binds_are_an_explicit_unsupported_state() {
    // BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB.
    let bind = vec![0xd0, 0x01, 0x00];
    let bytes = image(
        CPU_TYPE_ARM64,
        0,
        BASE,
        Fixups::DyldInfo([vec![], bind, vec![], vec![]]),
        &[],
    );
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Unsupported);
    assert!(
        table.warnings[0].contains("THREADED"),
        "{:?}",
        table.warnings
    );
}

#[test]
fn firmware_chain_starts_section() {
    // dyld_chained_starts_offsets: pointer_format, starts_count, offsets
    // from the image base.
    let mut table_bytes = Vec::new();
    table_bytes.extend_from_slice(&u32::from(format::ARM64E_FIRMWARE).to_le_bytes());
    table_bytes.extend_from_slice(&1_u32.to_le_bytes());
    table_bytes.extend_from_slice(&(DATA as u32).to_le_bytes());
    let slots = [
        // next 2 in 4-byte units.
        slot64(DATA, arm64e_rebase(BASE + 0x1000, 0, 2)),
        slot64(DATA + 8, arm64e_auth_rebase(0x1004, 9, 0, 1, 0)),
    ];
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Firmware(table_bytes),
        &slots,
    ));
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    assert_eq!(table.source, Some(FixupSource::FirmwareChainStarts));
    let f = format::ARM64E_FIRMWARE;
    assert_eq!(
        table.fixups,
        [
            rebase(BASE + DATA, 8, f, BASE + 0x1000, 0),
            Fixup {
                auth: auth(PacKey::Ib, 9, false),
                ..rebase(BASE + DATA + 8, 8, f, BASE + 0x1004, 0)
            },
        ]
    );
}

#[test]
fn images_without_fixups_are_absent_not_complete() {
    let table = decode_bytes(&image(CPU_TYPE_ARM64, 0, BASE, Fixups::None, &[]));
    assert_eq!(table.status, FixupStatus::Absent);
    assert!(table.fixups.is_empty() && table.is_exhaustive());
}

#[test]
fn static_tables_take_rebase_targets_and_refuse_other_writes() {
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0], 1)),
        1,
        &[Import::Plain(1, false, 1)],
        0,
        NAMES,
    );
    let slots = [
        slot64(DATA, arm64e_rebase(BASE + 0x1000, 0, 1)),
        slot64(DATA + 8, arm64e_rebase(BASE + 0x1040, 0, 1)),
        slot64(DATA + 0x10, arm64e_auth_rebase(0x1080, 1, 0, 0, 1)),
        slot64(DATA + 0x18, arm64e_bind(0, 0, 0)),
    ];
    let bytes = image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    );
    let table = decode_bytes(&bytes);
    let at = (DATA) as usize;
    let read =
        |offset: u64, len: usize| bytes[at + offset as usize..at + offset as usize + len].to_vec();
    // Two plain rebases: the table holds their targets, not chain bits.
    let fixed = macho_fixups::static_table_bytes(&table, BASE + DATA, read(0, 16)).unwrap();
    assert_eq!(fixed[..8], (BASE + 0x1000).to_le_bytes());
    assert_eq!(fixed[8..], (BASE + 0x1040).to_le_bytes());
    // A signed pointer's value is not static; a bind's depends on a library;
    // a slot crossing the table edge is refused.
    assert!(macho_fixups::static_table_bytes(&table, BASE + DATA + 0x10, read(0x10, 8)).is_err());
    assert!(macho_fixups::static_table_bytes(&table, BASE + DATA + 0x18, read(0x18, 8)).is_err());
    assert!(macho_fixups::static_table_bytes(&table, BASE + DATA + 4, read(4, 8)).is_err());
    // Bytes no fixup touches come back unchanged.
    let untouched = read(0x100, 16);
    assert_eq!(
        macho_fixups::static_table_bytes(&table, BASE + DATA + 0x100, untouched.clone()).unwrap(),
        untouched
    );
}

#[test]
fn opened_images_report_arm64e_and_fixed_pointers() {
    let blob = chained(
        &only_data(data_starts(format::ARM64E_USERLAND24, vec![0], 1)),
        1,
        &[Import::Plain(1, false, 1)],
        0,
        NAMES,
    );
    let slots = [
        // An IA-signed code pointer (an Objective-C method IMP, say).
        slot64(DATA, arm64e_auth_rebase(CODE + 0x40, 0x5555, 1, 0, 1)),
        // A plain pointer to constant data in __TEXT: not code.
        slot64(DATA + 8, arm64e_rebase(TEXT_CONST, 0, 1)),
        slot64(DATA + 16, arm64e_auth_bind(0, 0x7777, 1, 0, 0)),
    ];
    let bytes = image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &slots,
    );
    let directory = std::env::temp_dir().join(format!("zword-macho-fixups-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("arm64e.dylib");
    std::fs::write(&path, &bytes).unwrap();
    let opened = Image::open(&path).unwrap();
    // The architecture stays `aarch64`; the variant names arm64e and the
    // pointer authentication ABI version from the subtype's capability bits.
    assert_eq!(opened.info.architecture, "aarch64");
    let variant = opened.info.architecture_variant.unwrap();
    assert_eq!(variant.name, "arm64e");
    assert_eq!(variant.cpu_subtype, ARM64E_PAC00);
    assert!(variant.ptrauth_abi_versioned && !variant.kernel_abi);
    assert_eq!(variant.ptrauth_abi_version, Some(0));
    let json = serde_json::to_value(&opened.info).unwrap();
    assert_eq!(json["architecture_variant"]["name"], "arm64e");

    let pointer = macho_fixups::fixed_pointer(&opened, BASE + DATA)
        .unwrap()
        .unwrap();
    assert_eq!(
        pointer.raw,
        arm64e_auth_rebase(CODE + 0x40, 0x5555, 1, 0, 1)
    );
    assert_eq!(pointer.value, Some(BASE + CODE + 0x40));
    assert_eq!(pointer.provenance, FixupSource::ChainedFixups);
    assert_eq!(pointer.fixup.auth, auth(PacKey::Ia, 0x5555, true));
    let bound = macho_fixups::fixed_pointer(&opened, BASE + DATA + 16)
        .unwrap()
        .unwrap();
    assert_eq!(bound.value, None);
    assert_eq!(bound.import.unwrap().name.as_deref(), Some("_first"));
    assert!(
        macho_fixups::fixed_pointer(&opened, BASE + DATA + 24)
            .unwrap()
            .is_none()
    );

    // Only the pointer into an instruction section is a code pointer.
    let (pointers, incomplete) = macho_fixups::code_pointers(&opened, 16);
    assert!(!incomplete);
    assert_eq!(pointers.len(), 1);
    assert_eq!(
        (pointers[0].slot, pointers[0].target),
        (BASE + DATA, BASE + CODE + 0x40)
    );
    assert_eq!(
        macho_fixups::bound_slots(&opened.macho_fixups().unwrap(), 8),
        [(BASE + DATA + 16, "_first", Some(LIBRARIES[0]))]
    );

    // A plain arm64 image has no variant.
    let plain = image(CPU_TYPE_ARM64, 0, BASE, Fixups::None, &[]);
    let path = directory.join("arm64.dylib");
    std::fs::write(&path, &plain).unwrap();
    assert!(
        Image::open(&path)
            .unwrap()
            .info
            .architecture_variant
            .is_none()
    );
    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Damaged and hostile tables: explicit states, bounded work, no panic.
// ---------------------------------------------------------------------------

fn decode_damaged(blob: Vec<u8>, slots: &[builder::Slot]) -> macho_fixups::FixupTable {
    decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        slots,
    ))
}

#[test]
fn damaged_chains_are_partial_with_reasons() {
    let imports = [Import::Plain(1, false, 1)];
    // A chain whose next element leaves its page.
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0x3ff8], 1)),
        1,
        &imports,
        0,
        NAMES,
    );
    let table = decode_damaged(blob, &[slot64(DATA + 0x3ff8, arm64e_rebase(0x1000, 0, 1))]);
    assert_eq!(table.status, FixupStatus::Partial);
    assert_eq!(table.fixups.len(), 1);
    assert!(
        table.warnings[0].contains("leaves its page"),
        "{:?}",
        table.warnings
    );

    // A bind ordinal outside the import table.
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0], 1)),
        1,
        &imports,
        0,
        NAMES,
    );
    let table = decode_damaged(blob, &[slot64(DATA, arm64e_bind(5, 0, 0))]);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(table.fixups.is_empty());
    assert!(
        table.warnings[0].contains("ordinal 5"),
        "{:?}",
        table.warnings
    );

    // page_count larger than the page_start array.
    let mut starts = data_starts(format::ARM64E, vec![0], 1);
    starts.page_count = 9;
    let table = decode_damaged(chained(&only_data(starts), 1, &imports, 0, NAMES), &[]);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(
        table.warnings[0].contains("page_count"),
        "{:?}",
        table.warnings
    );

    // An undefined pointer format.
    let table = decode_damaged(
        chained(
            &only_data(data_starts(15, vec![0], 1)),
            1,
            &imports,
            0,
            NAMES,
        ),
        &[],
    );
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(
        table.warnings[0].contains("pointer_format 15"),
        "{:?}",
        table.warnings
    );

    // A multi-start list that runs off the array without a last entry.
    let starts = data_starts(format::PTR_32, vec![0x8000 | 1, 0x10], 1);
    let table = decode_damaged(chained(&only_data(starts), 1, &imports, 0, NAMES), &[]);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("multi-start")),
        "{:?}",
        table.warnings
    );

    // A page beyond the segment's file bytes.
    let starts = data_starts(format::ARM64E, vec![0xffff, 0xffff, 0], 3);
    let table = decode_damaged(chained(&only_data(starts), 1, &imports, 0, NAMES), &[]);
    assert_eq!(table.status, FixupStatus::Partial);

    // Segment offsets that disagree with the load commands.
    let mut starts = data_starts(format::ARM64E, vec![0], 1);
    starts.segment_offset = DATA + 0x10;
    let table = decode_damaged(chained(&only_data(starts), 1, &imports, 0, NAMES), &[]);
    assert_eq!(table.status, FixupStatus::Partial);
}

#[test]
fn malformed_headers_fail_explicitly() {
    let good = chained(
        &only_data(data_starts(format::ARM64E, vec![0], 1)),
        1,
        &[],
        0,
        NAMES,
    );
    // fixups_version 1.
    let mut blob = good.clone();
    blob[0] = 1;
    assert_eq!(decode_damaged(blob, &[]).status, FixupStatus::Failed);
    // A starts table beyond the payload.
    let mut blob = good.clone();
    blob[4..8].copy_from_slice(&0xffff_fff0_u32.to_le_bytes());
    assert_eq!(decode_damaged(blob, &[]).status, FixupStatus::Failed);
    // An import table beyond the payload.
    let mut blob = good.clone();
    blob[16..20].copy_from_slice(&0x0010_0000_u32.to_le_bytes());
    blob[20..24].copy_from_slice(&1_u32.to_le_bytes());
    assert_eq!(decode_damaged(blob, &[]).status, FixupStatus::Failed);
    // An undefined imports_format.
    let mut blob = good.clone();
    blob[16..20].copy_from_slice(&1_u32.to_le_bytes());
    blob[20..24].copy_from_slice(&9_u32.to_le_bytes());
    assert_eq!(decode_damaged(blob, &[]).status, FixupStatus::Failed);
    // A truncated payload.
    assert_eq!(
        decode_damaged(good[..10].to_vec(), &[]).status,
        FixupStatus::Failed
    );
    // Not a Mach-O image at all.
    assert_eq!(decode_bytes(b"\x7fELF").status, FixupStatus::Failed);
    assert_eq!(decode_bytes(&[]).status, FixupStatus::Failed);
}

#[test]
fn every_truncation_and_byte_flip_of_a_fixup_image_is_bounded() {
    let blob = chained(
        &only_data(data_starts(format::ARM64E, vec![0, 0x10], 2)),
        1,
        &[Import::Plain(1, false, 1), Import::Plain(2, true, 8)],
        0,
        NAMES,
    );
    let slots = [
        slot64(DATA, arm64e_rebase(BASE + 0x1000, 0x12, 1)),
        slot64(DATA + 8, arm64e_auth_rebase(0x1010, 0xbeef, 1, 2, 1)),
        slot64(DATA + 0x10, arm64e_bind(1, -2, 0)),
        slot64(DATA + 0x4010, arm64e_rebase(BASE + 0x2000, 0, 0)),
    ];
    let bytes = image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob.clone()),
        &slots,
    );
    let linkedit = builder::LINKEDIT as usize;
    // Every truncation of the payload region.
    for cut in (0..bytes.len())
        .step_by(97)
        .chain(linkedit..linkedit + blob.len())
    {
        let table = decode_bytes(&bytes[..cut]);
        assert!(table.fixups.len() <= 4 && table.warnings.len() <= 32);
    }
    // Every byte of the payload and of the slots set to boundary values.
    for at in (linkedit..linkedit + blob.len()).chain(DATA as usize..DATA as usize + 0x18) {
        for value in [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
            let mut mutated = bytes.clone();
            mutated[at] = value;
            let table = decode_bytes(&mutated);
            // A decoded table never holds more slots than the segments
            // hold, and its rows are sorted and distinct.
            assert!(table.fixups.len() <= (builder::DATA_SIZE / 4) as usize);
            assert!(
                table
                    .fixups
                    .windows(2)
                    .all(|pair| pair[0].location < pair[1].location)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// dyld shared cache slide info (dyld_cache_format.h).
// ---------------------------------------------------------------------------

fn page_reader(page: Vec<u8>) -> impl FnMut(u64, &mut [u8]) -> anyhow::Result<()> {
    move |offset, buffer| {
        let at = offset as usize;
        anyhow::ensure!(at + buffer.len() <= page.len(), "outside the mapping");
        buffer.copy_from_slice(&page[at..at + buffer.len()]);
        Ok(())
    }
}

#[test]
fn slide_info_v3_decodes_plain_and_signed_pointers() {
    // dyld_cache_slide_info3: version 3, page_size 0x1000, page_starts_count
    // 2, pad, auth_value_add, page_starts[] (byte offsets, 0xffff = none).
    let cache_base = 0x1_8000_0000_u64;
    let mut slide = Vec::new();
    for value in [3_u32, 0x1000, 2, 0] {
        slide.extend_from_slice(&value.to_le_bytes());
    }
    slide.extend_from_slice(&cache_base.to_le_bytes());
    for start in [0x0010_u16, 0xffff] {
        slide.extend_from_slice(&start.to_le_bytes());
    }
    let mut page = vec![0_u8; 0x2000];
    // dyld_cache_slide_pointer3 plain: pointerValue 51 (top byte in bits
    // 43..51), offsetToNextPointer 11 (8-byte units), unused 2.
    let plain = (cache_base + 0x40) | 0x5a << 43 | 2 << 51;
    // auth: offsetFromSharedCacheBase 32, diversityData 16, hasAddressDiversity 1,
    // key 2, offsetToNextPointer 11, unused 1, authenticated 1.
    let signed: u64 = 0x2000 | 0xc0de << 32 | 1 << 48 | 2 << 49 | 1 << 63;
    page[0x10..0x18].copy_from_slice(&plain.to_le_bytes());
    page[0x20..0x28].copy_from_slice(&signed.to_le_bytes());
    let header = dyld_cache::parse_slide_info_header(&slide, slide.len() as u64);
    assert_eq!(
        (header.version, header.status),
        (3, dyld_cache::DyldCacheStatus::Complete)
    );
    assert!(header.authenticated_pointers);
    let mapping = cache_base + 0x10_0000;
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&slide, mapping, 0..2, &mut page_reader(page), 16);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(
        fixups,
        [
            rebase(mapping + 0x10, 8, 0, cache_base + 0x40, 0x5a),
            Fixup {
                auth: auth(PacKey::Da, 0xc0de, true),
                ..rebase(mapping + 0x20, 8, 0, cache_base + 0x2000, 0)
            },
        ]
    );
}

#[test]
fn slide_info_v2_follows_page_extras_and_delta_masks() {
    // dyld_cache_slide_info2: version, page_size, page_starts_offset,
    // page_starts_count, page_extras_offset, page_extras_count, delta_mask,
    // value_add; starts and extras in 4-byte units.
    let delta_mask = 0x00ff_ff00_0000_0000_u64; // bits 40..56: shift 38
    let mut slide = Vec::new();
    for value in [2_u32, 0x1000, 40, 2, 44, 2] {
        slide.extend_from_slice(&value.to_le_bytes());
    }
    slide.extend_from_slice(&delta_mask.to_le_bytes());
    slide.extend_from_slice(&0x1000_u64.to_le_bytes());
    // page 0: plain start 0; page 1: extras from index 0, the second last.
    for entry in [0x0000_u16, 0x8000, 0x0002, 0x8000 | 0x0010] {
        slide.extend_from_slice(&entry.to_le_bytes());
    }
    let mut page = vec![0_u8; 0x2000];
    // Delta 16 bytes = 4 units of 4 bytes, stored at bit 40 (shift 38 to bytes).
    let first = 0x1_0000 | (16_u64 >> 2) << 40;
    page[0..8].copy_from_slice(&first.to_le_bytes());
    page[16..24].copy_from_slice(&0_u64.to_le_bytes()); // value 0: not rebased
    page[0x1008..0x1010].copy_from_slice(&0x2_0000_u64.to_le_bytes());
    page[0x1040..0x1048].copy_from_slice(&0x3_0000_u64.to_le_bytes());
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&slide, 0x4000_0000, 0..2, &mut page_reader(page), 16);
    assert!(problems.is_empty(), "{problems:?}");
    let rows: Vec<_> = fixups
        .iter()
        .map(|fixup| (fixup.location, fixup.target))
        .collect();
    assert_eq!(
        rows,
        [
            (
                0x4000_0000,
                FixupTarget::Rebase {
                    target: 0x1_1000,
                    high8: 0
                }
            ),
            (0x4000_0010, FixupTarget::NonPointer { value: 0 }),
            (
                0x4000_1008,
                FixupTarget::Rebase {
                    target: 0x2_1000,
                    high8: 0
                }
            ),
            (
                0x4000_1040,
                FixupTarget::Rebase {
                    target: 0x3_1000,
                    high8: 0
                }
            ),
        ]
    );
}

#[test]
fn slide_info_v5_uses_the_shared_cache_pointer_layout() {
    let cache_base = 0x1_8000_0000_u64;
    let mut slide = Vec::new();
    for value in [5_u32, 0x4000, 1, 0] {
        slide.extend_from_slice(&value.to_le_bytes());
    }
    slide.extend_from_slice(&cache_base.to_le_bytes());
    slide.extend_from_slice(&0_u16.to_le_bytes());
    let mut page = vec![0_u8; 0x4000];
    page[0..8].copy_from_slice(&shared_cache_rebase(0x80, 0, 1).to_le_bytes());
    page[8..16].copy_from_slice(&shared_cache_auth_rebase(0x90, 0x11, 0, 0, 0).to_le_bytes());
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&slide, cache_base, 0..1, &mut page_reader(page), 16);
    assert!(problems.is_empty(), "{problems:?}");
    let f = format::ARM64E_SHARED_CACHE;
    assert_eq!(
        fixups,
        [
            rebase(cache_base, 8, f, cache_base + 0x80, 0),
            Fixup {
                auth: auth(PacKey::Ia, 0x11, false),
                ..rebase(cache_base + 8, 8, f, cache_base + 0x90, 0)
            },
        ]
    );
}

#[test]
fn hostile_slide_info_is_refused_or_bounded() {
    // Unknown version, version 1, truncated header, zero delta mask, page
    // tables beyond the declared size.
    for (bytes, size) in [
        (9_u32.to_le_bytes().repeat(10), 40),
        (1_u32.to_le_bytes().repeat(10), 40),
        (2_u32.to_le_bytes().to_vec(), 4),
        (
            [2_u32, 0x1000, 40, 1, 44, 0, 0, 0, 0, 0]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            42,
        ),
        (
            [3_u32, 0x1000, 0x10_0000, 0, 0, 0]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect(),
            24,
        ),
    ] {
        let header = dyld_cache::parse_slide_info_header(&bytes, size);
        assert_ne!(
            header.status,
            dyld_cache::DyldCacheStatus::Complete,
            "{header:?}"
        );
        assert!(header.issue.is_some());
        let (fixups, problems) = dyld_cache::decode_slide_pages(
            &bytes,
            0,
            0..u32::MAX,
            &mut page_reader(vec![0; 16]),
            8,
        );
        assert!(fixups.is_empty() && !problems.is_empty());
    }
    // A v3 chain whose next pointer leaves the page, and a fixup limit.
    let mut slide = Vec::new();
    for value in [3_u32, 0x1000, 1, 0] {
        slide.extend_from_slice(&value.to_le_bytes());
    }
    slide.extend_from_slice(&0_u64.to_le_bytes());
    slide.extend_from_slice(&0x0ff8_u16.to_le_bytes());
    let mut page = vec![0_u8; 0x1000];
    page[0xff8..].copy_from_slice(&(1_u64 << 51).to_le_bytes());
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&slide, 0, 0..1, &mut page_reader(page.clone()), 16);
    assert_eq!(fixups.len(), 1);
    assert!(problems[0].contains("leaves the page"));
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&slide, 0, 0..1, &mut page_reader(page), 0);
    assert!(fixups.is_empty() && problems[0].contains("limit"));
}

// ---------------------------------------------------------------------------
// A chained-fixup image built by a real toolchain (clang 18 and ld64.lld 18;
// tests/fixtures/macho_fixups/README.md). The expected rows are
// `llvm-objdump-18 --macho --dyld-info` and `--chained-fixups` output.
// ---------------------------------------------------------------------------

#[test]
fn lld_built_arm64_image_matches_llvm_objdump() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/macho_fixups/lld-arm64-chained.dylib");
    let bytes = std::fs::read(&path).unwrap();
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    assert_eq!(table.source, Some(FixupSource::ChainedFixups));
    assert_eq!(table.pointer_formats, [format::PTR_64]);
    let f = format::PTR_64;
    assert_eq!(
        table.fixups,
        [
            // __DATA_CONST,__got 0x4000: bind flat-namespace _puts, addend 0.
            Fixup {
                location: 0x4000,
                width: 8,
                format: f,
                target: FixupTarget::Bind {
                    import: 0,
                    addend: 0
                },
                auth: None,
            },
            // __DATA,__data 0x8000 -> 0x450 (_add), 0x8008 -> 0x4b8 (__cstring).
            rebase(0x8000, 8, f, 0x450, 0),
            rebase(0x8008, 8, f, 0x4b8, 0),
        ]
    );
    assert_eq!(table.imports.len(), 1);
    assert_eq!(table.imports[0].library_ordinal, -2);
    assert_eq!(table.imports[0].name.as_deref(), Some("_puts"));

    let opened = Image::open(&path).unwrap();
    assert!(opened.info.architecture_variant.is_none());
    // Only the pointer to _add names code: __cstring lies in the executable
    // segment but not in an instruction section.
    let (pointers, incomplete) = macho_fixups::code_pointers(&opened, 16);
    assert!(!incomplete);
    let pairs: Vec<_> = pointers.iter().map(|p| (p.slot, p.target)).collect();
    assert_eq!(pairs, [(0x8000, 0x450)]);
    // The stored bits llvm-objdump prints for the slot: a
    // DYLD_CHAINED_PTR_64 rebase of 0x450 with next 2 (4-byte units).
    let fixed = macho_fixups::fixed_pointer(&opened, 0x8000)
        .unwrap()
        .unwrap();
    assert_eq!(fixed.raw, 0x0010_0000_0000_0450);
    assert_eq!(fixed.value, Some(0x450));
}

// ---------------------------------------------------------------------------
// Review regressions: bounds on hostile tables and lazy-pointer slots.
// ---------------------------------------------------------------------------

/// `DYLD_CHAINED_PTR_START_MULTI`.
const START_MULTI_INDEX: u16 = 0x8000;

fn fileset_with_starts(cpu: u32, format: u16, words: Vec<u16>) -> Vec<u8> {
    let mut starts = data_starts(format, words, 2);
    if cpu == builder::CPU_TYPE_X86_64 {
        starts.page_size = 0x1000;
    }
    let second = DATA + u64::from(starts.page_size);
    let blob = chained(&only_data(starts), 1, &[], 0, b"\0");
    let mut bytes = image(
        cpu,
        0,
        BASE,
        Fixups::Chained(blob),
        &[
            slot64(DATA, CODE),
            slot64(DATA + 8, CODE + 4),
            slot64(second, CODE + 8),
        ],
    );
    bytes[12..16].copy_from_slice(&zword::kernelcache::MH_FILESET.to_le_bytes());
    bytes
}

#[test]
fn arm_fileset_multi_starts_are_validated_before_the_first_slot() {
    for format in [format::ARM64E_KERNEL, format::PTR_64_KERNEL_CACHE] {
        let fixture = |first, last| {
            decode_bytes(&fileset_with_starts(
                CPU_TYPE_ARM64,
                format,
                vec![first, 0, 0, last],
            ))
        };
        let good = fixture(0x8002, 0x8008);
        assert_eq!(good.status, FixupStatus::Complete, "{:?}", good.warnings);
        assert_eq!(good.fixups.len(), 3);
        for (offset, target) in [(0, CODE), (8, CODE + 4), (0x4000, CODE + 8)] {
            assert_eq!(
                good.at(BASE + DATA + offset).unwrap().static_value(),
                Some(BASE + target)
            );
        }
        for (first, last) in [
            (0x8001, 0x8008), // points into page_start
            (0x8004, 0x8008), // index outside the record
            (0x8002, 8),      // unterminated list
            (0x8002, 0xbffc), // terminal slot crosses the page
        ] {
            let table = fixture(first, last);
            assert_eq!(table.status, FixupStatus::Partial);
            assert!(table.warnings.iter().any(|w| w.contains("multi-start")));
            assert_eq!(table.fixups, good.fixups[2..]);
        }
    }
}

#[test]
fn fileset_slots_reject_overlapping_mappings_without_losing_disjoint_slots() {
    let mut bytes = fileset_with_starts(CPU_TYPE_ARM64, format::PTR_64_KERNEL_CACHE, vec![0, 0]);
    // Extend __TEXT by four bytes so even the low half of the first
    // __DATA_CONST slot has two mappings. The second page remains unique.
    for at in [32 + 32, 32 + 48] {
        bytes[at..at + 8].copy_from_slice(&(DATA + 4).to_le_bytes());
    }
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(
        table
            .warnings
            .iter()
            .any(|w| w.contains("ambiguous fileset slot"))
    );
    assert_eq!(table.fixups.len(), 1);
    assert_eq!(table.fixups[0].location, BASE + DATA + 0x4000);
}

#[test]
fn intel_fileset_empty_pages_still_require_a_declared_segment_extent() {
    let mut bytes = fileset_with_starts(
        builder::CPU_TYPE_X86_64,
        format::X86_64_KERNEL_CACHE,
        vec![0, 0xffff],
    );
    let vmsize = 32 + 72 + 2 * 80 + 32;
    bytes[vmsize..vmsize + 8].copy_from_slice(&0x1000u64.to_le_bytes());
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(table.warnings.iter().any(|w| w.contains("page count")));
    assert!(table.fixups.is_empty());
}

#[test]
fn fileset_starts_require_a_complete_descriptor_and_disjoint_directory() {
    for (cpu, format) in [
        (CPU_TYPE_ARM64, format::PTR_64_KERNEL_CACHE),
        (builder::CPU_TYPE_X86_64, format::X86_64_KERNEL_CACHE),
    ] {
        let fixture = fileset_with_starts(cpu, format, vec![0, 0]);
        assert_eq!(decode_bytes(&fixture).fixups.len(), 2);
        let mut unnamed = fixture.clone();
        unnamed[32 + 3 * 80 + 2 * 72 + 8] = b'X'; // rename __LINKEDIT
        let table = decode_bytes(&unnamed);
        if cpu == builder::CPU_TYPE_X86_64 {
            assert_eq!(table.status, FixupStatus::Failed);
            assert!(table.fixups.is_empty());
        } else {
            assert_eq!(table.status, FixupStatus::Complete);
            assert_eq!(table.fixups.len(), 2);
        }
        let header = builder::LINKEDIT as usize;
        let directory = header + 32;
        let record = directory + 4 + 3 * 4;
        for (at, word, reason) in [
            (header + 4, 0u32, "overlap the header"),
            (directory, 4, "segment count"),
            (directory + 8, 8, "segment directory"),
            (record, 27, "page-start word"), // odd but still inside the payload
            (32 + 3 * 80 + 2 * 72 + 48, 0, "__LINKEDIT"), // zero linkedit file size
        ] {
            let mut bytes = fixture.clone();
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
            let table = decode_bytes(&bytes);
            assert!(!table.is_exhaustive());
            assert!(table.fixups.is_empty());
            assert!(
                table.warnings.iter().any(|w| w.contains(reason)),
                "{:?}",
                table.warnings
            );
        }
        let mut bytes = fixture;
        let size = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        let command = 32 + size as usize - 16;
        bytes[20..24].copy_from_slice(&(size + 8).to_le_bytes());
        assert_eq!(decode_bytes(&bytes).status, FixupStatus::Failed);
        bytes[command + 4..command + 8].copy_from_slice(&24u32.to_le_bytes());
        assert_eq!(decode_bytes(&bytes).status, FixupStatus::Failed);
    }
    let wrong_cpu = fileset_with_starts(CPU_TYPE_ARM64, format::X86_64_KERNEL_CACHE, vec![0, 0]);
    let table = decode_bytes(&wrong_cpu);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(table.fixups.is_empty());
    assert!(
        table
            .warnings
            .iter()
            .any(|w| w.contains("unsupported ARM64"))
    );
}

#[test]
fn multi_start_lists_longer_than_the_page_are_refused() {
    // Every page points at one overflow list (index 2000) of 4000 entries
    // without DYLD_CHAINED_PTR_START_LAST. A 16 KiB page of an 8-byte-stride
    // format holds 2048 slots, so at most 2048 distinct chains can start in
    // it: a longer list is damaged. 2000 pages times 4000 starts would
    // otherwise be eight million walks of one small image.
    let mut page_starts = vec![START_MULTI_INDEX | 2000; 2000];
    page_starts.extend(std::iter::repeat_n(0x0008_u16, 4000));
    let starts = SegmentStarts {
        page_size: 0x4000,
        pointer_format: format::ARM64E_USERLAND24,
        segment_offset: DATA,
        max_valid_pointer: 0,
        page_count: 2000,
        page_starts,
    };
    let blob = chained(&only_data(starts), 1, &[], 0, b"\0");
    let bytes = image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &[slot64(DATA + 8, 0x1000)],
    );
    let started = std::time::Instant::now();
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("more chain starts than the page holds")),
        "{:?}",
        table.warnings
    );
    assert!(table.warnings.len() <= 32);
    // Generous: the bounded decode takes milliseconds.
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn import_names_are_bounded_in_total_not_only_per_name() {
    // 20,000 DYLD_CHAINED_IMPORT rows (80 KB of table) naming the same
    // 4,096-byte symbol of library ordinal 0 ("(self)", 6 bytes). Each row
    // owns its strings, so keeping all would hold 82 MB; the reader keeps
    // names up to 64 MiB in total: floor(64 MiB / 4,102) = 16,360 rows.
    let mut names = vec![0_u8];
    names.extend(std::iter::repeat_n(b'a', 4096));
    names.push(0);
    let imports: Vec<Import> = (0..20_000).map(|_| Import::Plain(0, false, 1)).collect();
    let blob = chained(&[None, None, None], 1, &imports, 0, &names);
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &[],
    ));
    assert_eq!(table.imports.len(), 20_000);
    let named = table
        .imports
        .iter()
        .filter(|import| import.name.is_some())
        .count();
    assert_eq!(named, 16_360);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(
        table
            .warnings
            .iter()
            .any(|warning| warning.contains("import names exceed")),
        "{:?}",
        table.warnings
    );
}

#[test]
fn lazy_pointers_that_are_rebased_and_lazily_bound_keep_the_bind() {
    // ld64's LC_DYLD_INFO output rebases every __la_symbol_ptr slot (it
    // holds the stub helper's address until first use) and lists the same
    // slot in the lazy bind stream (<mach-o/loader.h>). That is one slot
    // with two expected opcode writes, not a damaged table: the decoding
    // stays complete, and the slot is the import it is bound to.
    // REBASE: SET_TYPE_IMM POINTER, SET_SEGMENT_AND_OFFSET_ULEB 1 0x30,
    // DO_REBASE_IMM_TIMES 1, DONE.
    let rebase_stream = vec![0x11, 0x21, 0x30, 0x51, 0x00];
    // LAZY BIND: SET_SEGMENT_AND_OFFSET_ULEB 1 0x30, SET_DYLIB_ORDINAL_IMM
    // 1, SET_SYMBOL "_lazy", DO_BIND, DONE.
    let mut lazy = vec![0x71, 0x30, 0x11, 0x40];
    lazy.extend_from_slice(b"_lazy\0");
    lazy.extend_from_slice(&[0x90, 0x00]);
    let bytes = image(
        CPU_TYPE_ARM64,
        0,
        BASE,
        Fixups::DyldInfo([rebase_stream, vec![], vec![], lazy]),
        &[slot64(DATA + 0x30, BASE + 0x1100)],
    );
    let table = decode_bytes(&bytes);
    assert_eq!(table.status, FixupStatus::Complete, "{:?}", table.warnings);
    assert!(table.is_exhaustive());
    assert_eq!(table.fixups.len(), 1);
    let fixup = table.fixups[0];
    assert_eq!(fixup.location, BASE + DATA + 0x30);
    let FixupTarget::Bind { import, addend: 0 } = fixup.target else {
        panic!("expected the lazy bind, got {fixup:?}");
    };
    assert_eq!(
        table.imports[import as usize].name.as_deref(),
        Some("_lazy")
    );
    assert_eq!(table.imports[import as usize].library_ordinal, 1);
}

#[test]
fn conflicting_chained_decodings_of_one_slot_stay_partial() {
    // Two starts on one page (a multi-start list at index 1: offsets 0 and
    // 0 | LAST) reach the same slot. Chained fixups give each slot one
    // chain, so this is reported, not silently merged.
    let blob = chained(
        &only_data(data_starts(
            format::ARM64E_USERLAND24,
            vec![START_MULTI_INDEX | 1, 0x0000, START_MULTI_INDEX],
            1,
        )),
        1,
        &[],
        0,
        b"\0",
    );
    let table = decode_bytes(&image(
        CPU_TYPE_ARM64,
        ARM64E_PAC00,
        BASE,
        Fixups::Chained(blob),
        &[slot64(DATA, 0x1000)],
    ));
    assert_eq!(table.fixups.len(), 1);
    assert_eq!(table.status, FixupStatus::Partial, "{:?}", table.warnings);
}

#[test]
fn slide_info_problems_and_work_are_bounded() {
    // dyld_cache_slide_info2 with 100,000 pages that all use page extras
    // from index 0, and 2,000 extras without DYLD_CACHE_SLIDE_PAGE_ATTR_END.
    // A 4 KiB page holds 1,024 4-byte offsets, so a longer start list is
    // damaged; and the problems kept are bounded whatever the page count.
    let pages = 100_000_u32;
    let extras = 2_000_u32;
    let starts_offset = 40_u32;
    let extras_offset = starts_offset + 2 * pages;
    let mut slide = Vec::new();
    for value in [2_u32, 0x1000, starts_offset, pages, extras_offset, extras] {
        slide.extend_from_slice(&value.to_le_bytes());
    }
    slide.extend_from_slice(&0x00ff_ff00_0000_0000_u64.to_le_bytes());
    slide.extend_from_slice(&0_u64.to_le_bytes());
    for _ in 0..pages {
        slide.extend_from_slice(&0x8000_u16.to_le_bytes());
    }
    for _ in 0..extras {
        slide.extend_from_slice(&0x0001_u16.to_le_bytes());
    }
    let reads = std::cell::Cell::new(0_u64);
    let mut read = |_offset: u64, buffer: &mut [u8]| -> anyhow::Result<()> {
        reads.set(reads.get() + 1);
        buffer.fill(0);
        Ok(())
    };
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&slide, 0, 0..pages, &mut read, 1 << 20);
    assert!(fixups.is_empty());
    assert_eq!(problems.len(), 33);
    assert!(problems[0].contains("more chain starts than the page holds"));
    assert_eq!(problems[32], "further problems were not recorded");
    assert_eq!(reads.get(), 0);
    // The same pages with a one-entry extras list whose start (0x3fff * 4
    // bytes) leaves the 4 KiB page: every page fails, problems stay bounded.
    let mut short = slide[..extras_offset as usize].to_vec();
    short.extend_from_slice(&(0x8000_u16 | 0x3fff).to_le_bytes());
    let short_header = [2_u32, 0x1000, starts_offset, pages, extras_offset, 1];
    for (index, value) in short_header.iter().enumerate() {
        short[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    let (fixups, problems) =
        dyld_cache::decode_slide_pages(&short, 0, 0..pages, &mut read, 1 << 20);
    assert!(fixups.is_empty());
    assert_eq!(problems.len(), 33);
    assert!(problems[0].contains("leaves the page"), "{problems:?}");
    assert_eq!(problems[32], "further problems were not recorded");
}
