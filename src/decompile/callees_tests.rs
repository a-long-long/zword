use super::*;

#[test]
fn printed_names_are_c_identifiers() {
    assert_eq!(c_identifier("CreateFileW"), "CreateFileW");
    // Go spells packages, receivers and closures with punctuation.
    assert_eq!(
        c_identifier("runtime.morestack_noctxt"),
        "runtime_morestack_noctxt"
    );
    assert_eq!(c_identifier("fmt.(*pp).doPrintf"), "fmt_pp_doPrintf");
    assert_eq!(c_identifier("CFoo::~CFoo"), "CFoo::~CFoo");
    assert_eq!(c_identifier("ns::Outer::f"), "ns::Outer::f");
    // A comment terminator, a newline or a quote cannot pass.
    assert_eq!(c_identifier("a*/b\n\"c"), "a_b_c");
    assert_eq!(c_identifier("9lives"), "_9lives");
    assert_eq!(c_identifier(""), "_");
    assert_eq!(c_identifier("::"), "_");
    // Leading and trailing underscores the name itself has are kept.
    assert_eq!(c_identifier("__libc_start_main"), "__libc_start_main");
    assert_eq!(c_identifier("x_"), "x_");
    assert!(c_identifier(&"y".repeat(4000)).len() <= MAX_NAME_BYTES);
}

/// Which integer argument registers a declaration fills: those of its integers
/// and pointers, and under the base AAPCS32 those of its numbers. Microsoft x64
/// counts places, whatever is in them.
#[test]
fn a_declared_number_fills_an_integer_register_only_where_it_is_passed_in_one() {
    use crate::ir::CallConvention;
    let registers = |name: &str, abi, convention| {
        let found = protos::lookup(Family::Posix, None, name).expect(name);
        integer_registers(found.prototype, abi, calls::argument_registers(convention))
    };
    for (name, system_v, microsoft, aapcs64, hard, soft) in [
        ("exp", 0, 0, 0, 0, 0b11),
        ("pow", 0, 0, 0, 0, 0b1111),
        ("ldexp", 0b1, 0b10, 0b1, 0b1, 0b111),
        // `jn(int, double)` leaves R1 empty.
        ("jn", 0b1, 0b1, 0b1, 0b1, 0b1101),
        ("strtod", 0b11, 0b11, 0b11, 0b11, 0b11),
    ] {
        for (abi, convention, expected) in [
            (AbiId::SysvAmd64, CallConvention::SysvAmd64, system_v),
            (AbiId::MicrosoftX64, CallConvention::MicrosoftX64, microsoft),
            (AbiId::Aapcs64, CallConvention::Aapcs64, aapcs64),
            (AbiId::Aapcs32Vfp, CallConvention::Aapcs32Vfp, hard),
            (AbiId::Aapcs32Vfp, CallConvention::Aapcs32, hard),
            (AbiId::Aapcs32, CallConvention::Aapcs32, soft),
        ] {
            let found = registers(name, abi, convention);
            assert_eq!(found, Some(expected), "{name} {convention:?}");
        }
    }
}

#[test]
fn only_verbatim_single_address_definitions_can_stand_for_a_value() {
    use super::super::literals::{FunctionValue, LiteralSource};
    let long = "a".repeat(MAX_NAME_BYTES + 1);
    let names = literal_fixture(
        &[
            (0x2000, "compare"),
            (0x2000, "compare"),
            (0x3000, "on_ready"),
            (0x4000, "alias"),
            (0x4000, "on.ready"),
            (0x5000, "on.failed"),
            (0x6000, &long),
            (0x7000, "sub_2000"),
            (0x8000, "select@ABI_2"),
        ],
        &[],
    );
    assert_eq!(names.function_value(0x2000), FunctionValue::Exact);
    assert_eq!(names.function_value(0x4000), FunctionValue::Exact);
    // The alias loses the tie at 0x4000 but still collides at 0x3000.
    for address in [0x3000, 0x5000, 0x6000, 0x7000, 0x8000] {
        assert_eq!(
            names.function_value(address),
            FunctionValue::Address,
            "{address:#x}"
        );
    }
    assert_eq!(names.name(0x5000).as_deref(), Some("on_failed"));
    assert_eq!(names.name(0x8000).as_deref(), Some("select"));

    let candidates = [
        (
            0x2000,
            NameSource::GoRuntime,
            "runtime.callback".to_owned(),
            None,
        ),
        (0x3000, NameSource::Symbol, "lookup".to_owned(), None),
        (0x4000, NameSource::Export, "alloc".to_owned(), None),
        (0x5000, NameSource::LocalSymbol, "release".to_owned(), None),
    ];
    let objects = [
        (0x3000, "lookup"),
        (0x7000, "alloc"),
        (0x8000, "release@ABI"),
    ];
    assert_eq!(
        exact_function_starts("elf", &candidates, objects.into_iter()),
        [0x3000]
    );
    let decorated = [(0x2000, NameSource::Symbol, "_compare".to_owned(), None)];
    assert!(exact_function_starts("macho", &decorated, std::iter::empty()).is_empty());
}

#[test]
fn the_names_of_an_image_print_each_table_row_once() {
    let image = Image::open_snapshot_bytes(
        Path::new("symbols.elf"),
        crate::strings::fixtures::elf64_code(&[0xc3]).into(),
    )
    .unwrap();
    let symbol = |address: u64, name: &str| (address, NameSource::Symbol, name.to_owned(), None);
    let builder = Builder {
        format: image.info.format.clone(),
        // `compare` is a verbatim identifier: the exact starts read every
        // row below.
        candidates: vec![
            symbol(0x2000, "compare"),
            symbol(0x2000, "compare_alias"),
            symbol(0x3000, "_ZN3foo3barEv"),
            (0x3000, NameSource::Export, "bar".to_owned(), None),
        ],
        slots: vec![
            (0x9008, "free".to_owned(), None),
            (0x9000, "malloc".to_owned(), None),
            (0x9000, "malloc".to_owned(), None),
        ],
        data: vec![(0x5000, "table".to_owned())],
        data_slots: vec![(0x9010, "environ".to_owned())],
        export_data: vec![(0x5100, "exported".to_owned())],
        untyped: vec![(0x6000, "absolute".to_owned())],
        ..Builder::default()
    };
    DISPLAYED.with(|count| count.set(0));
    let names = builder.finish(&image);
    // Eleven rows; demangling a row's name once is enough for both the
    // exact starts and the names kept.
    assert_eq!(DISPLAYED.with(|count| count.get()), 11);
    assert_eq!(
        names.function(0x2000),
        Some(("compare", NameSource::Symbol))
    );
    assert_eq!(
        names.function(0x3000).map(|(name, _)| name),
        Some("foo::bar")
    );
    assert_eq!(names.slot(0x9000), Some("malloc"));
    assert_eq!(names.slot(0x9008), Some("free"));
    assert_eq!(names.functions.len(), 2);
    assert_eq!(names.slots.len(), 2);
    assert_eq!(names.data.get(&0x5000).map(|name| &**name), Some("table"));
    assert_eq!(
        names.data_slots.get(&0x9010).map(|name| &**name),
        Some("environ")
    );
    assert_eq!(
        names.data_exports.get(&0x5100).map(|name| &**name),
        Some("exported")
    );
    assert_eq!(names.exact_starts, [0x2000]);
}

#[test]
fn go_names_map_each_character_to_one_identifier_character() {
    // Spelled by hand, one `_` per character outside [A-Za-z0-9_].
    assert_eq!(
        go_identifier("go/token.(*FileSet).file"),
        "go_token___FileSet__file"
    );
    assert_eq!(go_identifier("time.Time.Date"), "time_Time_Date");
    // A pointer and a value receiver of the same method stay apart.
    assert_ne!(go_identifier("p.(*T).m"), go_identifier("p.T.m"));
    assert_eq!(go_identifier("p.(*T).m"), "p___T__m");
    assert_eq!(go_identifier("p.T.m"), "p_T_m");
    // Trailing punctuation of a generic instantiation is kept as `_`.
    assert_eq!(
        go_identifier("internal/bytealg.LastIndexRabinKarp[go.shape.string]"),
        "internal_bytealg_LastIndexRabinKarp_go_shape_string_"
    );
    // A closure, an ABI suffix, a non-ASCII letter (one character, two
    // bytes in UTF-8) and a comment terminator.
    assert_eq!(go_identifier("main.main.func1"), "main_main_func1");
    assert_eq!(
        go_identifier("runtime.systemstack.abi0"),
        "runtime_systemstack_abi0"
    );
    assert_eq!(go_identifier("p.\u{e9}t\u{e9}"), "p__t_");
    assert_eq!(go_identifier("a*/b"), "a__b");
    assert_eq!(go_identifier(""), "_");
    assert_eq!(go_identifier("9"), "_9");
    assert!(go_identifier(&"y".repeat(4000)).chars().count() <= MAX_GO_NAME_CHARS + 1);
}

#[test]
fn a_go_name_takes_the_abi0_suffix_its_symbol_carries() {
    let go = |address: u64, name: &str| (address, NameSource::GoRuntime, name.to_owned(), None);
    let symbol = |address: u64, name: &str| (address, NameSource::Symbol, name.to_owned(), None);
    let mut candidates = vec![
        go(0x10, "runtime.fcntl"),
        symbol(0x10, "_runtime.fcntl.abi0"),
        go(0x20, "runtime.fcntl"),
        symbol(0x20, "_runtime.fcntl"),
        go(0x30, "main.f"),
        symbol(0x30, "_other.abi0"),
    ];
    candidates.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    go_abi_suffixes(&mut candidates, "macho");
    let go_names: Vec<(u64, &str)> = candidates
        .iter()
        .filter(|candidate| candidate.1 == NameSource::GoRuntime)
        .map(|candidate| (candidate.0, candidate.2.as_str()))
        .collect();
    // The assembly function and its register-convention wrapper differ;
    // a symbol that does not spell the Go name changes nothing.
    assert_eq!(
        go_names,
        [
            (0x10, "runtime.fcntl.abi0"),
            (0x20, "runtime.fcntl"),
            (0x30, "main.f")
        ]
    );
    // ELF symbols carry no leading underscore.
    let mut elf = vec![
        go(0x40, "runtime.morestack"),
        symbol(0x40, "runtime.morestack.abi0"),
    ];
    go_abi_suffixes(&mut elf, "elf");
    assert_eq!(elf[0].2, "runtime.morestack.abi0");
}

#[test]
fn display_names_follow_the_format_conventions() {
    // Mach-O prefixes C names with one underscore.
    assert_eq!(display_name("_objc_msgSend", "macho"), "objc_msgSend");
    assert_eq!(display_name("_objc_msgSend", "elf"), "_objc_msgSend");
    // An ELF symbol version names the version, not the function.
    assert_eq!(display_name("memcpy@GLIBC_2.14", "elf"), "memcpy");
    // Decorated C++ names are shown qualified.
    assert_eq!(
        display_name("?Release@CFoo@@UEAAKXZ", "pe"),
        "CFoo::Release"
    );
    assert_eq!(display_name("_ZN3foo3barEv", "elf"), "foo::bar");
    assert_eq!(display_name("__ZN3foo3barEv", "macho"), "foo::bar");
    // A decoration this module does not read stays recognisable.
    assert_eq!(display_name("??$Make@H@@YAXXZ", "pe"), "_Make_H_YAXXZ");
}

#[test]
fn x86_plt_entries_are_found_at_every_entry_point() {
    // endbr64; bnd jmp [rip+0x10] at 0x1000 (Intel SDM encodings): the
    // jump is at 0x1005 and ends at 0x100b, so the slot is 0x101b.
    let bytes = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0x10, 0x00, 0x00, 0x00, 0xcc,
    ];
    let mut found = x86_stub_entries(0x1000, &bytes);
    found.sort_unstable();
    assert_eq!(
        found,
        [(0x1000, 0x101b), (0x1004, 0x101b), (0x1005, 0x101b)]
    );
    // A negative displacement: jmp [rip-0x20] at 0x2000 reads 0x1fe6.
    assert_eq!(
        x86_stub_entries(0x2000, &[0xff, 0x25, 0xe0, 0xff, 0xff, 0xff]),
        [(0x2000, 0x1fe6)]
    );
}

#[test]
fn aarch64_plt_entries_resolve_their_slot() {
    // bti c; adrp x16, #1 page; ldr x17, [x16, #0x18]; add x16, x16, #0x18;
    // br x17 (encodings from the Arm ARM: ADRP 1 immlo 10000 immhi Rd,
    // LDR (unsigned offset) 0xf9400000 | imm12 << 10 | Rn << 5 | Rt).
    let words: [u32; 5] = [
        0xd503_245f,
        0xb000_0010,
        0xf940_0e11,
        0x9100_6210,
        0xd61f_0220,
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut found = aarch64_stub_entries(0x2000, &bytes);
    found.sort_unstable();
    // The page of 0x2004 is 0x2000; one page on is 0x3000; plus 0x18.
    assert_eq!(found, [(0x2000, 0x3018), (0x2004, 0x3018)]);
    // Without the branch it is not a stub.
    assert!(aarch64_stub_entries(0x2000, &bytes[..16]).is_empty());
}

#[test]
fn prototypes_give_counts_only_for_integer_register_parameters() {
    let find = |family, name| protos::lookup_exact(family, name).expect(name);
    // CreateFileW takes seven parameters (fileapi.h): four in registers and
    // three on the stack under the Microsoft x64 convention.
    let create = convert(find(Family::Windows, "CreateFileW"), "pe", "x86_64").unwrap();
    assert_eq!(create.parameters, 7);
    assert!(!create.variadic);
    // memcpy(void *, const void *, size_t) under System V.
    let copy = convert(find(Family::Posix, "memcpy"), "elf", "x86_64").unwrap();
    assert_eq!(copy.parameters, 3);
    // printf has one fixed parameter and is variadic.
    let print = convert(find(Family::Posix, "printf"), "elf", "x86_64").unwrap();
    assert_eq!((print.parameters, print.variadic), (1, true));
    // sqrt passes a double in a vector register: no integer count.
    assert_eq!(convert(find(Family::Posix, "sqrt"), "elf", "x86_64"), None);
}

#[test]
fn observed_libobjc_arc_imports_have_fixed_signatures_only_at_their_binding() {
    let mut names = CalleeNames {
        format: "macho".to_owned(),
        architecture: "aarch64".to_owned(),
        ..CalleeNames::default()
    };
    let entry = |raw: &str, library: Option<&str>, source| {
        Entry::new(
            &display_name(raw, "macho"),
            raw,
            library.map(Into::into),
            source,
        )
    };
    names.functions.insert(
        0x1000,
        entry(
            "_objc_claimAutoreleasedReturnValue",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    names.slots.insert(
        0x2000,
        entry(
            "_objc_storeStrong",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportSlot,
        ),
    );
    // A library-bearing Mach-O slot already had access to the embedded
    // POSIX prototype database before ARC contracts were added.
    names.slots.insert(
        0x7000,
        entry(
            "_malloc",
            Some("/usr/lib/libSystem.B.dylib"),
            NameSource::ImportSlot,
        ),
    );
    let malloc = names.prototype(&Callee::Slot(0x7000)).unwrap();
    assert_eq!(malloc.parameters, 1);
    assert_ne!(malloc.row, u32::MAX - 1);
    let claim = names.prototype(&Callee::Address(0x1000)).unwrap();
    assert_eq!(
        (claim.parameters, claim.variadic, claim.row),
        (1, false, u32::MAX - 1)
    );
    assert_eq!(
        names.prototype(&Callee::Slot(0x2000)).unwrap().parameters,
        2
    );
    // A call can go through the import pointer directly, without a
    // separately indexed Mach-O stub or slot. Its exact binding carries
    // the same ARC declaration.
    let direct_import = Callee::Import {
        library: "/usr/lib/libobjc.A.dylib",
        name: Some("_objc_retainAutoreleaseReturnValue"),
        ordinal: None,
    };
    assert_eq!(
        names.prototype(&direct_import),
        Some(Prototype {
            parameters: 1,
            variadic: false,
            row: u32::MAX - 1,
        })
    );
    for (library, name) in [
        ("/tmp/libobjc.A.dylib", "_objc_retainAutoreleaseReturnValue"),
        ("/usr/lib/libobjc.A.dylib", "_objc_msgSend"),
    ] {
        assert_eq!(
            names.prototype(&Callee::Import {
                library,
                name: Some(name),
                ordinal: None,
            }),
            None
        );
    }

    // A local lookalike or a binding to another image cannot inherit the
    // compiler/runtime contract from its spelling alone.
    names.functions.insert(
        0x3000,
        entry(
            "_objc_release",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::Symbol,
        ),
    );
    names.functions.insert(
        0x4000,
        entry(
            "_objc_release",
            Some("/tmp/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    names.functions.insert(
        0x5000,
        entry(
            "_objc_msgSend",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    names.functions.insert(
        0x6000,
        entry(
            "_objc_release",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    for address in [0x3000, 0x4000, 0x5000] {
        assert_eq!(names.prototype(&Callee::Address(address)), None);
        assert!(!names.returns_void(&Callee::Address(address)));
    }
    assert!(names.returns_void(&Callee::Address(0x6000)));
    assert!(!names.returns_void(&Callee::Address(0x1000)));
}

#[test]
fn arc_contract_digest_changes_only_for_opted_in_profiles() {
    use super::super::profile;
    for historical in [36, 54, 57] {
        assert_eq!(source_digest_for_profile(historical), source_digest());
        let upgraded = profile::with_objc_arc_contracts(profile::profile(historical).unwrap());
        assert_ne!(source_digest_for_profile(upgraded.id), source_digest());
    }
    // The existing stack-check salt remains stable for archived profiles.
    let archived = source_digest_for_profile(60);
    let upgraded = profile::with_objc_arc_contracts(profile::profile(60).unwrap());
    assert_ne!(source_digest_for_profile(upgraded.id), archived);
}

#[test]
fn darwin_runtime_declarations_require_exact_libsystem_imports() {
    let mut names = CalleeNames {
        format: "macho".to_owned(),
        architecture: "aarch64".to_owned(),
        ..CalleeNames::default()
    };
    let imported = |raw: &str, source| {
        Entry::new(
            &display_name(raw, "macho"),
            raw,
            Some("/usr/lib/libSystem.B.dylib".into()),
            source,
        )
    };
    names
        .functions
        .insert(0x1000, imported("___error", NameSource::ImportStub));
    names.slots.insert(
        0x2000,
        imported("_os_log_type_enabled", NameSource::ImportSlot),
    );
    assert_eq!(
        names.prototype(&Callee::Address(0x1000)),
        Some(Prototype {
            parameters: 0,
            variadic: false,
            row: u32::MAX - 2
        })
    );
    assert_eq!(
        names.prototype(&Callee::Slot(0x2000)),
        Some(Prototype {
            parameters: 2,
            variadic: false,
            row: u32::MAX - 2
        })
    );
    assert_eq!(
        names.prototype(&Callee::Import {
            library: "/usr/lib/libSystem.B.dylib",
            name: Some("___error"),
            ordinal: Some(15),
        }),
        names.prototype(&Callee::Address(0x1000))
    );
    for (library, raw) in [
        ("/tmp/libSystem.B.dylib", "___error"),
        ("/usr/lib/libSystem.B.dylib", "__error"),
        ("/tmp/libSystem.B.dylib", "_os_log_type_enabled"),
        ("/usr/lib/libSystem.B.dylib", "_os_log_type_enabled_private"),
    ] {
        assert_eq!(darwin_runtime_prototype(Some(library), raw), None);
    }
    names
        .functions
        .insert(0x3000, imported("___error", NameSource::Symbol));
    assert_eq!(names.prototype(&Callee::Address(0x3000)), None);
}

#[test]
fn indirect_symbol_library_join_rejects_conflicting_or_missing_ordinals() {
    let mut imports = HashMap::new();
    record_import_library(
        &mut imports,
        "_objc_retain",
        Some("/usr/lib/libobjc.A.dylib"),
    );
    record_import_library(
        &mut imports,
        "_objc_retain",
        Some("/usr/lib/libobjc.A.dylib"),
    );
    assert_eq!(
        imports.get("_objc_retain").and_then(Option::as_deref),
        Some("/usr/lib/libobjc.A.dylib")
    );
    record_import_library(&mut imports, "_objc_retain", Some("/tmp/libobjc.A.dylib"));
    assert_eq!(imports.get("_objc_retain"), Some(&None));
    record_import_library(&mut imports, "_objc_release", None);
    record_import_library(
        &mut imports,
        "_objc_release",
        Some("/usr/lib/libobjc.A.dylib"),
    );
    assert_eq!(imports.get("_objc_release"), Some(&None));
}

#[test]
fn a_binary_that_cannot_be_opened_is_not_remembered() {
    let root = std::env::temp_dir().join(format!(
        "zword-callees-missing-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let names = for_binary(&root, "no-such-binary", None);
    assert!(names.partial);
    assert!(names.is_empty());
    assert!(!names.warnings.is_empty());
    // A later call (after the binary is stored, say) reads the tables again
    // rather than reusing the failure.
    let key = format!("{}\0no-such-binary", root.display());
    let cache = cache().lock().unwrap();
    assert!(cache.iter().all(|(id, _)| *id != key));
}

#[test]
fn a_contradicting_stdcall_byte_count_rejects_the_row() {
    let names = CalleeNames {
        format: "pe".to_owned(),
        architecture: "x86_64".to_owned(),
        ..CalleeNames::default()
    };
    // CreateFileW's seven parameters take 28 bytes under i386 __stdcall
    // (fileapi.h: LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD,
    // HANDLE, four bytes each).
    assert_eq!(
        names
            .prototype_for(Some("KERNEL32.dll"), "CreateFileW@28")
            .map(|prototype| prototype.parameters),
        Some(7)
    );
    assert_eq!(
        names.prototype_for(Some("KERNEL32.dll"), "CreateFileW@12"),
        None
    );
}

const WIN64: crate::ir::CallConvention = crate::ir::CallConvention::MicrosoftX64;

/// The rows kept for the imports of a PE image are the ones a new source
/// answers with, whatever the order of the questions, from several workers
/// at once and past the bound of what is kept.
#[test]
fn kept_import_rows_answer_as_a_new_source_does() {
    let source = || CalleeNames {
        format: "pe".to_owned(),
        architecture: "x86_64".to_owned(),
        ..CalleeNames::default()
    };
    let mut asked = Vec::new();
    for library in ["msvcrt.dll", "KERNEL32.dll", "mine.dll"] {
        for name in ["floor", "pow", "printf", "abs", "CreateFileW", "nothing"] {
            asked.push((library, name));
        }
    }
    let answer = |names: &CalleeNames, (library, name): (&str, &str)| {
        let callee = Callee::Import {
            library,
            name: Some(name),
            ordinal: None,
        };
        (
            names.prototype(&callee),
            names.fixed_prototype(&callee, Some(WIN64)),
            names.fixed_prototype(&callee, None),
        )
    };
    let alone: Vec<_> = asked.iter().map(|&key| answer(&source(), key)).collect();
    assert!(alone.iter().any(|row| row.0.is_some() && row.1.is_none()));
    assert!(alone.iter().any(|row| row.1.is_some()));
    let shared = source();
    std::thread::scope(|scope| {
        for worker in 0..4 {
            let (asked, alone, shared) = (&asked, &alone, &shared);
            scope.spawn(move || {
                for round in 0..50 {
                    for step in 0..asked.len() {
                        // Each worker and round has its own order.
                        let forward = (step + round + 5 * worker) % asked.len();
                        let at = match worker % 2 {
                            0 => forward,
                            _ => asked.len() - 1 - forward,
                        };
                        assert_eq!(answer(shared, asked[at]), alone[at], "{:?}", asked[at]);
                    }
                }
            });
        }
    });
    let held = |names: &CalleeNames| names.import_rows.lock().unwrap().held;
    assert_eq!(held(&shared), asked.len());
    let long = "f".repeat(protos::MAX_SYMBOL_BYTES + 1);
    assert_eq!(answer(&shared, ("msvcrt.dll", &long)), (None, None, None));
    assert_eq!(held(&shared), asked.len());
    let full = source();
    for index in 0..=MAX_IMPORT_ROWS {
        full.import_row("mine.dll", &format!("f{index}"));
    }
    assert_eq!(held(&full), MAX_IMPORT_ROWS);
    for (&key, alone) in asked.iter().zip(&alone) {
        assert_eq!(answer(&full, key), *alone, "{key:?}");
    }
    assert_eq!(held(&full), MAX_IMPORT_ROWS);
}

/// An import of an x86-64 ELF or Mach-O image has the declaration of the
/// function it names, on the terms on which it has one without a
/// floating-point parameter; a function of the image with the name has none.
#[test]
fn an_import_of_an_elf_or_mach_o_image_has_its_declaration() {
    use crate::ir::CallConvention;
    for (format, prefix) in [("elf", ""), ("macho", "_")] {
        let mut names = CalleeNames {
            format: format.to_owned(),
            architecture: "x86_64".to_owned(),
            ..CalleeNames::default()
        };
        for (index, (name, source)) in [
            ("pow", NameSource::ImportStub),
            ("ldexp", NameSource::ImportStub),
            ("abs", NameSource::ImportStub),
            ("printf", NameSource::ImportStub),
            ("sinl", NameSource::ImportStub),
            ("nothing", NameSource::ImportStub),
            ("pow", NameSource::Symbol),
            ("pow", NameSource::Export),
            ("pow", NameSource::JumpThunk),
        ]
        .into_iter()
        .enumerate()
        {
            let raw = format!("{prefix}{name}");
            let entry = Entry::new(name, &raw, None, source);
            names.functions.insert(0x1000 + 0x10 * index as u64, entry);
        }
        let slot = Entry::new(
            "floor",
            &format!("{prefix}floor"),
            None,
            NameSource::ImportSlot,
        );
        names.slots.insert(0x2000, slot);
        let floats = |callee| {
            names
                .fixed_prototype(&callee, Some(CallConvention::SysvAmd64))
                .map(|prototype| prototype.parameters)
        };
        // Twice: what is kept answers as the tables did.
        for _ in 0..2 {
            let found = (0..9).map(|index| floats(Callee::Address(0x1000 + 0x10 * index)));
            let expected = [Some(2), Some(2), None, None, None, None, None, None, None];
            assert_eq!(found.collect::<Vec<_>>(), expected, "{format}");
            assert_eq!(floats(Callee::Slot(0x2000)), Some(1), "{format}");
            assert_eq!(floats(Callee::Slot(0x1000)), None, "{format}");
        }
        // One without a floating-point parameter has its count already.
        let abs = Callee::Address(0x1020);
        assert_eq!(names.prototype(&abs).map(|row| row.parameters), Some(1));
        assert_eq!(names.prototype(&Callee::Address(0x1000)), None);
        // Another CPU's image has no such registers.
        names.architecture = "aarch64".to_owned();
        assert_eq!(names.fixed_prototype(&abs, None), None);
    }
}

/// Only an import the tables bind to a library that exports the symbol has
/// a fixed declaration: not a function of the image with the same name, an
/// import without a library, or a name another library is said to hold.
#[test]
fn a_fixed_declaration_needs_a_library_binding() {
    let image = |format: &str, architecture: &str| {
        let mut names = CalleeNames {
            format: format.to_owned(),
            architecture: architecture.to_owned(),
            ..CalleeNames::default()
        };
        for (address, name, library, source) in [
            (0x1000, "floor", Some("msvcrt.dll"), NameSource::ImportStub),
            (0x1010, "floor", Some("msvcrt.dll"), NameSource::JumpThunk),
            (0x1020, "floor", None, NameSource::JumpThunk),
            (0x1030, "floor", None, NameSource::Symbol),
            (0x1040, "floor", Some("mine.dll"), NameSource::ImportStub),
            (0x1050, "printf", Some("msvcrt.dll"), NameSource::ImportStub),
            (0x1060, "abs", Some("msvcrt.dll"), NameSource::ImportStub),
            (0x1070, "floor", None, NameSource::Export),
        ] {
            let entry = Entry::new(name, name, library.map(Into::into), source);
            names.functions.insert(address, entry);
        }
        let slot = |name: &str| {
            let library = Some("api-ms-win-crt-math-l1-1-0.dll".into());
            Entry::new(name, name, library, NameSource::ImportSlot)
        };
        names.slots.insert(0x2000, slot("_o_floor"));
        names.slots.insert(0x2008, slot("floor"));
        names
    };
    let names = image("pe", "x86_64");
    let floats = |callee: &Callee<'_>| {
        names
            .fixed_prototype(callee, Some(WIN64))
            .map(|prototype| prototype.parameters)
    };
    let import = |library: &'static str| Callee::Import {
        library,
        name: Some("floor"),
        ordinal: None,
    };
    for bound in [
        Callee::Address(0x1000),
        Callee::Address(0x1010),
        Callee::Slot(0x2008),
        import("msvcrt.dll"),
    ] {
        assert_eq!(floats(&bound), Some(1), "{bound:?}");
        // The count the older rule gives is none.
        assert_eq!(names.prototype(&bound), None, "{bound:?}");
    }
    for unbound in [
        Callee::Address(0x1020),
        Callee::Address(0x1030),
        Callee::Address(0x1040),
        Callee::Address(0x1050),
        Callee::Address(0x1060),
        Callee::Address(0x1070),
        Callee::Address(0x1080),
        import("mine.dll"),
    ] {
        assert_eq!(floats(&unbound), None, "{unbound:?}");
    }
    // An all-integer declaration is an answer to the other question only.
    let integers = names.fixed_prototype(&Callee::Address(0x1060), None);
    assert_eq!(integers.map(|prototype| prototype.parameters), Some(1));
    // What an import answered it answers again, whichever question came
    // first, and the two questions keep their own answers.
    for first in [true, false] {
        let names = image("pe", "x86_64");
        for floats in [first, !first, first] {
            let ask = |callee| {
                names
                    .fixed_prototype(&callee, floats.then_some(WIN64))
                    .is_some()
            };
            assert!(ask(Callee::Address(0x1000)) && ask(Callee::Slot(0x2008)));
            assert!(ask(import("msvcrt.dll")));
            assert_eq!(ask(Callee::Address(0x1060)), !floats);
            assert!(!ask(Callee::Address(0x1040)) && !ask(Callee::Address(0x1050)));
            assert!(!ask(import("mine.dll")));
            // A stub and a slot at one address are two questions.
            assert!(!ask(Callee::Slot(0x1000)) && !ask(Callee::Address(0x2008)));
            // The declaration call recovery asks for is a third answer: a
            // variadic one, and one bound by name alone, fix no position.
            for (address, parameters) in [(0x1050, 1), (0x1060, 1)] {
                let declared = names.prototype(&Callee::Address(address));
                assert_eq!(declared.map(|row| row.parameters), Some(parameters));
                assert_eq!(declared.map(|row| row.variadic), Some(address == 0x1050));
            }
            assert_eq!(names.prototype(&Callee::Address(0x1000)), None);
        }
    }
    // The convention of i386 has no such positions, that of AArch64 its own.
    for (architecture, parameters) in [("i386", None), ("aarch64", Some(1))] {
        let names = image("pe", architecture);
        let answer = names.fixed_prototype(&Callee::Address(0x1000), Some(WIN64));
        assert_eq!(answer.map(|row| row.parameters), parameters);
    }
}

#[test]
fn rip_relative_lea_targets_follow_the_intel_encoding() {
    // lea rax, [rip+0x100] at 0x1000: 48 8D 05 00 01 00 00 (SDM: REX.W,
    // 8D /r, ModRM mod=00 reg=000 r/m=101 is RIP+disp32). The next
    // instruction is at 0x1007, so the target is 0x1107.
    assert_eq!(
        rip_lea_targets(0x1000, &[0x48, 0x8d, 0x05, 0x00, 0x01, 0x00, 0x00]),
        [0x1107]
    );
    // lea r9, [rip-0x10] at 0x2000: 4C 8D 0D F0 FF FF FF (REX.WR, reg=001):
    // 0x2007 - 0x10 = 0x1ff7.
    assert_eq!(
        rip_lea_targets(0x2000, &[0x4c, 0x8d, 0x0d, 0xf0, 0xff, 0xff, 0xff]),
        [0x1ff7]
    );
    // lea rax, [rcx+8] (48 8D 41 08, mod=01) is not RIP-relative.
    assert!(rip_lea_targets(0, &[0x48, 0x8d, 0x41, 0x08, 0, 0, 0]).is_empty());
    // Too short for a displacement.
    assert!(rip_lea_targets(0, &[0x48, 0x8d, 0x05, 0, 0, 0]).is_empty());
}

/// Read-only data laid out by hand: pointers are little-endian u64.
fn data_at(address: u64, words: &[u64]) -> ReadOnlyData {
    ReadOnlyData {
        blocks: vec![(
            address,
            words.iter().flat_map(|word| word.to_le_bytes()).collect(),
        )],
    }
}

#[test]
fn vtable_slots_name_the_functions_they_point_to() {
    let code = [(0x1000, 0x2000)];
    // 0x5000: two code pointers, then a data word: one table of two slots.
    // 0x5018 and 0x5020 each hold one code pointer before the next address
    // code computes: fewer than two slots, no table. 0x5028: two code
    // pointers, then zero: a table.
    let data = data_at(
        0x5000,
        &[0x1100, 0x1200, 0x7777, 0x1300, 0x1400, 0x1500, 0x1600, 0],
    );
    let references = std::collections::BTreeSet::from([0x5000, 0x5018, 0x5020, 0x5028]);
    let found = find_vtables(&data, &code, &references, None);
    assert_eq!(
        found,
        [
            (0x1100, "vtable_5000::vfunc_0".to_owned()),
            (0x1200, "vtable_5000::vfunc_1".to_owned()),
            (0x1500, "vtable_5028::vfunc_0".to_owned()),
            (0x1600, "vtable_5028::vfunc_1".to_owned()),
        ]
    );
    // A function in two tables keeps the lower table's name.
    let shared = data_at(0x6000, &[0x1100, 0x1200, 0, 0x1200, 0x1300, 0]);
    let found = find_vtables(
        &shared,
        &code,
        &std::collections::BTreeSet::from([0x6000, 0x6018]),
        None,
    );
    assert_eq!(found[1], (0x1200, "vtable_6000::vfunc_1".to_owned()));
    assert_eq!(found[2], (0x1300, "vtable_6018::vfunc_1".to_owned()));
    // An unaligned or out-of-data reference is no table.
    assert!(
        find_vtables(
            &data,
            &code,
            &std::collections::BTreeSet::from([0x5004, 0x9000]),
            None
        )
        .is_empty()
    );
}

#[test]
fn an_rtti_locator_names_the_class() {
    // MSVC x64 RTTI (as laid out by the compiler, see the Microsoft C++ ABI
    // notes in clang's MicrosoftCXXABI.cpp): the word before the vtable
    // points to the complete object locator {signature 1, offset,
    // cd offset, type descriptor RVA, hierarchy RVA, self RVA}; the type
    // descriptor holds two pointers and then the decorated name.
    let base = 0x1_8000_0000_u64;
    let locator = base + 0x3000;
    let descriptor = base + 0x3100;
    let table = base + 0x3208;
    let mut bytes = vec![0_u8; 0x300];
    let put32 = |bytes: &mut Vec<u8>, at: u64, value: u32| {
        let at = (at - (base + 0x3000)) as usize;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put32(&mut bytes, locator, 1);
    put32(&mut bytes, locator + 12, 0x3100);
    put32(&mut bytes, locator + 20, 0x3000);
    let name = b".?AVCFolderView@Shell@@\0";
    let at = (descriptor + 16 - (base + 0x3000)) as usize;
    bytes[at..at + name.len()].copy_from_slice(name);
    let at = (table - 8 - (base + 0x3000)) as usize;
    bytes[at..at + 8].copy_from_slice(&locator.to_le_bytes());
    for (slot, function) in [base + 0x1010, base + 0x1020].into_iter().enumerate() {
        let at = (table + 8 * slot as u64 - (base + 0x3000)) as usize;
        bytes[at..at + 8].copy_from_slice(&function.to_le_bytes());
    }
    let data = ReadOnlyData {
        blocks: vec![(base + 0x3000, bytes.clone())],
    };
    assert_eq!(
        rtti_class(&data, base, table).as_deref(),
        Some("Shell::CFolderView")
    );
    let code = [(base + 0x1000, base + 0x2000)];
    let found = find_vtables(
        &data,
        &code,
        &std::collections::BTreeSet::from([table]),
        Some(base),
    );
    assert_eq!(found[0].1, "Shell::CFolderView::vfunc_0");
    assert_eq!(found[1].1, "Shell::CFolderView::vfunc_1");
    // A locator whose self RVA is not its own is not trusted.
    let mut wrong = bytes;
    let at = 20;
    wrong[at..at + 4].copy_from_slice(&0x3004_u32.to_le_bytes());
    let data = ReadOnlyData {
        blocks: vec![(base + 0x3000, wrong)],
    };
    assert_eq!(rtti_class(&data, base, table), None);
    assert_eq!(
        find_vtables(
            &data,
            &code,
            &std::collections::BTreeSet::from([table]),
            Some(base)
        )[0]
        .1,
        format!("vtable_{table:x}::vfunc_0")
    );
}

/// A class that derives from two bases has two vtables, the second with a
/// locator whose offset is that base's offset in the object (8 here); both
/// locators name the same type descriptor and both tables number their
/// slots from 0. `CMulti::vfunc_0` would then name two different functions,
/// so those slots keep their table's address instead.
#[test]
fn two_tables_of_one_class_never_print_one_name_for_two_functions() {
    let base = 0x1_8000_0000_u64;
    let start = base + 0x3000;
    let mut bytes = vec![0_u8; 0x400];
    let put = |bytes: &mut Vec<u8>, at: u64, value: &[u8]| {
        let at = (at - start) as usize;
        bytes[at..at + value.len()].copy_from_slice(value);
    };
    let descriptor = base + 0x3100;
    put(&mut bytes, descriptor + 16, b".?AVCMulti@@\0");
    // Locators at 0x3000 (offset 0) and 0x3040 (offset 8).
    for (locator, offset) in [(base + 0x3000, 0_u32), (base + 0x3040, 8)] {
        put(&mut bytes, locator, &1_u32.to_le_bytes());
        put(&mut bytes, locator + 4, &offset.to_le_bytes());
        put(&mut bytes, locator + 12, &0x3100_u32.to_le_bytes());
        put(
            &mut bytes,
            locator + 20,
            &((locator - base) as u32).to_le_bytes(),
        );
    }
    // Primary table at 0x3208: f1, f2 (3 slots, the third f3); secondary at
    // 0x3308: f4, f5.
    let primary = base + 0x3208;
    let secondary = base + 0x3308;
    put(&mut bytes, primary - 8, &(base + 0x3000).to_le_bytes());
    put(&mut bytes, secondary - 8, &(base + 0x3040).to_le_bytes());
    let (f1, f2, f3, f4, f5) = (
        base + 0x1010,
        base + 0x1020,
        base + 0x1030,
        base + 0x1040,
        base + 0x1050,
    );
    for (slot, function) in [f1, f2, f3].into_iter().enumerate() {
        put(
            &mut bytes,
            primary + 8 * slot as u64,
            &function.to_le_bytes(),
        );
    }
    for (slot, function) in [f4, f5].into_iter().enumerate() {
        put(
            &mut bytes,
            secondary + 8 * slot as u64,
            &function.to_le_bytes(),
        );
    }
    let data = ReadOnlyData {
        blocks: vec![(start, bytes)],
    };
    assert_eq!(rtti_class(&data, base, primary).as_deref(), Some("CMulti"));
    assert_eq!(
        rtti_class(&data, base, secondary).as_deref(),
        Some("CMulti")
    );
    let code = [(base + 0x1000, base + 0x2000)];
    let found: HashMap<u64, String> = find_vtables(
        &data,
        &code,
        &std::collections::BTreeSet::from([primary, secondary]),
        Some(base),
    )
    .into_iter()
    .collect();
    // Slots 0 and 1 exist in both tables: named by table address.
    assert_eq!(found[&f1], format!("vtable_{primary:x}::vfunc_0"));
    assert_eq!(found[&f2], format!("vtable_{primary:x}::vfunc_1"));
    assert_eq!(found[&f4], format!("vtable_{secondary:x}::vfunc_0"));
    assert_eq!(found[&f5], format!("vtable_{secondary:x}::vfunc_1"));
    // Slot 2 exists in one table only: the class name is unambiguous.
    assert_eq!(found[&f3], "CMulti::vfunc_2");
    let mut printed: Vec<&String> = found.values().collect();
    printed.sort();
    printed.dedup();
    assert_eq!(printed.len(), found.len());
}

/// Executable ranges given out of order and overlapping, and a table whose
/// slots would run past the end of the address space: lookups still answer
/// and nothing overflows.
#[test]
fn vtable_search_takes_unsorted_ranges_and_the_top_of_the_address_space() {
    let code = [(0x1800, 0x2000), (0x1000, 0x1900), (0x5000, 0x5000)];
    let data = data_at(0x5000, &[0x1100, 0x1f00, 0]);
    let found = find_vtables(
        &data,
        &code,
        &std::collections::BTreeSet::from([0x5000]),
        None,
    );
    assert_eq!(
        found,
        [
            (0x1100, "vtable_5000::vfunc_0".to_owned()),
            (0x1f00, "vtable_5000::vfunc_1".to_owned()),
        ]
    );
    let top = u64::MAX - 15;
    let data = data_at(top, &[0x1100, 0x1200]);
    let found = find_vtables(&data, &code, &std::collections::BTreeSet::from([top]), None);
    assert_eq!(found.len(), 2);
    assert_eq!(
        rip_lea_targets(u64::MAX - 3, &[0x48, 0x8d, 0x05, 0, 0, 0, 0]),
        [3]
    );
}

#[test]
fn vtable_names_label_calls_only() {
    let mut names = CalleeNames::default();
    names.functions.insert(
        0x1100,
        Entry::new(
            "vtable_5000::vfunc_0",
            "vtable_5000::vfunc_0",
            None,
            NameSource::VtableSlot,
        ),
    );
    // Not a table name: no start for tail calls, no symbol name.
    assert_eq!(names.name(0x1100), None);
    assert_eq!(names.start(0x1100), None);
    assert_eq!(
        names.inferred_name(0x1100).as_deref(),
        Some("vtable_5000::vfunc_0")
    );
}

#[test]
fn a_string_section_names_strings_that_start_at_an_address() {
    // `.rodata` at 0x1000: "\0Refusing\0ab\0x\0" then the UTF-16 string
    // L"Shell" and a lone byte 0xff. Offsets by hand: "Refusing" at 1,
    // "ab" at 10, "x" at 13, L"Shell" at 16 (even), 0xff at 28.
    let mut bytes = b"\0Refusing\0ab\0x\0\0".to_vec();
    for unit in "Shell".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 0xff, 0]);
    let sections = StringSections {
        blocks: vec![(0x1000, bytes)],
        wide: true,
        ..StringSections::default()
    };
    assert_eq!(
        sections.string_at(0x1001),
        Some(("Refusing".to_owned(), false))
    );
    assert_eq!(sections.string_at(0x100a), Some(("ab".to_owned(), false)));
    // Inside a string: the byte before is not a NUL.
    assert_eq!(sections.string_at(0x1002), None);
    // One character is not taken for a string.
    assert_eq!(sections.string_at(0x100d), None);
    assert_eq!(sections.string_at(0x1010), Some(("Shell".to_owned(), true)));
    // A non-printable byte and an address outside every section.
    assert_eq!(sections.string_at(0x101c), None);
    assert_eq!(sections.string_at(0x2000), None);
    // A string longer than the literal bound is not printed as one.
    let long = [&[0u8][..], &[b'a'; MAX_LITERAL_CHARS + 1][..], &[0]].concat();
    let sections = StringSections {
        blocks: vec![(0x4000, long)],
        wide: true,
        ..StringSections::default()
    };
    assert_eq!(sections.string_at(0x4001), None);
}

#[test]
fn byte_string_sections_hold_no_wide_strings() {
    // ELF `.rodata` at 0x1000: "\0\0r\0w\0\0\0ab\0", the one-letter strings "r"
    // and "w" at 2 and 4, two more zero bytes, then "ab" at 8. Read as
    // UTF-16 from 0x1002 (even address, second byte zero, two zero bytes
    // before it) the bytes spell L"rw"; ELF's `wchar_t` is 32 bits and
    // `.rodata` holds byte strings, so there nothing is printed for the
    // one-letter string at 0x1002.
    let bytes = b"\0\0r\0w\0\0\0ab\0".to_vec();
    let elf = StringSections {
        blocks: vec![(0x1000, bytes.clone())],
        wide: false,
        ..StringSections::default()
    };
    assert_eq!(elf.string_at(0x1002), None);
    assert_eq!(elf.string_at(0x1008), Some(("ab".to_owned(), false)));
    // Under PE rules the same bytes are the wide string (the reading
    // `string_at` takes there).
    let pe = StringSections {
        blocks: vec![(0x1000, bytes)],
        wide: true,
        ..StringSections::default()
    };
    assert_eq!(pe.string_at(0x1002), Some(("rw".to_owned(), true)));
}

#[test]
fn a_captured_string_section_answers_as_the_held_bytes_do() {
    use crate::image::input::{ImageInput, PagedSnapshot};
    use sha2::{Digest, Sha256};

    // Two sections, 0x40 bytes into a file and across a page boundary of
    // it: byte strings, wide strings, one-letter strings, a string at the
    // very start and one cut off by the end of its section, and literals
    // at, one below and one above the longest printed, byte and wide.
    let mut first = b"start\0\0Refusing\0ab\0x\0\0".to_vec();
    for unit in "Shell".encode_utf16() {
        first.extend_from_slice(&unit.to_le_bytes());
    }
    first.extend_from_slice(&[0, 0, 0xff, 0, 0, 0, b'r', 0, b'w', 0, 0, 0]);
    for chars in [
        MAX_LITERAL_CHARS - 1,
        MAX_LITERAL_CHARS,
        MAX_LITERAL_CHARS + 1,
    ] {
        first.extend(std::iter::repeat_n(b'a', chars));
        first.push(0);
        if first.len() % 2 == 1 {
            first.push(0);
        }
        first.extend(std::iter::repeat_n([b'w', 0], chars).flatten());
        first.extend_from_slice(&[0, 0]);
    }
    first.resize(4096 + 0x300, 0);
    first.extend_from_slice(b"\0tail string\0cut off at the end");
    let second = b"\0second section\0\0".to_vec();
    let mut file = vec![0xee_u8; 0x40];
    file.extend_from_slice(&first);
    let second_offset = file.len() as u64 + 0x10;
    file.resize(second_offset as usize, 0xee);
    file.extend_from_slice(&second);

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-string-sections-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, &file).unwrap();
    let pages = PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        file.len() as u64,
        &format!("{:x}", Sha256::digest(&file)),
        1,
    )
    .unwrap();
    let _ = std::fs::remove_file(&path);
    let capture = ImageInput::from_paged(pages).capture_reader();
    assert!(capture.is_some());

    for wide in [false, true] {
        let held = StringSections {
            blocks: vec![(0x1000, first.clone()), (0x9000, second.clone())],
            wide,
            ..StringSections::default()
        };
        let captured = StringSections {
            wide,
            captured: vec![
                (0x1000, 0x40, first.len()),
                (0x9000, second_offset, second.len()),
            ],
            capture: capture.clone(),
            ..StringSections::default()
        };
        let mut strings = 0;
        let addresses = (0xff0..0x1000 + first.len() as u64 + 0x10)
            .chain(0x8ff0..0x9000 + second.len() as u64 + 0x10);
        for address in addresses {
            let expected = held.string_at(address);
            strings += usize::from(expected.is_some());
            assert_eq!(captured.string_at(address), expected, "{address:#x} {wide}");
            // Asking only whether a byte string starts there agrees.
            let bytes = expected.is_some_and(|(_, wide)| !wide);
            assert_eq!(held.byte_string_at(address), bytes, "{address:#x} {wide}");
            assert_eq!(
                captured.byte_string_at(address),
                bytes,
                "{address:#x} {wide}"
            );
        }
        // Strings were among them, and wide ones under PE rules.
        assert!(strings >= 5, "{strings}");
        assert_eq!(
            captured.string_at(0x1016),
            wide.then(|| ("Shell".to_owned(), true))
        );
        assert_eq!(
            captured.string_at(0x1000),
            Some(("start".to_owned(), false))
        );
        assert_eq!(
            captured.string_at(0x9001),
            Some(("second section".to_owned(), false))
        );
    }
}

#[test]
fn a_captured_string_section_that_cannot_be_read_marks_its_capture() {
    use crate::image::input::{ImageInput, PagedSnapshot};
    use sha2::{Digest, Sha256};

    let file = b"\0first\0\0second\0".to_vec();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-string-sections-changed-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, &file).unwrap();
    let capture = |path: &std::path::Path| {
        let pages = PagedSnapshot::capture(
            std::fs::File::open(path).unwrap(),
            file.len() as u64,
            &format!("{:x}", Sha256::digest(&file)),
            1,
        )
        .unwrap();
        StringSections {
            captured: vec![(0x1000, 0, file.len())],
            capture: ImageInput::from_paged(pages).capture_reader(),
            ..StringSections::default()
        }
    };
    let failure = |sections: &StringSections| {
        let capture = sections.capture.as_ref().unwrap();
        capture.failure().map(str::to_owned)
    };
    let intact = capture(&path);
    assert_eq!(intact.string_at(0x1001), Some(("first".to_owned(), false)));
    assert_eq!(failure(&intact), None);
    // An address outside every section is no read at all.
    assert_eq!(intact.string_at(0x2000), None);
    assert_eq!(failure(&intact), None);

    // The file changes after its verification and before the page is read:
    // the lookup has no answer, and its capture is marked as failed, which
    // is what keeps a sweep from recording text rendered without the string.
    let changed = capture(&path);
    let mut other = file.clone();
    other[8] = b'S';
    std::fs::write(&path, &other).unwrap();
    assert_eq!(changed.string_at(0x1001), None);
    let cause = failure(&changed).expect("the capture is marked");
    assert!(
        cause.contains("changed after its SHA-256 verification"),
        "{cause}"
    );
    // The other capture holds the page and keeps its verified bytes; one
    // capture's failure is not another's.
    assert_eq!(intact.string_at(0x1008), Some(("second".to_owned(), false)));
    assert_eq!(failure(&intact), None);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn an_elf_thread_local_symbol_names_no_address() {
    // STT_TLS values are offsets into the TLS template (ELF gABI), so a
    // constant argument equal to one is no pointer to the variable.
    assert!(!data_symbol(false, "tls", false));
    assert!(data_symbol(false, "object", false));
    assert!(!data_symbol(false, "function", true));
    // Mach-O: a section-defined symbol outside code is data.
    assert!(data_symbol(true, "section_defined", false));
    assert!(!data_symbol(true, "section_defined", true));
}

#[test]
fn an_internal_linkage_itanium_name_is_demangled() {
    // `_ZL12sUpdaterName`: `L` marks a file-local entity, 12 is the length
    // of `sUpdaterName`. Mach-O adds one leading underscore.
    assert_eq!(display_name("__ZL12sUpdaterName", "macho"), "sUpdaterName");
}

#[test]
fn a_dyld_cross_image_target_prints_under_its_symbol() {
    // `dyld_code::resolve_target` names a selector stub
    // `libobjc.A.dylib!_objc_msgSend$count`; the call is the stub's.
    assert_eq!(
        display_name("libobjc.A.dylib!_objc_msgSend$count", "macho"),
        "objc_msgSend_count"
    );
    // Other cross-image targets keep their image.
    assert_eq!(
        display_name("libsystem_kernel.dylib!_read", "macho"),
        "libsystem_kernel_dylib__read"
    );
    // Only Mach-O views use the form.
    assert_eq!(display_name("a!b", "elf"), "a_b");
}

/// Lists what `crate::libid` identifies in stored binaries, for the
/// precision checks in `benchmarks/results/names-batch7`: run with
/// `ZWORD_LIBID_STORE=<store> ZWORD_LIBID_BINARIES=<id>[,<id>...]` and
/// `--ignored --nocapture`. Each line is `<binary> <address> <name> <rule>`.
#[test]
#[ignore = "reads stored binaries named by environment variables"]
fn list_identified_routines() {
    let (Ok(store), Ok(binaries)) = (
        std::env::var("ZWORD_LIBID_STORE"),
        std::env::var("ZWORD_LIBID_BINARIES"),
    ) else {
        return;
    };
    for id in binaries.split(',').filter(|id| !id.is_empty()) {
        let names = for_binary(Path::new(&store), id, None);
        for (address, name, rule) in names.identified() {
            println!("libid {id} 0x{address:x} {name} {rule}");
        }
        println!("libid {id} total {}", names.identified().len());
    }
}

/// Constant data answers a little-endian value at the width asked, inside
/// a kept section only, and never a value that is an address of the image.
#[test]
fn constant_data_answers_only_what_no_rule_reads_as_an_address() {
    let data = ConstantData {
        blocks: vec![(
            0x2a_8840,
            vec![
                0x00, 0x01, 0x00, 0x04, 0x44, 0x33, 0x22, 0x11, // 0x1122334404000100
                0x50, 0x88, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, // 0x2a8850: in the image
                0x07, 0x00, 0x00, 0x00, // 7
            ],
        )],
        image: vec![(0, 0x42_0000)],
    };
    assert_eq!(data.value(0x2a_8840, 64), Some(0x1122_3344_0400_0100));
    assert_eq!(data.value(0x2a_8840, 32), Some(0x0400_0100));
    assert_eq!(data.value(0x2a_8840, 16), Some(0x0100));
    assert_eq!(data.value(0x2a_8841, 8), Some(1));
    // Below the lowest address a literal rule reads: a number.
    assert_eq!(data.value(0x2a_8850, 32), Some(7));
    // An address of the image is not answered, at any width: a narrow
    // value widened to 64 bits is a constant the names layer may read too.
    assert_eq!(data.value(0x2a_8848, 64), None);
    assert_eq!(data.value(0x2a_8848, 32), None);
    assert_eq!(data.value(0x2a_8848, 16), None);
    // Outside the section, across its end, and at another width.
    assert_eq!(data.value(0x2a_883f, 8), None);
    assert_eq!(data.value(0x2a_8852, 32), None);
    assert_eq!(data.value(0x2a_8854, 8), None);
    assert_eq!(data.value(0x2a_8840, 128), None);
    assert_eq!(ConstantData::default().value(0x2a_8840, 32), None);
}

#[test]
fn profile_callees_answer_as_the_names_of_the_same_rows() {
    let image = Image::open_snapshot_bytes(
        Path::new("symbols.elf"),
        crate::strings::fixtures::elf64_code(&[0xc3]).into(),
    )
    .unwrap();
    let row = |address: u64, source, raw: &str| (address, source, raw.to_owned(), None);
    let stub = |address: u64, raw: &str| row(address, NameSource::ImportStub, raw);
    let contract = |raw: &str| ObjcArcRegister::from_symbol(raw).unwrap();
    const LIBSYSTEM: &str = darwin_stack_check::LIBSYSTEM;
    const CHKSTK: &str = darwin_stack_check::SYMBOL;
    // Verified ARC stubs and stack-check slots, and the rows that decide
    // whether the names keep them.
    let rows = || Builder {
        format: "macho".to_owned(),
        candidates: vec![
            // Kept: the stub is the only row.
            stub(0x1000, "_objc_release_x1"),
            // A defined symbol, local or not, or Go's table outranks it.
            stub(0x1010, "_objc_retain_x2"),
            row(0x1010, NameSource::Symbol, "_objc_retain_x2"),
            stub(0x1020, "_objc_retain_x2"),
            row(0x1020, NameSource::LocalSymbol, "_helper"),
            stub(0x1030, "_objc_retain_x2"),
            row(0x1030, NameSource::GoRuntime, "runtime.helper"),
            // Metadata ranks below the stub: kept.
            row(0x1040, NameSource::ObjcMetadata, "-[A b]"),
            stub(0x1040, "_objc_retain_x3"),
            // Two stub rows: the smaller spelling is kept, and it is
            // another entry than the one verified.
            stub(0x1050, "_objc_retain_x4"),
            stub(0x1050, "_objc_release_x4"),
            // The verified entry is the smaller spelling: kept.
            stub(0x1060, "_objc_retain_x5"),
            stub(0x1060, "_objc_retain_x6"),
            // No verified contract.
            stub(0x1070, "_objc_retain_x7"),
        ],
        objc_arc_registers: HashMap::from([
            (0x1000, contract("_objc_release_x1")),
            (0x1010, contract("_objc_retain_x2")),
            (0x1020, contract("_objc_retain_x2")),
            (0x1030, contract("_objc_retain_x2")),
            (0x1040, contract("_objc_retain_x3")),
            (0x1050, contract("_objc_retain_x4")),
            (0x1060, contract("_objc_retain_x5")),
            // A contract without a row at its address.
            (0x1080, contract("_objc_retain_x8")),
        ]),
        slots: vec![
            (0x9000, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
            (0x9008, CHKSTK.to_owned(), None),
            (0x9008, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
            (0x9010, "_other".to_owned(), None),
            (0x9010, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
            (
                0x9018,
                CHKSTK.to_owned(),
                Some("/usr/lib/libOther.dylib".to_owned()),
            ),
            (0x9028, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
        ],
        darwin_stack_checks: BTreeSet::from([0x9000, 0x9008, 0x9010, 0x9018, 0x9020]),
        ..Builder::default()
    };
    let names = rows().finish(&image);
    DISPLAYED.with(|count| count.set(0));
    let selection = rows().profile_callees();
    assert_eq!(DISPLAYED.with(|count| count.get()), 0);
    let kept: Vec<u64> = (0x1000..0x1090)
        .step_by(0x10)
        .filter(|&address| {
            let answer = selection.objc_arc_register(address);
            assert_eq!(answer, names.objc_arc_register(address), "{address:#x}");
            answer.is_some()
        })
        .collect();
    assert_eq!(kept, [0x1000, 0x1040, 0x1060]);
    let checks: Vec<u64> = (0x9000..0x9030)
        .step_by(8)
        .filter(|&slot| {
            let answer = selection.darwin_stack_check_slot(slot);
            assert_eq!(answer, names.darwin_stack_check_slot(slot), "{slot:#x}");
            answer
        })
        .collect();
    assert_eq!(checks, [0x9000, 0x9008, 0x9020]);
}

#[test]
fn a_stored_macho_graph_selects_its_profile_without_printing_a_name() {
    use crate::decompile::{pipeline, profile};

    let root = crate::strings::fixtures::Scratch::new("profile-callees");
    let bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/macho_catch/lld-arm64-catch"),
    )
    .unwrap();
    let binary_id = crate::strings::import_fixture(&root.0, &bytes);
    // A Mach-O AArch64 graph with a call: its profile reads the callees.
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.call_targets = vec![graph.entry + 0x40];
    assert!(profile::has_macho_callee_candidates(&graph));
    DISPLAYED.with(|count| count.set(0));
    let selected = pipeline::current_profile_for_pinned_graph(&root.0, &binary_id, &graph);
    assert_eq!(DISPLAYED.with(|count| count.get()), 0);
    // Only what the selection asks is read: the graph has a call but no
    // stack-check call, and the image verifies no ARC stub.
    let selection = for_profile(&root.0, &binary_id);
    assert_eq!(selection.objc_arc_register(graph.call_targets[0]), None);
    let ProfileSource::Parts { parts, .. } = &selection else {
        panic!("the names were built");
    };
    assert_eq!(parts.arc_stubs.get(), Some(&false));
    assert_eq!(parts.stack_checks.get(), None);
    assert!(parts.kept.get().is_none());
    assert_eq!(DISPLAYED.with(|count| count.get()), 0);
    // The image has names to print, and they select the same profile.
    let names = for_binary(&root.0, &binary_id, None);
    assert_ne!(DISPLAYED.with(|count| count.get()), 0);
    assert_eq!(
        selected,
        profile::for_graph_with_callees(profile::current(), &graph, names.as_ref())
    );
    // Once the process has the names, the selection reads them.
    assert_eq!(
        pipeline::current_profile_for_pinned_graph(&root.0, &binary_id, &graph),
        selected
    );
}

/// The comparison that writes nothing out answers as writing the
/// identifier out and comparing it does.
#[test]
fn a_name_is_compared_with_its_identifier_as_it_is_written() {
    let long = "a".repeat(MAX_NAME_BYTES + 3);
    let cut = c_identifier(&long);
    let names = [
        "",
        "malloc",
        "malloc@plt",
        "sub_1000",
        "_start",
        "_",
        "__",
        "a_",
        "a__",
        "9lives",
        "std::string",
        "std::",
        "~Foo",
        "foo.cold",
        "foo..",
        "s::t",
        "\u{e9}t\u{e9}",
        long.as_str(),
    ];
    for name in names {
        let written = c_identifier(name);
        for shown in names.iter().copied().chain([
            written.as_str(),
            cut.as_str(),
            "s",
            "sub_",
            "malloc_plt",
            "foo_cold",
        ]) {
            assert_eq!(
                identifier_is(name, shown),
                written == shown,
                "{name:?} {shown:?}"
            );
        }
    }
}

/// What the census of the stubs leans on when it holds only some printed
/// names against the stubs' names: a name within the bound whose
/// identifier ends in `_plt` ends in `plt` before the bytes that are no
/// letter or digit.
#[test]
fn a_name_whose_identifier_ends_in_plt_ends_so_itself() {
    let long = format!("{}_plt", "a".repeat(MAX_NAME_BYTES));
    let mut names = vec![
        "malloc_plt".to_owned(),
        "malloc@plt".to_owned(),
        "malloc.plt".to_owned(),
        "malloc.plt.".to_owned(),
        "malloc_plt_".to_owned(),
        "malloc_plt__".to_owned(),
        "malloc_plt::".to_owned(),
        "malloc_plt::~".to_owned(),
        "ns::plt".to_owned(),
        "~plt".to_owned(),
        "plt".to_owned(),
        "_plt".to_owned(),
        "malloc\u{e9}plt".to_owned(),
        "malloc_plt\u{e9}".to_owned(),
        "pl_t".to_owned(),
        "malloc".to_owned(),
        long,
    ];
    names.push(names[0].repeat(20));
    for name in &names {
        let trimmed = name.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
        if c_identifier(name).ends_with("_plt") && name.len() <= MAX_NAME_BYTES {
            assert!(trimmed.ends_with("plt"), "{name:?}");
        }
    }
}

/// The code of a function shows on each CPU that it does not touch the register
/// of a result, whether an argument is passed there or not.
#[test]
fn a_function_that_does_not_touch_the_register_keeps_it_on_each_cpu() {
    use super::super::callee_reads::StoredReads;
    use super::super::void_callees::NoResult;
    let files: [(&str, &[u8]); 6] = [
        (
            "aarch64",
            include_bytes!("../../tests/fixtures/void_callees/aarch64.so"),
        ),
        (
            "arm",
            include_bytes!("../../tests/fixtures/void_callees/arm.so"),
        ),
        (
            "mips",
            include_bytes!("../../tests/fixtures/void_callees/mips.elf"),
        ),
        (
            "powerpc",
            include_bytes!("../../tests/fixtures/void_callees/powerpc.so"),
        ),
        (
            "riscv64",
            include_bytes!("../../tests/fixtures/void_callees/riscv64.so"),
        ),
        (
            "x86_64",
            include_bytes!("../../tests/fixtures/void_callees/x86_64.so"),
        ),
    ];
    for (file, bytes) in files {
        let bytes: Arc<[u8]> = bytes.into();
        let open = || Image::open_snapshot_bytes(file.as_ref(), bytes.clone()).unwrap();
        let tables = Some(CalleeTables::Compact(&bytes));
        let mut names = CalleeNames::build_with_tables(&open(), tables);
        names.reads = Some(StoredReads::of_image(open()));
        let left = |name: &str| {
            let mut functions = names.functions.iter();
            let found = functions.find(|(_, entry)| entry.raw() == name);
            let (&address, _) = found.unwrap_or_else(|| panic!("no {name} in {file}"));
            names.no_result(address, false)
        };
        assert_eq!(left("sets_shared"), Some(NoResult::Kept), "{file}");
        assert_eq!(left("only_sets"), Some(NoResult::Kept), "{file}");
        // They leave a number, the second one that of a callee.
        assert_eq!(left("counted"), None, "{file}");
        assert_eq!(left("counts_then_sets"), None, "{file}");
        assert_eq!(left("sets_if_none"), None, "{file}");
    }
}

/// The functions that the headers of a runtime declare without a result count
/// only where the question asks for them, as imports, and not where the file has
/// a function of that name.
#[test]
fn a_runtime_function_without_a_result_counts_where_it_is_asked_for() {
    use super::super::callee_reads::StoredReads;
    use super::super::void_callees::NoResult;
    let files: [(&str, &[u8]); 4] = [
        (
            "arm64.dylib",
            include_bytes!("../../tests/fixtures/runtime_void/arm64.dylib"),
        ),
        (
            "x86_64.dylib",
            include_bytes!("../../tests/fixtures/runtime_void/x86_64.dylib"),
        ),
        (
            "aarch64.so",
            include_bytes!("../../tests/fixtures/runtime_void/aarch64.so"),
        ),
        (
            "x86_64.so",
            include_bytes!("../../tests/fixtures/runtime_void/x86_64.so"),
        ),
    ];
    for (file, bytes) in files {
        let bytes: Arc<[u8]> = bytes.into();
        let open = || Image::open_snapshot_bytes(file.as_ref(), bytes.clone()).unwrap();
        let tables = Some(CalleeTables::Compact(&bytes));
        let mut names = CalleeNames::build_with_tables(&open(), tables);
        names.reads = Some(StoredReads::of_image(open()));
        let address = |name: &str| {
            let mut functions = names.functions.iter();
            let found = functions.find(|(_, entry)| {
                entry.raw().trim_start_matches('_') == name.trim_start_matches('_')
            });
            *found.unwrap_or_else(|| panic!("no {name} in {file}")).0
        };
        for name in ["objc_release", "swift_release", "__cxa_end_catch"] {
            let callee = Callee::Address(address(name));
            assert!(names.runtime_void(&callee), "{file} {name}");
            assert!(!names.declared_void(&callee), "{file} {name}");
        }
        for name in ["objc_retain", "objc_storeWeak", "CFRelease", "calls_own"] {
            let callee = Callee::Address(address(name));
            assert!(!names.runtime_void(&callee), "{file} {name}");
        }
        // The runtime of GNUstep returns the value from `objc_storeStrong`.
        let stores = Entry::new(
            "objc_storeStrong",
            "objc_storeStrong",
            None,
            NameSource::ImportStub,
        );
        let others = CalleeNames {
            format: names.format.clone(),
            architecture: names.architecture.clone(),
            functions: [(0x10, stores)].into_iter().collect(),
            ..CalleeNames::default()
        };
        let stores = others.runtime_void(&Callee::Address(0x10));
        assert_eq!(stores, names.format == "macho", "{file}");
        let left = |name, runtime| names.no_result(address(name), runtime);
        assert_eq!(left("releases_two", false), None, "{file}");
        assert_eq!(left("calls_it", false), None, "{file}");
        let nothing = Some(NoResult::Leftover);
        assert_eq!(left("releases_two", true), nothing, "{file}");
        // It ends in a jump to `releases_two`, where the analysis of x86-64
        // code ends the function and that of AArch64 code reads on.
        assert_eq!(left("calls_it", true), nothing, "{file}");
        assert_eq!(left("calls_passes_on", true), nothing, "{file}");
        for name in [
            "retains_behind",
            "number_behind",
            "calls_own",
            "retains_one",
            "retains_or_not",
        ] {
            assert_eq!(names.no_result(address(name), true), None, "{file} {name}");
        }
    }
}

/// The runtime declares what a call through a plain stub of a Mach-O file takes
/// and gives. The outputs of 0.2.7 know it, and a text of 0.2.6 stays as it was.
#[test]
fn a_plain_stub_has_the_contract_of_its_library_under_bit_88_only() {
    use super::super::pipeline::{self, Context};
    use super::super::profile;
    let files: [(&str, &str, &[u8]); 2] = [
        (
            "arm64.dylib",
            "x1",
            include_bytes!("../../tests/fixtures/objc_stubs/arm64.dylib"),
        ),
        (
            "x86_64.dylib",
            "rsi",
            include_bytes!("../../tests/fixtures/objc_stubs/x86_64.dylib"),
        ),
    ];
    for (file, second, bytes) in files {
        let bytes: Arc<[u8]> = bytes.into();
        let image = Image::open_snapshot_bytes(file.as_ref(), bytes.clone()).unwrap();
        let names = CalleeNames::build_with_tables(&image, Some(CalleeTables::Compact(&bytes)));
        let address = |name: &str| {
            let found = names
                .functions
                .iter()
                .find(|(_, entry)| entry.raw() == name);
            *found.unwrap_or_else(|| panic!("no {name} in {file}")).0
        };
        let stores = Callee::Address(address("_objc_storeStrong"));
        let releases = Callee::Address(address("_objc_release"));
        let ask = || (names.prototype(&stores), names.returns_void(&releases));
        assert_eq!(ask(), (None, false), "{file}");
        {
            let _known = plain_stubs(true);
            let (prototype, void) = ask();
            assert_eq!(prototype.map(|found| found.parameters), Some(2), "{file}");
            assert!(void, "{file}");
            let _older = plain_stubs(false);
            assert_eq!(ask(), (None, false), "{file}");
        }
        assert_eq!(ask(), (None, false), "{file}");

        let limits = crate::analysis::Limits {
            max_instructions: 4096,
            max_blocks: 256,
        };
        let graph = crate::analysis::analyze_function(&image, address("_sets"), limits).unwrap();
        let call = |dispatcher| {
            let output = pipeline::run_with(&graph, &Context::for_profile(dispatcher), &names);
            let text = output.decompilation.text();
            let line = text.lines().find(|line| line.contains("objc_storeStrong("));
            line.unwrap_or_else(|| panic!("no call: {text}")).to_owned()
        };
        let (now, before) = (
            call(profile::current()),
            call(profile::before_outputs_027()),
        );
        assert!(now.ends_with(&format!(", {second});")), "{file}: {now}");
        assert!(!before.contains(second), "{file}: {before}");
    }
}

/// The code of a function shows on each CPU that it returns nothing. The stub
/// of `free` that it calls last is known by its slot alone on ARM32 and
/// PowerPC, and by its row in the table of names on the other two.
#[test]
fn a_function_that_calls_free_last_leaves_nothing_on_each_cpu() {
    use super::super::callee_reads::StoredReads;
    use super::super::void_callees::NoResult;
    let files: [(&str, &[u8]); 4] = [
        (
            "aarch64",
            include_bytes!("../../tests/fixtures/void_callees/aarch64.so"),
        ),
        (
            "arm",
            include_bytes!("../../tests/fixtures/void_callees/arm.so"),
        ),
        (
            "powerpc",
            include_bytes!("../../tests/fixtures/void_callees/powerpc.so"),
        ),
        (
            "riscv64",
            include_bytes!("../../tests/fixtures/void_callees/riscv64.so"),
        ),
    ];
    for (file, bytes) in files {
        let bytes: Arc<[u8]> = bytes.into();
        let open = || Image::open_snapshot_bytes(file.as_ref(), bytes.clone()).unwrap();
        let tables = Some(CalleeTables::Compact(&bytes));
        let mut names = CalleeNames::build_with_tables(&open(), tables);
        names.reads = Some(StoredReads::of_image(open()));
        let left = |name: &str| {
            let mut functions = names.functions.iter();
            let found = functions.find(|(_, entry)| entry.raw() == name);
            let (&address, _) = found.unwrap_or_else(|| panic!("no {name} in {file}"));
            names.no_result(address, false)
        };
        assert_eq!(left("frees_field"), Some(NoResult::Leftover), "{file}");
        assert_eq!(left("calls_it"), Some(NoResult::Leftover), "{file}");
        // It returns 7 on one path.
        assert_eq!(left("picks"), None, "{file}");
        // It does not touch the register, and its caller sets it first.
        assert_eq!(left("clears_second"), Some(NoResult::Kept), "{file}");
        assert_eq!(left("number_behind"), None, "{file}");
        assert_eq!(left("stores_own"), Some(NoResult::Kept), "{file}");
    }
}
