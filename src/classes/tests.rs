//! Tests of the class model helpers. The RTTI readers are tested on real
//! compiler output in `tests/classes.rs`.

use super::*;

fn class(name: &str, bases: &[(&str, bool)]) -> Class {
    Class {
        name: name.to_owned(),
        raw_name: None,
        demangled: true,
        source: Source::ItaniumRtti,
        type_info: None,
        kind: None,
        hierarchy: None,
        bases: bases
            .iter()
            .map(|&(base, virtual_base)| Base {
                name: base.to_owned(),
                class: None,
                offset: 0,
                virtual_base,
                public: true,
                direct: true,
                evidence: 0,
            })
            .collect(),
        bases_partial: false,
        vtables: Vec::new(),
        derived: Vec::new(),
        constructors: Vec::new(),
        destructors: Vec::new(),
        methods: Vec::new(),
    }
}

fn table(address: u64, class: usize, slots: &[u64]) -> Vtable {
    Vtable {
        address,
        class: Some(class),
        offset: 0,
        header: None,
        slots: slots.iter().map(|&s| SlotTarget::Code(s)).collect(),
        end: "non_code_word",
        source: Source::ItaniumRtti,
        stores: Vec::new(),
    }
}

pub(super) fn model() -> ClassModel {
    let mut model = ClassModel {
        format: "elf".into(),
        architecture: "x86_64".into(),
        abi: Abi::Itanium,
        classes: vec![
            class("Animal", &[]),
            class("Dog", &[("Animal", false)]),
            class("Puppy", &[("Dog", false)]),
        ],
        vtables: vec![
            table(0x3000, 1, &[0x1010, 0x1020]),
            table(0x2000, 0, &[0x1000, 0x1020]),
            table(0x4000, 2, &[0x1030, 0x1020]),
        ],
        slot_functions: HashMap::new(),
        by_address: BTreeMap::new(),
        by_name: HashMap::new(),
        partial_reasons: Vec::new(),
        stores_read: false,
        base_only: 0,
        unsupported: None,
    };
    model.finish();
    model
}

#[test]
fn finish_links_bases_derived_tables_and_slots() {
    let model = model();
    let dog = model.class("Dog").unwrap();
    let animal = model.class("Animal").unwrap();
    assert_eq!(model.classes[dog].bases[0].class, Some(animal));
    assert_eq!(model.classes[animal].derived, vec![dog]);
    assert_eq!(model.descendants(animal, 10).len(), 2);
    // Sorted by address; each class has its table.
    assert_eq!(model.vtables[0].address, 0x2000);
    assert_eq!(model.vtable_of(dog, 0).unwrap().address, 0x3000);
    assert_eq!(model.slot_functions[&0x1020].len(), 3);
    assert_eq!(model.class_at(0x3008), Some(dog));
    assert_eq!(model.class_at(0x3010), None);
    assert_eq!(model.slot_name(0, 1), "Animal::slot_1");
}

#[test]
fn pointer_spellings_name_classes() {
    let model = model();
    let dog = model.class("Dog");
    for spelled in [
        "Dog*",
        "Dog const*",
        "struct Dog *",
        "const struct Dog *const volatile",
        "const Dog &",
        "Dog&&",
        "class Dog*",
    ] {
        assert_eq!(
            virtual_calls::pointee_class(spelled, &model),
            dog,
            "{spelled}"
        );
    }
    for spelled in ["Dog", "Dog**", "Dog*&", "Dog**x", "int*", "Cat*", "", "*"] {
        assert_eq!(
            virtual_calls::pointee_class(spelled, &model),
            None,
            "{spelled}"
        );
    }
}

#[test]
fn descendants_are_bounded_and_cycle_safe() {
    let mut model = model();
    // A hostile hierarchy that names itself as a base.
    model.classes[0].bases.push(Base {
        name: "Puppy".into(),
        class: None,
        offset: 0,
        virtual_base: false,
        public: true,
        direct: true,
        evidence: 0,
    });
    model.finish();
    let animal = model.class("Animal").unwrap();
    assert!(model.descendants(animal, 100).len() <= 3);
    assert_eq!(model.descendants(animal, 1).len(), 1);
}

/// P2-M16: linking derived classes and the constructors, destructors and
/// methods that symbols name does not rescan a list per entry.
#[test]
fn derived_and_member_lists_are_linked_without_rescanning() {
    const COUNT: usize = 3000;
    let mut classes = vec![class("Base", &[])];
    for index in 0..COUNT {
        // A base named twice is still one derived entry.
        classes.push(class(
            &format!("D{index}"),
            &[("Base", false), ("Base", false)],
        ));
    }
    let mut model = ClassModel {
        format: "elf".into(),
        architecture: "x86_64".into(),
        abi: Abi::Itanium,
        classes,
        vtables: Vec::new(),
        slot_functions: HashMap::new(),
        by_address: BTreeMap::new(),
        by_name: HashMap::new(),
        partial_reasons: Vec::new(),
        stores_read: false,
        base_only: 0,
        unsupported: None,
    };
    SCAN_WORK.with(|work| work.set(0));
    model.finish();
    model.finish();
    let work = SCAN_WORK.with(std::cell::Cell::get);
    assert_eq!(model.classes[0].derived, (1..=COUNT).collect::<Vec<_>>());
    assert!(work <= 16 * COUNT as u64, "{work} steps linking derived");

    let mut functions = Vec::new();
    for index in 0..COUNT as u64 {
        functions.push((0x1000 + index, "_ZN4BaseC1Ev".to_owned()));
        functions.push((0x10_0000 + index, "_ZN4BaseD1Ev".to_owned()));
        functions.push((0x20_0000 + index, "_ZN4Base3runEv".to_owned()));
    }
    // A symbol table may name one address twice.
    functions.push((0x1000, "_ZN4BaseC2Ev".to_owned()));
    functions.push((0x10_0000, "_ZN4BaseD2Ev".to_owned()));
    functions.push((0x20_0000, "_ZN4Base3runEv".to_owned()));
    let symbols = Symbols {
        data: HashMap::new(),
        imports: HashMap::new(),
        functions,
    };
    SCAN_WORK.with(|work| work.set(0));
    itanium::symbol_members(&symbols, &mut model, &itanium::Names::new());
    itanium::symbol_members(&symbols, &mut model, &itanium::Names::new());
    let work = SCAN_WORK.with(std::cell::Cell::get);
    let base = &model.classes[0];
    assert_eq!(base.constructors.len(), COUNT);
    assert_eq!(base.destructors.len(), COUNT);
    assert_eq!(base.methods.len(), COUNT);
    assert_eq!(base.constructors[0], (0x1000, Source::Symbol));
    assert_eq!(base.methods[1].0, 0x20_0001);
    assert!(work <= 64 * COUNT as u64, "{work} steps linking members");
}

/// The names of one class model are decoded within one bound on work:
/// the symbols of an image are the image's, and before the bound each
/// costly one was decoded in full whatever the others had cost.
#[test]
fn the_symbols_of_a_class_model_are_decoded_within_a_bound_on_work() {
    use crate::classes::demangle::units_done;
    use crate::symbols::NameWork;
    let model = || {
        let mut model = ClassModel {
            format: "elf".into(),
            architecture: "x86_64".into(),
            abi: Abi::Itanium,
            classes: vec![class("Base", &[])],
            vtables: Vec::new(),
            slot_functions: HashMap::new(),
            by_address: BTreeMap::new(),
            by_name: HashMap::new(),
            partial_reasons: Vec::new(),
            stores_read: false,
            base_only: 0,
            unsupported: None,
        };
        model.finish();
        model
    };
    // A member function whose template arguments double seven times: a
    // name of 100 bytes, well formed, and more than a name's allowance to
    // decode.
    let costly = |index: u64| {
        format!(
            "_ZN4Base6f{index:05}I{}EEvv",
            demangle::doubling_arguments(2, 7)
        )
    };
    assert_eq!(
        demangle::itanium_symbol(&format!(
            "_ZN4Base6f00000I{}EEvv",
            demangle::doubling_arguments(2, 2)
        ))
        .map(|symbol| symbol.text),
        Some(
            "void Base::f00000<B<A>, C<B<A>, B<A> >, D<C<B<A>, B<A> >, C<B<A>, B<A> > > >()".into()
        )
    );
    let alone = {
        let before = units_done();
        assert!(demangle::itanium_symbol(&costly(0)).is_some());
        units_done() - before
    };
    const COUNT: u64 = 20_000;
    // More than the model's work covers for that many names.
    assert!(
        COUNT * alone.saturating_sub(NameWork::CLASS_NAME) > 2 * NameWork::INDEX,
        "{alone}"
    );
    let mut functions: Vec<(u64, String)> = (0..COUNT)
        .map(|index| (0x1000 + 16 * index, costly(index)))
        .collect();
    functions.push((0x90_0000, "_ZN4Base3runEv".to_owned()));
    let symbols = Symbols {
        data: HashMap::new(),
        imports: HashMap::new(),
        functions,
    };
    let mut bounded = model();
    let names = itanium::Names::new();
    let before = units_done();
    let started = std::time::Instant::now();
    itanium::symbol_members(&symbols, &mut bounded, &names);
    let done = units_done() - before;
    assert!(
        done <= NameWork::INDEX + COUNT * NameWork::CLASS_NAME,
        "{done} units"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
    // The result is partial and says so: the methods read before the
    // bound are there, the one after it is not.
    assert!(names.limited());
    let methods = bounded.classes[0].methods.len() as u64;
    assert!(methods > 0 && methods < COUNT, "{methods}");
    assert!(
        !bounded.classes[0]
            .methods
            .iter()
            .any(|(address, _)| *address == 0x90_0000)
    );
    assert!(itanium::Names::LIMITED.contains("bound on decoding work"));
    // A smaller bound, to the unit: nothing is decoded past it.
    let mut small = model();
    let names = itanium::Names::within(NameWork::of(3 * alone));
    let before = units_done();
    itanium::symbol_members(&symbols, &mut small, &names);
    assert!(units_done() - before <= 3 * alone);
    assert!(names.limited());
    assert!(small.classes[0].methods.len() <= 2);
    // The names compilers emit are all read within the model's work.
    let plain = Symbols {
        data: HashMap::new(),
        imports: HashMap::new(),
        functions: (0..COUNT)
            .map(|index| (0x1000 + 16 * index, format!("_ZN4Base6m{index:05}Ei")))
            .collect(),
    };
    let mut whole = model();
    let names = itanium::Names::new();
    itanium::symbol_members(&plain, &mut whole, &names);
    assert!(!names.limited());
    // Every one was read (the model keeps the first 4,096 of a class).
    assert_eq!(whole.classes[0].methods.len(), 4096);
    assert!(
        whole
            .partial_reasons
            .iter()
            .all(|reason| reason != itanium::Names::LIMITED)
    );
}

/// H4: a MinGW PE whose C++ runtime is linked statically states its typeinfo
/// objects and the typeinfo classes' vtables in data alone; no relocation,
/// import or symbol names them. The objects are found from the typeinfo
/// classes' mangled names and the vtables' offset-to-top and typeinfo words.
#[test]
fn static_mingw_typeinfos_are_found_from_the_names_they_state() {
    let base = 0x1_4000_0000_u64;
    let mut rdata = vec![0_u8; 0x300];
    fn words(rdata: &mut [u8], at: usize, values: &[u64]) {
        for (index, value) in values.iter().enumerate() {
            rdata[at + 8 * index..at + 8 * index + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    // | rdata | content                                                 |
    // |-------|---------------------------------------------------------|
    // | 0x000 | `__class_type_info` vtable (address point base+0x2010)  |
    // | 0x020 | `__si_class_type_info` vtable (base+0x2030)             |
    // | 0x040 | `Shape` vtable (base+0x2050)                            |
    // | 0x060 | `__class_type_info` typeinfo, base `std::type_info`     |
    // | 0x080 | `__si_class_type_info` typeinfo, base the class object  |
    // | 0x0a0 | `Shape` typeinfo                                        |
    // | 0x0b0 | `Circle : Shape` typeinfo                                |
    // | 0x0c8 | `Circle` vtable (base+0x20d8)                           |
    // | 0x0e8 | `std::type_info` typeinfo                               |
    // | 0x0f8 | `__vmi_class_type_info` typeinfo, base the class object |
    // | 0x118 | `__vmi_class_type_info` vtable (base+0x2128)            |
    // | 0x138 | `Widget : Shape, std::type_info` typeinfo (vmi)         |
    // | 0x180 | `N10__cxxabiv117__class_type_infoE`                     |
    // | 0x1a8 | `N10__cxxabiv120__si_class_type_infoE`                  |
    // | 0x1d0 | `N10__cxxabiv121__vmi_class_type_infoE`                 |
    // | 0x1f8 | `5Shape`, 0x200 `6Circle`, 0x208 `6Widget`              |
    // | 0x210 | `St9type_info`                                          |
    // | 0x220 | a word equal to the base field's address point + 8      |
    words(
        &mut rdata,
        0x000,
        &[0, base + 0x2060, base + 0x1000, base + 0x1008],
    );
    words(
        &mut rdata,
        0x020,
        &[0, base + 0x2080, base + 0x1000, base + 0x1008],
    );
    words(
        &mut rdata,
        0x040,
        &[0, base + 0x20a0, base + 0x1000, base + 0x1008],
    );
    words(
        &mut rdata,
        0x060,
        &[base + 0x2030, base + 0x2180, base + 0x20e8, 0],
    );
    words(
        &mut rdata,
        0x080,
        &[base + 0x2030, base + 0x21a8, base + 0x2060, 0],
    );
    words(&mut rdata, 0x0a0, &[base + 0x2010, base + 0x21f8]);
    words(
        &mut rdata,
        0x0b0,
        &[base + 0x2030, base + 0x2200, base + 0x20a0],
    );
    words(
        &mut rdata,
        0x0c8,
        &[0, base + 0x20b0, base + 0x1000, base + 0x1008],
    );
    words(&mut rdata, 0x0e8, &[base + 0x2010, base + 0x2210]);
    words(
        &mut rdata,
        0x0f8,
        &[base + 0x2030, base + 0x21d0, base + 0x2060],
    );
    words(&mut rdata, 0x118, &[0, base + 0x20f8, base + 0x1000]);
    // vptr, name, flags 0 with two bases, and each base's typeinfo and
    // offset_flags: Shape at offset 0, std::type_info at offset 16, public.
    words(
        &mut rdata,
        0x138,
        &[
            base + 0x2128,
            base + 0x2208,
            0x0000_0002_0000_0000,
            base + 0x20a0,
            2,
            base + 0x20e8,
            0x1002,
        ],
    );
    rdata[0x180..0x180 + 34].copy_from_slice(b"N10__cxxabiv117__class_type_infoE\0");
    rdata[0x1a8..0x1a8 + 37].copy_from_slice(b"N10__cxxabiv120__si_class_type_infoE\0");
    rdata[0x1d0..0x1d0 + 38].copy_from_slice(b"N10__cxxabiv121__vmi_class_type_infoE\0");
    rdata[0x1f8..0x1ff].copy_from_slice(b"5Shape\0");
    rdata[0x200..0x208].copy_from_slice(b"6Circle\0");
    rdata[0x208..0x210].copy_from_slice(b"6Widget\0");
    rdata[0x210..0x210 + 13].copy_from_slice(b"St9type_info\0");
    // The base field of the si_class typeinfo at 0x090 points at the class
    // typeinfo and is preceded by a name word, not an offset-to-top: if the
    // guard were dropped, 0x098 would become an address point and this word
    // would be read as a typeinfo object.
    words(&mut rdata, 0x220, &[base + 0x2098]);
    let data = Data {
        blocks: vec![(base + 0x2000, rdata)],
        relative: HashMap::new(),
        bound: HashMap::new(),
        defined: HashMap::new(),
        fixups: None,
        word: 8,
        rebased: None,
        merged: Vec::new(),
        code: vec![(base + 0x1000, base + 0x1020)],
        complete: true,
        unread: None,
    };
    let (found, truncated) = itanium::defined_typeinfos(&data);
    assert!(!truncated);
    assert_eq!(found.get(&(base + 0x20a0)), Some(&"class"), "Shape");
    assert_eq!(found.get(&(base + 0x20b0)), Some(&"si_class"), "Circle");
    assert_eq!(
        found.get(&(base + 0x20e8)),
        Some(&"class"),
        "std::type_info"
    );
    assert_eq!(found.get(&(base + 0x2138)), Some(&"vmi_class"), "Widget");
    // The typeinfo classes' own objects describe classes derived from the
    // ones they name (std::type_info's typeinfo, for one), so libstdc++
    // gives them the si_class vtable.
    assert_eq!(found.get(&(base + 0x2060)), Some(&"si_class"));
    assert_eq!(found.get(&(base + 0x2080)), Some(&"si_class"));
    assert_eq!(found.get(&(base + 0x20f8)), Some(&"si_class"));
    assert!(
        !found.contains_key(&(base + 0x2220)),
        "base field is no vtable"
    );
    // A base word that resolves is the object it points at; a zero word is
    // unreadable, not a class at address zero.
    assert!(matches!(
        itanium::base_ref(&data, base + 0x2070, &itanium::Names::new()),
        Some(itanium::BaseRef::Local(address)) if address == base + 0x20e8
    ));
    assert!(itanium::base_ref(&data, base + 0x2098, &itanium::Names::new()).is_none());
    // Without the names, no typeinfo is claimed.
    let unnamed = Data {
        blocks: Vec::new(),
        ..data
    };
    assert!(itanium::defined_typeinfos(&unnamed).0.is_empty());
}

/// A bound on the typeinfo classes' names is reported, not silently
/// dropped: 65 words name a typeinfo-class string, one more than is read.
#[test]
fn static_mingw_typeinfos_report_a_name_scan_bound() {
    let base = 0x1_4000_0000_u64;
    let mut rdata = vec![0_u8; 0x300];
    for index in 0..65 {
        let at = 8 * index;
        rdata[at..at + 8].copy_from_slice(&(base + 0x2280).to_le_bytes());
    }
    rdata[0x280..0x280 + 34].copy_from_slice(b"N10__cxxabiv117__class_type_infoE\0");
    let data = Data {
        blocks: vec![(base + 0x2000, rdata)],
        relative: HashMap::new(),
        bound: HashMap::new(),
        defined: HashMap::new(),
        fixups: None,
        word: 8,
        rebased: None,
        merged: Vec::new(),
        code: Vec::new(),
        complete: true,
        unread: None,
    };
    let (found, truncated) = itanium::defined_typeinfos(&data);
    assert!(found.is_empty());
    assert!(truncated);
}

// ---------------------------------------------------------------------------
// PE32 i386: MSVC RTTI with absolute addresses, Itanium typeinfo with 4-byte
// words. The images are hand-built (`tests/common/pe32_rtti.rs`).
// ---------------------------------------------------------------------------

#[path = "../../tests/common/pe32_rtti.rs"]
mod pe32;

/// The class model of a PE32 image held in memory, read as [`build`] reads
/// it but without a function index (no symbol or import names).
fn read_pe32(bytes: Vec<u8>) -> ClassModel {
    let image =
        Image::open_snapshot_bytes(std::path::Path::new("pe32-rtti.bin"), bytes.into()).unwrap();
    assert_eq!(image.info.format, "pe");
    assert_eq!(image.info.architecture, "i386");
    let mut model = ClassModel::empty(&image);
    let data = Data::read(&image);
    assert_eq!(data.word, 4);
    let symbols = Symbols {
        data: HashMap::new(),
        imports: HashMap::new(),
        functions: Vec::new(),
    };
    msvc::read(&image, &data, u64::from(pe32::IMAGE_BASE), &mut model);
    if model.classes.is_empty() {
        model.vtables.clear();
        itanium::read(&image, &data, &symbols, &mut model, &itanium::Names::new());
    }
    model.finish();
    model
}

fn class_names(model: &ClassModel) -> Vec<&str> {
    let mut names: Vec<&str> = model.classes.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    names
}

/// What every model must satisfy, whatever the image held.
fn assert_bounded(model: &ClassModel) {
    let text = u64::from(pe32::function(0))..u64::from(pe32::function(0)) + 0x200;
    assert!(model.classes.len() <= MAX_CLASSES);
    assert!(model.vtables.len() <= MAX_VTABLES);
    for class in &model.classes {
        assert!(class.bases.len() <= MAX_BASES + 1, "{}", class.name);
        for &table in &class.vtables {
            assert!(table < model.vtables.len());
        }
        for base in &class.bases {
            assert!(base.class.is_none_or(|index| index < model.classes.len()));
        }
        // Derived classes are walked without revisiting, cycles or not.
        let index = model.class(&class.name).unwrap();
        assert!(model.descendants(index, 1 << 20).len() <= model.classes.len());
    }
    for table in &model.vtables {
        assert!(table.slots.len() <= MAX_SLOTS);
        assert!(table.class.is_none_or(|index| index < model.classes.len()));
        for slot in &table.slots {
            if let SlotTarget::Code(target) = slot {
                assert!(text.contains(target), "slot target {target:#x} is code");
            }
        }
    }
}

#[test]
fn pe32_msvc_rtti_states_absolute_addresses() {
    for relocations in [true, false] {
        let model = read_pe32(pe32::msvc_rtti().finish(relocations));
        assert_eq!(model.abi, Abi::Msvc);
        assert!(
            model.partial_reasons.is_empty(),
            "{:?}",
            model.partial_reasons
        );
        assert_eq!(
            class_names(&model),
            [
                "Base",
                "Circle",
                "Left",
                "Named",
                "Printable",
                "Shape",
                "Widget"
            ]
        );
        assert_eq!(model.vtables.len(), 8);
        assert_eq!(model.word(), 4);
        let widget = &model.classes[model.class("Widget").unwrap()];
        assert_eq!(widget.kind, Some("multiple"));
        assert_eq!(widget.type_info, Some(0x40_3080));
        assert_eq!(widget.hierarchy, Some(0x40_2100));
        let bases: Vec<(&str, i64, bool, bool)> = widget
            .bases
            .iter()
            .map(|base| {
                (
                    base.name.as_str(),
                    base.offset,
                    base.virtual_base,
                    base.direct,
                )
            })
            .collect();
        assert_eq!(
            bases,
            [("Named", 0, false, true), ("Printable", 8, false, true)]
        );
        let tables: Vec<(u64, i64, Option<u64>)> = widget
            .vtables
            .iter()
            .map(|&table| &model.vtables[table])
            .map(|table| (table.address, table.offset, table.header))
            .collect();
        assert_eq!(
            tables,
            [
                (0x40_2334, 0, Some(0x40_2280)),
                (0x40_233c, 8, Some(0x40_22a0))
            ]
        );
        // An address inside a table names its class, slots being 4 bytes.
        let shape = model.class("Shape").unwrap();
        assert_eq!(model.class_at(0x40_2304 + 8), Some(shape));
        assert_eq!(
            model.class_at(0x40_2304 + 12),
            None,
            "the next table's header"
        );
        assert_bounded(&model);
    }
}

#[test]
fn pe32_static_itanium_typeinfo_uses_four_byte_words() {
    for relocations in [true, false] {
        let model = read_pe32(pe32::itanium_static_rtti().finish(relocations));
        assert_eq!(model.abi, Abi::Itanium);
        assert!(
            model.partial_reasons.is_empty(),
            "{:?}",
            model.partial_reasons
        );
        for class in [
            "Shape",
            "Circle",
            "Named",
            "Printable",
            "Widget",
            "Base",
            "Left",
        ] {
            assert!(model.class(class).is_some(), "{class}");
        }
        let left = &model.classes[model.class("Left").unwrap()];
        assert_eq!(left.kind, Some("vmi_class"));
        assert_eq!(left.bases.len(), 1);
        assert_eq!(
            (left.bases[0].name.as_str(), left.bases[0].offset),
            ("Base", -12)
        );
        assert!(left.bases[0].virtual_base && left.bases[0].public);
        assert_bounded(&model);
    }
}

/// Where the image lists its relocations, a table whose references are not
/// listed is not RTTI, however well formed its numbers are.
#[test]
fn pe32_rtti_references_must_be_relocated_where_relocations_exist() {
    // Shape's locator loses the relocation of its hierarchy reference: the
    // image is rebuilt with that one word written as a plain number.
    let build = |relocations: bool| {
        let mut pe = pe32::Pe32::new();
        pe.pointers(
            pe32::MSVC_TYPE_INFO_VFTABLE,
            &[pe32::function(11), pe32::function(12)],
        );
        pe32::type_descriptor(&mut pe, 0x3000, b".?AUShape@@\0");
        pe32::hierarchy(&mut pe, 0x2000, 0, 0x2010, &[0x2020]);
        pe32::base_class(&mut pe, 0x2020, 0x3000, 0, (0, -1, 0), 0x40, 0x2000);
        // The locator, with its hierarchy word not relocated.
        pe.u32(0x2200, 0);
        pe.u32(0x2204, 0);
        pe.u32(0x2208, 0);
        pe.pointer(0x220c, pe32::va(0x3000));
        pe.u32(0x2210, pe32::va(0x2000));
        pe32::vftable(&mut pe, 0x2300, 0x2200, &[pe32::function(0)]);
        pe.finish(relocations)
    };
    let model = read_pe32(build(true));
    assert!(model.classes.is_empty(), "{:?}", class_names(&model));
    assert!(model.vtables.is_empty());
    let model = read_pe32(build(false));
    assert_eq!(class_names(&model), ["Shape"]);
    assert_eq!(model.vtables.len(), 1);
}

/// Tables that state impossible things are bounded: a base count of four
/// thousand million, a base array that is its own entry, a class that is its
/// own base, references to the top of the address space.
#[test]
fn pe32_adversarial_msvc_tables_are_bounded() {
    // Circle's hierarchy claims 0xffffffff bases.
    let mut pe = pe32::msvc_rtti();
    pe.u32(0x2048, u32::MAX);
    let model = read_pe32(pe.finish(true));
    let circle = &model.classes[model.class("Circle").unwrap()];
    assert!(circle.bases_partial);
    assert!(circle.bases.len() <= MAX_BASES);
    assert_bounded(&model);

    // Circle's base array is 64 references to Circle's own base class
    // descriptor: the class is its own base, many times.
    let mut pe = pe32::msvc_rtti();
    pe.u32(0x2048, 64);
    for slot in 0..64 {
        pe.pointer(0x2400 + 4 * slot, pe32::va(0x2060));
    }
    pe.pointer(0x204c, pe32::va(0x2400));
    let model = read_pe32(pe.finish(true));
    let circle = model.class("Circle").unwrap();
    assert!(model.classes[circle].bases.len() <= MAX_BASES);
    assert!(!model.classes[circle].derived.contains(&circle));
    assert_bounded(&model);

    // References to the last words of the address space.
    for target in [0xffff_fffc_u32, 0xffff_ffff, 0x7fff_fffc, 0] {
        for field in [0x220c_u32, 0x2210, 0x200c, 0x2010, 0x2020, 0x2038] {
            let mut pe = pe32::msvc_rtti();
            pe.u32(field, target);
            let model = read_pe32(pe.finish(false));
            assert_bounded(&model);
        }
    }

    // A hierarchy whose base array is the hierarchy itself.
    let mut pe = pe32::msvc_rtti();
    pe.pointer(0x200c, pe32::va(0x2000));
    let model = read_pe32(pe.finish(true));
    assert!(
        model
            .class("Shape")
            .is_none_or(|shape| model.classes[shape].vtables.is_empty())
    );
    assert_bounded(&model);
}

/// Fuzz-style: both hand-built images with random damage to their tables
/// (random words, zeros, all-ones, addresses of other table words, the
/// word's own address). The readers answer within their bounds every time.
#[test]
fn corrupted_pe32_rtti_tables_never_panic_or_loop() {
    let mut seed = 0x243f_6a88_85a3_08d3_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let range = pe32::TABLES_FILE_RANGE;
    let mut classes_seen = 0usize;
    for relocations in [true, false] {
        for original in [
            pe32::msvc_rtti().finish(relocations),
            pe32::itanium_static_rtti().finish(relocations),
        ] {
            for _ in 0..200 {
                let mut bytes = original.clone();
                let writes = 1 + next() % 12;
                for _ in 0..writes {
                    let at = range.start + (next() as usize % (range.len() / 4)) * 4;
                    // File offsets 0x600.. map to RVA 0x2000..; the word's
                    // own address is where it is loaded.
                    let own = pe32::IMAGE_BASE + 0x2000 + (at - range.start) as u32;
                    let value = match next() % 8 {
                        0 => next() as u32,
                        1 => 0,
                        2 => u32::MAX,
                        3 => 0xffff_fffc,
                        4 => own,
                        5 => pe32::IMAGE_BASE + 0x2000 + (next() as u32 % 0x200) * 4,
                        6 => pe32::IMAGE_BASE + 0x3000 + (next() as u32 % 0x80) * 4,
                        _ => pe32::function(next() as u32 % 16),
                    };
                    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
                }
                let model = read_pe32(bytes);
                assert_bounded(&model);
                classes_seen += model.classes.len();
            }
        }
    }
    // The damage is small: most rounds still state classes, so the readers
    // were exercised on tables and not only on rejections.
    assert!(classes_seen > 1000, "{classes_seen}");
}

/// A 64-bit block that ends near the top of the address space, as a hostile
/// section header can place one, at `u64::MAX - 23`: both readers scan it
/// without overflowing an address and return.
#[test]
fn a_block_at_the_top_of_the_address_space_is_scanned_without_overflow() {
    let image = Image::open_snapshot_bytes(
        std::path::Path::new("pe32-rtti.bin"),
        pe32::msvc_rtti().finish(true).into(),
    )
    .unwrap();
    let start = u64::MAX - 23;
    let mut bytes = vec![0_u8; 15];
    // A locator signature word, so the scan reads past its first test.
    bytes[..4].copy_from_slice(&1_u32.to_le_bytes());
    let data = Data {
        blocks: vec![(start, bytes)],
        relative: HashMap::new(),
        bound: HashMap::new(),
        defined: HashMap::new(),
        fixups: None,
        word: 8,
        rebased: None,
        merged: Vec::new(),
        code: vec![(start, start + 15)],
        complete: true,
        unread: None,
    };
    let symbols = Symbols {
        data: HashMap::new(),
        imports: HashMap::new(),
        functions: Vec::new(),
    };
    let mut model = ClassModel::empty(&image);
    msvc::read(&image, &data, 0xffff_ffff_ffff_0000, &mut model);
    itanium::read(&image, &data, &symbols, &mut model, &itanium::Names::new());
    model.finish();
    assert!(model.classes.is_empty());
    assert!(model.vtables.is_empty());
}

/// An exception table of a MinGW i686 image lists caught types as absolute
/// typeinfo addresses, a zero word standing for a catch-all: the same two
/// words as a vtable header with no slot. Such a pair is not a vtable.
#[test]
fn pe32_exception_type_tables_are_not_vtables() {
    for relocations in [true, false] {
        let mut pe = pe32::itanium_static_rtti();
        // { catch (...), catch (Shape), catch (Circle) }
        pe.u32(0x2400, 0);
        pe.pointers(0x2404, &[pe32::va(0x2080), pe32::va(0x2088)]);
        let model = read_pe32(pe.finish(relocations));
        let shape = &model.classes[model.class("Shape").unwrap()];
        let tables: Vec<u64> = shape
            .vtables
            .iter()
            .map(|&table| model.vtables[table].address)
            .collect();
        assert_eq!(tables, [0x40_2108]);
        assert!(!model.by_address.contains_key(&0x40_2408));
    }
}

/// A slot of Android's older packed table that `DT_RELA` names as well holds
/// what `DT_RELA` says, a symbol or a value.
#[test]
fn a_rela_row_decides_a_class_slot_of_the_older_packing() {
    use crate::elf_relr::tests::{CODE, DATA, Elf, SYMBOL};
    let (symbols, strings) = (DATA + 0x200, DATA + 0x300);
    // Symbol 1 is `old`, symbol 2 is `new`; both are imports.
    let base = Elf::unpacked(&[])
        .tag(6, symbols)
        .tag(5, strings)
        .tag(10, 9)
        .word(symbols + 24, 1)
        .word(symbols + 48, 5)
        .word(strings, u64::from_le_bytes(*b"\0old\0new"));
    let new = 2 << 32 | 6;
    let scratch = crate::strings::fixtures::Scratch::new("class-aps2-slots");
    for (older, rela, name, pointer) in [
        ((DATA, SYMBOL, 0), None, Some("old"), None),
        ((DATA, SYMBOL, 0), Some((new, 0)), Some("new"), None),
        ((DATA, SYMBOL, 0), Some((8, CODE)), None, Some(CODE)),
        ((DATA, 8, CODE + 16), Some((new, 0)), Some("new"), None),
        ((DATA, 8, CODE + 16), Some((8, CODE)), None, Some(CODE)),
    ] {
        let mut elf = base.clone().older_rows(&[older]);
        if let Some((info, addend)) = rela {
            elf = elf.rela(DATA, info, addend);
        }
        let path = crate::strings::fixtures::write(&scratch.0, &elf.bytes());
        let data = Data::read(&crate::image::Image::open(&path).unwrap());
        assert_eq!(data.bound(DATA), name, "{older:x?} {rela:x?}");
        assert_eq!(data.pointer(DATA), pointer, "{older:x?} {rela:x?}");
        assert_eq!(data.unread, None);
    }
}
