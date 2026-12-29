//! Objective-C runtime metadata on synthetic Mach-O images laid out by hand
//! from objc4's `objc-runtime-new.h` (class_t, class_ro_t, method_list_t
//! with absolute and relative entries, ivar_list_t, property_list_t,
//! protocol_t, category_t) and `<mach-o/loader.h>`. Expected values are the
//! values written into the fixture, not output of the parser.

mod common;
#[path = "objc_builder.rs"]
mod objc_builder;

use objc_builder::*;
use zword::discovery::{self, CandidateConfidence, CandidateEvidence, DiscoveryLimits};
use zword::image::Image;
use zword::macho_meta::{MachoMeta, MetaStatus, PlainPointers, pointer_source};
use zword::objc::{self, ClassTarget};
use zword::{store, sweep};

const CODE: u32 = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS;

fn a(offset: u64) -> u64 {
    BASE + offset
}

/// The fixture described in the module comment: classes Base (root), Foo
/// (relative method lists, an ivar, a property, a protocol, a metaclass
/// with a class method), Swifty (Swift-class bit), Loop (its own
/// superclass), category Foo(Extra), protocol Proto, selector, class and
/// super references, and one `objc_msgSend$doThing:with:` stub.
fn fixture(cputype: u32) -> MachO {
    let mut m = MachO::new(cputype);
    m.section("__TEXT", "__text", 0x1000, 0x200, CODE);
    m.section("__TEXT", "__objc_stubs", 0x1800, 0x20, CODE);
    m.section(
        "__TEXT",
        "__objc_methname",
        0x2000,
        0x100,
        S_CSTRING_LITERALS,
    );
    m.section(
        "__TEXT",
        "__objc_classname",
        0x2200,
        0x100,
        S_CSTRING_LITERALS,
    );
    m.section(
        "__TEXT",
        "__objc_methtype",
        0x2400,
        0x200,
        S_CSTRING_LITERALS,
    );
    m.section("__DATA_CONST", "__objc_classlist", 0x4000, 0x20, 0);
    m.section("__DATA_CONST", "__objc_catlist", 0x4100, 8, 0);
    m.section("__DATA_CONST", "__objc_protolist", 0x4200, 8, 0);
    m.section("__DATA_CONST", "__objc_imageinfo", 0x4300, 8, 0);
    m.section("__DATA_CONST", "__objc_const", 0x5000, 0x1000, 0);
    m.section("__DATA", "__objc_selrefs", 0x8000, 0x18, 0);
    m.section("__DATA", "__objc_classrefs", 0x8100, 8, 0);
    m.section("__DATA", "__objc_superrefs", 0x8200, 8, 0);
    m.section("__DATA", "__objc_ivar", 0x8300, 8, 0);
    m.section("__DATA", "__objc_data", 0x9000, 0x400, 0);
    m.section("__DATA", "__data", 0xA000, 0x100, 0);

    for (offset, text) in [
        (0x2000, "init"),
        (0x2010, "doThing:with:"),
        (0x2030, "create"),
        (0x2040, "extra"),
        (0x2050, "shared"),
        (0x2060, "required"),
        (0x2070, "count"),
        (0x2080, "name"),
        (0x2090, "T@\"NSString\",C,N,V_name"),
        (0x2200, "Base"),
        (0x2210, "Foo"),
        (0x2220, "Extra"),
        (0x2230, "Proto"),
        (0x2240, "Swifty"),
        (0x2250, "Loop"),
        (0x2400, "@16@0:8"),
        (0x2410, "v32@0:8@16q24"),
        (0x2430, "i"),
        (0x2440, "v16@0:8"),
    ] {
        m.string(a(offset), text);
    }
    // class_ro_t: flags, instanceStart, instanceSize, reserved, ivarLayout,
    // name, baseMethods, baseProtocols, ivars, weakIvarLayout,
    // baseProperties.
    let ro = |m: &mut MachO,
              at: u64,
              flags: u32,
              size: u32,
              name: u64,
              methods: u64,
              protocols: u64,
              ivars: u64,
              properties: u64| {
        m.u32(a(at), flags);
        m.u32(a(at + 4), 8);
        m.u32(a(at + 8), size);
        m.u64(a(at + 24), a(name));
        m.u64(a(at + 32), if methods == 0 { 0 } else { a(methods) });
        m.u64(a(at + 40), if protocols == 0 { 0 } else { a(protocols) });
        m.u64(a(at + 48), if ivars == 0 { 0 } else { a(ivars) });
        m.u64(a(at + 64), if properties == 0 { 0 } else { a(properties) });
    };
    ro(&mut m, 0x5000, 0x2, 8, 0x2200, 0x5400, 0, 0, 0); // Base
    ro(&mut m, 0x5048, 0x3, 40, 0x2200, 0, 0, 0, 0); // Base meta
    ro(
        &mut m, 0x5090, 0x0, 16, 0x2210, 0x5500, 0x5580, 0x55C0, 0x5600,
    ); // Foo
    ro(&mut m, 0x50D8, 0x1, 40, 0x2210, 0x5540, 0, 0, 0); // Foo meta
    ro(&mut m, 0x5120, 0x0, 8, 0x2240, 0, 0, 0, 0); // Swifty
    ro(&mut m, 0x5168, 0x1, 40, 0x2240, 0, 0, 0, 0); // Swifty meta
    ro(&mut m, 0x51B0, 0x0, 8, 0x2250, 0, 0, 0, 0); // Loop
    ro(&mut m, 0x51F8, 0x1, 40, 0x2250, 0, 0, 0, 0); // Loop meta

    // Base: absolute method list, entsize 24.
    m.u32(a(0x5400), 24);
    m.u32(a(0x5404), 1);
    m.u64(a(0x5408), a(0x2000));
    m.u64(a(0x5410), a(0x2400));
    m.u64(a(0x5418), a(0x1000));
    // Foo instance methods: relative list (flag 0x80000000), entsize 12.
    m.u32(a(0x5500), 0x8000_0000 | 12);
    m.u32(a(0x5504), 1);
    m.rel(a(0x5508), a(0x8008)); // selector reference
    m.rel(a(0x550C), a(0x2410));
    m.rel(a(0x5510), a(0x1010));
    // Foo class methods (metaclass): relative.
    m.u32(a(0x5540), 0x8000_0000 | 12);
    m.u32(a(0x5544), 1);
    m.rel(a(0x5548), a(0x8010));
    m.rel(a(0x554C), a(0x2400));
    m.rel(a(0x5550), a(0x1020));
    // Foo protocols: count, then protocol_t pointers.
    m.u64(a(0x5580), 1);
    m.u64(a(0x5588), a(0xA000));
    // Foo ivars: entsize 32: offset ptr, name, type, alignment log2, size.
    m.u32(a(0x55C0), 32);
    m.u32(a(0x55C4), 1);
    m.u64(a(0x55C8), a(0x8300));
    m.u64(a(0x55D0), a(0x2070));
    m.u64(a(0x55D8), a(0x2430));
    m.u32(a(0x55E0), 2);
    m.u32(a(0x55E4), 4);
    m.u32(a(0x8300), 8);
    // Foo properties: entsize 16.
    m.u32(a(0x5600), 16);
    m.u32(a(0x5604), 1);
    m.u64(a(0x5608), a(0x2080));
    m.u64(a(0x5610), a(0x2090));
    // category_t: name, cls, instance methods, class methods, protocols,
    // instance properties, class properties.
    m.u64(a(0x5700), a(0x2220));
    m.u64(a(0x5708), a(0x9050));
    m.u64(a(0x5710), a(0x5800));
    m.u64(a(0x5718), a(0x5840));
    m.u32(a(0x5800), 24);
    m.u32(a(0x5804), 1);
    m.u64(a(0x5808), a(0x2040));
    m.u64(a(0x5810), a(0x2440));
    m.u64(a(0x5818), a(0x1030));
    m.u32(a(0x5840), 24);
    m.u32(a(0x5844), 1);
    m.u64(a(0x5848), a(0x2050));
    m.u64(a(0x5850), a(0x2400));
    m.u64(a(0x5858), a(0x1040));
    // Protocol required instance methods (no IMPs).
    m.u32(a(0x5880), 24);
    m.u32(a(0x5884), 1);
    m.u64(a(0x5888), a(0x2060));
    m.u64(a(0x5890), a(0x2440));
    // protocol_t: isa, name, protocols, instance methods, ..., size, flags.
    m.u64(a(0xA008), a(0x2230));
    m.u64(a(0xA018), a(0x5880));
    m.u32(a(0xA040), 96);

    // class_t: isa, superclass, cache, vtable, data.
    let class = |m: &mut MachO, at: u64, isa: u64, superclass: u64, data: u64| {
        m.u64(a(at), a(isa));
        m.u64(a(at + 8), if superclass == 0 { 0 } else { a(superclass) });
        m.u64(a(at + 32), a(data));
    };
    class(&mut m, 0x9000, 0x9028, 0, 0x5000);
    class(&mut m, 0x9028, 0x9028, 0x9000, 0x5048);
    class(&mut m, 0x9050, 0x9078, 0x9000, 0x5090);
    class(&mut m, 0x9078, 0x9028, 0x9028, 0x50D8);
    class(&mut m, 0x90A0, 0x90C8, 0x9000, 0x5120 | 2); // FAST_IS_SWIFT_STABLE
    class(&mut m, 0x90C8, 0x9028, 0x9028, 0x5168);
    class(&mut m, 0x90F0, 0x9118, 0x90F0, 0x51B0); // its own superclass
    class(&mut m, 0x9118, 0x9028, 0x9028, 0x51F8);
    for (index, at) in [0x9000, 0x9050, 0x90A0, 0x90F0].into_iter().enumerate() {
        m.u64(a(0x4000 + index as u64 * 8), a(at));
    }
    m.u64(a(0x4100), a(0x5700));
    m.u64(a(0x4200), a(0xA000));
    m.u32(a(0x4304), 0x40); // HasCategoryClassProperties
    m.u64(a(0x8000), a(0x2000));
    m.u64(a(0x8008), a(0x2010));
    m.u64(a(0x8010), a(0x2030));
    m.u64(a(0x8100), a(0x9050));
    m.u64(a(0x8200), a(0x9050));
    // The stub: load the selector into x1 / rsi, then jump to objc_msgSend.
    if cputype == CPU_TYPE_ARM64 {
        let pc = a(0x1800);
        m.u32(pc, adrp(pc, a(0x8008), 1));
        m.u32(pc + 4, ldr64(1, 1, a(0x8008) & 0xfff));
        m.u32(pc + 8, adrp(pc + 8, a(0x8000), 16));
        m.u32(pc + 12, ldr64(16, 16, 0));
        m.u32(pc + 16, 0xd61f_0200); // br x16
    } else {
        let pc = a(0x1800);
        let disp = (a(0x8008) as i64 - (pc as i64 + 7)) as i32;
        m.bytes(pc, &[0x48, 0x8b, 0x35]);
        m.i32(pc + 3, disp);
        m.bytes(pc + 7, &[0xff, 0x25, 0, 0, 0, 0]);
    }
    m
}

fn parsed(m: &MachO) -> (MachoMeta, objc::ObjcMetadata) {
    let meta = MachoMeta::from_file_bytes(&m.finish()).expect("fixture parses");
    let objc = objc::parse(&meta, &PlainPointers { meta: &meta });
    (meta, objc)
}

#[test]
fn classes_metaclasses_and_relative_method_lists() {
    let (_, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    assert_eq!(
        objc.status,
        Some(MetaStatus::Complete),
        "{:#?}",
        objc.warnings
    );
    let names: Vec<_> = objc
        .classes
        .iter()
        .map(|c| c.name.clone().unwrap())
        .collect();
    assert_eq!(names, ["Base", "Foo", "Swifty", "Loop"]);

    let base = &objc.classes[0];
    assert!(base.root);
    assert_eq!(base.superclass, ClassTarget::Null);
    assert!(!base.relative_methods);
    assert_eq!(base.methods.instance.len(), 1);
    assert_eq!(base.methods.instance[0].selector, "init");
    assert_eq!(base.methods.instance[0].imp, Some(a(0x1000)));
    assert_eq!(
        base.methods.instance[0].signature.as_deref(),
        Some("- (id)init")
    );

    let foo = &objc.classes[1];
    assert_eq!(foo.status, MetaStatus::Complete, "{:?}", foo.problems);
    assert_eq!(
        foo.superclass,
        ClassTarget::Local {
            address: a(0x9000),
            name: Some("Base".into())
        }
    );
    assert_eq!(foo.metaclass, Some(a(0x9078)));
    assert!(foo.relative_methods);
    assert_eq!(foo.instance_size, 16);
    let method = &foo.methods.instance[0];
    assert_eq!(method.selector, "doThing:with:");
    assert_eq!(method.types.as_deref(), Some("v32@0:8@16q24"));
    assert_eq!(method.imp, Some(a(0x1010)));
    // v = void, @ = id, q = long long.
    assert_eq!(
        method.signature.as_deref(),
        Some("- (void)doThing:(id)arg1 with:(long long)arg2")
    );
    assert_eq!(foo.methods.class.len(), 1);
    assert_eq!(foo.methods.class[0].selector, "create");
    assert_eq!(foo.methods.class[0].imp, Some(a(0x1020)));
    assert_eq!(foo.protocols, ["Proto"]);
    assert_eq!(foo.ivars.len(), 1);
    assert_eq!(foo.ivars[0].name, "count");
    assert_eq!(foo.ivars[0].offset_slot, Some(a(0x8300)));
    assert_eq!(foo.ivars[0].offset, Some(8));
    assert_eq!(foo.ivars[0].decoded_type.as_deref(), Some("int"));
    assert_eq!(foo.ivars[0].alignment, 4);
    assert_eq!(foo.properties[0].name, "name");
    assert_eq!(foo.properties[0].attributes, "T@\"NSString\",C,N,V_name");

    assert!(
        objc.classes[2].swift,
        "FAST_IS_SWIFT_STABLE in class_t::data"
    );
    assert!(!foo.swift);
}

#[test]
fn superclass_cycles_are_detected_and_bounded() {
    let (_, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let (chain, cycle) = objc.superclass_chain(a(0x9050));
    assert_eq!(chain, ["Base"]);
    assert!(!cycle);
    let (chain, cycle) = objc.superclass_chain(a(0x90F0));
    assert!(cycle);
    assert!(chain.len() <= 64);
}

#[test]
fn categories_protocols_references_and_image_info() {
    let (_, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    assert_eq!(objc.image_info.unwrap().flags, 0x40);
    assert_eq!(objc.categories.len(), 1);
    let category = &objc.categories[0];
    assert_eq!(category.name.as_deref(), Some("Extra"));
    assert_eq!(category.class.name(), Some("Foo"));
    assert_eq!(category.methods.instance[0].selector, "extra");
    assert_eq!(category.methods.class[0].selector, "shared");

    assert_eq!(objc.protocols.len(), 1);
    let protocol = &objc.protocols[0];
    assert_eq!(protocol.name.as_deref(), Some("Proto"));
    assert_eq!(protocol.required.instance[0].selector, "required");
    assert_eq!(protocol.required.instance[0].imp, None);

    assert_eq!(objc.selrefs.len(), 3);
    assert_eq!(objc.selrefs[&a(0x8008)], "doThing:with:");
    assert_eq!(objc.classrefs[0].target.name(), Some("Foo"));
    assert_eq!(objc.superrefs[0].target.name(), Some("Foo"));
    assert_eq!(objc.declared["__objc_classlist"], 4);
}

#[test]
fn protocol_extended_method_types_preserve_block_reply_signature() {
    let mut m = fixture(CPU_TYPE_ARM64);
    let selector = "openForHandle:remoteID:documentID:reply:";
    let basic = "v48@0:8@16Q24@32@?40";
    let extended = "v48@0:8@\"NSFileHandle\"16Q24@\"GSDocumentIdentifier\"32@?<v@?@\"NSNumber\"@\"NSData\"@\"NSData\"@\"NSError\">40";
    m.string(a(0x20A0), selector);
    m.string(a(0x2480), basic);
    m.string(a(0x2500), extended);
    m.u64(a(0x5888), a(0x20A0));
    m.u64(a(0x5890), a(0x2480));
    // protocol_t::extendedMethodTypes points to one pointer per method in
    // required instance/class, then optional instance/class order.
    m.u64(a(0xA048), a(0xA080));
    m.u64(a(0xA080), a(0x2500));
    let (meta, objc) = parsed(&m);
    let protocol = &objc.protocols[0];
    assert_eq!(
        protocol.status,
        MetaStatus::Complete,
        "{:?}",
        protocol.problems
    );
    let method = &protocol.required.instance[0];
    assert_eq!(method.selector, selector);
    assert_eq!(method.types.as_deref(), Some(basic));
    assert_eq!(method.extended_types.as_deref(), Some(extended));

    let value = query(meta, objc, "protocol", Some("Proto"));
    assert_eq!(value["status"], "complete");
    assert_eq!(value["methods_total"], 1);
    assert_eq!(value["methods"][0]["types"], basic);
    assert_eq!(value["methods"][0]["extended_types"], extended);
    assert_eq!(value["methods"][0]["required"], true);
    assert_eq!(value["methods"][0]["class_method"], false);
}

#[test]
fn malformed_protocol_extended_type_array_is_partial() {
    let mut m = fixture(CPU_TYPE_ARM64);
    m.u64(a(0xA048), a(0xA0FC));
    let (_, objc) = parsed(&m);
    let protocol = &objc.protocols[0];
    assert_eq!(protocol.status, MetaStatus::Partial);
    assert!(protocol.problems.iter().any(|p| p.contains("run past")));
    assert!(protocol.required.instance[0].extended_types.is_none());
}

#[test]
fn stubs_on_arm64_and_x86_64_name_their_selector() {
    for cputype in [CPU_TYPE_ARM64, CPU_TYPE_X86_64] {
        let (_, objc) = parsed(&fixture(cputype));
        assert_eq!(objc.stubs.len(), 1, "cpu {cputype:#x}");
        assert_eq!(objc.stubs[0].address, a(0x1800));
        assert_eq!(objc.stubs[0].selref, a(0x8008));
        assert_eq!(objc.stubs[0].selector.as_deref(), Some("doThing:with:"));
    }
}

#[test]
fn method_functions_are_named_by_runtime_conventions() {
    let (meta, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let functions = objc.method_functions(&meta);
    let expected = [
        (a(0x1000), "-[Base init]"),
        (a(0x1010), "-[Foo doThing:with:]"),
        (a(0x1020), "+[Foo create]"),
        (a(0x1030), "-[Foo(Extra) extra]"),
        (a(0x1040), "+[Foo(Extra) shared]"),
        (a(0x1800), "objc_msgSend$doThing:with:"),
    ];
    let got: Vec<(u64, &str)> = functions.iter().map(|(a, n)| (*a, n.as_str())).collect();
    assert_eq!(got, expected);
}

/// A new sweep's discovery (sweep v136) starts a function at every method
/// implementation and selector stub the metadata lists. The fixture has no
/// `LC_FUNCTION_STARTS`, no symbol table and no call between its methods,
/// so no other evidence reaches them. The discovery the function index and
/// the code index read takes no such start: those indexes keep their
/// candidates.
#[test]
fn sweep_discovery_starts_functions_at_the_methods_the_metadata_lists() {
    const RET: u32 = 0xd65f_03c0;
    let mut m = fixture(CPU_TYPE_ARM64);
    for imp in [0x1000, 0x1010, 0x1020, 0x1030, 0x1040] {
        m.u32(a(imp), RET);
    }
    let scratch = common::Scratch::new("objc-metadata-starts");
    let source = scratch.file("objc.macho", &m.finish());
    let image = Image::open(&source).unwrap();
    let index = discovery::discover(&image, DiscoveryLimits::default());
    assert!(
        index.candidates.iter().all(|candidate| {
            !candidate.evidence.iter().any(|evidence| {
                matches!(
                    evidence,
                    CandidateEvidence::MachoObjcMetadata | CandidateEvidence::MachoSwiftMetadata
                )
            })
        }),
        "{:?}",
        index.candidates
    );
    let root = scratch.path().join("store");
    let binary = store::snapshot_input(&source, &root, 1 << 20)
        .unwrap()
        .binary_id;
    let prepared = sweep::prepare_sweep(&root, &binary, DiscoveryLimits::default()).unwrap();
    assert!(
        !prepared
            .discovery_warnings
            .iter()
            .any(|warning| warning.contains("runtime metadata")),
        "{:?}",
        prepared.discovery_warnings
    );
    assert!(prepared.candidate_count > index.candidates.len());
    let page = sweep::read_sweep_page(&root, &binary, &prepared.sweep_id, 0, 64).unwrap();
    assert_eq!(page.entries.len(), prepared.candidate_count);
    for (address, name) in [
        (a(0x1000), "-[Base init]"),
        (a(0x1010), "-[Foo doThing:with:]"),
        (a(0x1020), "+[Foo create]"),
        (a(0x1030), "-[Foo(Extra) extra]"),
        (a(0x1040), "+[Foo(Extra) shared]"),
        (a(0x1800), "objc_msgSend$doThing:with:"),
    ] {
        let candidate = page
            .entries
            .iter()
            .map(|entry| &entry.candidate)
            .find(|candidate| candidate.address == address)
            .unwrap_or_else(|| panic!("{name} at {address:#x} is no candidate"));
        assert_eq!(
            candidate.confidence,
            CandidateConfidence::RuntimeTable,
            "{name}"
        );
        assert_eq!(
            candidate.evidence,
            [CandidateEvidence::MachoObjcMetadata],
            "{name}"
        );
        assert_eq!(candidate.name.as_deref(), Some(name));
    }
}

/// The v183 slice policy found these starts even on x86-64. Switching to
/// x64 rendering must not lose them when metadata is the only evidence.
#[test]
fn universal_x64_sweep_keeps_the_runtime_method_starts() {
    let mut m = fixture(CPU_TYPE_X86_64);
    for imp in [0x1000, 0x1010, 0x1020, 0x1030, 0x1040] {
        m.bytes(a(imp), &[0xc3]);
    }
    let thin = m.finish();
    let mut fat = Vec::new();
    for word in [
        0xcafe_babe,
        1,
        CPU_TYPE_X86_64,
        0,
        4096,
        thin.len() as u32,
        12,
    ] {
        fat.extend_from_slice(&word.to_be_bytes());
    }
    fat.resize(4096, 0);
    fat.extend_from_slice(&thin);
    let scratch = common::Scratch::new("objc-x64-slice");
    let source = scratch.file("objc.fat", &fat);
    let root = scratch.path().join("store");
    let parent = store::snapshot_input(&source, &root, 1 << 20).unwrap();
    let (view, _) =
        zword::macho_slice_view::select(&root, &parent.path, &parent.binary_id, 0).unwrap();
    let limits = DiscoveryLimits {
        max_scan_bytes: 0,
        ..Default::default()
    };
    let plan = sweep::prepare_sweep(&root, &view.binary_id, limits).unwrap();
    let page = sweep::read_sweep_page(&root, &view.binary_id, &plan.sweep_id, 0, 64).unwrap();
    let method = page
        .entries
        .iter()
        .map(|entry| &entry.candidate)
        .find(|candidate| candidate.address == a(0x1010))
        .expect("the slice must retain Foo's metadata-only start");
    assert_eq!(method.name.as_deref(), Some("-[Foo doThing:with:]"));
    assert_eq!(method.evidence, [CandidateEvidence::MachoObjcMetadata]);
    assert_eq!(method.confidence, CandidateConfidence::RuntimeTable);
}

#[test]
fn hostile_counts_offsets_and_pointers_give_partial_or_failed_records() {
    let mut m = fixture(CPU_TYPE_ARM64);
    // Foo's relative method list claims 2^32 - 1 entries.
    m.u32(a(0x5504), u32::MAX);
    // Swifty's data pointer leaves the image.
    m.u64(a(0x90A0 + 32), 0x7fff_0000_0000);
    // A classlist slot points outside every section.
    m.u64(a(0x4018), a(0xFFF8));
    // Base's absolute method list has entsize 0.
    m.u32(a(0x5400), 0);
    let (_, objc) = parsed(&m);
    assert_eq!(objc.status, Some(MetaStatus::Partial));
    let by_name = |name: &str| {
        objc.classes
            .iter()
            .find(|c| c.name.as_deref() == Some(name))
    };
    let foo = by_name("Foo").unwrap();
    assert_eq!(foo.status, MetaStatus::Partial);
    assert!(foo.methods.instance.is_empty());
    assert!(foo.problems.iter().any(|p| p.contains("count")));
    assert_eq!(by_name("Base").unwrap().status, MetaStatus::Partial);
    assert!(
        objc.classes
            .iter()
            .filter(|c| c.status == MetaStatus::Failed)
            .count()
            >= 2
    );
}

/// Security review H12: only methods had an image-wide total. Class
/// records may share one `class_ro_t`, so each record read the same ivar,
/// property and protocol lists again (262,144 records x 65,536 entries from
/// a few megabytes). Here Foo's ivar list declares 600 entries and the
/// total is set to 100: the list stops there, the class and the metadata
/// are partial, and a warning says which limit.
#[test]
fn ivar_property_and_protocol_entries_have_an_image_total() {
    let mut m = fixture(CPU_TYPE_ARM64);
    m.section("__DATA", "__objc_big", 0xA000, 0x5000, 0);
    let list = 0xA000;
    m.u32(a(list), 32);
    m.u32(a(list + 4), 600);
    for index in 0..600u64 {
        let entry = list + 8 + index * 32;
        m.u64(a(entry + 8), a(0x2070)); // "count"
        m.u64(a(entry + 16), a(0x2430)); // "i"
    }
    m.u64(a(0x5090 + 48), a(list));
    let meta = MachoMeta::from_file_bytes(&m.finish()).expect("fixture parses");
    let pointers = PlainPointers { meta: &meta };
    let whole = objc::parse(&meta, &pointers);
    let foo = |objc: &objc::ObjcMetadata| {
        objc.classes
            .iter()
            .find(|c| c.name.as_deref() == Some("Foo"))
            .cloned()
            .unwrap()
    };
    assert_eq!(foo(&whole).ivars.len(), 600);
    assert!(!whole.warnings.iter().any(|w| w.contains("entry limit")));

    let limits = objc::ParseLimits {
        total_members: 100,
        ..objc::ParseLimits::default()
    };
    let cut = objc::parse_with_limits(&meta, &pointers, limits);
    let members: usize = cut
        .classes
        .iter()
        .map(|c| c.ivars.len() + c.properties.len() + c.protocols.len())
        .sum();
    assert!(members <= 100, "{members} entries kept");
    let foo = foo(&cut);
    assert!(foo.ivars.len() < 100 && !foo.ivars.is_empty());
    assert_eq!(foo.status, MetaStatus::Partial);
    assert!(
        foo.problems
            .iter()
            .any(|p| p.contains("of 600 entries read")),
        "{:?}",
        foo.problems
    );
    assert_eq!(cut.status, Some(MetaStatus::Partial));
    assert!(
        cut.warnings
            .iter()
            .any(|w| w.contains("ivar, property and protocol entry limit reached")),
        "{:?}",
        cut.warnings
    );
    // Methods are not counted against it.
    assert_eq!(foo.methods.instance.len(), 1);
}

#[test]
fn undecodable_loader_fixups_make_pointer_metadata_unsupported() {
    let mut m = fixture(CPU_TYPE_ARM64);
    // LC_DYLD_CHAINED_FIXUPS whose payload (zeros) is not a valid header.
    let mut command = Vec::new();
    command.extend_from_slice(&0x8000_0034_u32.to_le_bytes());
    command.extend_from_slice(&16_u32.to_le_bytes());
    command.extend_from_slice(&0xF000_u32.to_le_bytes());
    command.extend_from_slice(&0x20_u32.to_le_bytes());
    m.extra_commands.push(command);
    let file = m.finish();
    let meta = MachoMeta::from_file_bytes(&file).unwrap();
    assert!(meta.chained_fixups.is_some());
    // Without a decoded table, and with a table that failed to decode.
    let failed = zword::macho_fixups::decode_bytes(&file);
    assert!(!failed.is_exhaustive());
    for table in [None, Some(&failed)] {
        let pointers = pointer_source(&meta, table);
        let objc = objc::parse(&meta, pointers.as_ref());
        // Observed section facts are still reported.
        assert_eq!(objc.declared["__objc_classlist"], 4);
        assert_eq!(objc.stubs.len(), 1);
        let decoded_partly =
            table.is_some_and(|table| table.status == zword::macho_fixups::FixupStatus::Partial);
        if decoded_partly {
            // A partial table lists no slot here: every stored pointer is
            // unreadable, and nothing is reported as complete.
            assert_eq!(objc.status, Some(MetaStatus::Partial));
            assert!(objc.classes.is_empty() && objc.selrefs.is_empty());
        } else {
            assert_eq!(objc.status, Some(MetaStatus::Unsupported), "{table:?}");
        }
    }
}

#[test]
fn type_encodings_decode_only_when_unambiguous() {
    use zword::objc_types::{decode, method_signature, selector_arguments};
    assert_eq!(decode("@\"NSString\"").as_deref(), Some("NSString *"));
    assert_eq!(decode("@\"<NSCopying>\"").as_deref(), Some("id<NSCopying>"));
    assert_eq!(decode("^{CGPoint=dd}").as_deref(), Some("struct CGPoint *"));
    assert_eq!(decode("[4i]").as_deref(), Some("int[4]"));
    assert_eq!(decode("r*").as_deref(), Some("const char *"));
    assert_eq!(decode("@?").as_deref(), Some("id /* block */"));
    assert_eq!(decode("b3").as_deref(), Some("unsigned int /* : 3 */"));
    assert_eq!(decode("Z"), None);
    assert_eq!(decode("{unterminated"), None);
    assert_eq!(decode("ii"), None);
    // Return, self, _cmd, then one argument per colon.
    assert_eq!(
        method_signature(true, "valueWithX:y:", "@32@0:8d16d24").as_deref(),
        Some("+ (id)valueWithX:(double)arg1 y:(double)arg2")
    );
    // Argument count disagreeing with the selector: no signature.
    assert_eq!(method_signature(false, "set:", "v16@0:8"), None);
    assert_eq!(selector_arguments("a:b:c:"), 3);
}

/// Review fix: a relative method list's name offset is a selector
/// reference outside the shared cache (objc4 `getSmallNameAsSELRef`); an
/// offset straight to a string is not read as a name, and a list flagged
/// with shared-cache offsets of selectors (0x40000000) or of types as well
/// (0x20000000) is not read at all.
#[test]
fn relative_method_names_are_read_only_through_selector_references() {
    for flags in [0xC000_0000, 0xA000_0000, 0xE000_0000] {
        names_are_read_only_through_selector_references(flags);
    }
}

fn names_are_read_only_through_selector_references(flags: u32) {
    let mut m = fixture(CPU_TYPE_ARM64);
    // Foo's instance method: the name offset points at "doThing:with:" in
    // __objc_methname instead of at its selector reference.
    m.rel(a(0x5508), a(0x2010));
    // Foo's class method list: relative with direct shared-cache selectors.
    m.u32(a(0x5540), flags | 12);
    let (_, objc) = parsed(&m);
    let foo = objc
        .classes
        .iter()
        .find(|c| c.name.as_deref() == Some("Foo"))
        .unwrap();
    assert!(
        foo.methods.instance.is_empty(),
        "{:?}",
        foo.methods.instance
    );
    assert!(foo.methods.class.is_empty(), "{:?}", foo.methods.class);
    assert_eq!(foo.status, MetaStatus::Partial);
    assert!(
        foo.problems.iter().any(|p| p.contains("has no selector")),
        "{:?}",
        foo.problems
    );
    assert!(
        foo.problems.iter().any(|p| p.contains("shared-cache")),
        "{:?}",
        foo.problems
    );
}

/// In the shared cache a list says with 0x20000000 that its types count from
/// the selector base, as its names do. Without it they count from the entry.
#[test]
fn method_types_count_from_where_their_list_says() {
    const BASE: u64 = 0x2000;
    const TYPES: u64 = 0x2410;
    const NAME: u64 = 0x2010;
    let read_from = |base: u64, flags: u32, types: u32| {
        let mut m = fixture(CPU_TYPE_ARM64);
        m.u32(a(0x5500), flags | 12);
        m.u32(a(0x5508), NAME.wrapping_sub(base) as u32);
        m.u32(a(0x550C), types);
        let mut meta = MachoMeta::from_file_bytes(&m.finish()).expect("fixture parses");
        meta.relative_selector_base = Some(a(base));
        let objc = objc::parse(&meta, &PlainPointers { meta: &meta });
        let mut classes = objc.classes.iter();
        let class = classes.find(|class| class.name.as_deref() == Some("Foo"));
        let class = class.unwrap();
        let method = &class.methods.instance[0];
        assert_eq!(method.selector, "doThing:with:", "{flags:#x}");
        let said = class.problems.iter().any(|p| p.contains("type encoding"));
        (method.types.clone(), said)
    };
    let read = |flags, types| read_from(BASE, flags, types);
    let expected = Some("v32@0:8@16q24".to_owned());
    let from_base = (TYPES - BASE) as u32;
    let from_entry = TYPES.wrapping_sub(0x550C) as u32;
    assert_eq!(read(0xE000_0000, from_base), (expected.clone(), false));
    assert_eq!(read(0xA000_0000, from_base), (expected.clone(), false));
    assert_eq!(read(0xC000_0000, from_entry), (expected, false));
    // Nothing is there: no type, and the class says so.
    assert_eq!(read(0xE000_0000, 0x7fff_0000), (None, true));
    // The offset has no sign: a type below the base cannot be named, and the
    // string that is there is not taken for one. The name's offset has a sign.
    let base = TYPES + 0x10;
    let below = TYPES.wrapping_sub(base) as u32;
    assert_eq!(below, 0xffff_fff0);
    assert_eq!(read_from(base, 0xE000_0000, below), (None, true));
}

fn query(
    meta: MachoMeta,
    objc: objc::ObjcMetadata,
    kind: &str,
    name: Option<&str>,
) -> serde_json::Value {
    use zword::macho_meta_query::{ImageMetadata, Request, answer};
    let md = ImageMetadata {
        meta,
        objc,
        swift: zword::swift::SwiftMetadata::default(),
    };
    answer(
        "id",
        &md,
        &Request {
            kind: kind.into(),
            name: name.map(str::to_owned),
            filter: None,
            offset: 0,
            limit: 32,
            methods: None,
        },
    )
    .unwrap()
}

#[test]
fn class_method_samples_continue_into_category_methods() {
    use serde_json::json;
    use zword::macho_meta_query::{ImageMetadata, Request, answer};

    let (meta, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let md = ImageMetadata {
        meta,
        objc,
        swift: Default::default(),
    };
    let mut list = Request {
        kind: "classes".into(),
        filter: Some("foo".into()),
        limit: 32,
        ..Default::default()
    };
    let value = answer("id", &md, &list).unwrap();
    let row = &value["classes"][0];
    assert_eq!(
        row["methods"],
        json!([
            {"selector": "doThing:with:", "imp": format!("0x{:x}", a(0x1010))},
            {"selector": "create", "imp": format!("0x{:x}", a(0x1020)), "class_method": true}
        ])
    );
    assert_eq!(row["methods_next_offset"], 2);

    let detail = Request {
        kind: "class".into(),
        name: Some("Foo".into()),
        offset: row["methods_next_offset"].as_u64().unwrap() as usize,
        limit: 32,
        ..Default::default()
    };
    let value = answer("id", &md, &detail).unwrap();
    assert_eq!(value["methods_total"], 4);
    assert_eq!(value["methods"][0]["name"], "-[Foo(Extra) extra]");
    assert_eq!(value["methods"][1]["name"], "+[Foo(Extra) shared]");
    assert!(value["next_offset"].is_null());

    list.methods = Some(0);
    let compact = answer("id", &md, &list).unwrap();
    let mut previous_shape = row.clone();
    previous_shape.as_object_mut().unwrap().remove("methods");
    previous_shape
        .as_object_mut()
        .unwrap()
        .remove("methods_next_offset");
    assert_eq!(compact["classes"][0], previous_shape);
    assert!(compact.get("methods_note").is_none());

    list.methods = Some(33);
    assert!(answer("id", &md, &list).is_err());
}

#[test]
fn large_class_method_sample_has_bounded_pages_and_utf8_selectors() {
    use zword::macho_meta_query::{ImageMetadata, Request, answer};

    let (meta, mut objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let mut class = objc
        .classes
        .iter()
        .find(|class| class.name.as_deref() == Some("Base"))
        .unwrap()
        .clone();
    let mut method = class.methods.instance[0].clone();
    method.selector = format!("{}é", "a".repeat(255));
    class.methods.instance = vec![method; 32];
    objc.classes = (0..28)
        .map(|index| {
            let mut row = class.clone();
            row.name = Some(format!("Class{index}"));
            row
        })
        .collect();
    let md = ImageMetadata {
        meta,
        objc,
        swift: Default::default(),
    };
    let mut request = Request {
        kind: "classes".into(),
        limit: 256,
        methods: Some(32),
        ..Default::default()
    };
    let value = answer("id", &md, &request).unwrap();
    let classes = value["classes"].as_array().unwrap();
    assert_eq!(classes.len(), 24);
    assert_eq!(classes[23]["name"], "Class23");
    let methods = classes[0]["methods"].as_array().unwrap();
    assert_eq!(methods.len(), 32);
    assert_eq!(methods[0]["selector"], "a".repeat(255));
    assert_eq!(methods[0]["selector_truncated"], true);
    request.offset = value["next_offset"].as_u64().unwrap() as usize;
    assert_eq!(request.offset, 24);
    let rest = answer("id", &md, &request).unwrap();
    assert_eq!(rest["classes"][0]["name"], "Class24");
    assert!(rest["next_offset"].is_null());
}

/// Review fix: nested lists of one answer row are cut to 256 rows with
/// the full length reported, so a hostile class cannot make the answer
/// unbounded.
#[test]
fn class_answers_bound_nested_lists() {
    let (meta, mut objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let foo = objc
        .classes
        .iter_mut()
        .find(|c| c.name.as_deref() == Some("Foo"))
        .unwrap();
    let ivar = foo.ivars[0].clone();
    foo.ivars = vec![ivar; 1000];
    let property = foo.properties[0].clone();
    foo.properties = vec![property; 700];
    foo.protocols = vec!["Proto".into(); 300];
    let value = query(meta, objc, "class", Some("Foo"));
    assert_eq!(value["class"]["ivars"].as_array().unwrap().len(), 256);
    assert_eq!(value["class"]["properties"].as_array().unwrap().len(), 256);
    assert_eq!(value["class"]["protocols"].as_array().unwrap().len(), 256);
    assert_eq!(value["truncated"]["class.ivars"], 1000);
    assert_eq!(value["truncated"]["class.properties"], 700);
    assert_eq!(value["truncated"]["class.protocols"], 300);
    assert!(value["truncated_note"].is_string());
}

/// Review fix: `senders` lists category implementations of the selector.
#[test]
fn senders_list_category_implementations() {
    let (meta, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let value = query(meta, objc, "senders", Some("extra"));
    let names: Vec<&str> = value["implementations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["-[Foo(Extra) extra]"]);
    assert_eq!(
        value["implementations"][0]["imp"],
        format!("0x{:x}", a(0x1030))
    );
}

/// Review fix: Swift type metadata accessors and the entry point reach the
/// function names, in code sections only, after Objective-C names.
#[test]
fn swift_metadata_names_accessors_and_the_entry_point() {
    use zword::macho_meta_query::{ImageMetadata, NamedBy};
    let (meta, objc) = parsed(&fixture(CPU_TYPE_ARM64));
    let mut swift = zword::swift::SwiftMetadata::default();
    let ty = |address: u64, access: u64, name: &str| zword::swift::SwiftType {
        address,
        kind: "struct",
        name: Some(name.into()),
        qualified_name: Some(format!("main.{name}")),
        flags: 0x51,
        generic: false,
        access_function: Some(access),
        superclass: None,
        fields: Vec::new(),
        field_descriptor: None,
        vtable: Vec::new(),
        overrides: Vec::new(),
        status: MetaStatus::Complete,
        problems: Vec::new(),
    };
    swift.types = vec![
        ty(a(0x5000), a(0x1100), "Point"),
        // An access function outside every code section is not named.
        ty(a(0x5010), a(0x9000), "Data"),
        // One at an IMP Objective-C names keeps the Objective-C name.
        ty(a(0x5020), a(0x1000), "Shadow"),
    ];
    swift.entry_point = Some(a(0x1180));
    let md = ImageMetadata { meta, objc, swift };
    let named = md.named_functions();
    let swift_rows: Vec<(u64, &str)> = named
        .iter()
        .filter(|row| row.2 == NamedBy::Swift)
        .map(|row| (row.0, row.1.as_str()))
        .collect();
    assert_eq!(
        swift_rows,
        [
            (a(0x1100), "type metadata accessor for main.Point"),
            (a(0x1180), "main"),
        ]
    );
    assert!(named.contains(&(a(0x1000), "-[Base init]".to_owned(), NamedBy::Objc)));
}
