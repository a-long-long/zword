//! Bit 98: the Itanium names the name-only decoder leaves mangled are
//! printed decoded, and only under that bit.

use super::*;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph};
use crate::decompile::calls::{NoCallees, TableName};
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;

#[test]
fn a_mangled_name_is_spelled_as_its_decoded_qualified_name() {
    for (shown, spelled) in [
        ("_ZN3fooIiE3barEv", "foo_int::bar"),
        ("_Z3fooIiEvT_", "foo_int"),
        ("_Z3fooB5cxx11v", "foo_abi_cxx11"),
        (
            "_ZNSt6vectorIiSaIiEE9push_backERKi",
            "std::vector_int_std::allocator_int::push_back",
        ),
        (
            "_ZNSt6vectorIiSaIiEED2Ev",
            "std::vector_int_std::allocator_int::~vector",
        ),
        ("_ZNK3fooeqERKS_", "foo::operator_eq_const"),
        ("_ZN3fooplERKS_", "foo::operator_add"),
        ("_ZN1AclEv", "A::operator_call"),
        ("_ZN1AixEi", "A::operator_index"),
        ("_ZN1AssERKS_", "A::operator_compare"),
        ("_ZN1AptEv", "A::operator_arrow"),
        ("_ZN1AnwEm", "A::operator_new"),
        ("_ZN1AnaEm", "A::operator_new_array"),
        ("_ZN1AdaEPv", "A::operator_delete_array"),
        ("_ZN1AcvT_IiEEv", "A::operator_int_int"),
        ("_ZN1AcviEv", "A::operator_int"),
        ("_Zli2_xPKcm", "operator_literal_x"),
        ("_ZlsRSoRK3foo", "operator_shl"),
        ("_ZSt4cout", "std::cout"),
        (
            "_ZN12_GLOBAL__N_13fooIiEEvv",
            "anonymous_namespace::foo_int",
        ),
        (
            "_ZZ4mainENKUliE0_clEi",
            "main::lambda_int_2::operator_call_const",
        ),
        ("_ZTV3Foo", "vtable_for_Foo"),
        ("_ZTIN2ns3FooE", "typeinfo_for_ns::Foo"),
        ("_ZTS3Foo", "typeinfo_name_for_Foo"),
        ("_ZTT3Foo", "VTT_for_Foo"),
        ("_ZThn16_N1D1fEv", "non_virtual_thunk_to_D::f"),
        ("_ZGVZ1fvE1x", "guard_variable_for_f::x"),
        // A clone suffix stays, as the parsed symbol has it.
        ("_ZN3fooIiE3barEv.cold", "foo_int::bar_cold"),
        (
            "_ZN3fooIiE3barEv.constprop.0.isra.0",
            "foo_int::bar_constprop_0_isra_0",
        ),
        ("_ZN3fooIiE3barEv.part.0.cold", "foo_int::bar_part_0_cold"),
        ("_ZN3fooIiE3barEv.lto_priv.0", "foo_int::bar_lto_priv_0"),
        ("_ZTV3Foo.localalias", "vtable_for_Foo_localalias"),
        // A version is no part of the name.
        ("_ZN3fooIiE3barEv@plt", "foo_int::bar"),
        ("_ZN3fooIiE3barEv.cold@@VERS_1", "foo_int::bar_cold"),
    ] {
        assert_eq!(identifier(shown).as_deref(), Some(spelled), "{shown}");
        // Every consumer writes a name through `c_identifier` once more.
        assert_eq!(
            crate::decompile::callees::c_identifier(spelled),
            spelled,
            "{shown}"
        );
    }
}

#[test]
fn a_name_the_decoder_refuses_keeps_its_spelling() {
    for shown in [
        "main",
        "foo::bar",
        "sub_401000",
        "_Z",
        "_ZN3fo",
        "_ZN3fooIiE3barEv_",
        // A printed spelling is not a table name: the `_` that stands for
        // a clone suffix's `.` is not read as one.
        "_ZN3fooIiE3barEv_cold",
        "_ZN3fooIiE3barEv_constprop_0_isra_0",
        "_ZN3fooIiE3barEv_frob",
        "_ZN3fooIiE3barEv_12",
        // A byte that is no identifier's is not read as if it were absent
        // or another: `c++filt` reads `a$$bc()`, and the printed spelling
        // `_Z5a__bcv` is another symbol's.
        "_Z5a$$bcv",
        "_Z3foo$v",
        // `.` where the grammar wants `_`: no name, though `_Z1fA10_i` is.
        "_Z1fA10.i",
        "_Z3fo.v.cold",
        "_RNvCs1234_7mycrate3foo",
        "?bar@foo@@QEAAXXZ",
    ] {
        assert_eq!(identifier(shown), None, "{shown}");
    }
    assert_eq!(identifier("_Z1fA10_i").as_deref(), Some("f"));
    // A long decoding is cut where every printed name is.
    let long = format!("_Z1fI{}EvT_", "St4pairIiiE".repeat(40));
    let spelled = identifier(&long).unwrap();
    assert!(spelled.len() <= 160, "{}", spelled.len());
    // A name as long as the symbol readers' cut may be the start of a
    // longer one.
    let cut = format!("_Z{}", "1a".repeat(511));
    assert_eq!(cut.len(), 1024);
    assert_eq!(identifier(&cut), None);
}

/// Many refused names do not fill a thread's spellings, and the bytes kept
/// stay within the bound.
#[test]
fn the_spellings_a_thread_keeps_are_bounded() {
    std::thread::spawn(|| {
        for index in 0..10_000 {
            assert_eq!(identifier(&format!("_ZN3fooE{index}")), None);
        }
        SPELLED.with_borrow(|spelled| {
            assert_eq!(spelled.refused, Spelled::MAX_REFUSED);
            assert_eq!(spelled.names.len(), Spelled::MAX_REFUSED);
        });
        for index in 0..20_000 {
            let name = format!("_ZN3foo{}x{index}Ev", format!("x{index}").len());
            assert_eq!(
                identifier(&name).as_deref(),
                Some(format!("foo::x{index}").as_str())
            );
            SPELLED.with_borrow(|spelled| {
                assert!(spelled.bytes <= Spelled::MAX_BYTES);
                let held: usize = spelled
                    .names
                    .iter()
                    .map(|(name, answer)| {
                        Spelled::ENTRY_BYTES + name.len() + answer.as_ref().map_or(0, |a| a.len())
                    })
                    .sum();
                assert_eq!(held, spelled.bytes);
            });
        }
    })
    .join()
    .unwrap();
}

const LONG: u64 = 0x9200;
const DOLLAR: u64 = 0x9300;
const PLAIN_DOLLAR: u64 = 0x9380;
const COLD: u64 = 0x9400;
const VTABLE: u64 = 0xa000;
const COUT: u64 = 0xa100;
const LONG_VTABLE: u64 = 0xa200;
const COLD_VTABLE: u64 = 0xa300;

/// A template function whose mangled name is about 300 bytes.
fn long_name() -> String {
    format!("_Z1fI{}EvT_", "St4pairIiiE".repeat(27))
}

/// The callee table of an image with these table names.
fn table() -> crate::decompile::callees::CalleeNames {
    let (long, long_vtable) = (long_name(), format!("_ZTV1AI{}E", "St4pairIiiE".repeat(27)));
    crate::decompile::callees::CalleeNames::of_table_names(
        &[
            (TEMPLATE, "_ZN3fooIiE3barEv"),
            (PLAIN, "_ZN3foo3bazEv"),
            (LONG, &long),
            (DOLLAR, "_ZN3fooI3a$bE3barEv"),
            (PLAIN_DOLLAR, "_Z5a$$bcv"),
            (COLD, "_ZN3fooIiE3barEv.cold"),
        ],
        &[(TEMPLATE, "_ZNSt6vectorIiSaIiEE9push_backEOi@GLIBCXX_3.4")],
        &[
            (VTABLE, "_ZTV3Foo"),
            (COUT, "_ZSt4cout"),
            (LONG_VTABLE, &long_vtable),
            (COLD_VTABLE, "_ZTV3Foo.localalias"),
        ],
    )
}

#[test]
fn the_table_s_own_name_is_decoded_not_the_printed_one() {
    let table = table();
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    assert_eq!(long_name().len(), 306);
    // The printed names: cut at 160 bytes, `$` and `.` written `_`.
    assert_eq!(table.name(LONG).unwrap().len(), 160);
    assert!(long_name().starts_with(&table.name(LONG).unwrap()));
    assert_eq!(table.name(DOLLAR).as_deref(), Some("_ZN3fooI3a_bE3barEv"));
    // The name-only reader of every profile reads `_Z5a$$bcv` as `a$$bc`.
    assert_eq!(table.name(PLAIN_DOLLAR).as_deref(), Some("a_bc"));
    assert_eq!(table.name(COLD).as_deref(), Some("_ZN3fooIiE3barEv_cold"));
    assert_eq!(table.name(PLAIN).as_deref(), Some("foo::baz"));
    // A name longer than the bound decodes, from the table's spelling.
    let long = names.name(LONG).unwrap();
    assert!(
        long.starts_with("f_std::pair_int_int_std::pair_int_int_"),
        "{long}"
    );
    assert!(long.len() <= 160);
    // The printed `_ZN3fooI3a_bE3barEv` is another symbol's name
    // (`foo<a_b>::bar()`): the name stays, as `_Z5a__bcv` would
    // (`identifier` refuses `_Z5a$$bcv`).
    assert_eq!(names.name(DOLLAR).as_deref(), Some("_ZN3fooI3a_bE3barEv"));
    assert_eq!(names.name(PLAIN_DOLLAR).as_deref(), Some("a_bc"));
    assert_eq!(
        identifier("_ZN3fooI3a_bE3barEv").as_deref(),
        Some("foo_a_b::bar")
    );
    assert_eq!(names.name(COLD).as_deref(), Some("foo_int::bar_cold"));
    assert_eq!(names.name(TEMPLATE).as_deref(), Some("foo_int::bar"));
    assert_eq!(names.name(PLAIN).as_deref(), Some("foo::baz"));
    for (address, spelled) in [(TEMPLATE, "foo_int::bar"), (COLD, "foo_int::bar_cold")] {
        assert_eq!(names.defined_name(address).as_deref(), Some(spelled));
        assert_eq!(
            names.function_start(address),
            Some((spelled.to_owned(), false))
        );
    }
    assert_eq!(
        names.function_start(DOLLAR),
        Some(("_ZN3fooI3a_bE3barEv".to_owned(), false))
    );
    assert_eq!(
        names.slot_name(TEMPLATE).as_deref(),
        Some("std::vector_int_std::allocator_int::push_back")
    );
    // The answer is for the name the source printed there, and no other.
    use crate::decompile::calls::TableName;
    assert_eq!(
        table.itanium_name(TableName::Function(DOLLAR), "_ZN3fooI3a_bE3barEv"),
        None
    );
    assert_eq!(
        table.itanium_name(TableName::Function(COLD), "_ZN3fooIiE3barEv"),
        None
    );
    assert_eq!(
        table
            .itanium_name(TableName::Function(TEMPLATE), "_ZN3fooIiE3barEv")
            .as_deref(),
        Some("foo_int::bar")
    );
    assert_eq!(
        table.itanium_name(TableName::Slot(PLAIN), "_ZN3fooIiE3barEv"),
        None
    );
}

#[test]
fn a_data_name_is_respelled_only_as_one_identifier() {
    let table = table();
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    assert_eq!(names.data_name(VTABLE).as_deref(), Some("vtable_for_Foo"));
    // A scoped name is not one C identifier: `literals` would print none.
    assert_eq!(names.data_name(COUT).as_deref(), Some("_ZSt4cout"));
    // A data name keeps only its printed spelling: one that printing cut
    // or changed is not the table's name, and stays.
    assert_eq!(table.data_name(LONG_VTABLE).unwrap().len(), 160);
    assert_eq!(names.data_name(LONG_VTABLE), table.data_name(LONG_VTABLE));
    assert_eq!(
        names.data_name(COLD_VTABLE).as_deref(),
        Some("_ZTV3Foo_localalias")
    );
}

#[test]
fn a_source_that_keeps_no_table_name_has_its_names_left_alone() {
    /// Prints a mangled name and answers nothing about it.
    struct Printed;
    impl CalleeSource for Printed {
        fn name(&self, _: u64) -> Option<String> {
            Some("_ZN3fooIiE3barEv".to_owned())
        }
        fn data_name(&self, _: u64) -> Option<String> {
            Some("_ZTV3Foo".to_owned())
        }
    }
    let names = ItaniumNames::for_profile(profile::current(), &Printed).unwrap();
    assert_eq!(names.name(TEMPLATE).as_deref(), Some("_ZN3fooIiE3barEv"));
    assert_eq!(names.data_name(VTABLE).as_deref(), Some("_ZTV3Foo"));
}

/// The methods declared in the block that opens on `lines[open]`, in
/// order, by the indentation `rustfmt` gives them.
fn block_methods(lines: &[&str], open: usize) -> Vec<String> {
    let line = lines[open];
    if line.trim_end().ends_with("{}") {
        return Vec::new();
    }
    let indent = line.len() - line.trim_start().len();
    let close = format!("{}}}", " ".repeat(indent));
    let method = format!("{}fn ", " ".repeat(indent + 4));
    lines[open + 1..]
        .iter()
        .take_while(|line| !line.starts_with(&close))
        .filter_map(|line| line.strip_prefix(method.as_str()))
        .map(|rest| rest.split(['(', '<']).next().unwrap().to_owned())
        .collect()
}

/// The methods of the block of `source` that opens with the line `open`.
fn methods(source: &str, open: &str) -> Vec<String> {
    let source = source.replace("\r\n", "\n");
    let lines: Vec<&str> = source.lines().collect();
    let at = lines.iter().position(|line| *line == open).expect(open);
    block_methods(&lines, at)
}

/// The type an `impl CalleeSource for` line gives the trait to, when
/// `line` is one: `impl`, generics or a path to the trait, and the type.
fn callee_source_impl(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix("impl")?;
    let (head, target) = rest.split_once("CalleeSource for ")?;
    if !head.starts_with([' ', '<']) || !(head.ends_with(' ') || head.ends_with("::")) {
        return None;
    }
    let name = target
        .split(|byte: char| !(byte.is_ascii_alphanumeric() || byte == '_'))
        .next()?;
    (!name.is_empty()).then_some(name)
}

/// Every `impl CalleeSource for` of the crate that is not test code, read
/// from the sources as they are now: the file under `src/`, the type and
/// the methods the block declares. Test code is a file of tests
/// (`tests.rs`, `*_tests.rs`) and an item under `#[cfg(test)]` or
/// `#[test]`.
fn callee_source_impls() -> Vec<(String, String, Vec<String>)> {
    fn visit(directory: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, files);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    visit(&root, &mut files);
    files.sort();
    let mut found = Vec::new();
    for path in files {
        let name = path.strip_prefix(&root).unwrap().to_string_lossy();
        let name = name.replace('\\', "/");
        if name.ends_with("tests.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n");
        let lines: Vec<&str> = source.lines().collect();
        let (mut at, mut test_item) = (0, false);
        while at < lines.len() {
            let line = lines[at];
            let trimmed = line.trim_start();
            if trimmed == "#[cfg(test)]" || trimmed == "#[test]" {
                test_item = true;
            } else if test_item && !trimmed.starts_with("#[") && !trimmed.starts_with("//") {
                // The item of the attribute: to the end of its signature,
                // and of its block when it has one.
                test_item = false;
                let indent = line.len() - trimmed.len();
                let ends = |line: &str, end: &str| line.trim_end().ends_with(end);
                while at + 1 < lines.len()
                    && !["{", ";", "}"].iter().any(|end| ends(lines[at], end))
                {
                    at += 1;
                }
                if ends(lines[at], "{") {
                    let close = format!("{}}}", " ".repeat(indent));
                    while at + 1 < lines.len() && !lines[at].starts_with(&close) {
                        at += 1;
                    }
                }
            } else if let Some(target) = callee_source_impl(line) {
                found.push((name.clone(), target.to_owned(), block_methods(&lines, at)));
            }
            at += 1;
        }
    }
    found
}

/// The sources that answer from an image, from a log or with nothing.
/// They stand in front of no other source, so a question one of them does
/// not declare has the trait's answer by design and no answer is lost.
const ROOT_SOURCES: [(&str, &str); 5] = [
    // The tables of one image.
    ("decompile/callees.rs", "CalleeNames"),
    // The two answers that choose the profile of a Mach-O AArch64 graph,
    // and the reader that builds them when one is asked for: profile
    // selection asks nothing else of them.
    ("decompile/callees.rs", "ProfileCallees"),
    ("decompile/callees.rs", "ProfileSource"),
    // No source.
    ("decompile/calls.rs", "NoCallees"),
    // The answers a run recorded.
    ("decomp_store.rs", "CalleeLog"),
];

/// The questions a source that stands in front of another leaves to the
/// trait's default, each for the reason above it. Any other question such
/// a source does not declare would be answered with nothing where the
/// source behind it has an answer.
const LEFT_TO_THE_DEFAULT: [(&str, &str); 13] = [
    // The default asks `prototype`, which the wrapper declares.
    ("Recording", "forwarding_prototype"),
    ("Pe32ImportThunks", "forwarding_prototype"),
    // The default asks `string_at`, which the wrapper declares.
    ("Recording", "byte_string_at"),
    ("Pe32ImportThunks", "byte_string_at"),
    ("ElfPltExports", "byte_string_at"),
    // Only `ElfPltExports` answers it, from the graph's own evidence: no
    // source behind these wrappers declares it.
    ("Recording", "plt_forwarded_rows"),
    ("Pe32ImportThunks", "plt_forwarded_rows"),
    ("Recording", "export_definition"),
    ("Pe32ImportThunks", "export_definition"),
    // Asked of ARM32 ELF graphs only; the wrapper stands in profiles that
    // only PE32 i386 graphs select.
    ("Pe32ImportThunks", "arm32_output_layout"),
    // Nothing to answer: only ELF x86-64 and AArch64 graphs name PLT stubs
    // of the image's own exports. The first is asked of ARM32 graphs, and
    // the second has answers for PE x86-64 images alone.
    ("ElfPltExports", "arm32_output_layout"),
    ("ElfPltExports", "msvc_x64_helper"),
    // Asked by profiles before bit 60 alone, whose text stays: they were
    // told nothing. The later ones ask `unread_result_handed_on_viewed`,
    // which the wrapper forwards.
    ("ElfPltExports", "unread_result_handed_on"),
];

/// A source that stands in front of another forwards every question of
/// the trait: one it left to the trait's default would answer nothing
/// where the source behind it has an answer (under bit 98, for
/// `ItaniumNames`, and something under every other profile). Every
/// `impl CalleeSource for` of the crate is read from the sources, so a
/// wrapper added later is held to this without being named here.
#[test]
fn every_question_of_the_callee_source_is_forwarded() {
    let declared = methods(include_str!("calls.rs"), "pub trait CalleeSource {");
    assert!(declared.len() >= 58, "{}", declared.len());
    assert!(declared.contains(&"itanium_name".to_owned()));
    let impls = callee_source_impls();
    let named = |target: &str| impls.iter().filter(|found| found.1 == target).count();
    // The scan sees the sources this guard is about, each once.
    for target in [
        "ItaniumNames",
        "ElfPltExports",
        "Pe32ImportThunks",
        "Recording",
    ] {
        assert_eq!(named(target), 1, "{target}");
    }
    for (file, target) in ROOT_SOURCES {
        let found = impls
            .iter()
            .filter(|found| (found.0.as_str(), found.1.as_str()) == (file, target));
        assert_eq!(
            found.count(),
            1,
            "{file}: {target} is listed and is no source"
        );
        assert_eq!(named(target), 1, "{target}");
    }
    let mut left = Vec::new();
    for (file, target, forwarded) in &impls {
        if ROOT_SOURCES.contains(&(file.as_str(), target.as_str())) {
            continue;
        }
        for method in &declared {
            if forwarded.contains(method) {
                continue;
            }
            assert!(
                LEFT_TO_THE_DEFAULT.contains(&(target.as_str(), method.as_str())),
                "{file}: {target} does not forward {method}: forward it, or list the source \
                 or the question in this test with the reason"
            );
            left.push((target.as_str(), method.as_str()));
        }
        for method in forwarded {
            assert!(declared.contains(method), "{file}: {target}::{method}");
        }
    }
    // The list holds nothing that is forwarded by now.
    for entry in LEFT_TO_THE_DEFAULT {
        assert!(left.contains(&entry), "{entry:?} is listed and forwarded");
    }
    // The wrapper of this module leaves nothing to the default.
    let forwarded = methods(
        include_str!("itanium_names.rs"),
        "impl CalleeSource for ItaniumNames<'_> {",
    );
    assert_eq!(forwarded.len(), declared.len());
    // And of the literals the wrapper stands in front of.
    let declared = methods(include_str!("literals.rs"), "pub trait LiteralSource {");
    let forwarded = methods(
        include_str!("itanium_names.rs"),
        "impl LiteralSource for ItaniumNames<'_> {",
    );
    assert!(!declared.is_empty());
    for method in &declared {
        assert!(forwarded.contains(method), "{method} is not forwarded");
    }
}

/// The scan of the guard reads impl lines as the sources write them and
/// leaves test code out.
#[test]
fn the_guard_reads_impl_lines_and_skips_test_items() {
    for (line, target) in [
        ("impl CalleeSource for CalleeNames {", Some("CalleeNames")),
        (
            "impl CalleeSource for ItaniumNames<'_> {",
            Some("ItaniumNames"),
        ),
        (
            "    impl<'a> CalleeSource for Recording<'a> {",
            Some("Recording"),
        ),
        ("impl CalleeSource for NoCallees {}", Some("NoCallees")),
        (
            "    impl crate::decompile::calls::CalleeSource for None {}",
            Some("None"),
        ),
        ("impl LiteralSource for ItaniumNames<'_> {", None),
        ("// impl CalleeSource for Nothing {", None),
        ("pub trait CalleeSource {", None),
    ] {
        assert_eq!(callee_source_impl(line), target, "{line}");
    }
    let impls = callee_source_impls();
    // This file and the other files of tests hold dozens of sources of
    // their own, and `decomp_store.rs` more under `#[test]`: none is read.
    assert!(impls.iter().all(|found| !found.0.ends_with("tests.rs")));
    let store: Vec<&str> = impls
        .iter()
        .filter(|found| found.0 == "decomp_store.rs")
        .map(|found| found.1.as_str())
        .collect();
    assert_eq!(store, ["CalleeLog", "Recording"]);
}

const ENTRY: u64 = 0x1000;
const TEMPLATE: u64 = 0x9000;
const PLAIN: u64 = 0x9100;

/// Two callees: one whose name the name-only decoder leaves mangled, one
/// it decodes.
struct Names;

impl CalleeSource for Names {
    fn name(&self, address: u64) -> Option<String> {
        match address {
            TEMPLATE => Some("_ZN3fooIiE3barEv".to_owned()),
            PLAIN => Some("foo::baz".to_owned()),
            _ => None,
        }
    }

    fn defined_name(&self, address: u64) -> Option<String> {
        self.name(address)
    }

    fn itanium_name(
        &self,
        which: crate::decompile::calls::TableName,
        shown: &str,
    ) -> Option<String> {
        // The table's name is the printed one.
        (which == crate::decompile::calls::TableName::Function(TEMPLATE)
            && Some(shown) == self.name(TEMPLATE).as_deref())
        .then(|| identifier(shown))
        .flatten()
    }
}

/// `call TEMPLATE; call PLAIN; ret` at `ENTRY`, of an x86-64 image of
/// `format`.
fn graph(format: &str) -> FunctionGraph {
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.architecture = "x86_64".to_owned();
    graph.format = format.to_owned();
    graph.exception_cleanup = None;
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    graph.warnings.clear();
    graph.call_targets = vec![TEMPLATE, PLAIN];
    let template = graph.blocks[0].instructions[0].clone();
    let mut records = Vec::new();
    let mut address = ENTRY;
    for target in [Some(TEMPLATE), Some(PLAIN), None] {
        let bytes = match target {
            Some(target) => {
                let rel = (target as i64 - (address as i64 + 5)) as i32;
                let mut bytes = vec![0xe8];
                bytes.extend_from_slice(&rel.to_le_bytes());
                bytes
            }
            None => vec![0xc3],
        };
        let mut record = template.clone();
        record.address = address;
        record.size = bytes.len() as u32;
        record.bytes = crate::analysis::RecordBytes::new(&bytes);
        record.flow = if target.is_some() { "call" } else { "return" }.into();
        record.text = String::new();
        record.successors.clear();
        address += bytes.len() as u64;
        records.push(record);
    }
    graph.instruction_count = records.len();
    graph.blocks = vec![Block {
        start: ENTRY,
        instructions: records,
        successors: smallvec::SmallVec::new(),
    }];
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

#[test]
fn only_bit_98_wraps_the_callee_source() {
    let bit = profile::ITANIUM_NAMES_PROFILE_OFFSET;
    assert_eq!(bit, 1 << 98);
    assert_eq!(profile::PassSet::ITANIUM_NAMES, profile::PassSet(1 << 110));
    let prior = profile::before_itanium_names();
    // The dispatcher over the layer: the one before bit 99, which stands
    // over it and wraps the source as well.
    let now = profile::before_explicit_returns();
    assert!(ItaniumNames::for_profile(profile::current(), &Names).is_some());
    assert!(now.has_itanium_names() && !prior.has_itanium_names());
    assert_eq!(now.id, prior.id | bit);
    assert_eq!(
        now.passes,
        prior.passes.union(profile::PassSet::ITANIUM_NAMES)
    );
    assert!(ItaniumNames::for_profile(prior, &Names).is_none());
    let names = ItaniumNames::for_profile(now, &Names).unwrap();
    assert_eq!(names.name(TEMPLATE).as_deref(), Some("foo_int::bar"));
    assert_eq!(
        names.defined_name(TEMPLATE).as_deref(),
        Some("foo_int::bar")
    );
    assert_eq!(names.name(PLAIN).as_deref(), Some("foo::baz"));
    assert_eq!(names.name(ENTRY), None);
    // A source without names or literals gains none.
    let none = ItaniumNames::for_profile(now, &NoCallees).unwrap();
    assert_eq!(none.name(TEMPLATE), None);
    assert!(none.constant_literals().is_none());
}

#[test]
fn the_pipeline_prints_decoded_names_only_under_bit_98() {
    // Only an ELF x86-64 graph selects the bit; another image's graph
    // keeps its profile and its text.
    for format in ["macho", "pe"] {
        let graph = graph(format);
        let prior = profile::for_graph(profile::before_itanium_names(), &graph);
        let below = profile::for_graph(profile::before_outputs_025(), &graph);
        assert_eq!(below, prior, "{format}");
        // Bits 60, 88 and 89 stand over it.
        let now = profile::for_graph(profile::current(), &graph);
        assert!(!now.has_itanium_names(), "{format}");
        let text = |dispatcher| {
            let output = pipeline::run_with(&graph, &Context::for_profile(dispatcher), &Names);
            output.decompilation.text()
        };
        let after = text(profile::current());
        assert_eq!(text(profile::before_itanium_names()), after, "{format}");
        assert!(after.contains("_ZN3fooIiE3barEv("), "{format}:\n{after}");
    }
    for format in ["elf"] {
        let graph = graph(format);
        let prior = profile::for_graph(profile::before_itanium_names(), &graph);
        let now = profile::for_graph(profile::current(), &graph);
        assert!(
            now.has_itanium_names() && !prior.has_itanium_names(),
            "{format}"
        );
        assert_eq!(
            now.id,
            prior.id
                | profile::ITANIUM_NAMES_PROFILE_OFFSET
                | profile::OUTPUTS_025_PROFILE_OFFSET
                | profile::OUTPUTS_026_PROFILE_OFFSET
                | profile::OUTPUTS_027_PROFILE_OFFSET,
            "{format}"
        );
        let text = |dispatcher| {
            let output = pipeline::run_with(&graph, &Context::for_profile(dispatcher), &Names);
            output.decompilation.text()
        };
        let before = text(profile::before_itanium_names());
        let after = text(profile::current());
        assert!(before.contains("_ZN3fooIiE3barEv("), "{format}:\n{before}");
        assert!(!before.contains("foo_int::bar"), "{format}:\n{before}");
        assert!(after.contains("foo_int::bar("), "{format}:\n{after}");
        assert!(!after.contains("_ZN3fooIiE3barEv"), "{format}:\n{after}");
        // The name the released profiles decode is printed as before, and
        // nothing else of the text changes.
        assert!(before.contains("foo::baz(") && after.contains("foo::baz("));
        assert_eq!(before.replace("_ZN3fooIiE3barEv", "foo_int::bar"), after);
        // The same request without names prints the same text either way.
        let plain = |dispatcher| {
            pipeline::run_with(&graph, &Context::for_profile(dispatcher), &NoCallees)
                .decompilation
                .text()
        };
        assert_eq!(
            plain(profile::before_itanium_names()),
            plain(profile::current())
        );
    }
}

// ---------------------------------------------------------------------
// One name, one table spelling
// ---------------------------------------------------------------------

/// Every name `rows` gives a table, as bit 98 prints it: `(table
/// spelling, released printed name, printed name under bit 98)`.
fn printed(rows: &[&str]) -> Vec<(String, String, String)> {
    let functions: Vec<(u64, &str)> = rows
        .iter()
        .enumerate()
        .map(|(index, raw)| (0x1_0000 + 16 * index as u64, *raw))
        .collect();
    let table = crate::decompile::callees::CalleeNames::of_table_names(&functions, &[], &[]);
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    let printed: Vec<(String, String, String)> = functions
        .iter()
        .map(|&(address, raw)| {
            (
                raw.to_owned(),
                table.name(address).unwrap(),
                names.name(address).unwrap(),
            )
        })
        .collect();
    assert_stub_names_are_their_own(&functions, &printed);
    printed
}

/// The property of a stub's own name over the names of one table, each
/// with a PLT stub: the name is the one a call of the stub prints and
/// `_plt`, no two stubs print one name, and a stub's name is no name the
/// table prints, is or is spelled as. Naming the stubs changes no name of
/// the table.
fn assert_stub_names_are_their_own(
    functions: &[(u64, &str)],
    printed: &[(String, String, String)],
) {
    use std::collections::HashMap;
    let stub = |index: usize| 0x80_0000 + 16 * index as u64;
    let stubs: Vec<(u64, u64)> = (0..functions.len())
        .map(|index| (stub(index), 0x90_0000 + 8 * index as u64))
        .collect();
    let exports: Vec<(u64, u64, &str)> = functions
        .iter()
        .zip(&stubs)
        .map(|(&(address, raw), &(_, slot))| (slot, address, raw))
        .collect();
    let table = crate::decompile::callees::CalleeNames::of_table_names(functions, &[], &[])
        .with_plt(&stubs, &exports);
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    let mut taken: HashMap<String, u64> = HashMap::new();
    for row in printed {
        for name in [&row.1, &row.2, &row.0] {
            taken.insert(name.clone(), 0);
        }
        if let Some(spelled) = identifier(&row.0) {
            taken.insert(tagged(&spelled, &row.0), 0);
            taken.insert(spelled, 0);
        }
    }
    for (index, (&(address, raw), row)) in functions.iter().zip(printed).enumerate() {
        assert_eq!(
            names.name(address).as_deref(),
            Some(row.2.as_str()),
            "{raw}"
        );
        let Some(own) = names.stub_name(stub(index)) else {
            assert_eq!(names.defined_name(stub(index)), None);
            continue;
        };
        assert_eq!(
            names.defined_name(stub(index)).as_deref(),
            Some(own.as_str())
        );
        // A symbol with a version is the symbol: its stub is named as it.
        let symbol = raw.split('@').next().unwrap();
        let called = table.itanium_name(TableName::Function(address), symbol);
        let called = called.unwrap_or_else(|| crate::decompile::callees::c_identifier(symbol));
        assert_eq!(own, format!("{called}_plt"), "{raw}");
        assert!(!called.starts_with("_Z"), "{raw}: {own}");
        if let Some(other) = taken.insert(own.clone(), stub(index)) {
            panic!("{raw}: the stub's name {own} is also that of {other:#x}");
        }
    }
}

/// The property of the module's rule over the names of one table: two
/// names with different table spellings never print as one name, unless
/// both print as every released profile prints them, and a decoded name is
/// no other symbol's released printed name.
fn assert_one_name_one_symbol(printed: &[(String, String, String)]) {
    use std::collections::HashMap;
    let symbol = |raw: &str| raw.split('@').next().unwrap().to_owned();
    let mut by_name: HashMap<&str, Vec<&(String, String, String)>> = HashMap::new();
    for row in printed {
        by_name.entry(row.2.as_str()).or_default().push(row);
    }
    for (name, rows) in &by_name {
        let decoded: Vec<_> = rows.iter().filter(|row| row.1 != row.2).collect();
        if decoded.is_empty() {
            continue;
        }
        for row in rows {
            assert_eq!(
                symbol(&row.0),
                symbol(&decoded[0].0),
                "{name} is printed for {} and {}",
                row.0,
                decoded[0].0
            );
        }
    }
    for row in printed.iter().filter(|row| row.1 != row.2) {
        for other in printed {
            assert!(
                (other.1 != row.2 && other.0 != row.2) || symbol(&other.0) == symbol(&row.0),
                "{} decodes to {}, which {} is or prints",
                row.0,
                row.2,
                other.0
            );
        }
    }
}

/// The name bit 98 prints for `raw` among `printed`.
fn name_of<'a>(printed: &'a [(String, String, String)], raw: &str) -> &'a str {
    &printed.iter().find(|row| row.0 == raw).expect(raw).2
}

#[test]
fn symbols_that_would_share_a_decoded_name_print_different_names() {
    // `name` is `spelling` with a tag: `_` and eight hexadecimal digits.
    #[track_caller]
    fn assert_tagged(name: &str, spelling: &str) {
        let tag = name
            .strip_prefix(spelling)
            .unwrap_or_else(|| panic!("{name}"));
        assert!(
            tag.len() == 9
                && tag.starts_with('_')
                && tag[1..]
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{name}"
        );
    }
    // The cases of the review. Before the rule the first four all printed
    // `f_int`, the next three `foo_int::bar`, and the members of
    // `std::map<std::string, int>` one text cut at 160 bytes.
    const MAP: &str = "_ZNSt3mapINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEiSt4lessIS5_ESaISt4pairIKS5_iEEE";
    let map_find = format!("{MAP}4findERS9_");
    let map_begin = format!("{MAP}5beginEv");
    let map_end = format!("{MAP}3endEv");
    let rows = [
        "_Z1fIiEvv",
        "_Z1fIPiEvv",
        "_Z1fIRiEvv",
        "_Z1fIOiEvv",
        "f_int",
        "_ZN3fooIiE3barEv",
        "_ZNK3fooIiE3barEv",
        "_ZN7foo_int3barEv",
        // Overloads: one decoded spelling, two symbols.
        "_ZN3fooIiE3bazEi",
        "_ZN3fooIiE3bazEd",
        // A template argument's sign.
        "_Z1gILi1EEvv",
        "_Z1gILin1EEvv",
        // A name alone in its spelling.
        "_ZN3fooIiE3quxEv",
        // A generated name is no symbol's spelling.
        "_Z3subILi401000EEvv",
        &map_find,
        &map_begin,
        &map_end,
        // The versions of one symbol are one symbol.
        "_ZN3fooIcE3barEv@@V_1",
        "_ZN3fooIcE3barEv@V_0",
    ];
    let printed = printed(&rows);
    assert_one_name_one_symbol(&printed);
    let name = |raw: &str| name_of(&printed, raw);
    // `f<int>` would print as the C function `f_int` does: it is tagged.
    assert_tagged(name("_Z1fIiEvv"), "f_int");
    assert_eq!(name("_Z1fIiEvv"), tagged("f_int", "_Z1fIiEvv"));
    assert_eq!(name("f_int"), "f_int");
    // A pointer, a reference and an rvalue reference are words.
    assert_eq!(name("_Z1fIPiEvv"), "f_int_ptr");
    assert_eq!(name("_Z1fIRiEvv"), "f_int_ref");
    assert_eq!(name("_Z1fIOiEvv"), "f_int_rref");
    // `foo<int>::bar` would print as `foo_int::bar` does; the `const`
    // member function has a spelling of its own.
    assert_tagged(name("_ZN3fooIiE3barEv"), "foo_int::bar");
    assert_eq!(name("_ZN7foo_int3barEv"), "foo_int::bar");
    assert_eq!(name("_ZNK3fooIiE3barEv"), "foo_int::bar_const");
    // Two overloads share `foo_int::baz`: neither prints it bare, and
    // their tags differ.
    assert_tagged(name("_ZN3fooIiE3bazEi"), "foo_int::baz");
    assert_tagged(name("_ZN3fooIiE3bazEd"), "foo_int::baz");
    assert_ne!(name("_ZN3fooIiE3bazEi"), name("_ZN3fooIiE3bazEd"));
    // `g<1>` would be spelled `g_1`, which has the shape of a global the
    // printer names by its address (`g_401000`): it keeps the mangled
    // name, as every spelling of the printer's own does.
    assert_eq!(identifier("_Z1gILi1EEvv"), None);
    assert_eq!(name("_Z1gILi1EEvv"), "_Z1gILi1EEvv");
    assert_eq!(name("_Z1gILin1EEvv"), "g_neg_1");
    assert_eq!(name("_ZN3fooIiE3quxEv"), "foo_int::qux");
    assert_eq!(identifier("_Z3subILi401000EEvv"), None);
    assert_eq!(name("_Z3subILi401000EEvv"), "_Z3subILi401000EEvv");
    assert_eq!(name("_ZN3fooIcE3barEv@@V_1"), "foo_char::bar");
    assert_eq!(name("_ZN3fooIcE3barEv@V_0"), "foo_char::bar");
    // The members of the map: three names, each within the printed bound,
    // alike up to the cut and apart after it.
    let members = [name(&map_find), name(&map_begin), name(&map_end)];
    for member in members {
        assert!((150..=160).contains(&member.len()), "{member}");
        assert!(member.starts_with("std::map_std::__cxx11::basic_string_char_"));
        // The start of the spelling, then `_` and eight digits.
        let cut = member.len() - 9;
        assert_eq!(member[..cut], members[0][..cut]);
        assert!(
            member[cut..].starts_with('_')
                && member[cut + 1..]
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "{member}"
        );
        assert_eq!(crate::decompile::callees::c_identifier(member), member);
    }
    assert!(members[0] != members[1] && members[1] != members[2] && members[0] != members[2]);
    // The suffix is a function of the table's name: the same in any image.
    assert_eq!(identifier(&map_find).as_deref(), Some(members[0]));
}

/// Every name of the `c++filt` table in one image: no two of them print
/// as one name, and most print decoded.
#[test]
fn the_names_of_the_c_filt_table_print_as_different_names() {
    use std::collections::HashMap;
    let mut rows: Vec<&str> = crate::symbols::ITANIUM_TABLE
        .iter()
        .map(|(name, _)| *name)
        .collect();
    rows.sort_unstable();
    rows.dedup();
    assert!(rows.len() >= 300, "{}", rows.len());
    let printed = printed(&rows);
    assert_one_name_one_symbol(&printed);
    // Stronger here, where no two rows are one symbol: the printed names
    // of the names bit 98 has a say in are all different.
    let mangled: Vec<_> = printed
        .iter()
        .filter(|row| row.1.starts_with("_Z"))
        .collect();
    let mut seen: HashMap<&str, &str> = HashMap::new();
    for row in &mangled {
        if let Some(other) = seen.insert(row.2.as_str(), row.0.as_str()) {
            panic!("{} and {other} both print {}", row.0, row.2);
        }
    }
    // The spelling of a name by itself is not injective, which is why the
    // table decides: the names whose spelling another name of the table
    // shares, and only those, are tagged, and only the ones the decoder
    // refuses stay mangled.
    let mut spellings: HashMap<String, Vec<&str>> = HashMap::new();
    for row in &mangled {
        if let Some(spelled) = identifier(&row.0) {
            spellings.entry(spelled).or_default().push(row.0.as_str());
        }
    }
    let released: std::collections::HashSet<&str> =
        printed.iter().map(|row| row.1.as_str()).collect();
    let (mut decoded, mut shared) = (0, 0);
    for row in &mangled {
        let alone = identifier(&row.0).filter(|spelled| {
            spellings[spelled].len() == 1 && !released.contains(spelled.as_str())
        });
        match alone {
            Some(spelled) => {
                assert_eq!(row.2, spelled, "{}", row.0);
                decoded += 1;
            }
            None => match identifier(&row.0) {
                Some(spelled) => {
                    assert_eq!(row.2, tagged(&spelled, &row.0), "{}", row.0);
                    assert_ne!(row.2, spelled, "{}", row.0);
                    shared += 1;
                }
                None => assert_eq!(row.2, row.1, "{}", row.0),
            },
        }
    }
    assert!(
        decoded >= 180,
        "{decoded} decoded, {shared} share a spelling"
    );
    assert!(shared >= 2, "{shared}");
}

/// The table decides once, within a bound on the decoder's work for the
/// whole image.
#[test]
fn the_names_of_an_image_are_decoded_within_a_bound_on_work() {
    use crate::classes::demangle::units_done;
    // A name of the review (cheap since the read-ahead note), a name the
    // parser refuses after 450 class names and one it decodes at a cost
    // above a name's allowance: 20,000 of each, every one another symbol.
    let reviewed =
        |index: usize| format!("_ZN6x{index:05}cvT_{}{}v", "IT_".repeat(16), "E".repeat(16));
    let refused = |index: usize| format!("_Z6r{index:05}I{}", "1A".repeat(450));
    let costly = |index: usize| {
        let arguments = crate::classes::demangle::doubling_arguments(1, 10);
        format!("_Z6c{index:05}I{arguments}Evv")
    };
    const NAMES: usize = 20_000;
    for (make, limited) in [
        (&reviewed as &dyn Fn(usize) -> String, false),
        (&refused, true),
        (&costly, true),
    ] {
        let rows: Vec<(u64, String)> = (0..NAMES)
            .map(|index| (0x10_0000 + 16 * index as u64, make(index)))
            .collect();
        let functions: Vec<(u64, &str)> = rows
            .iter()
            .map(|(address, raw)| (*address, raw.as_str()))
            .collect();
        let table = crate::decompile::callees::CalleeNames::of_table_names(&functions, &[], &[]);
        let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
        let before = units_done();
        let started = std::time::Instant::now();
        let first = names.name(rows[0].0).unwrap();
        let done = units_done() - before;
        // The whole image's names, at the first question: within the
        // image's units and a name's allowance each, and charged no less
        // than was done.
        const WORK: u64 = 4_000_000;
        const NAME: u64 = 1_000;
        assert!(done <= WORK + NAME * NAMES as u64, "{done}");
        assert!(table.itanium_census_work() >= done.min(WORK), "{done}");
        assert_eq!(table.itanium_names_limited(), limited, "{first}");
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        // Asking again costs the names asked for, not the image.
        let before = units_done();
        let mut decoded = 0;
        for (address, _) in &rows {
            let name = names.name(*address).unwrap();
            // The decoded spelling, or the name every profile prints.
            let released = table.name(*address).unwrap();
            decoded += usize::from(name != released);
            assert!(name == released || !name.starts_with("_Z"), "{name}");
        }
        if limited {
            // Past the bound every name keeps its mangled spelling, and
            // is not read again when it is asked for.
            assert!(decoded < NAMES, "{decoded}");
            assert_eq!(names.name(rows[NAMES - 1].0), table.name(rows[NAMES - 1].0));
            assert!(
                units_done() - before <= done + NAME * 64,
                "{}",
                units_done() - before
            );
        } else {
            assert_eq!(decoded, 0, "c++filt refuses the name of the review");
        }
    }
}

// ---------------------------------------------------------------------
// The census: its cost and its bounds
// ---------------------------------------------------------------------

/// A table of function names, each at an address of its own.
fn table_of(rows: &[String]) -> crate::decompile::callees::CalleeNames {
    let functions: Vec<(u64, &str)> = rows
        .iter()
        .enumerate()
        .map(|(index, raw)| (0x10_0000 + 16 * index as u64, raw.as_str()))
        .collect();
    crate::decompile::callees::CalleeNames::of_table_names(&functions, &[], &[])
}

/// The shape of the review: 200,000 overloads of `f<int>`, all spelled
/// `f_int`, and 200,000 C functions named `f_int` at other addresses.
/// Every printed `f_int` used to read the whole run of rows spelled so
/// (20,000 of each took 5.3 s, 160,000 took 298 s); now the rows are
/// sorted once and a printed name is two binary searches.
#[test]
fn a_spelling_many_names_share_is_compared_in_a_bound_number_of_steps() {
    const NAMES: usize = 200_000;
    let letters = ["i", "j", "l", "m", "c", "h", "s", "t", "d", "f", "x", "y"];
    let mut rows: Vec<String> = (0..NAMES)
        .map(|index| {
            let mut parameters = String::new();
            let mut rest = index;
            for _ in 0..6 {
                parameters.push_str(letters[rest % 12]);
                rest /= 12;
            }
            format!("_Z1fIiEv{parameters}")
        })
        .collect();
    rows.resize(2 * NAMES, "f_int".to_owned());
    let table = table_of(&rows);
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    let started = std::time::Instant::now();
    let first = names.name(0x10_0000).unwrap();
    let elapsed = started.elapsed();
    // Each overload prints the shared spelling with its own tag, and the
    // C functions keep their name.
    assert_eq!(first, tagged("f_int", &rows[0]));
    let last = 0x10_0000 + 16 * (NAMES as u64 - 1);
    assert_eq!(names.name(last).unwrap(), tagged("f_int", &rows[NAMES - 1]));
    assert_eq!(names.name(last + 16).as_deref(), Some("f_int"));
    assert!(!table.itanium_names_limited());
    // The steps: within what the sizes of the tables allow, which is
    // within the image's bound, and a few dozen a name, where reading the
    // run for every printed name was 200,000 a name.
    let (cost, steps) = table.itanium_census_table_work();
    assert!(steps <= cost, "{steps} steps of {cost}");
    assert!(cost <= 1 << 30, "{cost}");
    assert!(steps <= 128 * 2 * NAMES as u64, "{steps}");
    assert!(elapsed < std::time::Duration::from_secs(240), "{elapsed:?}");
}

/// Tables larger than the bound on comparing covers are not read: every
/// name keeps the spelling the released profiles print, the table says
/// that its bound was reached, and a search says that it looked at none.
#[test]
fn tables_above_the_bound_on_comparing_keep_every_name_mangled() {
    let rows: Vec<String> = [
        "_ZN3fooIiE3barEv",
        "_Z1fIiEvv",
        "_Z1fIPiEvv",
        "f_int",
        "_ZN3foo3bazEv",
    ]
    .map(str::to_owned)
    .to_vec();
    let address = |index: u64| 0x10_0000 + 16 * index;
    // Within the bound the names decode.
    let table = table_of(&rows);
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    assert_eq!(names.name(address(0)).as_deref(), Some("foo_int::bar"));
    assert!(!table.itanium_names_limited());
    let (cost, steps) = table.itanium_census_table_work();
    assert!(0 < steps && steps <= cost, "{steps} steps of {cost}");
    assert_eq!(table.itanium_names_note(), None);
    // One step short of what these tables can cost, none is read.
    for bound in [0, cost - 1] {
        let table = table_of(&rows);
        // Nothing is said of an image before its names are asked for.
        assert_eq!(table.itanium_names_note(), None);
        table.decide_itanium_names_within(bound);
        let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
        let before = crate::classes::demangle::units_done();
        for (index, raw) in rows.iter().enumerate() {
            let at = address(index as u64);
            assert_eq!(names.name(at), table.name(at), "{raw}");
            assert_eq!(
                table.itanium_name(TableName::Function(at), &table.name(at).unwrap()),
                None,
                "{raw}"
            );
        }
        assert_eq!(crate::classes::demangle::units_done(), before);
        assert!(table.itanium_names_limited());
        // The image says it once, in these words.
        assert_eq!(
            table.itanium_names_note(),
            Some(
                "C++ names were not decoded for this image: its symbol table is over the bound \
                 on comparing decoded names, so pseudocode prints every Itanium C++ name as the \
                 symbol table spells it. No function's status depends on this."
            )
        );
        assert_eq!(table.itanium_census_table_work(), (cost, 0));
        let mut work = crate::classes::demangle::Work::new(1_000_000);
        assert_eq!(
            table.itanium_spelled("foo_int::bar", &mut work),
            (Vec::new(), true)
        );
    }
    // At exactly the cost they are.
    let table = table_of(&rows);
    table.decide_itanium_names_within(cost);
    assert!(!table.itanium_names_limited());
    assert_eq!(table.itanium_names_note(), None);
}

/// The largest tables the bound on comparing covers, by the formula the
/// census uses: the figures its comment states.
#[test]
fn the_largest_tables_under_the_bound_on_comparing() {
    use crate::decompile::callees::itanium_table_cost as cost;
    const BOUND: u64 = 1 << 30;
    assert_eq!(cost(1, 1).1, BOUND);
    // Every printed name a decodable one: 4,364,804 names.
    assert_eq!(cost(4_364_804, 4_364_804).0, 1_073_741_784);
    assert!(cost(4_364_804, 4_364_804).0 <= BOUND);
    assert!(cost(4_364_805, 4_364_805).0 > BOUND);
    // A million decodable names: among 6,075,395 printed ones.
    assert_eq!(cost(1_000_000, 6_075_395).0, 1_073_741_755);
    assert!(cost(1_000_000, 6_075_395).0 <= BOUND);
    assert!(cost(1_000_000, 6_075_396).0 > BOUND);
    // What the comment gave before: a million among four million.
    assert_eq!(cost(1_000_000, 4_000_000).0, 723_000_000);
    // A larger table never costs less, so every table within these sizes
    // is covered: by a decodable name more (also where a search takes a
    // step more, at a power of two) and by a printed name more.
    for rows in [1, 2, 1_000, 65_535, 65_536, 1_048_575, 1_048_576, 4_194_303] {
        for printed in [rows, 2 * rows, 6_000_000] {
            let here = cost(rows, printed).0;
            assert!(here < cost(rows + 1, printed).0, "{rows} {printed}");
            assert!(here < cost(rows, printed + 1).0, "{rows} {printed}");
        }
    }
}

/// The comparison that sorts once decides every table as the one it
/// replaced, which read the run of rows for each printed name: 3,000
/// tables of functions, slots and data whose names are drawn from a small
/// space, with C names that are the spellings and the tagged spellings of
/// the others.
#[test]
fn the_census_decides_as_the_comparison_it_replaced() {
    let scopes = ["", "N1AE", "N1AIiEE", "N3fooIiEE", "N7foo_intE", "NK1AIiEE"];
    let bases = [
        "1f",
        "1g",
        "3bar",
        "5f_int",
        "5g_ptr",
        "1fIiE",
        "1fIPiE",
        "1fIRiE",
        "5f_intI3ptrE",
        "1gILin1EE",
        "1gILi1EE",
        "5g_negILi1EE",
        "cviIiE",
        "eqIiE",
    ];
    let parameters = ["v", "i", "d", "Pi", "iv", "RKi"];
    let suffixes = ["", ".cold", ".part.0", "@V1", "@@V2", ".isra.0.cold"];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let (mut decoded, mut tagged_names, mut refused) = (0, 0, 0);
    for round in 0..3_000 {
        let mut pool: Vec<String> = Vec::new();
        for _ in 0..4 + next(20) {
            let scope = scopes[next(scopes.len())];
            let base = bases[next(bases.len())];
            let result = if base.contains('I') { "v" } else { "" };
            let parameter = parameters[next(parameters.len())];
            let name = match scope.strip_prefix('N') {
                None => format!("_Z{base}{result}{parameter}"),
                Some(inner) => {
                    let (qualifier, inner) = match inner.strip_prefix('K') {
                        Some(inner) => ("K", inner),
                        None => ("", inner),
                    };
                    let inner = &inner[..inner.len() - 1];
                    format!("_ZN{qualifier}{inner}{base}E{result}{parameter}")
                }
            };
            pool.push(format!("{name}{}", suffixes[next(suffixes.len())]));
        }
        // C names that are spellings of the pool's, bare and tagged, and
        // C++ names spelled as a tagged spelling.
        let mut twins: Vec<String> = Vec::new();
        for raw in &pool {
            let symbol = raw.split('@').next().unwrap();
            let Some(spelled) = identifier(symbol) else {
                continue;
            };
            let twin = match next(4) {
                0 => spelled,
                1 => tagged(&spelled, symbol),
                2 => {
                    let tagged = tagged(&spelled, symbol);
                    format!("_Z{}{tagged}v", tagged.len())
                }
                _ => continue,
            };
            if !twin.contains("::") || next(2) == 0 {
                twins.push(twin);
            }
        }
        pool.extend(twins);
        // The same name at several addresses, as local symbols are.
        for _ in 0..next(3) {
            pool.push(pool[next(pool.len())].clone());
        }
        let first = next(pool.len() + 1);
        let second = first + next(pool.len() - first + 1);
        let rows = |names: &[String], base: u64| -> Vec<(u64, String)> {
            names
                .iter()
                .enumerate()
                .map(|(index, raw)| (base + 16 * index as u64, raw.clone()))
                .collect()
        };
        let (functions, slots, data) = (
            rows(&pool[..first], 0x1_0000),
            rows(&pool[first..second], 0x90_0000),
            rows(&pool[second..], 0xa0_0000),
        );
        fn borrowed(rows: &[(u64, String)]) -> Vec<(u64, &str)> {
            rows.iter().map(|(at, raw)| (*at, raw.as_str())).collect()
        }
        let (functions, slots, data) = (borrowed(&functions), borrowed(&slots), borrowed(&data));
        let table =
            crate::decompile::callees::CalleeNames::of_table_names(&functions, &slots, &data);
        let now = table.itanium_census_decisions(u64::MAX, false);
        let then = table.itanium_census_decisions(u64::MAX, true);
        assert_eq!(now, then, "round {round}: {pool:?} {first} {second}");
        assert!(!now.3 && !now.4, "round {round}");
        refused += now.0.iter().map(Vec::len).sum::<usize>();
        tagged_names += now.1.iter().map(Vec::len).sum::<usize>();
        decoded += now.2.iter().map(Vec::len).sum::<usize>();
    }
    // The tables exercise every decision.
    assert!(
        decoded > 10_000 && tagged_names > 3_000 && refused > 1_000,
        "{decoded} decoded, {tagged_names} tagged, {refused} refused"
    );
}

/// A name a bound of the image left mangled changes nothing of a function:
/// the text, the status and the unknowns are the released profiles', and
/// the image says once that names were left.
#[test]
fn a_name_a_bound_left_mangled_changes_no_status_and_adds_no_unknown() {
    use crate::decompile::callees::{
        CalleeNames, ITANIUM_NAMES_NOT_DECODED, ITANIUM_NAMES_PARTLY_DECODED,
    };
    let graph = graph("elf");
    let table = || {
        CalleeNames::of_table_names(
            &[(TEMPLATE, "_ZN3fooIiE3barEv"), (PLAIN, "_ZN3foo3bazEv")],
            &[],
            &[],
        )
    };
    let run = |table: &CalleeNames, dispatcher| {
        pipeline::run_with(&graph, &Context::for_profile(dispatcher), table)
    };
    let json = |output: &pipeline::Output| serde_json::to_string(&output.decompilation).unwrap();
    // Within the bounds: the decoded name, and nothing to say.
    let within = table();
    let decoded = run(&within, profile::current());
    let text = decoded.decompilation.text();
    assert!(text.contains("foo_int::bar("), "{text}");
    assert_eq!(within.itanium_names_note(), None);
    let released = run(&table(), profile::before_itanium_names());
    assert!(released.decompilation.text().contains("_ZN3fooIiE3barEv("));
    // The tables over the bound on comparing: every name is left.
    let over_table = table();
    over_table.decide_itanium_names_within(0);
    // The bound on decoding work reached before the name: 6,000 names at
    // lower addresses, each several times a name's allowance to decode.
    let arguments = crate::classes::demangle::doubling_arguments(1, 10);
    let costly: Vec<String> = (0..6_000)
        .map(|index| format!("_Z6c{index:05}I{arguments}Evv"))
        .collect();
    let mut rows: Vec<(u64, &str)> = costly
        .iter()
        .enumerate()
        .map(|(index, raw)| (0x2000 + index as u64, raw.as_str()))
        .collect();
    rows.extend([(TEMPLATE, "_ZN3fooIiE3barEv"), (PLAIN, "_ZN3foo3bazEv")]);
    let over_work = CalleeNames::of_table_names(&rows, &[], &[]);
    // Nothing is said of an image before its names are asked for.
    assert_eq!(over_work.itanium_names_note(), None);
    for (bounded_table, note) in [
        (&over_table, ITANIUM_NAMES_NOT_DECODED),
        (&over_work, ITANIUM_NAMES_PARTLY_DECODED),
    ] {
        let bounded = run(bounded_table, profile::current());
        // The released profiles' answer, to the byte: the lines, the
        // status, the unknowns and what a signature is read from.
        assert_eq!(json(&bounded), json(&released), "{note}");
        assert!(bounded.decompilation.text().contains("_ZN3fooIiE3barEv("));
        assert_eq!(bounded.decompilation.status, released.decompilation.status);
        assert_eq!(
            bounded.decompilation.unknowns.len(),
            released.decompilation.unknowns.len()
        );
        assert_eq!(bounded.before_unwind_parts, released.before_unwind_parts);
        // The status the decoded text has, too: the bound is no reason.
        assert_eq!(bounded.decompilation.status, decoded.decompilation.status);
        assert_eq!(
            bounded.decompilation.unknowns.len(),
            decoded.decompilation.unknowns.len()
        );
        assert!(bounded_table.itanium_names_limited());
        // Said of the image, once its names were asked for.
        assert_eq!(bounded_table.itanium_names_note(), Some(note));
        // Nothing of the name is an answer of the source.
        let printed = bounded_table.name(TEMPLATE).unwrap();
        assert_eq!(
            bounded_table.itanium_name(TableName::Function(TEMPLATE), &printed),
            None
        );
        // The released profiles ask nothing of the names at all.
        let earlier = run(bounded_table, profile::before_itanium_names());
        assert_eq!(json(&earlier), json(&released));
    }
    assert_eq!(
        ITANIUM_NAMES_PARTLY_DECODED,
        "Some C++ names were not decoded for this image: decoding its names reached the bound \
         on that work, so pseudocode prints the names past the bound as the symbol table \
         spells them. No function's status depends on this."
    );
}

/// The stub of one of the image's own exports takes the name the table
/// prints for the symbol's definition, so it is decoded exactly when the
/// definition is.
#[test]
fn a_plt_stub_of_an_export_prints_what_its_definition_prints() {
    use crate::decompile::elf_plt_exports::ElfPltExports;
    let table = crate::decompile::callees::CalleeNames::of_table_names(
        &[
            (0x2000, "_ZN3fooIiE3barEv"),
            (0x2010, "_ZN3fooIiE3bazEi"),
            (0x2020, "_ZN3fooIiE3bazEd"),
        ],
        &[],
        &[],
    );
    let mut graph = graph("elf");
    let evidence = |stub: u64, symbol: &str, definition: u64| {
        format!(
            "plt export: stub {stub:#x} jumps through slot 0x4008, bound to the symbol {symbol}, \
             which this image defines at {definition:#x}; the call is a call to the symbol: \
             another object's definition may answer it at run time"
        )
    };
    graph.warnings = vec![
        evidence(0x1060, "_ZN3fooIiE3barEv", 0x2000),
        evidence(0x1070, "_ZN3fooIiE3bazEi", 0x2010),
        // The table prints another symbol at the definition.
        evidence(0x1080, "_ZN3fooIiE3quxEv", 0x2020),
    ];
    let exports = ElfPltExports::for_graph(&graph, &table).unwrap();
    let names = ItaniumNames::for_profile(profile::current(), &exports).unwrap();
    assert_eq!(names.name(0x2000).as_deref(), Some("foo_int::bar"));
    assert_eq!(names.name(0x1060).as_deref(), Some("foo_int::bar"));
    // The overloads share a spelling: the definition and its stub print
    // the definition's tagged one.
    let tagged = tagged("foo_int::baz", "_ZN3fooIiE3bazEi");
    assert_eq!(names.name(0x2010), Some(tagged.clone()));
    assert_eq!(names.name(0x1070), Some(tagged));
    assert_ne!(names.name(0x2020), names.name(0x2010));
    // A symbol the table does not print at the definition is not decoded
    // on the stub's word alone: its spelling could be another symbol's.
    assert_eq!(names.name(0x1080).as_deref(), Some("_ZN3fooIiE3quxEv"));
}

/// A stub of an export the released profiles print decoded already takes
/// that name when it is the name of one table spelling, and the symbol
/// otherwise; so does the symbol of a transfer through an import slot.
#[test]
fn a_symbol_named_from_elsewhere_takes_the_released_name_of_its_one_entry() {
    use crate::decompile::elf_plt_exports::ElfPltExports;
    let table = crate::decompile::callees::CalleeNames::of_table_names(
        &[
            (0x2000, "_Z9use_shapePK5Shape"),
            // Overloads: both print `shop::scale`.
            (0x2010, "_ZN4shop5scaleEi"),
            (0x2020, "_ZN4shop5scaleEl"),
            // A C function of the name `_Z4pickIlET_S0_S0_` is spelled.
            (0x2030, "_Z4pickIlET_S0_S0_"),
            (0x2040, "pick_long"),
            // A C++ function named as the C library's.
            (0x2050, "_Z4openP3Foo"),
            // A C function of the released name of another symbol.
            (0x2070, "close_bar"),
            (0x2080, "_Z9close_barP3Bar"),
            // The complete constructor; its base constructor is no row.
            (0x2090, "_ZN4shop5CrateC1Ei"),
            (0x20a0, "_ZN5StackIiEC1Ei"),
            // A name of the printer's own.
            (0x20b0, "_Z8sub_4010v"),
        ],
        &[
            (0x4100, "_ZN3ext6lookupEi"),
            (0x4108, "_ZN3ext5TableIiE4findEi"),
        ],
        &[],
    )
    // The symbols the image's own relocations bind to these addresses:
    // the tables hold another name for each.
    .with_plt(
        &[],
        &[
            (0x5090, 0x2090, "_ZN4shop5CrateC2Ei"),
            (0x50a0, 0x20a0, "_ZN5StackIiEC2Ei"),
            (0x50c0, 0x2090, "_ZN4shop5CrateD1Ev"),
            (0x50d0, 0x20a0, "_ZN5StackIlEC2El"),
            (0x50e0, 0x2000, "_Z10use_squarePK6Square"),
            (0x50f0, 0x2000, "_Z9close_barP3Baz"),
            (0x5100, 0x2010, "_ZN4shop5scaleEs"),
            (0x5110, 0x2020, "_ZN4shop5scaleEs"),
        ],
    );
    let mut graph = graph("elf");
    let evidence = |stub: u64, symbol: &str, definition: u64| {
        format!(
            "plt export: stub {stub:#x} jumps through slot 0x4008, bound to the symbol {symbol}, \
             which this image defines at {definition:#x}; the call is a call to the symbol: \
             another object's definition may answer it at run time"
        )
    };
    let stubs = [
        (0x1000, "_Z9use_shapePK5Shape", 0x2000),
        (0x1010, "_ZN4shop5scaleEi", 0x2010),
        (0x1020, "_ZN4shop5scaleEl", 0x2020),
        (0x1030, "_Z4pickIlET_S0_S0_", 0x2030),
        (0x1050, "_Z4openP3Foo", 0x2050),
        (0x1080, "_Z9close_barP3Bar", 0x2080),
        (0x1090, "_ZN4shop5CrateC2Ei", 0x2090),
        (0x10a0, "_ZN5StackIiEC2Ei", 0x20a0),
        (0x10b0, "_Z8sub_4010v", 0x20b0),
        // Symbols of another name than the tables print at the address.
        (0x10c0, "_ZN4shop5CrateD1Ev", 0x2090),
        (0x10d0, "_ZN5StackIlEC2El", 0x20a0),
        (0x10e0, "_Z10use_squarePK6Square", 0x2000),
        (0x10f0, "_Z9close_barP3Baz", 0x2000),
        (0x1100, "_ZN4shop5scaleEs", 0x2010),
        (0x1110, "_ZN4shop5scaleEs", 0x2020),
        // A symbol no relocation of the image binds to the address.
        (0x1120, "_Z8use_ringPK4Ring", 0x2000),
    ];
    graph.warnings = stubs
        .iter()
        .map(|&(stub, symbol, definition)| evidence(stub, symbol, definition))
        .collect();
    let exports = ElfPltExports::for_graph(&graph, &table).unwrap();
    let names = ItaniumNames::for_profile(profile::current(), &exports).unwrap();
    let name = |address: u64| names.name(address).unwrap();
    // The definitions print as every released profile prints them where
    // that name is one table spelling's alone.
    for (address, released) in [
        (0x2000, "use_shape"),
        (0x2050, "open"),
        (0x2090, "shop::Crate::Crate"),
        (0x20b0, "sub_4010"),
    ] {
        assert_eq!(table.name(address).as_deref(), Some(released));
        assert_eq!(name(address), released);
    }
    // One table spelling prints the name: the stub takes it.
    assert_eq!(name(0x1000), "use_shape");
    // Two do, the overloads: each definition prints its tagged spelling,
    // and so does its stub.
    for address in [0x2010, 0x2020] {
        assert_eq!(table.name(address).as_deref(), Some("shop::scale"));
    }
    assert_eq!(name(0x2010), tagged("shop::scale", "_ZN4shop5scaleEi"));
    assert_eq!(name(0x2020), tagged("shop::scale", "_ZN4shop5scaleEl"));
    assert_eq!(name(0x1010), name(0x2010));
    assert_eq!(name(0x1020), name(0x2020));
    assert_eq!(names.defined_name(0x2010), Some(name(0x2010)));
    // The table decides a name it prints mangled, for the stub too.
    assert_eq!(name(0x2030), tagged("pick_long", "_Z4pickIlET_S0_S0_"));
    assert_eq!(name(0x1030), name(0x2030));
    // The C library's name types a call: the stub keeps its symbol.
    assert_eq!(name(0x1050), "_Z4openP3Foo");
    // `close_bar` is a C function and the released name of a C++ one:
    // the C++ one prints its tagged spelling, and so does its stub.
    assert_eq!(table.name(0x2080).as_deref(), Some("close_bar"));
    assert_eq!(name(0x2080), tagged("close_bar", "_Z9close_barP3Bar"));
    assert_eq!(name(0x1080), name(0x2080));
    assert_eq!(name(0x2070), "close_bar");
    // A symbol the tables do not hold at its address prints the name of
    // the entry there when its own would be that name, or the spelling
    // the entry is decoded from.
    assert_eq!(name(0x1090), "shop::Crate::Crate");
    assert_eq!(name(0x20a0), "Stack_int::Stack");
    assert_eq!(name(0x10a0), "Stack_int::Stack");
    // A name of the printer's own is no stub's.
    assert_eq!(name(0x10b0), "_Z8sub_4010v");
    // One with another name prints its own, where nothing else prints
    // that text or is spelled so: the released decoding, or the decoded
    // spelling of a name the name-only decoder does not read.
    assert_eq!(name(0x10c0), "shop::Crate::~Crate");
    assert_eq!(name(0x10d0), "Stack_long::Stack");
    assert_eq!(name(0x10e0), "use_square");
    // Where its own name is another's too it prints the name of the
    // entry at its address: `close_bar` is two functions' released name,
    // and `shop::scale(short)` is listed at two addresses.
    assert_eq!(name(0x10f0), "use_shape");
    assert_eq!(name(0x1100), name(0x2010));
    assert_eq!(name(0x1110), name(0x2020));
    // A symbol the image's relocations do not bind to the address is not
    // named on the word of who asks.
    assert_eq!(name(0x1120), "_Z8use_ringPK4Ring");
    // A search by a printed name finds the symbol that prints it.
    let spelled = |text: &str| {
        let mut work = crate::classes::demangle::Work::new(crate::symbols::NameWork::SEARCH);
        table.itanium_spelled(text, &mut work).0
    };
    assert_eq!(spelled(&name(0x2010)), ["_ZN4shop5scaleEi"]);
    assert_eq!(spelled(&name(0x2020)), ["_ZN4shop5scaleEl"]);
    assert_eq!(spelled("shop::Crate::~Crate"), ["_ZN4shop5CrateD1Ev"]);
    assert_eq!(spelled("Stack_long::Stack"), ["_ZN5StackIlEC2El"]);
    assert_eq!(spelled("use_square"), ["_Z10use_squarePK6Square"]);
    assert_eq!(spelled("shop::scale"), [""; 0]);
    // An import slot: the released name of its one symbol, the decoded
    // name where the tables print the slot mangled, and nothing for a
    // symbol the slot is not bound to.
    assert_eq!(
        names.imported_name(0x4100, "_ZN3ext6lookupEi").as_deref(),
        Some("ext::lookup")
    );
    assert_eq!(
        names
            .imported_name(0x4108, "_ZN3ext5TableIiE4findEi")
            .as_deref(),
        Some("ext::Table_int::find")
    );
    assert_eq!(names.imported_name(0x4100, "_ZN3ext6lookupEl"), None);
    assert_eq!(names.imported_name(0x4110, "_ZN3ext6lookupEi"), None);
    assert_eq!(names.imported_name(0x4100, "lookup"), None);
    // Only the layer's source answers: no other profile asks.
    assert_eq!(exports.imported_name(0x4100, "_ZN3ext6lookupEi"), None);
    assert_eq!(table.imported_name(0x4100, "_ZN3ext6lookupEi"), None);
}

/// A PLT stub is a function of its own: its header prints the name of
/// what it jumps to and `_plt`, where that is a name and no other name of
/// the image, and its generated name otherwise.
#[test]
fn a_plt_stub_prints_the_name_of_what_it_jumps_to_and_plt() {
    let table = crate::decompile::callees::CalleeNames::of_table_names(
        &[
            (0x2000, "run_all"),
            (0x2010, "_ZN4shop5scaleEi"),
            (0x2020, "_ZN4shop5scaleEl"),
            (0x2030, "_ZN3fooIiE3barEv"),
            (0x2040, "_Z4openP3Foo"),
            (0x2050, "_ZN4shop5CrateC1Ei"),
            // A function of the name a stub would print.
            (0x2060, "helper"),
            (0x2070, "helper_plt"),
            (0x2080, "_Z9close_allv"),
            (0x2090, "_Z13close_all_pltv"),
            // A name that prints as the stub's would: `drop_plt`.
            (0x20a0, "drop"),
            (0x20b0, "drop.plt"),
        ],
        &[
            (0x4100, "malloc"),
            (0x4108, "_ZNSt6vectorIiSaIiEE9push_backEOi"),
            (0x4110, "_ZN3ext6lookupEi"),
        ],
        &[],
    )
    .with_plt(
        &[
            (0x1000, 0x5000),
            (0x1010, 0x5010),
            (0x1020, 0x5020),
            (0x1030, 0x5030),
            (0x1040, 0x5040),
            (0x1050, 0x5050),
            (0x1058, 0x5058),
            (0x1060, 0x5060),
            (0x1080, 0x5080),
            (0x10a0, 0x50a0),
            (0x1100, 0x4100),
            (0x1108, 0x4108),
            (0x1110, 0x4110),
            (0x1118, 0x4110),
            (0x1120, 0x6000),
            // The tables name this address as a function of its own.
            (0x2060, 0x5000),
        ],
        &[
            (0x5000, 0x2000, "run_all"),
            (0x5010, 0x2010, "_ZN4shop5scaleEi"),
            (0x5020, 0x2020, "_ZN4shop5scaleEl"),
            (0x5030, 0x2030, "_ZN3fooIiE3barEv"),
            (0x5040, 0x2040, "_Z4openP3Foo"),
            (0x5050, 0x2050, "_ZN4shop5CrateC1Ei"),
            (0x5058, 0x2050, "_ZN4shop5CrateC2Ei"),
            (0x5060, 0x2060, "helper"),
            (0x5080, 0x2080, "_Z9close_allv"),
            (0x50a0, 0x20a0, "drop"),
        ],
    );
    let names = ItaniumNames::for_profile(profile::current(), &table).unwrap();
    let scale = tagged("shop::scale", "_ZN4shop5scaleEi");
    let expected = [
        // The stub of an export: a C name, a tagged name, a decoded one.
        (0x1000, Some("run_all_plt".to_owned())),
        (0x1010, Some(format!("{scale}_plt"))),
        (
            0x1020,
            Some(format!("{}_plt", tagged("shop::scale", "_ZN4shop5scaleEl"))),
        ),
        (0x1030, Some("foo_int::bar_plt".to_owned())),
        // What it jumps to prints mangled (the C library's name).
        (0x1040, None),
        // The stubs of two symbols that print one name.
        (0x1050, None),
        (0x1058, None),
        // A function of the image prints `helper_plt`, another is it.
        (0x1060, None),
        (0x1080, None),
        (0x10a0, None),
        // The stub of an import, named by its slot.
        (0x1100, Some("malloc_plt".to_owned())),
        (
            0x1108,
            Some("std::vector_int_std::allocator_int::push_back_plt".to_owned()),
        ),
        // Two stubs of one import.
        (0x1110, None),
        (0x1118, None),
        // A slot no symbol is bound to.
        (0x1120, None),
        (0x2060, None),
    ];
    for (stub, own) in &expected {
        assert_eq!(names.stub_name(*stub), *own, "{stub:#x}");
        let generated = format!("sub_{stub:x}");
        assert_eq!(
            table.itanium_name(TableName::Function(*stub), &generated),
            *own,
            "{stub:#x}"
        );
        if *stub != 0x2060 {
            assert_eq!(names.defined_name(*stub), *own, "{stub:#x}");
        }
        // Only the generated name of the address itself is asked about.
        assert_eq!(
            table.itanium_name(TableName::Function(*stub), "sub_0"),
            None
        );
        assert_eq!(table.itanium_name(TableName::Slot(*stub), &generated), None);
    }
    assert_eq!(table.plt_stub_names(), expected);
    assert_eq!(names.defined_name(0x2060).as_deref(), Some("helper"));
    // An address that is no stub has no such name.
    assert_eq!(names.stub_name(0x2000), None);
    assert_eq!(names.stub_name(0x3000), None);
    assert_eq!(names.address_name(0x1100), None);
    // A search by a stub's name finds the stub, and by no other text.
    assert_eq!(table.itanium_stubs_named("run_all_plt"), [0x1000]);
    assert_eq!(table.itanium_stubs_named(&format!("{scale}_plt")), [0x1010]);
    assert_eq!(table.itanium_stubs_named("malloc_plt"), [0x1100]);
    for text in [
        "helper_plt",
        "shop::Crate::Crate_plt",
        "run_all",
        "open_plt",
        "_plt",
    ] {
        assert_eq!(table.itanium_stubs_named(text), [0_u64; 0], "{text}");
    }
    // Only the layer's source answers: no other profile asks.
    assert_eq!(table.stub_name(0x1000), None);
    let before = ItaniumNames::for_profile(profile::before_itanium_names(), &table);
    assert!(before.is_none());
    assert_eq!(table.defined_name(0x1000), None);
}

#[test]
fn a_text_that_is_no_spelling_is_not_searched_for() {
    for text in [
        "foo_int::bar",
        "f_int_ptr",
        "vtable_for_Foo",
        "copy_to_user",
        "A::~A",
    ] {
        assert!(may_be_spelling(text), "{text}");
    }
    for text in [
        "",
        "sub_401000",
        "v12",
        "g_401000",
        "import_601018",
        "local_28",
        "rdi",
        "uint32_t",
        "return",
        "foo<int>::bar",
        "foo::bar()",
        "a b",
        "foo.cold",
        "9lives",
        &"x".repeat(161),
    ] {
        assert!(!may_be_spelling(text), "{text}");
    }
    // Pseudocode prints decoded names where the graphs select bit 98.
    assert!(printed_for("elf", "x86_64"));
    for (format, architecture) in [("elf", "aarch64"), ("macho", "x86_64"), ("pe", "x86_64")] {
        assert!(!printed_for(format, architecture));
    }
    for format in ["elf", "macho", "pe"] {
        let graph = graph(format);
        let selected = profile::for_graph(profile::current(), &graph);
        assert_eq!(
            selected.has_itanium_names(),
            printed_for(&graph.format, &graph.architecture),
            "{format}"
        );
    }
}
