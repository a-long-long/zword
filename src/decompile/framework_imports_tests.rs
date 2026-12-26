//! Jumps through the import slots of Mach-O arm64 code under the
//! framework-imports layer (`PassSet::FRAMEWORK_IMPORTS`, profile bit 60).

use super::calls::NoCallees;
use super::pipeline::{GraphSideInfo, native};
use super::profile::{self, OUTPUTS_025_PROFILE_OFFSET, SemanticProfile};
use super::ssa_build::BuildOptions;
use super::system_float_values_tests::graph;
use crate::analysis::FunctionGraph;
use crate::ir::lift_function_for_schema;
use crate::pe_import_calls::{PeImportTransfer, PeImportUse};
use crate::pe_metadata::{PeImportTable, PeImportTarget, PeString};

pub(super) const MACOS: &str =
    "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation";
pub(super) const IOS: &str = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

/// The stub `adrp x16, 0x8000; ldr x16, [x16]; br x16` of `symbol`.
pub(super) fn stub(format: &str, library: &str, symbol: &str) -> FunctionGraph {
    let code: [&[u8]; 3] = [
        &0xf000_0030_u32.to_le_bytes(),
        &0xf940_0210_u32.to_le_bytes(),
        &0xd61f_0200_u32.to_le_bytes(),
    ];
    let mut graph = graph(format, "aarch64", 0x1000, &[(&code[..], &[])]);
    let text = |text: &str| PeString {
        text: text.to_owned(),
        file_offset: 0x900,
    };
    let jump = &mut graph.blocks[0].instructions[2];
    jump.flow = "indirect_branch".into();
    jump.pe_import = Some(Box::new(PeImportTransfer {
        use_site: PeImportUse {
            slot_address: 0x8000,
            load_address: 0x1004,
            setup_address: Some(0x1000),
        },
        target: PeImportTarget {
            slot_address: 0x8000,
            iat_file_offset: 0x800,
            descriptor_file_offset: 0x700,
            lookup_file_offset: 0x780,
            library: text(library),
            name: Some(text(symbol)),
            ordinal: None,
            table: PeImportTable::Ordinary,
        },
    }));
    graph
}

fn text(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> (bool, String) {
    let selected = profile::for_graph(dispatcher, graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, &NoCallees);
    let output = native(ir, side, selected, &options, &NoCallees);
    (
        selected.id & OUTPUTS_025_PROFILE_OFFSET != 0,
        output.decompilation.text(),
    )
}

#[test]
fn a_framework_stub_takes_the_declaration_on_macos_and_ios() {
    let mut texts = Vec::new();
    for library in [MACOS, IOS] {
        let graph = stub("macho", library, "_CFRelease");
        let (bit, before) = text(&graph, profile::before_outputs_025());
        assert!(!bit && !before.contains("CFTypeRef"), "{before}");
        let (bit, after) = text(&graph, profile::current());
        assert!(bit && after.contains("CFTypeRef"), "{after}");
        assert!(after.contains("_CFRelease("), "{after}");
        texts.push(after);
    }
    assert_eq!(texts[0], texts[1]);
}

/// Everything else keeps the text it had: a stub jumps through a register
/// that passes no argument.
#[test]
fn other_stubs_keep_their_text() {
    for (format, library, symbol) in [
        (
            "macho",
            "@rpath/CoreFoundation.framework/CoreFoundation",
            "_CFRelease",
        ),
        ("macho", "/tmp/CoreFoundation", "_CFRelease"),
        ("macho", "", "_CFRelease"),
        ("macho", IOS, "CFRelease"),
        ("macho", IOS, "_CFNotDeclaredHere"),
        ("macho", IOS, "_IOObjectRelease"),
        ("elf", IOS, "_CFRelease"),
    ] {
        let graph = stub(format, library, symbol);
        let (_, before) = text(&graph, profile::before_outputs_025());
        let (_, after) = text(&graph, profile::current());
        assert_eq!(before, after, "{format} {library} {symbol}");
    }
}
