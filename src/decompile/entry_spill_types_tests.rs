//! The entry-spill-types layer (`PassSet::ENTRY_SPILL_TYPES`, profile bit
//! 46): each case is an ELF x86-64 function given by its instruction bytes,
//! calling libc functions through their PLT entries (whose prototypes are
//! the embedded database's rows), printed under the dispatcher before the
//! layer and under `current()`. The expected text is worked out from the
//! listing beside the case.

use super::calls::{Callee, CalleeSource, Prototype};
use super::pipeline::{GraphSideInfo, Output, native};
use super::profile::{self, SemanticProfile};
use super::protos;
use super::ssa_build::BuildOptions;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph};
use crate::ir::lift_function_for_schema;

const ENTRY: u64 = 0x1000;
const STRLEN: u64 = 0x9000;
const PRINTF: u64 = 0x9010;
const FORMAT_STRING: u64 = 0x2000;
const FORMAT_INTEGER: u64 = 0x2010;

/// PLT entries of libc functions and the strings of the image, by address.
struct Plt;

impl Plt {
    fn named(address: u64) -> Option<&'static str> {
        match address {
            STRLEN => Some("strlen"),
            PRINTF => Some("printf"),
            0x9020 => Some("var_4"),
            _ => None,
        }
    }
}

impl CalleeSource for Plt {
    fn name(&self, address: u64) -> Option<String> {
        Self::named(address).map(str::to_owned)
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let Callee::Address(address) = *callee else {
            return None;
        };
        let family = protos::Family::for_format("elf")?;
        let found = protos::lookup(family, None, Self::named(address)?)?;
        super::callees::convert(found.prototype, "elf", "x86_64")
    }

    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        match address {
            FORMAT_STRING => Some(("name: %s\n".to_owned(), false)),
            FORMAT_INTEGER => Some(("count: %lu\n".to_owned(), false)),
            _ => None,
        }
    }
}

/// One instruction: its bytes, or a `call rel32` to a target.
enum Insn<'a> {
    Bytes(&'a [u8]),
    Call(u64),
}

/// One block of instructions from `ENTRY`.
fn block(instructions: &[Insn<'_>]) -> FunctionGraph {
    let mut graph = super::macho_cleanup::tests::fixture();
    graph.architecture = "x86_64".to_owned();
    graph.format = "elf".to_owned();
    graph.exception_cleanup = None;
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    graph.warnings.clear();
    graph.call_targets.clear();
    let template = graph.blocks[0].instructions[0].clone();
    let mut records = Vec::new();
    let mut address = ENTRY;
    for instruction in instructions {
        let (bytes, call) = match *instruction {
            Insn::Bytes(bytes) => (bytes.to_vec(), false),
            Insn::Call(target) => {
                let rel = (target as i64 - (address as i64 + 5)) as i32;
                let mut bytes = vec![0xe8];
                bytes.extend_from_slice(&rel.to_le_bytes());
                if !graph.call_targets.contains(&target) {
                    graph.call_targets.push(target);
                }
                (bytes, true)
            }
        };
        let mut record = template.clone();
        record.address = address;
        record.size = bytes.len() as u32;
        record.bytes = crate::analysis::RecordBytes::new(&bytes);
        record.flow = if call { "call" } else { "next" }.into();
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

fn run_with(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Output {
    let selected = profile::for_graph(dispatcher, graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, &Plt);
    native(ir, side, selected, &options, &Plt)
}

/// The text before the layer and with it.
fn texts(instructions: &[Insn<'_>]) -> (String, String) {
    let graph = block(instructions);
    let before = run_with(&graph, profile::before_entry_spill_types());
    // The dispatcher with the layer and none after it (the
    // source-expressions layer, bit 50, comes later).
    let after = run_with(&graph, profile::before_source_expressions());
    assert!(after.profile.has_entry_spill_types());
    assert!(!before.profile.has_entry_spill_types());
    assert_eq!(
        profile::without_entry_spill_types(after.profile),
        before.profile
    );
    assert_eq!(after.decompilation.status, before.decompilation.status);
    (before.decompilation.text(), after.decompilation.text())
}

fn header(text: &str) -> &str {
    text.lines()
        .find(|line| line.contains("sub_1000("))
        .unwrap_or_else(|| panic!("no definition in:\n{text}"))
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|candidate| candidate.trim() == line),
        "missing `{line}` in:\n{text}"
    );
}

const PROLOGUE: [Insn<'static>; 3] = [
    Insn::Bytes(&[0x55]),                   // push rbp
    Insn::Bytes(&[0x48, 0x89, 0xe5]),       // mov rbp, rsp
    Insn::Bytes(&[0x48, 0x83, 0xec, 0x20]), // sub rsp, 0x20
];
const SPILL_RDI: Insn<'static> = Insn::Bytes(&[0x48, 0x89, 0x7d, 0xf8]); // mov [rbp-8], rdi
const RELOAD_RDI: [Insn<'static>; 2] = [
    Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]), // mov rax, [rbp-8]
    Insn::Bytes(&[0x48, 0x89, 0xc7]),       // mov rdi, rax
];
const EPILOGUE: [Insn<'static>; 2] = [
    Insn::Bytes(&[0xc9]), // leave
    Insn::Bytes(&[0xc3]), // ret
];

fn function(parts: &[&[Insn<'static>]]) -> Vec<Insn<'static>> {
    let mut out = Vec::new();
    for part in parts {
        for insn in *part {
            out.push(match insn {
                Insn::Bytes(bytes) => Insn::Bytes(bytes),
                Insn::Call(target) => Insn::Call(*target),
            });
        }
    }
    out
}

/// Frame names alone on top of the replay dispatcher.
fn frame_texts(parts: &[&[Insn<'static>]]) -> (String, String) {
    let graph = block(&function(parts));
    let before = run_with(&graph, profile::before_frame_types());
    let after = run_with(&graph, profile::before_spill_pointers());
    assert_eq!(after.profile.id ^ before.profile.id, 1 << 80);
    assert_eq!(before.decompilation.status, after.decompilation.status);
    let current = run_with(&graph, profile::before_slot_types());
    assert_eq!(current.decompilation.text(), after.decompilation.text());
    assert_eq!(current.decompilation.status, after.decompilation.status);
    (before.decompilation.text(), after.decompilation.text())
}

/// The pointer layer works with either spelling of the same frame.
fn pointer_texts(parts: &[&[Insn<'static>]]) -> (String, String) {
    let graph = block(&function(parts));
    let replay = run_with(&graph, profile::before_frame_types());
    let before = run_with(&graph, profile::before_spill_pointers());
    // Later profiles keep the text of the single-spill fixtures.
    let after = run_with(&graph, profile::before_unwind_owners());
    let current = run_with(
        &graph,
        profile::with_named_objects(profile::with_call_pointers(profile::before_slot_types())),
    );
    let owners = run_with(&graph, profile::before_frame_cursors());
    assert_eq!(owners.profile.id ^ after.profile.id, 1 << 110);
    assert_eq!(owners.decompilation.text(), after.decompilation.text());
    assert_eq!(owners.decompilation.status, after.decompilation.status);
    // Bits 111 and 112 print the same pointers with their own accesses
    // (`slot_types_tests`).
    let previous = run_with(&graph, profile::before_slot_types());
    assert_eq!(
        previous.profile.id ^ owners.profile.id,
        (3 << 120) | profile::X64_LOCAL_TYPE_OFFSETS & !(3 << 111)
    );
    assert_eq!(previous.decompilation.text(), after.decompilation.text());
    assert_eq!(previous.decompilation.status, after.decompilation.status);
    assert_eq!(
        current.profile.id ^ previous.profile.id,
        (1 << 115) | profile::CALL_POINTERS_PROFILE_OFFSET
    );
    assert_eq!(current.decompilation.text(), after.decompilation.text());
    assert_eq!(current.decompilation.status, after.decompilation.status);
    let pointers = run_with(
        &graph,
        profile::with_spill_pointers(profile::before_frame_types()),
    );
    // The profile below bit 110 also has bits 90 to 92 and the tail jump
    // bits 100 to 102, which change nothing here.
    assert_eq!(
        after.profile.id ^ before.profile.id,
        (1 << 81) | (7 << 90) | (7 << 100)
    );
    assert_eq!(pointers.profile.id ^ replay.profile.id, 1 << 81);
    assert!(!pointers.profile.has_frame_types());
    assert_eq!(
        header(&before.decompilation.text()),
        header(&replay.decompilation.text())
    );
    assert_eq!(
        header(&pointers.decompilation.text()),
        header(&after.decompilation.text())
    );
    for result in [&before, &after, &pointers] {
        assert_eq!(result.decompilation.status, replay.decompilation.status);
    }
    (before.decompilation.text(), after.decompilation.text())
}

fn spill_address_texts(body: &[Insn<'static>]) -> (String, String) {
    pointer_texts(&[&PROLOGUE, &[SPILL_RDI], body, &EPILOGUE])
}

#[test]
fn spill_field_addresses_prove_a_pointer_but_do_not_type_the_object() {
    let (previous, text) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]), // rax = [rbp-8]
        Insn::Bytes(&[0xc6, 0x40, 8, 1]),       // byte [rax+8] = 1
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x8b, 0x40, 4]), // eax = [rax+4]
    ]);
    assert!(header(&previous).contains("uint64_t rdi"), "{previous}");
    assert!(header(&text).contains("void *rdi"), "{text}");
    assert_eq!(text.matches("(uint64_t)rdi").count(), 2, "{text}");
    assert!(!text.contains("*(void"), "{text}");
}

#[test]
fn a_spill_offset_must_prove_the_base_and_end_in_an_access() {
    for second in [
        Insn::Bytes(&[0x48, 0x83, 0xc0, 8]), // add rax,8, returned as an integer
        Insn::Bytes(&[0x8b, 0x80, 0, 0x40, 0, 0]), // [rax+0x4000] may index a global
        Insn::Bytes(&[0x8b, 0x04, 0x30]),    // [rax+rsi], either operand may be the pointer
        Insn::Bytes(&[0x48, 0x83, 0xe0, 7]), // integer use alongside a dereference
    ] {
        let (previous, text) = spill_address_texts(&[
            Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
            Insn::Bytes(&[0xc6, 0x40, 8, 1]),
            Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
            second,
        ]);
        assert_eq!(previous, text);
    }
}

#[test]
fn an_opaque_spill_keeps_explicit_memory_access_widths() {
    let (_, text) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0xc6, 0x40, 8, 1]),
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x8b, 0x00]), // mov eax, [rax]
    ]);
    assert!(header(&text).contains("void *rdi"), "{text}");
    assert!(text.contains("*(uint32_t*)"), "{text}");
    assert!(!text.contains("*rdi;"), "{text}");
}

#[test]
fn a_spill_forwarded_to_an_unknown_call_has_an_unresolved_use() {
    let (before, after) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0xc6, 0x40, 8, 1]),
        Insn::Bytes(&[0x48, 0x8b, 0x7d, 0xf8]), // reload into rdi
        Insn::Call(0x9100),
    ]);
    assert_eq!(before, after);
}

#[test]
fn a_scaled_extended_index_and_memory_access_must_agree() {
    let (previous, text) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x48, 0x63, 0xf6]), // movsxd rsi, esi
        Insn::Bytes(&[0x8b, 0x04, 0xb0]), // mov eax,[rax+rsi*4]
    ]);
    assert!(header(&previous).contains("uint64_t rdi"), "{previous}");
    assert!(header(&text).contains("uint32_t *rdi"), "{text}");
    assert!(text.contains("(uint64_t)rdi"), "{text}");
    let (previous, mismatch) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x48, 0x63, 0xf6]),
        Insn::Bytes(&[0x8b, 0x04, 0xf0]), // 4-byte load, 8-byte stride
    ]);
    assert_eq!(previous, mismatch);
}

#[test]
fn a_byte_index_needs_a_narrow_integer_operand() {
    let (_, byte) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x89, 0xf6]),             // zero-extend esi
        Insn::Bytes(&[0x0f, 0xb6, 0x04, 0x30]), // movzx eax,byte [rax+rsi]
    ]);
    assert!(header(&byte).contains("uint8_t *rdi"), "{byte}");
    let (previous, ambiguous) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x0f, 0xb6, 0x04, 0x30]),
    ]);
    assert_eq!(previous, ambiguous);
    let (previous, low_address) = spill_address_texts(&[
        Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
        Insn::Bytes(&[0x89, 0xf6]),
        Insn::Bytes(&[0xc6, 0x06, 1]), // mov byte [rsi], 1
        Insn::Bytes(&[0x0f, 0xb6, 0x04, 0x30]),
    ]);
    assert_eq!(previous, low_address);
}

#[test]
fn frame_displacements_follow_an_established_rbp() {
    let slot = [
        Insn::Bytes(&[0x89, 0x7d, 0xfc]), // mov [rbp-4], edi
        Insn::Bytes(&[0x8b, 0x45, 0xfc]), // mov eax, [rbp-4]
    ];
    let (before, after) = frame_texts(&[&PROLOGUE, &slot, &EPILOGUE]);
    has(&before, "uint32_t local_c;");
    has(&after, "uint32_t var_4;");
    assert_eq!(before.replace("local_c", "var_4"), after);
    let alt = [
        Insn::Bytes(&[0xf3, 0x0f, 0x1e, 0xfa]), // endbr64
        Insn::Bytes(&[0x55]),
        Insn::Bytes(&[0x48, 0x8b, 0xec]), // alternative mov rbp, rsp
    ];
    let (_, alternate) = frame_texts(&[&alt, &slot, &EPILOGUE]);
    has(&alternate, "uint32_t var_4;");

    let (original, collision) = frame_texts(&[&PROLOGUE, &slot, &[Insn::Call(0x9020)], &EPILOGUE]);
    assert!(original.contains("var_4("), "{original}");
    has(&original, "uint32_t local_c;");
    assert_eq!(original, collision);
}

#[test]
fn a_saved_rbp_alone_does_not_change_the_frame_base() {
    let (before, after) = frame_texts(&[&[
        Insn::Bytes(&[0x55]),
        Insn::Bytes(&[0x89, 0x7c, 0x24, 0xfc]), // mov [rsp-4], edi
        Insn::Bytes(&[0x8b, 0x44, 0x24, 0xfc]), // mov eax, [rsp-4]
        Insn::Bytes(&[0x5d]),
        Insn::Bytes(&[0xc3]),
    ]]);
    has(&before, "uint32_t local_c;");
    assert_eq!(before, after);
}

#[test]
fn a_spilled_argument_takes_the_width_dereferenced_after_reload() {
    let (before, after) = pointer_texts(&[
        &PROLOGUE,
        &[SPILL_RDI, Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8])], // rax = [rbp-8]
        &[Insn::Bytes(&[0x0f, 0xb6, 0x00])],                  // movzx eax, byte [rax]
        &EPILOGUE,
    ]);
    assert!(header(&before).contains("uint64_t rdi"), "{before}");
    assert!(header(&after).contains("uint8_t *rdi"), "{after}");
    assert!(after.contains("*rdi;"), "{after}");

    let (_, store) = pointer_texts(&[
        &PROLOGUE,
        &[SPILL_RDI, Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8])],
        &[
            Insn::Bytes(&[0xc7, 0x00, 1, 0, 0, 0]), // mov dword [rax], 1
            Insn::Bytes(&[0x31, 0xc0]),             // xor eax, eax
        ],
        &EPILOGUE,
    ]);
    assert!(header(&store).contains("uint32_t *rdi"), "{store}");
    has(&store, "*rdi = 1;");
}

#[test]
fn conflicting_spill_uses_do_not_type_the_argument() {
    for second in [
        Insn::Bytes(&[0x8b, 0x00]),             // dword load after a byte store
        Insn::Bytes(&[0x48, 0x83, 0xe0, 0x07]), // integer mask
    ] {
        let (before, after) = pointer_texts(&[
            &PROLOGUE,
            &[
                SPILL_RDI,
                Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
                Insn::Bytes(&[0xc6, 0x00, 1]), // mov byte [rax], 1
                Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]),
                second,
            ],
            &EPILOGUE,
        ]);
        assert!(header(&after).contains("uint64_t rdi"), "{after}");
        assert_eq!(before, after);
    }
}

#[test]
fn a_null_test_needs_a_real_access_to_supply_a_pointee() {
    let test = [
        SPILL_RDI,
        Insn::Bytes(&[0x48, 0x83, 0x7d, 0xf8, 0]), // cmp qword [rbp-8], 0
        Insn::Bytes(&[0x0f, 0x94, 0xc0]),          // sete al
        Insn::Bytes(&[0x0f, 0xb6, 0xc0]),          // movzx eax, al
    ];
    let (before, after) = pointer_texts(&[&PROLOGUE, &test, &EPILOGUE]);
    assert!(header(&after).contains("uint64_t rdi"), "{after}");
    assert_eq!(before, after);
}

/// Bit 48, over called starts (bit 47) and explicit operands (bit 46),
/// which apply before it.
#[test]
fn the_layer_is_bit_48_over_called_starts() {
    let before = profile::before_entry_spill_types();
    let now = profile::with_entry_spill_types(before);
    assert_eq!(now, profile::before_source_expressions());
    assert_eq!(profile::without_entry_spill_types(now), before);
    assert_eq!(now.id, before.id | (1 << 48));
    assert!(now.has_entry_spill_types() && now.has_called_starts());
    assert!(now.has_explicit_operands() && now.has_loads_read_once());
    assert!(!before.has_entry_spill_types() && before.has_called_starts());
}

/// `push rbp; mov rbp, rsp; sub rsp, 0x20; mov [rbp-8], rdi;
/// mov rax, [rbp-8]; mov rdi, rax; call strlen; leave; ret`: the spill slot
/// only holds the entry rdi, so the reload passed to `strlen` is rdi and the
/// parameter takes strlen's `const char *`. The text still reads `rdi` there.
#[test]
fn a_parameter_reloaded_from_its_spill_slot_takes_the_prototype_type() {
    let insns = function(&[
        &PROLOGUE,
        &[SPILL_RDI],
        &RELOAD_RDI,
        &[Insn::Call(STRLEN)],
        &EPILOGUE,
    ]);
    let (before, after) = texts(&insns);
    assert!(header(&before).contains("uint64_t rdi"), "{before}");
    assert!(header(&after).contains("const char *rdi"), "{after}");
    has(&after, "return strlen(rdi);");
    assert!(!after.contains("local_"), "{after}");
}

/// The slot is written again after the call (`mov [rbp-8], rax`): a reload
/// may read a value other than the entry rdi, so nothing is joined.
#[test]
fn a_slot_written_again_joins_nothing() {
    let insns = function(&[
        &PROLOGUE,
        &[SPILL_RDI],
        &RELOAD_RDI,
        &[
            Insn::Call(STRLEN),
            Insn::Bytes(&[0x48, 0x89, 0x45, 0xf8]), // mov [rbp-8], rax
            Insn::Bytes(&[0x48, 0x8b, 0x45, 0xf8]), // mov rax, [rbp-8]
        ],
        &EPILOGUE,
    ]);
    let (before, after) = texts(&insns);
    assert_eq!(before, after);
    assert!(!header(&after).contains("char *rdi"), "{after}");
}

/// A frame address below the slot is passed to a call (`lea rdi,
/// [rbp-0x18]; call strlen`): the object there may reach the slot, so
/// nothing is joined.
#[test]
fn a_frame_address_let_go_of_below_the_slot_joins_nothing() {
    let insns = function(&[
        &PROLOGUE,
        &[
            SPILL_RDI,
            Insn::Bytes(&[0x48, 0x8d, 0x7d, 0xe8]), // lea rdi, [rbp-0x18]
            Insn::Call(STRLEN),
        ],
        &RELOAD_RDI,
        &[Insn::Call(STRLEN)],
        &EPILOGUE,
    ]);
    let (before, after) = texts(&insns);
    assert_eq!(before, after);
    assert!(!header(&after).contains("char *rdi"), "{after}");
}

/// `mov rsi, rdi; mov edi, "name: %s\n"; xor eax, eax; call printf; ret`:
/// the format's `%s` takes a `char *`, so rdi, which nothing else types, is
/// one.
#[test]
fn a_format_strings_percent_s_argument_is_a_char_pointer() {
    let insns = [
        Insn::Bytes(&[0x48, 0x89, 0xfe]),             // mov rsi, rdi
        Insn::Bytes(&[0xbf, 0x00, 0x20, 0x00, 0x00]), // mov edi, 0x2000
        Insn::Bytes(&[0x31, 0xc0]),                   // xor eax, eax
        Insn::Call(PRINTF),
        Insn::Bytes(&[0xc3]), // ret
    ];
    let (before, after) = texts(&insns);
    assert!(!header(&before).contains("char *rdi"), "{before}");
    assert!(header(&after).contains("char *rdi"), "{after}");
    assert!(after.contains("printf(\"name: %s"), "{after}");
}

/// The same call with `%lu`: nothing says the argument is a pointer.
#[test]
fn an_integer_conversion_types_nothing() {
    let insns = [
        Insn::Bytes(&[0x48, 0x89, 0xfe]),             // mov rsi, rdi
        Insn::Bytes(&[0xbf, 0x10, 0x20, 0x00, 0x00]), // mov edi, 0x2010
        Insn::Bytes(&[0x31, 0xc0]),                   // xor eax, eax
        Insn::Call(PRINTF),
        Insn::Bytes(&[0xc3]), // ret
    ];
    let (before, after) = texts(&insns);
    assert_eq!(before, after);
}

/// `mov edi, "count: %lu\n"; xor eax, eax; call printf; ret`: RSI is as the
/// function received it, which alone would not say that the call takes it.
/// The format does.
#[test]
fn an_argument_the_format_asks_for_is_certain() {
    let graph = block(&[
        Insn::Bytes(&[0xbf, 0x10, 0x20, 0x00, 0x00]), // mov edi, 0x2010
        Insn::Bytes(&[0x31, 0xc0]),                   // xor eax, eax
        Insn::Call(PRINTF),
        Insn::Bytes(&[0xc3]), // ret
    ]);
    let text = run_with(&graph, profile::current()).decompilation.text();
    let call = text
        .lines()
        .find(|line| line.contains("printf("))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(call.contains(", rsi)"), "{text}");
    assert!(!call.contains("/*?*/"), "{text}");
    assert!(header(&text).contains("rsi"), "{text}");
}

#[test]
fn printf_string_arguments_follow_the_conversions() {
    use super::calls::printf_string_arguments;
    assert_eq!(
        printf_string_arguments("printf", "%s=%d %*s %ls %%s %p\n"),
        Some(vec![true, false, false, true, false, false])
    );
    assert_eq!(
        printf_string_arguments("__fprintf_chk", "%.*s: %s"),
        Some(vec![false, true, true])
    );
    // Positions, scanf and unknown names are not followed.
    assert_eq!(printf_string_arguments("printf", "%1$s"), None);
    assert_eq!(printf_string_arguments("scanf", "%s"), None);
    assert_eq!(printf_string_arguments("puts", "%s"), None);
}
