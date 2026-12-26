//! A header declares the floating-point argument registers its text reads
//! (`float_arguments`), under every convention that has some.

use super::DecompilationStatus::{self, Complete, Partial};
use super::calls::NoCallees;
use super::float_arguments::o32_places;
use super::pipeline::{self, Context};
use super::profile::{self, SemanticProfile};
use super::tail_paths_tests::graph_of;
use crate::analysis::FunctionGraph;

const SLOT: &str = "mips_delay";
const END: &str = "mips_delay_end";

/// One block at 0x1000: the bytes of each instruction in hex. The last one
/// returns, on MIPS from the slot of the return in front of it.
fn body(format: &str, architecture: &str, code: &[&str]) -> FunctionGraph {
    let last = code.len() - 1;
    let code: Vec<_> = code
        .iter()
        .enumerate()
        .map(|(index, &bytes)| {
            let mips = architecture.starts_with("mips");
            let flow = match (mips, last - index) {
                (true, 1) => SLOT,
                (true, 0) => END,
                (false, 0) => "return",
                _ => "next",
            };
            (bytes, flow, &[][..])
        })
        .collect();
    graph_of(format, architecture, &[(0x1000, &code)])
}

/// Whether the run says that the order of the parameters is open.
fn order_is_open(graph: &FunctionGraph) -> bool {
    let context = Context::for_profile(profile::current());
    let text = pipeline::run_with(graph, &context, &NoCallees).decompilation;
    text.unknowns.iter().any(|unknown| {
        unknown
            .reason
            .starts_with("the order between integer and floating-point parameters")
    })
}

fn shown(
    graph: &FunctionGraph,
    dispatcher: &'static SemanticProfile,
) -> (DecompilationStatus, String, String) {
    let text =
        pipeline::run_with(graph, &Context::for_profile(dispatcher), &NoCallees).decompilation;
    let status = text.status;
    let whole = text.text();
    let (_, rest) = whole
        .split_once(&format!("sub_{:x}(", graph.entry))
        .unwrap_or_else(|| panic!("{whole}"));
    let header = rest.split_once(") {").unwrap().0.to_owned();
    (status, header, whole)
}

/// `void store_d(struct box *b, double w) { b->w = w; }` and its relatives,
/// as Clang compiles them. 0.2.4 calls each of them complete and declares no
/// floating-point register.
#[test]
fn the_header_declares_the_floating_point_registers_the_text_reads() {
    let mut wrong = Vec::new();
    for (name, format, architecture, code, header, status) in [
        // movsd [rcx+8], xmm1; ret
        (
            "store_d",
            "pe",
            "x86_64",
            &["f20f114908", "c3"][..],
            "uint64_t *rcx, uint128_t xmm1",
            Complete,
        ),
        // movsd [rcx], xmm2; movsd [rcx+8], xmm1; ret
        (
            "pair_make",
            "pe",
            "x86_64",
            &["f20f1111", "f20f114908", "c3"],
            "struct s_1000_1 *rcx, uint128_t xmm1, uint128_t xmm2",
            Complete,
        ),
        // mov [rcx], edx; movsd [rcx+8], xmm2; ret
        (
            "mixed_make",
            "pe",
            "x86_64",
            &["8911", "f20f115108", "c3"],
            "struct s_1000_1 *rcx, uint32_t rdx, uint128_t xmm2",
            Complete,
        ),
        // jr $ra; sdc1 $f13, 8($4)
        (
            "store_d",
            "elf",
            "mips64le",
            &["0800e003", "08008df4"],
            "uint64_t *mips64_r4, uint64_t mips64_f13",
            Complete,
        ),
        // stfd 1, 8(3); blr: the integer register comes first, or the
        // floating-point argument would have used it up
        (
            "store_d",
            "elf",
            "ppc64",
            &["d8230008", "4e800020"],
            "uint64_t ppc_r3, uint64_t ppc_f1",
            Complete,
        ),
        // std 5, 0(3); stfd 1, 8(3); blr: r4 stands for the `double` or for
        // a parameter the function does not read
        (
            "a gap",
            "elf",
            "ppc64",
            &["f8a30000", "d8230008", "4e800020"],
            "uint64_t ppc_r3, uint64_t ppc_r4, uint64_t ppc_r5, uint64_t ppc_f1",
            Partial,
        ),
        // stfd 1, 8(3); blr
        (
            "store_d",
            "elf",
            "ppc",
            &["d8230008", "4e800020"],
            "uint32_t ppc32_r3, uint64_t ppc_f1",
            Partial,
        ),
        // fsd fa0, 8(a0); ret
        (
            "store_d",
            "elf",
            "riscv64",
            &["08a5", "8280"],
            "uint64_t a0, uint64_t fa0",
            Partial,
        ),
        // lui a5, 0x12; fsd fa0, 0(a5); ret: one class, one order
        (
            "g = w",
            "elf",
            "riscv64",
            &["b7270100", "88a3", "8280"],
            "uint64_t fa0",
            Complete,
        ),
        // lui $2, 0x41; jr $ra; swc1 $f12, 16($2)
        (
            "g = f",
            "elf",
            "mips32le",
            &["4100023c", "0800e003", "10004ce4"],
            "uint32_t mips32_f12",
            Complete,
        ),
        // lui $2, 0x41; sw $6, 8($2); jr $ra; sdc1 $f12, 0($2): the `double`
        // uses up $4 and $5
        (
            "g = d, h = i",
            "elf",
            "mips32le",
            &["4100023c", "080046ac", "0800e003", "00004cf4"],
            "uint32_t mips32_f12, uint32_t mips32_f13, uint32_t mips32_r6",
            Complete,
        ),
    ] {
        let graph = body(format, architecture, code);
        let at = format!("{name} {format} {architecture}");
        let (now, declared, text) = shown(&graph, profile::current());
        let open = order_is_open(&graph);
        if (declared.as_str(), now, open) != (header, status, status == Partial) {
            wrong.push(format!("{at}: not `{header}` and {status:?}\n{text}"));
            continue;
        }
        // What the body reads is in the header, and was not before.
        let float = header
            .rsplit(", ")
            .find(|p| p.contains("_f") || p.contains("xmm") || p.contains("fa"));
        let float = float.unwrap().rsplit(' ').next().unwrap();
        let (before, undeclared, text) = shown(&graph, profile::before_outputs_025());
        assert!(!undeclared.contains(float), "{at}\n{text}");
        assert!(text.contains(float), "{at}\n{text}");
        assert_eq!(before, Complete, "{at}\n{text}");
        // A plan without the 0.2.5 outputs keeps its text.
        let old = profile::for_graph(profile::before_outputs_025(), &graph);
        assert_eq!(shown(&graph, old).2, text, "{at}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A function that reads no floating-point argument register keeps the text
/// it had.
#[test]
fn a_function_without_a_floating_point_parameter_keeps_its_text() {
    for (format, architecture, code) in [
        // mov [rcx], edx; ret
        ("pe", "x86_64", &["8911", "c3"][..]),
        // jr $ra; sd $5, 8($4)
        ("elf", "mips64le", &["0800e003", "080085fc"]),
        // std 4, 0(3); blr. Big-endian code has the layer for its stores.
        ("elf", "ppc64le", &["000083f8", "2000804e"]),
        // stfd 14, 8(3); blr: a saved register
        ("elf", "ppc64le", &["0800c3d9", "2000804e"]),
        // sd a1, 8(a0); ret
        ("elf", "riscv64", &["0ce5", "8280"]),
    ] {
        let graph = body(format, architecture, code);
        assert_eq!(
            shown(&graph, profile::current()),
            shown(&graph, profile::before_outputs_025()),
            "{format} {architecture} {code:?}"
        );
    }
}

/// A conversion keeps the upper lanes of its destination: XMM0 is written,
/// and no parameter. `double f(int unread, int b) { return b; }`.
#[test]
fn a_register_that_only_lends_its_upper_lanes_is_no_parameter() {
    // cvtsi2sd xmm0, edx; ret
    let graph = body("pe", "x86_64", &["f20f2ac2", "c3"]);
    let (_, header, text) = shown(&graph, profile::current());
    assert!(!header.contains("xmm0"), "{text}");
    assert!(header.contains("edx") || header.contains("rdx"), "{text}");
}

/// A variadic function of the 32-bit PowerPC convention saves `f1` to `f8`
/// for `va_arg` where CR says the caller passes some. They are no
/// parameters, unless the body reads one elsewhere.
#[test]
fn registers_saved_for_va_arg_are_no_parameters() {
    let saves = (1..=8u32).map(|register| {
        // stfd N, 32 + 8 * N(1)
        format!(
            "{:08x}",
            0xd801_0000 | register << 21 | (0x20 + 8 * register)
        )
    });
    let saves: Vec<String> = saves.collect();
    for (more, last, read) in [
        // stw 3, 8(1)
        (&[][..], "90610008", 0),
        // stfd 1, 0(3), behind the saves
        (&[], "d8230000", 1),
        // stfd 1, 0(3), among them
        (&["d8230000"], "90610008", 1),
    ] {
        let stores: Vec<_> = saves
            .iter()
            .map(String::as_str)
            .chain(more.iter().copied())
            .map(|store| (store, "next", &[][..]))
            .collect();
        let behind = 0x1008 + 4 * stores.len() as u64;
        for (compare, guard, variadic) in [
            // bne cr1, over the saves; the same with a hint
            (None, "4086", true),
            (None, "40c6", true),
            // bne cr0
            (None, "4082", false),
            // cmpwi cr1, 3, 0; bne cr1: `if (n == 0)`
            (Some("2c830000"), "4086", false),
        ] {
            let guard = format!("{guard}{:04x}", behind - 0x1004);
            // stwu 1, -112(1)
            let mut entry = vec![("9421ff90", "next", &[][..])];
            entry.extend(compare.map(|compare| (compare, "next", &[][..])));
            let targets = [0x1008, behind];
            entry.push((&guard, "conditional_branch", &targets));
            let start = 0x1008 - 4 * entry.len() as u64;
            let graph = graph_of(
                "elf",
                "ppc",
                &[
                    (start, &entry),
                    (0x1008, &stores),
                    (
                        behind,
                        &[
                            (last, "next", &[]),
                            // addi 1, 1, 112; blr
                            ("38210070", "next", &[]),
                            ("4e800020", "return", &[]),
                        ],
                    ),
                ],
            );
            let (_, header, text) = shown(&graph, profile::current());
            let declared = (1..=8)
                .filter(|register| header.contains(&format!("ppc_f{register}")))
                .count();
            let expected = if variadic { read } else { 8 };
            assert_eq!(declared, expected, "{compare:?} {guard} {last}\n{text}");
        }
    }
}

/// The first two parameters of MIPS O32, by the registers read: which are
/// listed, and how many integer registers they use up.
#[test]
fn o32_floating_point_parameters_use_up_integer_registers() {
    for (read, listed, words) in [
        // (float), (double), (float, float), (double, double)
        ([true, false, false, false], [true, false, false, false], 1),
        ([true, true, false, false], [true, true, false, false], 2),
        ([true, false, true, false], [true, false, true, false], 2),
        ([true, true, true, true], [true, true, true, true], 4),
        // The first one is not read, but there is one.
        ([false, false, true, false], [true, false, true, false], 2),
        ([false, false, true, true], [true, false, true, true], 4),
        ([false; 4], [false; 4], 0),
    ] {
        assert_eq!(o32_places(read), (listed, words), "{read:?}");
    }
}

/// Go's own convention passes floating-point arguments in registers, too:
/// `func f(x float64) { g(math.Float64bits(x)) }`. The header of a compiled
/// Go function lists them; with an integer parameter beside it, the order of
/// the two is open.
#[test]
fn the_header_of_a_go_function_declares_its_floating_point_registers() {
    use crate::analysis::{GoAbiEvidence, GoCallEvidence, GoFunctionRow};
    let row = |address: u64| GoFunctionRow {
        address,
        table_entry_file_offset: 0,
        function_id: 0,
        function_id_file_offset: 0,
        function_flags: 0,
        function_flags_file_offset: 0,
        name: None,
    };
    for (architecture, code, header, status) in [
        // movq rax, xmm0; call 0x2000; ret
        (
            "x86_64",
            &["66480f7ec0", "e8f60f0000", "c3"][..],
            "uint128_t xmm0",
            Complete,
        ),
        // stp x29, x30, [sp, #-16]!; fmov x0, d0; bl 0x2000;
        // ldp x29, x30, [sp], #16; ret
        // Nothing is known of the callee, and V0 still holds the parameter.
        (
            "aarch64",
            &["fd7bbfa9", "0000669e", "fe030094", "fd7bc1a8", "c0035fd6"],
            "uint128_t v0",
            Partial,
        ),
        // The same after str x0, [x0]
        (
            "aarch64",
            &[
                "fd7bbfa9", "000000f9", "0000669e", "fd030094", "fd7bc1a8", "c0035fd6",
            ],
            "uint64_t x0, uint128_t v0",
            Partial,
        ),
    ] {
        let last = code.len() - 1;
        let code: Vec<_> = code
            .iter()
            .enumerate()
            .map(|(index, &bytes)| {
                let call = bytes.starts_with("e8") || bytes.ends_with("030094");
                let flow = match index {
                    _ if call => "call",
                    _ if index == last => "return",
                    _ => "next",
                };
                (bytes, flow, &[][..])
            })
            .collect();
        let mut graph = graph_of("elf", architecture, &[(0x1000, &code)]);
        for record in &mut graph.blocks[0].instructions {
            if record.flow == "call" {
                record.go_call = Some(Box::new(GoCallEvidence {
                    layout: crate::go_pclntab::GoPclnLayout::Go120,
                    caller_entry: 0x1000,
                    caller_table_entry_file_offset: 0,
                    callee: None,
                    stack_callee: None,
                    abi: Some(Box::new(GoAbiEvidence {
                        compiled_callee: Some(row(0x2000)),
                        compiled_caller: Some(row(0x1000)),
                        ..GoAbiEvidence::default()
                    })),
                }));
            }
        }
        let (now, declared, text) = shown(&graph, profile::current());
        assert!(text.contains("go_internal_"), "{text}");
        assert_eq!((now, declared.as_str()), (status, header), "{text}");
        let (before, undeclared, text) = shown(&graph, profile::before_outputs_025());
        assert_eq!(before, Complete, "{text}");
        assert!(!undeclared.contains("uint128_t"), "{text}");
    }
}
