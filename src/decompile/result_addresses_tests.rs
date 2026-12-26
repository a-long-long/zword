use std::cell::RefCell;

use super::*;

fn hands(callees: &[u64]) -> OwnCode {
    OwnCode::Hands(callees.to_vec())
}

/// Answers questions as a reader does that remembers the bodies it read
/// (`callee_reads::StoredReads::result_address`).
struct Reader<'a> {
    bodies: &'a dyn Fn(u64) -> OwnCode,
    known: RefCell<BTreeMap<u64, OwnCode>>,
    read: RefCell<Vec<u64>>,
}

impl<'a> Reader<'a> {
    fn new(bodies: &'a dyn Fn(u64) -> OwnCode) -> Self {
        Self {
            bodies,
            known: RefCell::default(),
            read: RefCell::default(),
        }
    }

    fn ask(&self, entry: u64) -> ResultAddress {
        resolve(entry, |address| {
            self.known
                .borrow_mut()
                .entry(address)
                .or_insert_with(|| {
                    self.read.borrow_mut().push(address);
                    (self.bodies)(address)
                })
                .clone()
        })
    }
}

fn of(bodies: &[(u64, OwnCode)], entry: u64) -> ResultAddress {
    let known = |address| {
        let mut bodies = bodies.iter();
        bodies
            .find(|(known, _)| *known == address)
            .map_or(OwnCode::Unsettled(Vec::new()), |(_, code)| code.clone())
    };
    Reader::new(&known).ask(entry)
}

#[test]
fn a_read_is_found_through_every_body_that_hands_the_register_on() {
    use ResultAddress::{Read, Unread, Unsettled};
    assert_eq!(of(&[(1, OwnCode::Yes)], 1), Read);
    assert_eq!(of(&[(1, hands(&[]))], 1), Unread);
    assert_eq!(of(&[], 1), Unsettled);
    let below = |last| {
        [
            (1, hands(&[2, 3])),
            (2, hands(&[4])),
            (3, hands(&[])),
            (4, last),
        ]
    };
    assert_eq!(of(&below(OwnCode::Yes), 1), Read);
    assert_eq!(of(&below(hands(&[])), 1), Unread);
    assert_eq!(of(&below(OwnCode::Unsettled(Vec::new())), 1), Unsettled);
    // A read that is seen settles it whatever else is unknown, and what is
    // unknown is not taken for a no.
    let beside = |last| [(1, OwnCode::Unsettled(vec![2])), (2, last)];
    assert_eq!(of(&beside(OwnCode::Yes), 1), Read);
    assert_eq!(of(&beside(hands(&[])), 1), Unsettled);
}

/// Two entries into one ring of functions, asked about in both orders: what
/// one answer met is not kept as the answer for the other, and no body is
/// read twice.
#[test]
fn a_ring_answers_the_same_in_either_order() {
    const LENGTH: u64 = MAX_BODIES as u64 + 10;
    let short = |address| hands(&[address % 3]);
    let none = |address| hands(&[(address + 1) % LENGTH]);
    let reader = |address| {
        if address == LENGTH - 1 {
            OwnCode::Yes
        } else {
            none(address)
        }
    };
    // (the ring, two entries, their answers)
    let rings: [(&dyn Fn(u64) -> OwnCode, [u64; 2], [ResultAddress; 2]); 3] = [
        (
            &|address| short(address + 1),
            [0, 1],
            [ResultAddress::Unread; 2],
        ),
        // Longer than an answer looks: open from every entry.
        (&none, [0, 40], [ResultAddress::Unsettled; 2]),
        // The body that reads it is in reach of the second entry alone.
        (
            &reader,
            [0, 40],
            [ResultAddress::Unsettled, ResultAddress::Read],
        ),
    ];
    for (bodies, entries, expected) in rings {
        for order in [[0, 1], [1, 0], [0, 0], [1, 1]] {
            let memory = Reader::new(bodies);
            for at in order {
                assert_eq!(memory.ask(entries[at]), expected[at], "{order:?}");
            }
            let mut read = memory.read.into_inner();
            read.sort_unstable();
            assert!(read.windows(2).all(|pair| pair[0] != pair[1]), "{read:?}");
        }
    }
}

#[test]
fn a_chain_past_the_bound_is_not_settled() {
    let chain = |length: u64, last: OwnCode| {
        resolve(0, |address| {
            if address + 1 < length {
                hands(&[address + 1])
            } else {
                last.clone()
            }
        })
    };
    let bound = MAX_BODIES as u64;
    assert_eq!(chain(bound, hands(&[])), ResultAddress::Unread);
    assert_eq!(chain(bound, OwnCode::Yes), ResultAddress::Read);
    assert_eq!(chain(bound + 1, hands(&[])), ResultAddress::Unsettled);
    assert_eq!(chain(bound + 1, OwnCode::Yes), ResultAddress::Unsettled);
}

#[test]
fn the_recorded_codes_are_distinct_and_read_back() {
    let mut codes = BTreeSet::new();
    for address in [
        ResultAddress::Stores,
        ResultAddress::Read,
        ResultAddress::Unread,
        ResultAddress::Unsettled,
    ] {
        for flags in 0..8 {
            let answer = Answer {
                address,
                by_stub: flags & 1 != 0,
                result_read: flags & 2 != 0,
                swift: flags & 4 != 0,
            };
            assert_eq!(Answer::from_code(answer.code()), Some(answer));
            assert!(codes.insert(answer.code()), "{answer:?}");
        }
    }
    for code in 0..=u8::MAX {
        assert_eq!(Answer::from_code(code).is_some(), codes.contains(&code));
    }
}

/// A frame of three blocks in a row, the last of which leads back to the
/// second, with the uses given for each.
fn frame(uses: [Vec<(usize, Use)>; 3], saved: &[i64]) -> Frame {
    let edges = [(vec![1], vec![]), (vec![2], vec![0, 2]), (vec![1], vec![1])];
    let blocks = uses.into_iter().zip(edges);
    Frame {
        blocks: blocks
            .map(|(uses, (next, previous))| FrameBlock {
                uses,
                next,
                previous,
            })
            .collect(),
        saved: saved.iter().copied().collect(),
    }
}

#[test]
fn an_object_is_read_behind_a_call_by_any_overlap_and_round_a_loop() {
    // The call is the value at position 4 of the second block, with the
    // object at -48; a register is saved at -16.
    let read = |uses: [Vec<(usize, Use)>; 3]| {
        let mut left = MAX_STEPS;
        frame(uses, &[-16]).read_behind(1, 4, -48, &mut left)
    };
    let behind = |found| read([vec![], vec![(6, found)], vec![]]);
    assert!(!read([vec![], vec![], vec![]]));
    assert!(behind(Use::Loads(-48, -40)));
    assert!(behind(Use::Loads(-24, -16)));
    assert!(behind(Use::Loads(-56, -40)));
    assert!(behind(Use::LetsGo(-48)));
    // Round the loop this address was let go of in front of the call too, so
    // another object starts there. Without a loop it may be a part of this one.
    assert!(!behind(Use::LetsGo(-24)));
    let mut straight = frame([vec![], vec![(6, Use::LetsGo(-24))], vec![]], &[-16]);
    straight.blocks[2].next.clear();
    straight.blocks[1].previous = vec![0];
    assert!(straight.read_behind(1, 4, -48, &mut { MAX_STEPS }));
    // In X8 at a later call, or at this one round the loop, it is the place
    // of another result.
    assert!(!behind(Use::Names(-48)));
    assert!(!behind(Use::Names(-24)));
    assert!(!read([vec![], vec![(5, Use::Names(-48))], vec![]]));
    // Below the object, in the saved registers, and above them.
    assert!(!behind(Use::Loads(-56, -48)));
    assert!(!behind(Use::Loads(-16, 0)));
    assert!(!behind(Use::LetsGo(-16)));
    // In front of the call in its own block, which the loop comes back to;
    // and in the block in front of the loop, which it does not.
    assert!(read([vec![], vec![(2, Use::Loads(-48, -40))], vec![]]));
    assert!(!read([vec![(2, Use::Loads(-48, -40))], vec![], vec![]]));
    // Another object is known to start at -32 where the function let go of
    // that address on the way to the call, in X8 as well.
    for start in [Use::LetsGo(-32), Use::Names(-32)] {
        let other = |found| {
            read([
                vec![(1, start)],
                vec![],
                vec![(1, Use::Loads(found, found + 8))],
            ])
        };
        assert!(other(-40));
        assert!(!other(-32));
    }
}

/// Hostile code can make every call look at every block. Once the work for a
/// function is spent an object counts as read, and nothing more is looked at.
#[test]
fn an_object_counts_as_read_when_the_work_is_spent() {
    let empty = || [vec![], vec![], vec![]];
    let frame = frame(empty(), &[]);
    assert!(!frame.read_behind(1, 0, -48, &mut 8));
    let mut left = 3;
    assert!(frame.read_behind(1, 0, -48, &mut left));
    assert!(frame.read_behind(1, 0, -48, &mut left));
    assert_eq!(left, 0);
}

mod fixture {
    use std::cell::Cell;

    use super::super::super::pair_results::ResultsRead;
    use super::super::super::result_address_stores::own_stores;
    use super::super::*;
    use crate::analysis::{
        AnalysisProfile, AnalysisStatus, FunctionGraph, Limits, analyze_function_with_profile,
    };
    use crate::decompile::calls::{self, NoCallees};
    use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
    use crate::decompile::profile::{self, SemanticProfile};
    use crate::decompile::{DecompilationStatus, simplify, ssa_build};
    use crate::image::Image;
    use crate::ir::lift_function_for_profile;

    const CALLS: &[u8] = include_bytes!("../../tests/fixtures/result_addresses/calls.a64");

    fn open() -> Image {
        Image::open_snapshot_bytes("calls.a64".as_ref(), CALLS.into()).unwrap()
    }

    fn address(image: &Image, name: &str) -> u64 {
        let symbols = image.function_symbols(1 << 16).unwrap();
        let mut symbols = symbols.entries.into_values();
        symbols
            .find(|symbol| symbol.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no symbol {name}"))
            .address
    }

    fn graph(image: &Image, entry: u64) -> FunctionGraph {
        let limits = Limits {
            max_instructions: 512,
            max_blocks: 64,
        };
        analyze_function_with_profile(image, entry, limits, AnalysisProfile::Current, None).unwrap()
    }

    fn decompile(graph: &FunctionGraph, dispatcher: &'static SemanticProfile) -> Output {
        let profile = profile::for_graph(dispatcher, graph);
        let ir = lift_function_for_profile(graph, profile);
        let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
        native(ir, side, profile, &build_options(profile), &NoCallees)
    }

    fn lifted(image: &Image, entry: u64) -> (FunctionIr, bool) {
        let graph = graph(image, entry);
        let profile = profile::for_graph(profile::current(), &graph);
        let ir = lift_function_for_profile(&graph, profile);
        (ir, graph.status == AnalysisStatus::Complete)
    }

    fn writes(image: &Image, entry: u64) -> OwnCode {
        let (ir, whole) = lifted(image, entry);
        own_writes(&ir, whole)
    }

    fn reads(image: &Image, entry: u64) -> OwnCode {
        let (ir, whole) = lifted(image, entry);
        own_code(&ir, whole, |callee| {
            resolve(callee, |address| writes(image, address)) == ResultAddress::Unread
        })
    }

    /// What each body does by itself, from its instructions.
    #[test]
    fn one_body_reads_writes_or_hands_on_the_register() {
        let image = open();
        let code = |name: &str| reads(&image, address(&image, name));
        let to = |names: &[&str]| {
            let mut next: Vec<u64> = names.iter().map(|name| address(&image, name)).collect();
            next.sort_unstable();
            OwnCode::Hands(next)
        };
        // The code behind a jump is looked at with the code in front of it.
        for name in ["by_number", "by_first", "by_jump", "by_load_and_jump"] {
            assert_eq!(code(name), OwnCode::Yes, "{name}");
        }
        // Every path writes it, also in front of the hole and of the limit, or
        // leaves it alone.
        for name in [
            "by_scratch",
            "by_cleared",
            "by_length_scratch",
            "by_hole_behind",
            "by_ring",
            "by_ring_back",
        ] {
            assert_eq!(code(name), to(&[]), "{name}");
        }
        for (name, next) in [
            ("by_call", "by_jump"),
            ("by_scratch_later", "by_scratch"),
            // As many blocks as `graph` asks for.
            ("by_steps_0", "by_steps_64"),
        ] {
            assert_eq!(code(name), to(&[next]), "{name}");
        }
        assert!(matches!(code("by_pointer"), OwnCode::Unsettled(_)));
        // Past the limit the code goes on as a body of its own.
        let OwnCode::Hands(next) = code("by_length") else {
            panic!("the body goes on");
        };
        let start = address(&image, "by_length");
        assert!(matches!(next[..], [at] if at > start && at < start + 701 * 4));
    }

    /// A function that stores every register does not ask for the one in X8.
    /// A store of X8 with a use behind it, or beside a register or two, does.
    #[test]
    fn a_dump_of_the_registers_reads_none_of_them() {
        let image = open();
        let code = |name: &str| reads(&image, address(&image, name));
        assert_eq!(code("dumps_all"), OwnCode::Hands(Vec::new()));
        for name in [
            "dumps_and_loads",
            "dumps_and_restores",
            "dumps_own",
            "stores_two",
            "saves_and_loads",
        ] {
            assert_eq!(code(name), OwnCode::Yes, "{name}");
        }
    }

    /// A large frame is probed by a call in front of everything else. Only a
    /// function that is known to write the register nowhere is looked past.
    #[test]
    fn a_read_behind_a_call_counts_as_what_the_call_left_of_the_register() {
        let image = open();
        let at = |name: &str| address(&image, name);
        let code = |name: &str| reads(&image, at(name));
        assert_eq!(writes(&image, at("keeps")), OwnCode::Hands(Vec::new()));
        assert_eq!(writes(&image, at("by_scratch")), OwnCode::Yes);
        assert_eq!(
            writes(&image, at("by_probe")),
            OwnCode::Hands(vec![at("keeps")])
        );
        let writes_of = |entry| resolve(entry, |address| writes(&image, address));
        assert_eq!(writes_of(at("by_import")), ResultAddress::Unsettled);
        assert_eq!(code("by_probe"), OwnCode::Yes);
        let mut both = vec![at("keeps"), at("by_number")];
        both.sort_unstable();
        assert_eq!(code("by_probe_and_call"), OwnCode::Hands(both));
        assert_eq!(code("by_probe_alone"), OwnCode::Hands(vec![at("keeps")]));
        // Not the caller's address, and nothing that is known, but no no.
        assert_eq!(
            code("by_written"),
            OwnCode::Unsettled(vec![at("by_scratch")])
        );
        assert!(matches!(code("by_import_before"), OwnCode::Unsettled(_)));
    }

    /// An instruction that is not modeled may read the register or write it.
    /// Neither answer can say that a body does not.
    #[test]
    fn an_instruction_that_is_not_modeled_leaves_the_question_open() {
        let image = open();
        // The body with such an instruction in front of everything else.
        let body = |name: &str, behind: bool| {
            let (mut ir, whole) = lifted(&image, address(&image, name));
            let entry = ir.entry;
            let mut blocks = ir.blocks.iter_mut();
            let block = blocks.find(|block| block.start == entry).unwrap();
            let effect = Effect::Opaque {
                reason: "not modeled".to_owned(),
            };
            if behind {
                // The return: the effect says how it leaves.
                block.instructions.last_mut().unwrap().effects.push(effect);
            } else {
                let first = InstructionIr {
                    effects: vec![effect],
                    ..block.instructions[0].clone()
                };
                block.instructions.insert(0, first);
            }
            (ir, whole)
        };
        let none = OwnCode::Hands(Vec::new());
        for (behind, expected) in [(true, none), (false, OwnCode::Unsettled(Vec::new()))] {
            let (ir, whole) = body("keeps", behind);
            assert_eq!(own_writes(&ir, whole), expected);
            assert_eq!(own_code(&ir, whole, |_| false), expected);
        }
        let stores = |behind| own_stores(&body("by_first", behind).0, 8, |_| false);
        assert_eq!(stores(true), OwnCode::Yes);
        assert_eq!(stores(false), OwnCode::Hands(Vec::new()));
        // A read is one behind it as well.
        let (ir, whole) = body("by_first", false);
        assert_eq!(own_code(&ir, whole, |_| false), OwnCode::Yes);
    }

    /// `str x8, [sp, #-16]!`, then many instructions, then `ldr x8, [sp], #16;
    /// str x0, [x8]; ret`.
    #[test]
    fn a_long_function_that_saves_the_address_stores_through_it_at_the_end() {
        use crate::decompile::callee_reads::StoredReads;
        use crate::strings::fixtures;
        let answer = |between: usize, last: u32| {
            let mut words = vec![0xf81f_0fe8];
            words.extend(std::iter::repeat_n(0x1100_0400, between)); // add w0, w0, #1
            words.extend([0xf841_07e8, last, 0xd65f_03c0_u32]);
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let mut file = fixtures::pe64_sections(&code, &[0; 16]);
            let header = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
            file[header + 4..header + 6].copy_from_slice(&0xaa64_u16.to_le_bytes());
            let image = Image::open_snapshot_bytes("long.exe".as_ref(), file.into()).unwrap();
            let entry = image.info.entry.unwrap();
            let reads = StoredReads::of_image(image);
            let found = reads.result_address(entry, false, |_| false, |_| None);
            found.expect("an answer").address
        };
        const STORE: u32 = 0xf900_0100; // str x0, [x8]
        const LOAD: u32 = 0xf940_0100; // ldr x0, [x8]
        for between in [10, 600] {
            assert_eq!(answer(between, STORE), ResultAddress::Stores, "{between}");
            assert_eq!(answer(between, LOAD), ResultAddress::Read, "{between}");
        }
    }

    /// Which bodies store through the address they get, and to whom others
    /// hand it, in X8 and in the argument registers.
    #[test]
    fn one_body_stores_through_the_address_or_hands_it_on() {
        let image = open();
        let at = |name: &str| address(&image, name);
        let stores = |name: &str, register: u8| {
            let (ir, _) = lifted(&image, at(name));
            own_stores(&ir, register, |callee| {
                resolve(callee, |address| writes(&image, address)) == ResultAddress::Unread
            })
        };
        for name in [
            "by_number",
            "by_first",
            "by_jump",
            "by_probe",
            "gets_by_second",
            "gets_by_two",
            "gets_saved",
            "gets_spilled",
            "gets_row",
            "gets_and_makes",
            "gets_member",
            "gets_float",
            "gets_variadic",
        ] {
            assert_eq!(stores(name, 8), OwnCode::Yes, "{name}");
        }
        // Another register has it, or it is read, compared or written over.
        for (name, register) in [
            ("by_first", 0),
            ("fills", 1),
            ("fills_second", 0),
            ("loads_only", 8),
            ("compares_only", 8),
            ("by_scratch", 8),
            ("by_pointer", 8),
        ] {
            assert_eq!(stores(name, register), OwnCode::Hands(vec![]), "{name}");
        }
        assert_eq!(stores("fills", 0), OwnCode::Yes);
        assert_eq!(stores("fills_second", 1), OwnCode::Yes);
        assert_eq!(stores("fills_through", 1), OwnCode::Yes);
        for (name, callee, passed) in [
            ("by_call", "by_jump", &[8][..]),
            ("by_scratch_later", "by_scratch", &[8]),
            ("gets_by_first", "fills", &[0, 8]),
        ] {
            let passed = passed.iter().map(|&register| (at(callee), register));
            let expected = OwnCode::Hands(passed.collect());
            assert_eq!(stores(name, 8), expected, "{name}");
        }
        // The hole and the limit say nothing, and what stands behind the
        // limit is looked at on its own.
        assert_eq!(stores("by_hole", 8), OwnCode::Hands(vec![]));
        let start = at("by_length");
        let next = match stores("by_length", 8) {
            OwnCode::Hands(next) => next,
            other => panic!("the body goes on: {other:?}"),
        };
        let behind = |&(address, _): &(u64, u8)| address > start && address < start + 701 * 4;
        assert!(next.len() == 1 && next.iter().all(behind), "{next:?}");
    }

    /// Only code that writes X0 on every path behind each call of a function
    /// rules out that it is read. A caller that returns with it, goes on to
    /// another call or jumps to the function hands it on, and one that
    /// ignores it says nothing about the others.
    #[test]
    fn a_result_is_read_unless_every_caller_writes_x0_first() {
        let image = open();
        let results = ResultsRead::build(&image).unwrap();
        let read = |name: &str| results.contains(address(&image, name));
        for name in [
            "small",
            "gets_read_too",
            "gets_read_on_a_path",
            "gets_handed_on",
            "gets_passed_on",
            "gets_jumped_to",
            "by_jump",
            "by_number",
            // No caller, but a loop back to the first instruction.
            "gets_row",
        ] {
            assert!(read(name), "{name}");
        }
        for name in [
            "by_first",
            "by_call",
            "by_load_and_jump",
            "gets_saved",
            "gets_by_first",
            "hands_result_on",
        ] {
            assert!(!read(name), "{name}");
        }
        assert!(!results.contains(0) && !results.contains(u64::MAX));
        // A call of a stub is one of the function in the same file.
        let bytes = include_bytes!("../../tests/fixtures/result_addresses/stubs.a64");
        let image = Image::open_snapshot_bytes("stubs.a64".as_ref(), bytes[..].into()).unwrap();
        let results = ResultsRead::build(&image).unwrap();
        assert!(results.contains(address(&image, "by_global")));
        assert!(!results.contains(address(&image, "by_weak")));
    }

    /// Hostile code can join any number of addresses in the register. Past
    /// the work limit the call is one that passes an address, without a slot.
    #[test]
    fn an_address_that_was_not_looked_for_to_the_end_counts() {
        let image = open();
        let graph = graph(&image, address(&image, "over_many"));
        let profile = profile::for_graph(profile::current(), &graph);
        let ir = lift_function_for_profile(&graph, profile);
        // The search stands behind simplification, which adds up the steps to
        // an address of the frame.
        let mut function = ssa_build::build(&ir, &build_options(profile))
            .expect("builds")
            .function;
        simplify::run(&mut function, &simplify::Options::default());
        let passed = |left: usize| {
            let mut table = calls::recover(&function, &NoCallees);
            let found = find(&function, &ir, &table, &NoCallees, left);
            let [passed] = &found.passed[..] else {
                panic!("one call: {found:?}");
            };
            let (address, slots, all) = (passed.address, passed.slots.len(), passed.all);
            // An address that is not known to the end is not shown.
            assert_eq!((passed.shown, found.shown.len()), (all, usize::from(all)));
            table.result_addresses = Some(Box::new(found));
            let kind = IssueKind::ResultAddressNotShown;
            (slots, all, reason(&function, &table, kind, Some(address)))
        };
        let (slots, all, text) = passed(MAX_STEPS);
        assert_eq!((slots, all), (2, true));
        assert!(text.contains(": sp - 0x48 or sp - 0x28 ("), "{text}");
        let (_, all, text) = passed(10);
        assert!(
            !all && is_reason(&text) && !text.contains("sp - "),
            "{text}"
        );
    }

    #[test]
    fn a_reason_names_a_few_slots_and_counts_the_others() {
        let mut table = CallTable::default();
        let mut found = ResultAddresses::default();
        found.passed.push(Passed {
            address: 0x1000,
            slots: (1..=6).map(|slot| (slot * 8 - 0x80, 0)).collect(),
            all: true,
            read: true,
            shown: false,
        });
        table.result_addresses = Some(Box::new(found));
        let text = hidden_address(&table, Some(0x1000));
        assert!(
            text.ends_with(
                ": sp - 0x78 or sp - 0x70 or sp - 0x68 or sp - 0x60 or 2 more (the callee reads x8)"
            ),
            "{text}"
        );
    }

    /// Go passes an argument in X8. Nothing is asked for a function that calls
    /// by its convention, and the text says nothing of the register.
    #[test]
    fn a_function_that_calls_by_the_convention_of_go_asks_nothing() {
        struct Asked(Cell<usize>);
        impl CalleeSource for Asked {
            fn result_address(&self, _address: u64, _own: bool) -> Option<Answer> {
                self.0.set(self.0.get() + 1);
                None
            }
        }
        let image = open();
        let graph = graph(&image, address(&image, "hands_unknown"));
        let profile = profile::for_graph(profile::current(), &graph);
        let settled = |go: bool| {
            let mut ir = lift_function_for_profile(&graph, profile);
            let instructions = ir
                .blocks
                .iter_mut()
                .flat_map(|block| &mut block.instructions);
            for effect in instructions.flat_map(|instruction| &mut instruction.effects) {
                if let Effect::AbiCall { convention, .. } = effect
                    && go
                {
                    *convention = CallConvention::GoInternalArm64;
                }
            }
            let mut function = ssa_build::build(&ir, &build_options(profile))
                .expect("builds")
                .function;
            simplify::run(&mut function, &simplify::Options::default());
            let asked = Asked(Cell::new(0));
            let mut table = calls::recover(&function, &asked);
            let convention = table.calls[0].convention;
            settle(&mut function, &ir, &mut table, &asked);
            let undeclared = table.result_addresses.is_some_and(|found| found.undeclared);
            (convention, asked.0.get(), undeclared)
        };
        // The callee and the function itself, which gives X8 to it in X0.
        assert_eq!(settled(false), (Some(CallConvention::Aapcs64), 2, true));
        let go = Some(CallConvention::GoInternalArm64);
        assert_eq!(settled(true), (go, 0, false));
    }

    /// A plan from before semantic bit 60 has the text it had.
    #[test]
    fn earlier_plans_say_nothing_of_the_register() {
        let image = open();
        for name in ["over_number", "over_filled", "behind_part", "left_used"] {
            let graph = graph(&image, address(&image, name));
            let earlier = decompile(&graph, profile::before_outputs_025());
            let status = earlier.decompilation.status;
            assert_eq!(status, DecompilationStatus::Complete, "{name}");
            let now = decompile(&graph, profile::current());
            let shown = |output: &Output| {
                let mut lines = output.decompilation.lines.iter();
                lines.any(|line| line.text.contains("x8="))
            };
            assert!(!shown(&earlier), "{name}");
            assert_eq!(shown(&now), name != "left_used", "{name}");
            assert_eq!(now.decompilation.status, status, "{name}");
        }
    }
}
