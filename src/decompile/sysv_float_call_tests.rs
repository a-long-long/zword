//! Declared floating-point arguments of System V AMD64 calls (semantic
//! profile bit 60).
//!
//! Each case is a function given by its instruction bytes; what the text
//! must show is worked out from the listing beside it, the declaration of
//! the callee (C11 7.22, 7.12) and psABI 3.2.3: integer parameters take
//! RDI, RSI, RDX, RCX, R8, R9 in order, floating-point ones XMM0 to XMM7.

use super::DecompilationStatus;
use super::arm_vectors::{FloatResult, Reads};
use super::calls::{self, Callee, CalleeSource, FloatLane, Prototype};
use super::profile;
use super::protos::{self, Family};
use super::second_registers::AfterCall;
use super::win64_float_call_tests::{CALLEES, ENTRY, graph_of, text};
use crate::ir::CallConvention;

const SYSV: CallConvention = CallConvention::SysvAmd64;
const RET: &[u8] = &[0xc3];
const ENTER: &[u8] = &[0x48, 0x83, 0xec, 0x18]; // sub rsp, 0x18
const LEAVE: &[u8] = &[0x48, 0x83, 0xc4, 0x18]; // add rsp, 0x18

/// The format strings of the image, by address.
const FORMATS: &[(u64, &str)] = &[
    (0x5000, "%d %f %s\n"),
    (0x5010, "%f %f\n"),
    (0x5020, "%d\n"),
    (0x5030, "%.*f %d\n"),
    (0x5040, "%Lf\n"),
    (0x5050, "%d %d\n"),
];

/// Callees by address: `CALLEES + 0x10 * k` is the k-th name. `imported`
/// says whether they are imports, or functions of the image so named.
struct Library {
    names: &'static [&'static str],
    imported: bool,
}

impl CalleeSource for Library {
    fn name(&self, address: u64) -> Option<String> {
        let index = address.checked_sub(CALLEES)? / 0x10;
        self.names
            .get(index as usize)
            .map(|name| (*name).to_owned())
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let Callee::Address(address) = *callee else {
            return None;
        };
        let name = self.name(address).filter(|_| self.imported)?;
        let row = protos::lookup(Family::Posix, None, &name)?.prototype;
        row.is_variadic().then(|| Prototype {
            parameters: row.param_count() as u8,
            variadic: true,
            row: row.row_id().0,
        })
    }

    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        FORMATS
            .iter()
            .find(|(at, _)| *at == address)
            .map(|(_, text)| ((*text).to_owned(), false))
    }

    fn fixed_prototype(
        &self,
        callee: &Callee<'_>,
        floats: Option<CallConvention>,
    ) -> Option<Prototype> {
        let Callee::Address(address) = *callee else {
            return None;
        };
        let name = self.name(address).filter(|_| self.imported)?;
        let found = protos::lookup(Family::Posix, None, &name)?;
        calls::x64::fixed(found.prototype, SYSV).filter(|prototype| {
            floats.is_none_or(|convention| calls::x64::passes_floats(*prototype, convention))
        })
    }
}

fn library(names: &'static [&'static str]) -> Library {
    Library {
        names,
        imported: true,
    }
}

/// The text of a one-block function of an ELF file under the current
/// profile. Mach-O code follows the same convention and must read the same.
fn straight(names: &'static [&'static str], code: &[&[u8]]) -> (String, DecompilationStatus) {
    let [elf, macho] = ["elf", "macho"].map(|format| {
        text(
            &graph_of(format, &[(code, &[])]),
            profile::current(),
            &library(names),
        )
    });
    assert_eq!(elf, macho);
    elf
}

/// The arguments the text shows at its one call of `name`.
fn arguments(text: &str, name: &str) -> String {
    let start = format!("{name}(");
    let calls: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with("//"))
        .filter_map(|line| line.split_once(&start))
        .map(|(_, rest)| rest)
        .collect();
    let [rest] = calls[..] else {
        panic!("not one call of {name}: {text}");
    };
    let mut depth = 1;
    let end = rest.find(|character| {
        depth += match character {
            '(' => 1,
            ')' => -1,
            _ => 0,
        };
        depth == 0
    });
    rest[..end.unwrap()].to_owned()
}

/// Every library function here has the positions the convention gives it.
#[test]
fn a_declaration_numbers_the_two_register_files_apart() {
    let fixed = |name| {
        let found = protos::lookup(Family::Posix, None, name).unwrap();
        calls::x64::fixed(found.prototype, SYSV)
    };
    for (name, count, floats) in [
        ("floor", 1, true),
        ("powf", 2, true),
        ("fma", 3, true),
        ("ldexp", 2, true),
        ("frexp", 2, true),
        ("abs", 1, false),
        ("strtod", 2, false),
    ] {
        let prototype = fixed(name).unwrap();
        assert_eq!(prototype.parameters, count, "{name}");
        assert_eq!(calls::x64::passes_floats(prototype, SYSV), floats, "{name}");
    }
    // A variable part, and a `long double`, which travels in memory.
    for name in ["printf", "sinl", "powl"] {
        assert_eq!(fixed(name), None, "{name}");
    }
    let bit = calls::x64::register_bit;
    assert_eq!(
        (bit("xmm0"), bit("xmm7"), bit("xmm8")),
        (Some(0), Some(7), None)
    );
    assert_eq!(
        (bit("rdi"), bit("r9"), bit("rax")),
        (Some(8), Some(13), None)
    );
}

/// ```text
/// movsd xmm0, [rdi]   movsd xmm1, [rdi+8]   call pow
/// ```
#[test]
fn doubles_are_shown_in_the_order_of_the_declaration() {
    let (text, status) = straight(
        &["pow"],
        &[
            ENTER,
            &[0xf2, 0x0f, 0x10, 0x07],
            &[0xf2, 0x0f, 0x10, 0x4f, 0x08],
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    let shown = arguments(&text, "pow");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert_eq!(shown.matches("/*double*/").count(), 2, "{text}");
    let first = shown.find("field_0").unwrap_or_else(|| panic!("{text}"));
    let second = shown.find("field_8").unwrap_or_else(|| panic!("{text}"));
    assert!(first < second, "{text}");
    assert!(!text.contains("arguments inferred"), "{text}");
}

/// `double ldexp(double x, int exp)`: the integer is the second argument,
/// in the first integer register.
///
/// ```text
/// mov edi, 3   movsd xmm0, [rsi]   call ldexp
/// ```
#[test]
fn an_integer_keeps_its_place_among_the_floating_point_arguments() {
    let (text, status) = straight(
        &["ldexp"],
        &[
            ENTER,
            &[0xbf, 3, 0, 0, 0],
            &[0xf2, 0x0f, 0x10, 0x06],
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    let shown = arguments(&text, "ldexp");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(shown.starts_with("/*double*/"), "{text}");
    assert!(shown.ends_with(", 3"), "{text}");
}

/// A function that hands its parameter on, `jmp floor`, after a store. The
/// parameter belongs in the header. With an integer parameter beside it the
/// order of the two is not known, and the text is partial for that.
#[test]
fn a_parameter_handed_on_is_shown_at_the_call_and_in_the_header() {
    for (store, expected) in [
        // mov dword ptr [rip + 0x100], 1
        (
            &[0xc7, 0x05, 0, 1, 0, 0, 1, 0, 0, 0][..],
            DecompilationStatus::Complete,
        ),
        // mov dword ptr [rdi], 1
        (&[0xc7, 0x07, 1, 0, 0, 0], DecompilationStatus::Partial),
    ] {
        let (text, status) = straight(&["floor"], &[store, &[0xe9, 0]]);
        assert!(arguments(&text, "floor").contains("xmm0"), "{text}");
        let header = text
            .lines()
            .find(|line| line.ends_with('{'))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(header.contains("xmm0"), "{text}");
        assert_eq!(status, expected, "{text}");
    }
}

/// `return floor(helper());` is `call helper; jmp floor`, and names no XMM
/// register. The argument is what the first call leaves in XMM0, as behind
/// `call helper; call floor`.
#[test]
fn a_jump_behind_a_call_shows_the_declared_argument() {
    let jump: &[&[u8]] = &[ENTER, &[0xe8, 0], LEAVE, &[0xe9, 1]];
    let call: &[&[u8]] = &[ENTER, &[0xe8, 0], &[0xe8, 1], LEAVE, RET];
    let [jumps, calls] = [jump, call].map(|code| {
        let (shown, status) = straight(&["helper", "floor"], code);
        assert!(shown.contains(" = __result_xmm0();"), "{shown}");
        let given = arguments(&shown, "floor").to_owned();
        assert!(given.starts_with("/*double*/ "), "{shown}");
        (given, status)
    });
    assert_eq!(jumps, calls);
}

/// The stub of the linker for `double ldexp(double, int)` is `ldexp`: the
/// declaration gives the order of its two parameters. A function of the
/// image with the same code may have them in the other order.
#[test]
fn a_stub_has_the_parameters_of_its_import_in_their_order() {
    struct Stub(Library);
    impl CalleeSource for Stub {
        fn name(&self, address: u64) -> Option<String> {
            self.0.name(address)
        }

        fn fixed_prototype(
            &self,
            callee: &Callee<'_>,
            floats: Option<CallConvention>,
        ) -> Option<Prototype> {
            match *callee {
                Callee::Address(ENTRY) => self.0.fixed_prototype(&Callee::Address(CALLEES), floats),
                _ => self.0.fixed_prototype(callee, floats),
            }
        }
    }
    for format in ["elf", "macho"] {
        // jmp ldexp
        let graph = graph_of(format, &[(&[&[0xe9, 0]], &[])]);
        let names = &["ldexp"];
        let (stub, status) = text(&graph, profile::current(), &Stub(library(names)));
        assert!(stub.contains("(uint128_t xmm0, uint64_t rdi) {"), "{stub}");
        assert_eq!(arguments(&stub, "ldexp"), "/*double*/ (uint64_t)xmm0, rdi");
        assert_eq!(status, DecompilationStatus::Complete, "{stub}");
        let (own, status) = text(&graph, profile::current(), &library(names));
        assert!(own.contains("(uint64_t rdi, uint128_t xmm0) {"), "{own}");
        assert_eq!(status, DecompilationStatus::Partial, "{own}");
    }
}

/// `f(1.0, pow(x, y))`: the result of the first call is moved to the
/// second argument register, and `f` reads both. The same with the result
/// left where it is, `floor(pow(x, y))`.
///
/// ```text
/// call pow   movapd xmm1, xmm0   movsd xmm0, [rsp+8]   call fmod
/// ```
#[test]
fn the_result_of_an_earlier_call_is_an_argument_of_the_next() {
    let (text, status) = straight(
        &["pow", "fmod"],
        &[
            ENTER,
            // movsd [rsp+8], xmm2
            &[0xf2, 0x0f, 0x11, 0x54, 0x24, 0x08],
            &[0xe8, 0],
            &[0x66, 0x0f, 0x28, 0xc8],
            &[0xf2, 0x0f, 0x10, 0x44, 0x24, 0x08],
            &[0xe8, 1],
            LEAVE,
            RET,
        ],
    );
    let result = text
        .lines()
        .find_map(|line| line.split_once(" = __result_xmm0()"))
        .and_then(|(name, _)| name.rsplit(' ').next())
        .unwrap_or_else(|| panic!("{text}"));
    let shown = arguments(&text, "fmod");
    let (first, second) = shown.split_once(", ").unwrap_or_else(|| panic!("{text}"));
    assert!(first.contains("xmm2") || first.contains("local_"), "{text}");
    assert!(second.contains(result), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    let (text, status) = straight(
        &["pow", "floor"],
        &[ENTER, &[0xe8, 0], &[0xe8, 1], LEAVE, RET],
    );
    assert!(!arguments(&text, "floor").is_empty(), "{text}");
    assert!(!text.contains("unknown"), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
}

/// What the function computed for its own work does not become an argument
/// of a function that takes none there, and a value of the other width is
/// not passed off as the declared one.
#[test]
fn only_what_the_declaration_names_is_shown() {
    // movsd xmm0, [rdi]; movsd xmm1, [rdi+8]; movsd [rsi], xmm1; call floor
    let (text, _) = straight(
        &["floor"],
        &[
            ENTER,
            &[0xf2, 0x0f, 0x10, 0x07],
            &[0xf2, 0x0f, 0x10, 0x4f, 0x08],
            &[0xf2, 0x0f, 0x11, 0x0e],
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    // Loaded before the store, so the value has a name.
    let name = text
        .lines()
        .find_map(|line| line.trim().strip_suffix(" = rdi->field_0;"))
        .and_then(|left| left.rsplit(' ').next())
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(
        arguments(&text, "floor"),
        format!("/*double*/ {name}"),
        "{text}"
    );
    // movss xmm0, [rdi]; call floor: a float where a double belongs.
    let (text, status) = straight(
        &["floor"],
        &[ENTER, &[0xf3, 0x0f, 0x10, 0x07], &[0xe8, 0], LEAVE, RET],
    );
    assert!(arguments(&text, "floor").contains("unknown"), "{text}");
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
}

/// The name alone proves nothing about a function of the image, and the
/// profile before the 0.2.5 outputs asks nothing.
#[test]
fn a_function_of_the_image_and_an_older_profile_get_no_declaration() {
    let code: &[&[u8]] = &[
        ENTER,
        &[0xbf, 3, 0, 0, 0],
        &[0xf2, 0x0f, 0x10, 0x06],
        &[0xe8, 0],
        LEAVE,
        RET,
    ];
    let graph = graph_of("elf", &[(code, &[])]);
    let own = Library {
        names: &["ldexp"],
        imported: false,
    };
    for (profile, library) in [
        (profile::current(), &own),
        (profile::before_outputs_025(), &library(&["ldexp"])),
    ] {
        let (text, _) = text(&graph, profile, library);
        assert!(!arguments(&text, "ldexp").ends_with(", 3"), "{text}");
    }
}

/// `mov edi, format`.
fn format(address: u32) -> [u8; 5] {
    let [a, b, c, d] = address.to_le_bytes();
    [0xbf, a, b, c, d]
}

const ONE_VECTOR: &[u8] = &[0xb8, 1, 0, 0, 0]; // mov eax, 1
const TWO_VECTORS: &[u8] = &[0xb8, 2, 0, 0, 0]; // mov eax, 2
const NO_VECTOR: &[u8] = &[0x31, 0xc0]; // xor eax, eax
const SEVEN: &[u8] = &[0xbe, 7, 0, 0, 0]; // mov esi, 7
const FROM_RDX: &[u8] = &[0xf2, 0x0f, 0x10, 0x02]; // movsd xmm0, [rdx]

/// `printf("%d %f %s\n", 7, *p, p)`: the count of the vector registers is
/// in AL, and the format says where the `double` stands. Also after `*`,
/// which takes an `int` of its own.
///
/// ```text
/// mov edi, format   mov esi, 7   movsd xmm0, [rdx]   mov eax, 1   call printf
/// ```
#[test]
fn a_format_puts_the_floating_point_arguments_in_their_place() {
    for address in [0x5000, 0x5030] {
        let (text, status) = straight(
            &["printf"],
            &[
                ENTER,
                &format(address),
                SEVEN,
                FROM_RDX,
                ONE_VECTOR,
                &[0xe8, 0],
                LEAVE,
                RET,
            ],
        );
        let shown = arguments(&text, "printf");
        let parts: Vec<&str> = shown.split(", ").collect();
        let [_, seven, double, last] = parts[..] else {
            panic!("{text}");
        };
        assert_eq!(seven, "7", "{text}");
        assert!(double.starts_with("/*double*/"), "{text}");
        assert!(double.contains("rdx"), "{text}");
        assert!(last.contains("rdx") && !last.contains("double"), "{text}");
        assert_eq!(status, DecompilationStatus::Complete, "{text}");
    }
}

/// `void f(double x) { printf("%f %f\n", x, x); }` hands its parameter on:
/// it belongs in the header, and both places show it.
///
/// ```text
/// mov edi, format   movapd xmm1, xmm0   mov eax, 2   jmp printf
/// ```
#[test]
fn a_parameter_printed_is_shown_at_the_call_and_in_the_header() {
    let (text, status) = straight(
        &["printf"],
        &[
            &format(0x5010),
            &[0x66, 0x0f, 0x28, 0xc8],
            TWO_VECTORS,
            &[0xe9, 0],
        ],
    );
    let shown = arguments(&text, "printf");
    assert_eq!(shown.matches("/*double*/").count(), 2, "{text}");
    assert_eq!(shown.matches("xmm0").count(), 2, "{text}");
    let header = text.lines().find(|line| line.ends_with('{')).unwrap();
    assert!(header.contains("xmm0"), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
}

/// With no vector register used, what the function left in XMM0 is no
/// argument.
///
/// ```text
/// movsd xmm0, [rdx]   movsd [rcx], xmm0   mov edi, format   mov esi, 7
/// xor eax, eax   call printf
/// ```
#[test]
fn a_call_that_counts_no_vector_register_passes_none() {
    let (text, status) = straight(
        &["printf"],
        &[
            ENTER,
            FROM_RDX,
            &[0xf2, 0x0f, 0x11, 0x01],
            &format(0x5020),
            SEVEN,
            NO_VECTOR,
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    let shown = arguments(&text, "printf");
    assert!(shown.ends_with(", 7"), "{text}");
    assert!(!shown.contains("double"), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
}

/// A format the text does not know leaves the count of AL, and the order
/// among the other arguments open.
#[test]
fn without_a_format_the_counted_registers_are_shown_last() {
    let (text, _) = straight(
        &["printf"],
        &[
            ENTER,
            &format(0x6000),
            SEVEN,
            FROM_RDX,
            ONE_VECTOR,
            &[0xe8, 0],
            LEAVE,
            RET,
        ],
    );
    let shown = arguments(&text, "printf");
    let last = shown.rsplit(", ").next().unwrap();
    assert!(last.contains("/*double*/"), "{text}");
    assert!(last.contains("/*?*/"), "{text}");
}

/// A format that takes more than the caller counted, or a `long double`,
/// which travels on the stack: the text does not call itself complete.
#[test]
fn an_argument_that_is_not_found_is_not_passed_over() {
    for (address, count) in [
        (0x5010, ONE_VECTOR),
        (0x5010, NO_VECTOR),
        (0x5040, NO_VECTOR),
    ] {
        let (text, status) = straight(
            &["printf"],
            &[
                ENTER,
                &format(address),
                FROM_RDX,
                count,
                &[0xe8, 0],
                LEAVE,
                RET,
            ],
        );
        assert_eq!(status, DecompilationStatus::Partial, "{text}");
    }
}

/// `void f(int a, int b, int c) { log_it(); printf("%d %d\n", b, c); }` and
/// the same without the call before: the function hands on what it received
/// in RSI and RDX, which it never names. Behind a call their values are not
/// known, and the text says that arguments may be missing.
///
/// ```text
/// (call abs)   mov edi, format   xor eax, eax   call printf
/// ```
#[test]
fn a_format_takes_registers_the_function_only_hands_on() {
    let address = format(0x5050);
    let rest: [&[u8]; 5] = [&address, NO_VECTOR, &[0xe8, 0], LEAVE, RET];
    let (text, status) = straight(&["printf", "abs"], &[&[ENTER][..], &rest].concat());
    let shown = arguments(&text, "printf");
    let (others, last) = shown.rsplit_once(", ").unwrap_or_else(|| panic!("{text}"));
    assert!(last.contains("rdx"), "{text}");
    assert!(others.contains("rsi"), "{text}");
    let header = text.lines().find(|line| line.ends_with('{')).unwrap();
    assert!(header.contains("rsi") && header.contains("rdx"), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    let called: &[u8] = &[0xe8, 1];
    let (text, status) = straight(&["printf", "abs"], &[&[ENTER, called][..], &rest].concat());
    assert!(text.contains("more arguments unknown"), "{text}");
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
}

/// Neither AL nor a format says how many vector registers the call uses:
/// the text says that arguments may be missing. As with every inferred list
/// that alone does not make the function partial.
#[test]
fn an_unknown_count_without_a_format_is_not_passed_over() {
    let address = format(0x6000);
    // movzx eax, byte [rcx]
    let loaded: &[u8] = &[0x0f, 0xb6, 0x01];
    for (count, open) in [(NO_VECTOR, false), (loaded, true)] {
        let (text, status) = straight(
            &["printf"],
            &[ENTER, &address, SEVEN, count, &[0xe8, 0], LEAVE, RET],
        );
        assert_eq!(text.contains("more arguments unknown"), open, "{text}");
        assert_ne!(text.contains("/* arguments inferred */"), open, "{text}");
        assert!(text.contains("with inferred arguments"), "{text}");
        assert_eq!(status, DecompilationStatus::Complete, "{text}");
    }
}

/// `scanf` takes pointers only: whatever AL holds, no floating-point
/// argument is missing.
#[test]
fn scanf_takes_no_vector_registers() {
    // movzx eax, byte [rcx]
    let loaded: &[u8] = &[0x0f, 0xb6, 0x01];
    let address = format(0x6000);
    let code = [ENTER, &address, SEVEN, loaded, &[0xe8, 0], LEAVE, RET];
    let (text, _) = straight(&["scanf"], &code);
    assert!(!text.contains("more arguments unknown"), "{text}");
}

/// The count is a constant of the caller's own code: another value in AL,
/// or more registers than there are, says nothing.
#[test]
fn only_a_constant_in_al_counts_the_vector_registers() {
    // movzx eax, byte [rcx]
    let loaded: &[u8] = &[0x0f, 0xb6, 0x01];
    // mov ah, 1: AL keeps the constant.
    let high: &[u8] = &[0xb4, 1];
    for (count, shown) in [
        (&[TWO_VECTORS][..], 2),
        (&[TWO_VECTORS, high], 2),
        (&[TWO_VECTORS, loaded], 0),
        (&[&[0xb8, 9, 0, 0, 0]], 0),
    ] {
        let address = format(0x5010);
        // movsd xmm1, [rdx + 8]
        let second: &[u8] = &[0xf2, 0x0f, 0x10, 0x4a, 0x08];
        let mut code: Vec<&[u8]> = vec![ENTER, &address, FROM_RDX, second];
        code.extend(count);
        code.extend([&[0xe8, 0][..], LEAVE, RET]);
        let (text, _) = straight(&["printf"], &code);
        let found = arguments(&text, "printf").matches("/*double*/").count();
        assert_eq!(found, shown, "{text}");
    }
}

/// The profile before the 0.2.5 outputs reads no count.
#[test]
fn an_older_profile_does_not_count_the_vector_registers() {
    let address = format(0x5000);
    let code: &[&[u8]] = &[
        ENTER,
        &address,
        SEVEN,
        FROM_RDX,
        ONE_VECTOR,
        &[0xe8, 0],
        LEAVE,
        RET,
    ];
    let (text, _) = text(
        &graph_of("elf", &[(code, &[])]),
        profile::before_outputs_025(),
        &library(&["printf"]),
    );
    assert!(!arguments(&text, "printf").contains("double"), "{text}");
}

/// Functions of the image, by address: `CALLEES + 0x10 * k` is the k-th.
/// They have no declaration; what their code reads and returns is known.
struct Own(&'static [Reads]);

impl Own {
    fn reads(&self, address: u64) -> Option<Reads> {
        let index = address.checked_sub(CALLEES)? / 0x10;
        self.0.get(index as usize).copied()
    }
}

impl CalleeSource for Own {
    fn name(&self, address: u64) -> Option<String> {
        let index = address.checked_sub(CALLEES)? / 0x10;
        Some(format!("own_{index}"))
    }

    fn argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        self.reads(address).map(|_| 0)
    }

    fn vector_argument_reads(&self, address: u64, convention: CallConvention) -> Option<Reads> {
        assert_eq!(convention, SYSV);
        self.reads(address)
    }

    fn passes_floats(&self, address: u64, _: CallConvention) -> bool {
        self.reads(address)
            .is_some_and(|reads| reads.read != 0 || reads.result.floating())
    }
}

/// `f(double)`, `f(float)`, `f(double, double)`, each returning a `double`,
/// and one that takes nothing and returns nothing in XMM0.
const DOUBLE: FloatResult = FloatResult::One(FloatLane::Double);
const TAKES_DOUBLE: Reads = Reads {
    read: 0b1,
    double: 0b1,
    single: 0,
    open: 0,
    result: DOUBLE,
    integer: AfterCall::Unsettled,
    weak: 0,
    kept: false,
};
const TAKES_FLOAT: Reads = Reads {
    double: 0,
    single: 0b1,
    ..TAKES_DOUBLE
};
const TAKES_TWO: Reads = Reads {
    read: 0b11,
    double: 0b11,
    ..TAKES_DOUBLE
};
const TAKES_NONE: Reads = Reads {
    read: 0,
    double: 0,
    result: FloatResult::No,
    ..TAKES_DOUBLE
};
/// It hands XMM0 on to a function nothing is known of.
const HANDS_ON: Reads = Reads {
    read: 0,
    double: 0,
    open: 0xff,
    ..TAKES_DOUBLE
};

/// The text of a one-block function that calls functions of its image.
fn calling(callees: &'static [Reads], code: &[&[u8]]) -> (String, DecompilationStatus) {
    let [elf, macho] = ["elf", "macho"].map(|format| {
        text(
            &graph_of(format, &[(code, &[])]),
            profile::current(),
            &Own(callees),
        )
    });
    assert_eq!(elf, macho);
    elf
}

fn header(text: &str) -> &str {
    text.lines()
        .find(|line| line.ends_with('{'))
        .unwrap_or_else(|| panic!("{text}"))
}

/// `call f` with nothing written: XMM0 and XMM1 are what the function
/// received, and so its own parameters.
#[test]
fn a_function_of_the_image_takes_what_its_caller_received() {
    for (callees, count) in [(&[TAKES_DOUBLE], 1), (&[TAKES_TWO], 2)] {
        for code in [&[ENTER, &[0xe8, 0], LEAVE, RET][..], &[&[0xe9, 0]]] {
            let (text, status) = calling(callees, code);
            let shown = arguments(&text, "own_0");
            assert_eq!(shown.matches("/*double*/").count(), count, "{text}");
            assert!(shown.contains("xmm0"), "{text}");
            assert_eq!(shown.contains("xmm1"), count == 2, "{text}");
            assert_eq!(header(&text).matches(" xmm").count(), count, "{text}");
            assert_eq!(status, DecompilationStatus::Complete, "{text}");
        }
    }
}

/// `g(f(x))` with the result left where it is. `f` reads XMM0 as it was
/// received; `g` gets the result, and no parameter of the function.
#[test]
fn a_function_of_the_image_takes_what_the_call_before_left() {
    let (text, status) = calling(
        &[TAKES_DOUBLE, TAKES_DOUBLE],
        &[ENTER, &[0xe8, 0], &[0xe8, 1], LEAVE, RET],
    );
    let shown = arguments(&text, "own_1");
    assert!(shown.contains("/*double*/"), "{text}");
    assert!(
        !shown.contains("xmm0") || shown.contains("__result_xmm0"),
        "{text}"
    );
    assert_eq!(header(&text).matches(" xmm").count(), 1, "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
}

/// A `float` written for a function that reads a `double`: the text shows
/// no number of the wrong width, and is not complete.
#[test]
fn the_width_the_callee_reads_is_checked() {
    // movss xmm0, [rdi]
    let float: &[u8] = &[0xf3, 0x0f, 0x10, 0x07];
    let code: &[&[u8]] = &[ENTER, float, &[0xe8, 0], LEAVE, RET];
    let (text, status) = calling(&[TAKES_FLOAT], code);
    assert!(arguments(&text, "own_0").contains("/*float*/"), "{text}");
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    let (text, status) = calling(&[TAKES_DOUBLE], code);
    assert!(!arguments(&text, "own_0").contains("/*float*/"), "{text}");
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
}

/// A callee that hands XMM0 on to a function nothing is known of may take
/// the number written there. Nothing says that it takes one the caller only
/// received.
#[test]
fn a_number_an_open_callee_may_take_makes_the_text_partial() {
    // movsd xmm0, [rdi]
    let double: &[u8] = &[0xf2, 0x0f, 0x10, 0x07];
    let (text, status) = calling(&[HANDS_ON], &[ENTER, double, &[0xe8, 0], LEAVE, RET]);
    assert!(text.contains("unknown arguments"), "{text}");
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
}

/// A function that takes no floating-point value gets none, whatever XMM0
/// holds, and the text stays as it is without the callee's answer.
#[test]
fn a_function_that_takes_no_float_gets_none() {
    // movsd xmm0, [rdi]; movsd [rsi], xmm0
    let copy: [&[u8]; 2] = [&[0xf2, 0x0f, 0x10, 0x07], &[0xf2, 0x0f, 0x11, 0x06]];
    for before in [&copy[..], &[]] {
        let code = [&[ENTER][..], before, &[&[0xe8, 0], LEAVE, RET]].concat();
        let (with, status) = calling(&[TAKES_NONE], &code);
        assert!(!arguments(&with, "own_0").contains("xmm"), "{with}");
        assert!(!arguments(&with, "own_0").contains("double"), "{with}");
        assert_eq!(status, DecompilationStatus::Complete, "{with}");
        assert_eq!(calling(&[], &code), (with, status));
    }
}

/// The profile before the 0.2.5 outputs does not ask.
#[test]
fn an_older_profile_does_not_ask_the_functions_of_the_image() {
    let code: &[&[u8]] = &[ENTER, &[0xe8, 0], LEAVE, RET];
    let (text, _) = text(
        &graph_of("elf", &[(code, &[])]),
        profile::before_outputs_025(),
        &Own(&[TAKES_DOUBLE]),
    );
    assert!(!text.contains("xmm0"), "{text}");
}

/// What a declaration says of the vector registers and of the result.
#[test]
fn a_declared_import_answers_like_a_function_of_the_image() {
    let of = |name| {
        let row = protos::lookup(Family::Posix, None, name).unwrap().prototype;
        calls::x64::declared_reads(Prototype {
            parameters: row.param_count() as u8,
            variadic: row.is_variadic(),
            row: row.row_id().0,
        })
        .unwrap()
    };
    let reads = |name| {
        let found = of(name);
        (found.read, found.double, found.single, found.open)
    };
    assert_eq!(reads("pow"), (0b11, 0b11, 0, 0));
    assert_eq!(reads("powf"), (0b11, 0, 0b11, 0));
    assert_eq!(reads("ldexp"), (0b1, 0b1, 0, 0));
    assert_eq!(reads("abs"), (0, 0, 0, 0));
    // A variable part, and `long double`, which is on the stack.
    assert_eq!(reads("printf"), (0, 0, 0, 0xff));
    assert_eq!(reads("sinl"), (0, 0, 0, 0xff));
    for (name, result) in [
        ("pow", DOUBLE),
        ("powf", FloatResult::One(FloatLane::Float)),
        ("abs", FloatResult::No),
        ("strtod", DOUBLE),
        ("sinl", FloatResult::Open),
    ] {
        assert_eq!(of(name).result, result, "{name}");
    }
}
