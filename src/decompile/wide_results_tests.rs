//! What 64-bit arithmetic reads of a 32-bit x86 result (issue #195), and the
//! arms of a choice given to a 64-bit variable (issue #194), under the outputs
//! of 0.2.7 (bit 88). The functions are those of `wide_results.c` in
//! `tests/fixtures/wide_results`, for processors other than x86-64 those of
//! `other_cpus.c`; what each has to compute is that source, compiled beside the
//! printed text and called with the same arguments. Only this C is run, never
//! the images.

use crate::analysis::{AnalysisProfile, FunctionGraph, Limits, analyze_function_with_profile};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::NoCallees;
use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::image::Image;
use crate::ir::lift_function_for_profile;
use crate::strings::fixtures::Scratch;
use object::{Object, ObjectSymbol};
use std::path::Path;
use std::process::Command;

const SOURCE: &str = include_str!("../../tests/fixtures/wide_results/wide_results.c");
const GCC: &[u8] = include_bytes!("../../tests/fixtures/wide_results/gcc.x64");
const CLANG: &[u8] = include_bytes!("../../tests/fixtures/wide_results/clang.x64");

/// The functions, each with the kinds of its arguments: `d` 32 bits below
/// others of no meaning, `z` the same but neither 0 nor -1, `q` 64 bits, `p`
/// the address of 32 bytes, `a` such an address below 2 GiB.
const FUNCTIONS: [(&str, &str); 31] = [
    ("rem_times", "dz"),
    ("quo_times", "dz"),
    ("rem_plus", "dz"),
    ("rem_minus", "dzd"),
    ("rem_negated", "dz"),
    ("rem_inverted", "dz"),
    ("rem_shifted", "dz"),
    ("rem_by_quo", "dzz"),
    ("two_rems", "dzz"),
    ("signed_rem_times", "dz"),
    ("signed_quo_plus", "dz"),
    ("rem_alone", "dz"),
    ("rem_stored", "dzp"),
    ("rem_masked", "dzq"),
    ("rem_below", "dzq"),
    ("rem_narrow", "dz"),
    ("signed_rem", "dz"),
    ("low_half_times", "dd"),
    ("high_half_plus", "dd"),
    ("signed_high_half_times", "dd"),
    ("word_or_shifted", "ddp"),
    ("half_or_shifted", "ddp"),
    ("byte_or_shifted", "ddp"),
    ("shifted_or_word", "ddp"),
    ("word_or_loaded", "dpp"),
    ("word_or_large", "dp"),
    ("one_of_three", "ddp"),
    ("word_or_word", "dpp"),
    ("byte_or_half", "dpp"),
    ("word_or_whole", "dqp"),
    ("half_or_word", "ddp"),
];

/// How the program ends that gets no memory below 2 GiB for an `a`.
const NO_LOW_MEMORY: i32 = 2;

/// Calls each function of the source and its printed text with every
/// combination of these numbers, and names those that answer differently or
/// leave other bytes behind.
const HARNESS: &str = r#"
#include <stdio.h>
#ifdef _WIN32
void *VirtualAlloc(void *, size_t, unsigned long, unsigned long);
static void *memory(uintptr_t at) { return VirtualAlloc((void *)at, 4096, 0x3000, 4); }
#else
#include <sys/mman.h>
static void *memory(uintptr_t at) {
    void *found = mmap((void *)at, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return found == MAP_FAILED ? 0 : found;
}
#endif
static void *low_memory(void) {
    for (uintptr_t at = 0x10000000; at < 0x70000000; at += 0x1000000) {
        void *found = memory(at);
        if (found && (uintptr_t)found < 0x7fff0000) return found;
    }
    exit(2);
}
typedef uint64_t (*function)(uint64_t, uint64_t, uint64_t);
static const uint32_t words[] = {0, 1, 3, 5, 0x1234, 0x8000, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffff0, 0xfffffffe, 0xffffffff};
enum { COUNT = sizeof words / sizeof *words };
static uint64_t argument(char kind, unsigned at, uint32_t *bytes) {
    uint32_t word = words[at];
    if (kind == 'z' && (word == 0 || word == 0xffffffff)) word = 7;
    if (kind == 'q') return at & 1 ? (uint64_t)word << 17 | 5 : word;
    if (kind == 'p' || kind == 'a') {
        for (unsigned i = 0; i < 8; i++) bytes[i] = words[(at + i * 5) % COUNT] + (i & 2);
        return (uint64_t)(uintptr_t)bytes;
    }
    return (uint64_t)(at * 0x01234567u) << 32 | word;
}
static void compare(const char *name, function source, function text, const char *kinds, int bits) {
    unsigned many = 1;
    uint32_t anywhere[2][3][8];
    uint32_t (*bytes)[3][8] = strchr(kinds, 'a') ? low_memory() : anywhere;
    for (const char *kind = kinds; *kind; kind++) many *= COUNT;
    for (unsigned at = 0; at < many; at++) {
        memset(bytes, 0, sizeof anywhere);
        uint64_t answers[2], values[3];
        for (int side = 0; side < 2; side++) {
            unsigned rest = at;
            values[0] = values[1] = values[2] = 0x5a5a5a5a5a5a5a5a;
            for (int i = 0; kinds[i]; i++, rest /= COUNT) values[i] = argument(kinds[i], rest % COUNT, bytes[side][i]);
            answers[side] = (side ? text : source)(values[0], values[1], values[2]);
            if (bits == 32) answers[side] = (uint32_t)answers[side];
        }
        if (answers[0] != answers[1] || memcmp(bytes[0], bytes[1], sizeof bytes[0])) {
            printf("%s\n", name);
            return;
        }
    }
}
int main(void) {
"#;

/// Where `bytes` defines the function `name`. Mach-O puts a `_` in front.
fn address(bytes: &[u8], name: &str) -> u64 {
    let file = object::File::parse(bytes).unwrap();
    let mut symbols = file.symbols().chain(file.dynamic_symbols());
    symbols
        .find(|symbol| {
            let found = symbol.name().unwrap_or_default();
            symbol.is_definition() && found.strip_prefix('_').unwrap_or(found) == name
        })
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address()
}

fn graph(image: &Image, address: u64) -> FunctionGraph {
    let limits = Limits {
        max_instructions: 4096,
        max_blocks: 512,
    };
    analyze_function_with_profile(image, address, limits, AnalysisProfile::Current, None).unwrap()
}

/// The text of each of `functions` in `bytes` under `dispatcher`.
fn texts(
    functions: &[(&str, &str)],
    bytes: &'static [u8],
    dispatcher: &'static SemanticProfile,
) -> Vec<String> {
    let image = Image::open_snapshot_bytes("wide_results".as_ref(), bytes.into()).unwrap();
    let text = |&(name, _): &(&str, &str)| {
        let graph = graph(&image, address(bytes, name));
        let profile = profile::for_graph(dispatcher, &graph);
        let ir = lift_function_for_profile(&graph, profile);
        let side = GraphSideInfo::for_semantics(&graph, profile, &NoCallees);
        let output = native(ir, side, profile, &build_options(profile), &NoCallees);
        let text = output.decompilation.text();
        let text = text.replace(&format!("sub_{:x}(", graph.entry), &format!("{name}("));
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
        text
    };
    functions.iter().map(text).collect()
}

/// The C compilers of this machine that are called as on Unix. The texts that
/// follow from the instructions are compared without one, so a machine that has
/// none passes.
fn compilers() -> Vec<&'static str> {
    let starts = |name: &&str| {
        let version = Command::new(name).arg("--version").output();
        version.is_ok_and(|output| output.status.success())
    };
    let named: Vec<&str> = ["gcc", "clang"].into_iter().filter(starts).collect();
    if named.is_empty() {
        return ["cc"].into_iter().filter(starts).collect();
    }
    named
}

/// Those of `functions` whose text in `texts` does not compute what `source`
/// does, both compiled by `compiler`. `None` where the arguments get no memory.
fn wrong(
    (functions, source): (&[(&str, &str)], &str),
    compiler: &str,
    label: &str,
    texts: &[String],
) -> Option<Vec<String>> {
    let scratch = Scratch::new(&format!("wide-results-{compiler}-{label}"));
    let mut program =
        String::from("#include <stdbool.h>\n#include <stdlib.h>\n#include <string.h>\n");
    for (name, _) in functions {
        program += &format!("#define {name} source_{name}\n");
    }
    program += source;
    for (name, _) in functions {
        program += &format!("#undef {name}\n");
    }
    for text in texts {
        program += text;
        program.push('\n');
    }
    program += HARNESS;
    for (name, kinds) in functions {
        let bits = if source.contains(&format!("32_t {name}(")) {
            32
        } else {
            64
        };
        program += &format!(
            "    compare(\"{name}\", (function)source_{name}, (function){name}, \"{kinds}\", {bits});\n"
        );
    }
    program += "    return 0;\n}\n";
    let folder = scratch.0.to_str().unwrap();
    // GCC for Windows does not read the long form of a path.
    let folder = Path::new(folder.strip_prefix(r"\\?\").unwrap_or(folder));
    let file = folder.join("texts.c");
    let run = folder.join("texts.exe");
    std::fs::write(&file, program).unwrap();
    let built = Command::new(compiler)
        .args(["-O0", "-w", "-fwrapv", "-fno-strict-aliasing", "-o"])
        .arg(&run)
        .arg(&file)
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "{label}: {errors}\n{texts:#?}");
    let output = Command::new(&run).output().unwrap();
    if output.status.code() == Some(NO_LOW_MEMORY) {
        return None;
    }
    assert!(output.status.success(), "{label}: {output:?}");
    let names = String::from_utf8_lossy(&output.stdout);
    Some(names.lines().map(str::to_owned).collect())
}

/// The functions of the two images whose text of 0.2.6 computes another value.
const GCC_WRONG: [&str; 16] = [
    "rem_times",
    "quo_times",
    "rem_plus",
    "rem_minus",
    "rem_negated",
    "signed_rem_times",
    "signed_quo_plus",
    "low_half_times",
    "high_half_plus",
    "signed_high_half_times",
    "word_or_shifted",
    "half_or_shifted",
    "byte_or_shifted",
    "shifted_or_word",
    "word_or_loaded",
    "word_or_large",
];
const CLANG_WRONG: [&str; 16] = [
    "rem_times",
    "quo_times",
    "rem_plus",
    "rem_by_quo",
    "two_rems",
    "signed_rem_times",
    "signed_quo_plus",
    "low_half_times",
    "high_half_plus",
    "signed_high_half_times",
    "word_or_shifted",
    "half_or_shifted",
    "byte_or_shifted",
    "shifted_or_word",
    "word_or_loaded",
    "word_or_large",
];

/// Every text of `images` computes what `source` does. Before the 0.2.7 outputs
/// those named beside each image did not, and no other text differs from the one
/// it had.
fn compute_what_the_source_does(
    functions: &[(&str, &str)],
    source: &str,
    images: &[(&str, &'static [u8], &[&str])],
) {
    let compilers = compilers();
    if compilers.is_empty() {
        eprintln!("skipped: gcc, clang and cc do not start here, so no text is compiled and run");
    } else {
        eprintln!(
            "the texts are compiled and run with {}",
            compilers.join(" and ")
        );
    }
    for &(label, bytes, before) in images {
        let old = texts(functions, bytes, profile::before_outputs_027());
        let new = texts(functions, bytes, profile::current());
        let changed: Vec<&str> = functions
            .iter()
            .zip(old.iter().zip(&new))
            .filter(|(_, (old, new))| old != new)
            .map(|(&(name, _), _)| name)
            .collect();
        assert_eq!(changed, before, "{label}");
        for compiler in &compilers {
            let of = (functions, source);
            let wrong_now = wrong(of, compiler, &format!("{label}-new"), &new);
            let wrong_before = wrong(of, compiler, &format!("{label}-old"), &old);
            let (Some(wrong_now), Some(wrong_before)) = (wrong_now, wrong_before) else {
                eprintln!("skipped: {label} with {compiler}, no memory below 2 GiB");
                continue;
            };
            assert_eq!(wrong_now, [""; 0], "{compiler}, {label}: {new:#?}");
            assert_eq!(wrong_before, before, "{compiler}, {label}");
        }
    }
}

#[test]
fn the_text_computes_what_the_source_does() {
    let images: [(&str, &'static [u8], &[&str]); 2] =
        [("gcc", GCC, &GCC_WRONG), ("clang", CLANG, &CLANG_WRONG)];
    compute_what_the_source_does(&FUNCTIONS, SOURCE, &images);
}

/// The choice between a signed and an unsigned arm on the other processors
/// whose registers have 64 bits. Which of the two texts was wrong there depends
/// on how the code makes the unsigned number.
#[test]
fn the_texts_of_other_cpus_compute_what_the_source_does() {
    macro_rules! image {
        ($name:literal) => {
            include_bytes!(concat!("../../tests/fixtures/wide_results/", $name)).as_slice()
        };
    }
    let source = include_str!("../../tests/fixtures/wide_results/other_cpus.c");
    let loaded = "word_or_loaded";
    let shifted = "word_or_shifted";
    let functions = |kinds| [loaded, shifted, "word_or_half"].map(|name| (name, kinds));
    compute_what_the_source_does(
        &functions("qpp"),
        source,
        &[
            ("mips64le", image!("mips64le.elf"), &[loaded]),
            ("ppc64le", image!("ppc64le.elf"), &[loaded, shifted]),
            ("rv64", image!("rv64.elf"), &[loaded]),
            ("sparc64", image!("sparc64.elf"), &[shifted]),
            ("arm64_32", image!("arm64_32.dylib"), &[loaded]),
        ],
    );
    // The texts of N32 code declare its addresses with 32 bits.
    compute_what_the_source_does(
        &functions("qaa"),
        source,
        &[("mipsn32le", image!("mipsn32le.elf"), &[loaded])],
    );
}

/// The line that has `part`, without the spaces in front.
fn line<'t>(texts: &'t [String], name: &str, part: &str) -> &'t str {
    let at = FUNCTIONS.iter().position(|&(other, _)| other == name);
    let text = &texts[at.unwrap()];
    let found = text.lines().find(|line| line.contains(part));
    found
        .unwrap_or_else(|| panic!("no {part:?} in {text}"))
        .trim()
}

/// A 32-bit result read as the 64-bit register is printed in that type. An
/// unsigned one needs no second cast; a signed one is first cut to 32 bits.
/// Where C converts it to 64 bits anyway, or 32 bits are read, it stays as it
/// is.
#[test]
fn a_result_is_as_wide_as_its_reader_needs() {
    let gcc = texts(&FUNCTIONS, GCC, profile::current());
    for (name, part, expected) in [
        (
            "rem_times",
            "return",
            "return (uint64_t)((uint32_t)(uint64_t)rdi % (uint32_t)((uint32_t)rsi)) * 0x2345678b;",
        ),
        (
            "rem_negated",
            "return",
            "return 0 - (uint64_t)((uint32_t)(uint64_t)rdi % (uint32_t)((uint32_t)rsi));",
        ),
        (
            "signed_quo_plus",
            "return",
            "return (uint64_t)(uint32_t)((int32_t)(uint64_t)rdi / (int32_t)((uint32_t)rsi)) + 0xfffffff0;",
        ),
        (
            "rem_alone",
            "return",
            "return (uint32_t)((uint32_t)(uint64_t)rdi % (uint32_t)((uint32_t)rsi));",
        ),
        (
            "rem_masked",
            "return",
            "return (uint32_t)((uint32_t)(uint64_t)rdi % (uint32_t)((uint32_t)rsi)) & rdx;",
        ),
    ] {
        assert_eq!(line(&gcc, name, part), expected, "{name}");
    }
}

/// Of a signed and an unsigned arm of 32 bits the unsigned one is given the
/// type of the variable. No other pair of arms gets a cast.
#[test]
fn an_unsigned_arm_beside_a_signed_one_is_as_wide_as_the_variable() {
    let gcc = texts(&FUNCTIONS, GCC, profile::current());
    for (name, expected) in [
        (
            "word_or_shifted",
            "v1 = ((rdi & 1) == 0) ? (uint64_t)(rsi >> 3) : (int32_t)rdx->field_0;",
        ),
        (
            "byte_or_shifted",
            "v1 = ((rdi & 1) == 0) ? (uint64_t)(rsi >> 3) : (int8_t)rdx->field_0;",
        ),
        (
            "shifted_or_word",
            "v1 = ((rdi & 1) == 0) ? (int32_t)rdx->field_0 : (uint64_t)(rsi >> 3);",
        ),
        (
            "word_or_large",
            "v1 = ((rdi & 1) == 0) ? (uint64_t)0xfffffff0 : (int32_t)rsi->field_0;",
        ),
        (
            "word_or_word",
            "v1 = ((rdi & 1) == 0) ? (int32_t)*(uint32_t*)(rsi + 4) : (int32_t)rdx->field_0;",
        ),
        (
            "byte_or_half",
            "v1 = ((rdi & 1) == 0) ? *(uint16_t*)(rsi + 2) : (int8_t)rdx->field_0;",
        ),
        (
            "word_or_whole",
            "v1 = ((rdi & 1) == 0) ? rsi : (int32_t)rdx->field_0;",
        ),
        (
            "half_or_word",
            "v1 = ((rdi & 1) == 0) ? rsi >> 3 : (uint32_t)(int16_t)rdx->field_0;",
        ),
    ] {
        assert_eq!(line(&gcc, name, " ? "), expected, "{name}");
    }
}
