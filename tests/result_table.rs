//! What the pseudocode shows of the results of twenty small functions on every
//! CPU (`tests/fixtures/result_table`), as one letter per function and file:
//!
//! - `o` the result is right: its register, its type and, for the functions
//!   that return one value, the value in the `return`;
//! - `t` the register and the value are right, under a type wider than the
//!   one C declares;
//! - `h` the result is right, and the header lacks a floating-point parameter
//!   that the text reads;
//! - `p` the function is partial;
//! - `x` the function is complete, and its result is lost or wrong;
//! - `.` the file does not have the function.
//!
//! A row that gets better fails as well as one that gets worse, so that the
//! table stays true. Every `x` and `h` has its reason in [`KNOWN_FAULTS`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use base64::{Engine, engine::general_purpose::STANDARD};

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// What C declares as the result.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Returns {
    Double,
    Float,
    Int,
    Nothing,
    /// Two of `double`.
    Pair,
    /// `long` and `double`.
    Mixed,
}

use Returns::{Double, Float, Int, Mixed, Nothing, Pair};

/// The functions whose own code decides what they return.
const DECIDED: [(&str, Returns); 11] = [
    ("get_d", Double),
    ("get_f", Float),
    ("const_d", Double),
    ("const_f", Float),
    ("second_d", Double),
    ("second_f", Float),
    ("sum_d", Double),
    ("local_d", Double),
    ("store_d", Nothing),
    ("twice", Double),
    ("int_second", Int),
];

/// The others: a value that arrives in the result register and stays there, a
/// call of such a function, a structure, a result that is not wanted.
const OTHERS: [(&str, Returns); 9] = [
    ("own_d", Double),
    ("sin", Double),
    ("call_own", Double),
    ("call_sin", Double),
    ("call_twice", Double),
    ("pair_make", Pair),
    ("mixed_make", Mixed),
    ("drop_own", Nothing),
    ("nothing", Nothing),
];

/// The letters of [`DECIDED`] and of [`OTHERS`] for each file.
const TABLE: [(&str, &str, &str); 19] = [
    ("x86_64", "oooottoppoo", "ppxxopxxp"),
    ("x86_64win", "oooottotooo", "xxxxooooo"),
    ("aarch64", "oooooooopoo", "ppxxoppop"),
    ("aarch64win", "oooooooopoo", "ppxxoppop"),
    ("armhf", "oooooooopoo", "xxxxoppoo"),
    ("armsf", "popopo..o.o", "xxxx.oooo"),
    ("i386", "ppppppppppo", "ppppppppo"),
    ("i386win", "ppppppppppo", "ppppppppo"),
    ("riscv64", "pppppppxppo", "xxxxxpxoo"),
    ("riscv64sf", "oooooo..o.o", "xxxo.xxoo"),
    ("mips", "ppppppppppo", "ppppppppo"),
    ("mipsel", "ppppppppppo", "ppppppppo"),
    ("mips64el", "ppppppppopo", "ppppppxpo"),
    ("mipselsf", "popopo..o.o", "pppp.ooxo"),
    ("powerpc", "ppppppppppo", "xxpppppoo"),
    ("powerpcsf", "popopo..o.o", "xxpp.oooo"),
    ("ppc64", "ppppppppopo", "xxxxppxoo"),
    ("ppc64le", "ppppppppopo", "xxxxpppoo"),
    ("sparc64", "ppppppppppo", "xxxxppxoo"),
];

/// The functions that are `x` or `h`, the files they are so in, and why.
const KNOWN_FAULTS: [(&[&str], &[&str], &str); 7] = [
    (
        &["own_d", "sin"],
        &[
            "x86_64win",
            "armhf",
            "armsf",
            "riscv64",
            "riscv64sf",
            "powerpc",
            "powerpcsf",
            "ppc64",
            "ppc64le",
            "sparc64",
        ],
        "a body that only returns hands its argument on or returns nothing, and the text says void",
    ),
    (
        &["call_own"],
        &[
            "x86_64",
            "x86_64win",
            "aarch64",
            "aarch64win",
            "armhf",
            "armsf",
            "riscv64",
            "riscv64sf",
            "ppc64",
            "ppc64le",
            "sparc64",
        ],
        "a jump to such a body has its type",
    ),
    (
        &["call_sin"],
        &[
            "x86_64",
            "x86_64win",
            "aarch64",
            "aarch64win",
            "armhf",
            "armsf",
            "riscv64",
            "ppc64",
            "ppc64le",
            "sparc64",
        ],
        "a jump to such a body has its type, although the callee has a known name",
    ),
    (
        &["call_twice", "local_d"],
        &["riscv64"],
        "a jump is typed by the integer register",
    ),
    (
        &["pair_make"],
        &["riscv64sf"],
        "the second integer register is lost",
    ),
    (
        &["mixed_make"],
        &[
            "x86_64",
            "riscv64",
            "riscv64sf",
            "mips64el",
            "ppc64",
            "sparc64",
        ],
        "the text has the integer, and the number stays where the argument arrived",
    ),
    (
        &["drop_own"],
        &["x86_64", "mipselsf"],
        "the result of the last call is taken for one of the function",
    ),
];

/// The structures a file returns through a pointer the caller gives.
fn returned_in_memory(file: &str) -> &'static [Returns] {
    match file {
        "x86_64win" | "i386win" | "i386" | "armsf" | "mips" | "mipsel" | "mipselsf" | "powerpc"
        | "powerpcsf" => &[Pair, Mixed],
        "armhf" => &[Mixed],
        _ => &[],
    }
}

impl Row {
    /// Whether the value in the `return` is the one the function `name`
    /// returns in C. `true` for a function that returns no single value.
    fn returns_value_of(&self, name: &str) -> bool {
        let returned = self.body.lines().map(str::trim_start);
        let returned = returned.filter_map(|line| line.strip_prefix("return "));
        let returned = returned.last().unwrap_or_default();
        let shows = |parts: &[&str]| parts.iter().any(|part| returned.contains(part));
        let parameters: Vec<&str> = self
            .parameters
            .trim_end_matches([' ', '{', ')'])
            .split(',')
            .filter_map(|parameter| parameter.rsplit([' ', '*']).next())
            .collect();
        match name {
            "get_d" => shows(&["[1]", "+ 8)"]),
            "get_f" => shows(&["[4]", "+ 0x10)"]),
            // x86-64 code loads the constant from its data.
            "const_d" => shows(&["0x3fe0000000000000", "g_"]),
            "const_f" => shows(&["0x3f000000", "g_"]),
            "second_d" | "second_f" | "int_second" => {
                shows(&["esp + 8"]) || parameters.last().is_some_and(|last| shows(&[last]))
            }
            "sum_d" => parameters.len() == 2 && parameters.iter().all(|&one| shows(&[one])),
            // The name of the operation may end in that of the register.
            "twice" => {
                let words =
                    returned.split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_');
                words.filter(|&word| word == parameters[0]).count() == 2
            }
            "local_d" | "call_own" => shows(&["own_d("]),
            "call_sin" => shows(&["sin("]),
            "call_twice" => shows(&["twice("]),
            "own_d" | "sin" => shows(&[parameters[0]]),
            _ => true,
        }
    }
}

/// One function of a sweep.
struct Row {
    status: String,
    returns: String,
    parameters: String,
    body: String,
}

fn rows(file: &str) -> BTreeMap<String, Row> {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/result_table");
    let scratch = fixtures::Scratch::new(&format!("result-table-{file}"));
    let export = scratch.0.join("sweep.tsv");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("sweep-export")
        .arg(input.join(file))
        .arg("--output")
        .arg(&export)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .args(["--workers", "2"])
        .output()
        .expect("running zword sweep-export");
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{file}: {errors}");
    let mut rows = BTreeMap::new();
    for line in fs::read_to_string(&export).unwrap().lines() {
        let mut columns = line.split('\t');
        let (Some(address), Some(status), Some(text)) =
            (columns.next(), columns.next(), columns.next())
        else {
            continue;
        };
        if !address.starts_with("0x") {
            continue;
        }
        let text = String::from_utf8(STANDARD.decode(text).unwrap()).unwrap();
        let header =
            |line: &&str| line.ends_with('{') && line.contains('(') && !line.starts_with(' ');
        let Some(header) = text.lines().find(header) else {
            continue;
        };
        let (_, body) = text.split_once(header).unwrap();
        let (before, parameters) = header.split_once('(').unwrap();
        let at = before.rfind([' ', '*']).map_or(0, |at| at + 1);
        let (returns, name) = before.split_at(at);
        let row = Row {
            status: status.to_owned(),
            returns: returns.trim().to_owned(),
            parameters: parameters.to_owned(),
            body: without_comments(body),
        };
        rows.insert(name.trim_start_matches('_').to_owned(), row);
    }
    rows
}

fn without_comments(text: &str) -> String {
    let mut parts = text.split("/*");
    let mut kept = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        kept.push_str(part.split_once("*/").map_or("", |(_, rest)| rest));
    }
    kept
}

/// The floating-point registers of a CPU that arguments arrive in, as the text
/// names them.
fn is_float_register(word: &str) -> bool {
    ["xmm", "fa", "ppc_f", "mips32_f", "mips64_f", "arm_d"]
        .iter()
        .filter_map(|kind| word.strip_prefix(kind))
        .any(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

fn letter(file: &str, name: &str, returns: Returns, row: Option<&Row>) -> char {
    let Some(row) = row else {
        return '.';
    };
    if row.status != "complete" {
        return 'p';
    }
    let shown = row.returns.as_str();
    let double = shown.starts_with("/*double*/") || shown.starts_with("double");
    let float = shown.starts_with("/*float*/") || shown.starts_with("float");
    let wide = shown.contains("uint128_t");
    let whole = !double && !float && !wide && shown != "void";
    let soft = file.ends_with("sf");
    let right = match returns {
        Double if soft => whole && shown.contains("64"),
        Double => double,
        Float if soft => whole,
        Float => float,
        Int => whole,
        Nothing => shown == "void",
        // Both members are stored, or the text does not have the result.
        Pair | Mixed => {
            let stores = row.body.lines().map(str::trim_start).filter(|line| {
                let to = line.split_once(" = ").map_or("", |(to, _)| to);
                to.starts_with("*(") || to.contains("->") || to.contains('[')
            });
            returned_in_memory(file).contains(&returns) && stores.count() >= 2
        }
    };
    let value = returns == Nothing || row.returns_value_of(name);
    if !right || !value {
        let float = matches!(returns, Double | Float);
        return if wide && float && value { 't' } else { 'x' };
    }
    let mut words = row
        .body
        .split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_');
    if words.any(|word| is_float_register(word) && !row.parameters.contains(word)) {
        return 'h';
    }
    'o'
}

#[test]
fn every_cpu_shows_the_float_results_its_code_decides() {
    let mut changed = String::new();
    let mut wrong = BTreeSet::new();
    for (file, decided, others) in TABLE {
        let rows = rows(file);
        let letters = |functions: &[(&str, Returns)]| -> String {
            let functions = functions.iter();
            functions
                .map(|&(name, returns)| letter(file, name, returns, rows.get(name)))
                .collect()
        };
        let found = (letters(&DECIDED), letters(&OTHERS));
        if found != (decided.to_owned(), others.to_owned()) {
            changed += &format!("    ({file:?}, {:?}, {:?}),\n", found.0, found.1);
        }
        let functions = DECIDED.iter().chain(&OTHERS);
        for ((name, _), letter) in functions.zip(decided.chars().chain(others.chars())) {
            if matches!(letter, 'x' | 'h') {
                wrong.insert((file, *name));
            }
        }
    }
    assert!(changed.is_empty(), "these rows are other now:\n{changed}");
    let mut known = BTreeSet::new();
    for (functions, files, _) in KNOWN_FAULTS {
        for name in functions {
            known.extend(files.iter().map(|&file| (file, *name)));
        }
    }
    let without_reason: Vec<_> = wrong.difference(&known).collect();
    let gone: Vec<_> = known.difference(&wrong).collect();
    assert!(without_reason.is_empty(), "no reason: {without_reason:?}");
    assert!(gone.is_empty(), "no longer a fault: {gone:?}");
}
