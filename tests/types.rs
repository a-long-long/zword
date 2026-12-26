//! Types and debug info through the `zword` CLI: load DWARF from an ELF and
//! a PDB for a PE (the fixtures of `tests/fixtures/types`), refuse a debug
//! file of another build, define and apply C types, and see them in
//! `decompile`, with `--no-types` giving the text without them.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn run(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

/// Every file below `root`.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

fn fixture(name: &str, into: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/types")
        .join(name);
    std::fs::create_dir_all(into).unwrap();
    let target = into.join(source.file_name().unwrap());
    std::fs::copy(&source, &target).unwrap();
    target
}

#[test]
fn dwarf_of_the_binary_is_loaded_and_applied() {
    let scratch = fixtures::Scratch::new("types-dwarf");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/c_gcc_dwarf4_O0.elf", &scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    // The binary carries DWARF, which a decompile loads unless told not to.
    let plain = run(&store, &["decompile", elf, "process", "--no-debug-info"]);
    assert_eq!(plain["debug_info"]["state"], "disabled", "{plain}");
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let plain_text = plain["pseudocode"].as_str().unwrap().to_owned();
    assert!(
        plain_text.contains("uint64_t process(uint64_t rdi"),
        "{plain_text}"
    );

    let loaded = run(&store, &["types-load", &id]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    assert_eq!(loaded["debug_file"]["match"]["result"], "same_file");
    assert!(loaded["imported"]["function_signature"].as_u64().unwrap() >= 5);

    let typed = run(&store, &["decompile", &id, "process"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int process(node_t *n, int count, const char *label)"),
        "{text}"
    );
    // The code adds unsigned numbers and steps bytes.
    let sum = "g_counter = total + (uint32_t)g_counter;";
    assert!(text.contains(sum), "{text}");
    assert!(text.contains("*(uint32_t*)((char*)n + "), "{text}");
    assert_eq!(typed["types"]["applied"], true);
    assert_eq!(typed["types"]["signature"]["source"], "debug_info");
    // Same line count: paging keeps its meaning.
    assert_eq!(text.lines().count(), plain_text.lines().count());
    // Without types, the stored text.
    let untyped = run(&store, &["decompile", &id, "process", "--no-types"]);
    assert_eq!(untyped["pseudocode"].as_str().unwrap(), plain_text);
    assert_eq!(untyped["types"]["applied"], false);

    let listed = run(&store, &["types", &id, "--name", "node", "--full"]);
    let row = &listed["rows"][0];
    assert_eq!(row["source"], "debug_info", "{listed}");
    assert_eq!(row["definition"]["size"], 128);

    // A debug file of another build is refused, then forced.
    let other = fixture("dwarf/c_gcc_dwarf5_O0.debug", &scratch.0.join("in"));
    let refused = run(&store, &["types-load", &id, other.to_str().unwrap()]);
    assert_eq!(refused["status"], "refused", "{refused}");
    let forced = run(
        &store,
        &[
            "types-load",
            &id,
            other.to_str().unwrap(),
            "--force",
            "--dry-run",
        ],
    );
    assert_eq!(forced["debug_file"]["forced"], true, "{forced}");
    // T2: stored, a forced import leaves the matched entries in place and
    // marks its own.
    let forced = run(
        &store,
        &["types-load", &id, other.to_str().unwrap(), "--force"],
    );
    assert_eq!(forced["status"], "applied", "{forced}");
    assert!(forced["skipped_matched"].as_u64().unwrap() > 0, "{forced}");
    let listed = run(&store, &["types", &id, "--name", "node", "--full"]);
    assert_eq!(listed["rows"][0]["source"], "debug_info", "{listed}");
    let forced_file = forced["debug_file"]["sha256"].as_str().unwrap().to_owned();
    let removed = run(&store, &["types-remove", &id, "--debug-file", &forced_file]);
    assert_eq!(removed["status"], "applied", "{removed}");

    // Removing the import restores the plain text.
    let file = loaded["debug_file"]["sha256"].as_str().unwrap();
    let removed = run(&store, &["types-remove", &id, "--debug-file", file]);
    assert_eq!(removed["status"], "applied", "{removed}");
    let again = run(&store, &["decompile", &id, "process"]);
    assert_eq!(again["pseudocode"].as_str().unwrap(), plain_text);
}

#[test]
fn embedded_dwarf_is_loaded_by_the_first_decompile() {
    let scratch = fixtures::Scratch::new("types-dwarf-auto");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/locals_gcc_dwarf5_O0.elf", &scratch.0.join("in"));
    let elf = elf.to_str().unwrap();

    // No load call: the first decompile imports the binary's own DWARF.
    let first = run(
        &store,
        &[
            "decompile",
            elf,
            "check_serial",
            "--detail",
            "full",
            // One call has to do: only the one that imports shows the import.
            "--budget-ms",
            "60000",
        ],
    );
    let id = first["binary_id"].as_str().unwrap().to_owned();
    let block = &first["debug_info"];
    assert_eq!(block["state"], "loaded", "{block}");
    assert_eq!(block["format"], "dwarf", "{block}");
    assert_eq!(block["import"]["match"]["result"], "same_file", "{block}");
    assert_eq!(block["import"]["provenance"], "debug_info", "{block}");
    assert!(block["source"].as_str().unwrap().starts_with("observed"));
    let text = first["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int check_serial(const char *key, struct serial *result)"),
        "{text}"
    );
    assert_eq!(first["types"]["applied"], true, "{first}");
    assert_eq!(first["types"]["signature"]["source"], "debug_info");
    // Locals at frame slots are named.
    for local in ["checksum", "length", "parts"] {
        assert!(
            text.contains(local),
            "{local} missing:
{text}"
        );
    }
    // The record of the file says where the facts came from.
    let listed = run(&store, &["types", &id, "--kind", "debug_file", "--full"]);
    let row = &listed["rows"][0]["value"];
    assert_eq!(row["format"], "dwarf", "{listed}");
    assert_eq!(row["match"]["result"], "same_file", "{listed}");

    // Loaded once: the second decompile reads what was stored.
    let second = run(&store, &["decompile", &id, "check_serial"]);
    assert_eq!(second["debug_info"]["state"], "loaded", "{second}");
    assert_eq!(second["debug_info"]["already_loaded"], true, "{second}");
    assert_eq!(second["pseudocode"], first["pseudocode"]);

    // Removed by the operator: not loaded again.
    let sha256 = block["import"]["sha256"].as_str().unwrap();
    let removed = run(&store, &["types-remove", &id, "--debug-file", sha256]);
    assert_eq!(removed["status"], "applied", "{removed}");
    let after = run(&store, &["decompile", &id, "check_serial"]);
    assert_eq!(after["debug_info"]["state"], "removed", "{after}");
    let after_text = after["pseudocode"].as_str().unwrap();
    assert!(
        !after_text.contains("struct serial *result"),
        "{after_text}"
    );

    // Opted out on a fresh store: nothing is imported or shown.
    let other = scratch.0.join("store-opt-out");
    let skipped = run(
        &other,
        &["decompile", elf, "check_serial", "--no-debug-info"],
    );
    assert_eq!(skipped["debug_info"]["state"], "disabled", "{skipped}");
    let skipped_text = skipped["pseudocode"].as_str().unwrap();
    // The type here is the one `strlen` gives, not the debug information's.
    assert!(
        skipped_text.contains("check_serial(const char *rdi, uint64_t rsi"),
        "{skipped_text}"
    );
    assert_eq!(skipped_text, after_text);
    let listed = run(&other, &["types", &id, "--kind", "debug_file"]);
    assert_eq!(listed["rows"].as_array().map(Vec::len), Some(0), "{listed}");
}

#[test]
fn a_binary_without_debug_info_gets_no_debug_block() {
    let scratch = fixtures::Scratch::new("types-dwarf-none");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/locals_gcc_O0_nodebug.elf", &scratch.0.join("in"));
    let answer = run(
        &store,
        &["decompile", elf.to_str().unwrap(), "check_serial"],
    );
    assert!(answer.get("debug_info").is_none(), "{answer}");
    let id = answer["binary_id"].as_str().unwrap();
    let listed = run(&store, &["types", id, "--kind", "debug_file"]);
    assert_eq!(listed["rows"].as_array().map(Vec::len), Some(0), "{listed}");
}

#[test]
fn declared_types_are_laid_out_and_applied() {
    let scratch = fixtures::Scratch::new("types-declared");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/c_gcc_dwarf4_O0.elf", &scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let first = run(&store, &["decompile", elf, "process"]);
    let id = first["binary_id"].as_str().unwrap().to_owned();

    let defined = run(
        &store,
        &[
            "types-define",
            &id,
            "--c",
            "struct item { struct item *next; long id; int tag[4]; unsigned f : 3; };",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let fields = &defined["types"][0]["fields"];
    assert_eq!(fields[1]["offset"], 8);
    assert_eq!(fields[2]["offset"], 16);
    assert_eq!(defined["types"][0]["size"], 40);

    let bad = run(
        &store,
        &["types-define", &id, "--c", "struct x { conn_t a; };"],
    );
    assert_eq!(bad["status"], "rejected", "{bad}");
    assert!(bad["errors"][0]["line"].as_u64().is_some());

    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1175",
            "--signature",
            "int process(struct item *items, int count, const char *label)",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = run(&store, &["decompile", &id, "process"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int process(struct item *items, int count, const char *label)"),
        "{text}"
    );
    let builtin = run(
        &store,
        &[
            "types",
            &id,
            "--builtin",
            "--name",
            "timespec",
            "--kind",
            "struct",
        ],
    );
    assert_eq!(builtin["source"], "builtin", "{builtin}");
}

/// The registers do not say how the integer parameters and the floating-point
/// ones follow each other. A declaration that has all of them does.
#[test]
fn a_declaration_answers_the_order_of_the_parameters() {
    let scratch = fixtures::Scratch::new("types-order");
    let store = scratch.0.join("store");
    let library =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/float_calls/floats.so");
    let library = library.to_str().unwrap();
    let first = run(&store, &["decompile", library, "blend"]);
    let id = first["binary_id"].as_str().unwrap();
    let address = first["address"].as_str().unwrap();
    let is_open = |answer: &Value| {
        assert_eq!(answer["status"], "partial", "{answer}");
        assert_eq!(answer["decompilation"]["status"], "partial", "{answer}");
        let reasons = &answer["partial_reasons"]["decompilation"]["reasons"];
        assert_eq!(reasons[0]["code"], "parameter_order", "{answer}");
        assert_eq!(reasons.as_array().map(Vec::len), Some(1), "{answer}");
    };
    is_open(&first);
    let declare = |signature: &str, status: &str| {
        let how = ["types-apply", id, "--address", address, "--signature"];
        let applied = run(&store, &[&how[..], &[signature]].concat());
        assert_eq!(applied["status"], status, "{applied}");
    };

    // This one leaves a parameter out. The answer says so, and the place of
    // each stays open.
    declare("double blend(double a, long n)", "partial");
    is_open(&run(&store, &["decompile", id, address]));

    declare("double blend(double a, long n, float b)", "applied");
    for detail in [&[][..], &["--detail", "full"]] {
        let how = ["decompile", id, address];
        let typed = run(&store, &[&how[..], detail].concat());
        let text = typed["pseudocode"].as_str().unwrap();
        let header = "double blend(double a, long n, float b) {";
        assert!(text.contains(header), "{text}");
        assert_eq!(typed["decompilation"]["status"], "complete", "{typed}");
        assert!(
            typed["partial_reasons"]["decompilation"].is_null(),
            "{typed}"
        );
        assert_eq!(typed["types"]["signature"]["parameter_order"], "declared");
        let whole = typed["types"]["partial"].is_null();
        assert_eq!(typed["status"] == "complete", whole, "{typed}");
    }
    // The text without the declaration keeps the reason.
    is_open(&run(&store, &["decompile", id, address, "--no-types"]));
}

#[test]
fn a_pdb_is_matched_by_guid_and_age() {
    let scratch = fixtures::Scratch::new("types-pdb");
    let store = scratch.0.join("store");
    let exe = fixture("pdb/t64.exe", &scratch.0.join("in"));
    let pdb = fixture("pdb/t64.pdb", &scratch.0.join("debug-files"));
    let other = fixture("pdb/c64.pdb", &scratch.0.join("in"));
    let exe = exe.to_str().unwrap();
    let refused = run(&store, &["types-load", exe, other.to_str().unwrap()]);
    assert_eq!(refused["status"], "refused", "{refused}");
    let loaded = run(&store, &["types-load", exe, pdb.to_str().unwrap()]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    assert_eq!(loaded["debug_file"]["match"]["result"], "match");
    let id = loaded["binary_id"].as_str().unwrap().to_owned();
    // E2: the stored record names the file, not its host path; no store
    // file holds the directory it was read from.
    let directory = scratch.0.join("debug-files");
    let directory = directory.to_str().unwrap();
    for entry in walk(&store) {
        let bytes = std::fs::read(&entry).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains(directory) && !text.contains(&directory.replace('\\', "\\\\")),
            "{} holds the debug file's directory",
            entry.display()
        );
    }
    // A name from the PDB resolves to its address.
    let helper = run(&store, &["decompile", &id, "helper"]);
    let text = helper["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int __cdecl helper(int x, struct Node *n)"),
        "{text}"
    );
    assert_eq!(helper["annotation_match"]["source"], "debug_info");
    let main = run(&store, &["decompile", &id, "main"]);
    let text = main["pseudocode"].as_str().unwrap();
    assert!(text.contains("g_root.callback = "), "{text}");
    // L2: find-function says where a name the index does not hold is, and
    // it searches the data names debug info stored, not only functions.
    let found = run(&store, &["find-function", &id, "helper"]);
    assert_eq!(found["status"], "partial", "{found}");
    assert_eq!(found["total"], 0, "{found}");
    assert_eq!(found["annotated_matches"]["total"], 1, "{found}");
    let helper_row = &found["annotated_matches"]["rows"][0];
    assert_eq!(helper_row["name"], "helper", "{found}");
    assert_eq!(helper_row["address"], "0x1400011c0", "{found}");
    assert_eq!(helper_row["source"], "debug_info", "{found}");
    let note = found["note"].as_str().unwrap_or_default();
    assert!(note.contains("annotated_matches"), "{found}");
    assert!(note.contains("not evidence"), "{found}");
    let global = run(&store, &["find-function", &id, "g_counter"]);
    assert_eq!(global["total"], 0, "{global}");
    assert_eq!(global["annotated_matches"]["total"], 1, "{global}");
    let global_row = &global["annotated_matches"]["rows"][0];
    assert_eq!(global_row["name_kind"], "type.global", "{global}");
    assert_eq!(global_row["name"], "g_counter", "{global}");
    assert_eq!(global_row["address"], "0x140003000", "{global}");
    assert_eq!(global_row["source"], "debug_info", "{global}");
}

/// The object of a member function and the address of a result returned
/// through memory are arguments no declaration lists: every name behind them
/// belongs to a later register. 0.2.4 printed `Box::area` as
/// `return rdx * *(uint64_t *)factor`.
#[test]
fn a_pdb_names_the_registers_a_member_function_is_entered_with() {
    let scratch = fixtures::Scratch::new("types-pdb-this");
    let store = scratch.0.join("store");
    let input = scratch.0.join("in");
    let area = "Box::area(const struct Box *this, long long factor) {";
    let small = "Box::small(const struct Box *this, struct plain *__return_storage_ptr__, long long factor) {";
    let twice = "long long __cdecl Box::twice(long long value, long long bonus) {";
    for (stem, shown) in [
        (
            "m64",
            &[
                ("Box::area", area),
                (
                    "Box::area",
                    "    return (uint64_t)factor * (uint64_t)this->side;",
                ),
                (
                    "Box::kept",
                    "Box::kept(const struct Box *this, long long factor, long long unused) {",
                ),
                (
                    "Box::kept",
                    "    return (uint64_t)factor + (uint64_t)this->side;",
                ),
                (
                    "Box::lost",
                    "Box::lost(const struct Box *this, long long rdx, long long r8) {",
                ),
                ("Box::small", small),
                ("Box::small", "    __return_storage_ptr__->id = "),
                (
                    "Box::scaled",
                    "Box::scaled(const struct Box *this, struct vec3 *__return_storage_ptr__, long long factor) {",
                ),
                ("Box::twice", twice),
                (
                    "Box::spread",
                    "Box::spread(struct vec3 *__return_storage_ptr__, long long value, long long bonus) {",
                ),
                (
                    "Both::first",
                    "Both::first(struct Both *this, long long n) {",
                ),
                // `this` points into the object, and no record says at what:
                // it keeps the type of the text.
                (
                    "Both::second",
                    "Both::second(struct s_140001110_1 *this, long long n) {",
                ),
                ("ns::scale", "ns::scale(long long value, long long bonus) {"),
                (
                    "make_plain",
                    "make_plain(const long long *source, long long bonus) {",
                ),
                (
                    "make_token",
                    "make_token(struct token *__return_storage_ptr__, const long long *source, long long bonus) {",
                ),
                (
                    "copy_unused",
                    "copy_unused(struct vec3 *__return_storage_ptr__, const struct vec3 *input, long long unused) {",
                ),
                // The object first, then the place of the result.
                ("run", "g_sink = Box::area(box, "),
                ("run", "    Box::small(box, &local_58, "),
                ("run", "    make_token(rsp - 0x38, source, "),
                (
                    "run",
                    "run(const struct Box *box, const long long *source, ",
                ),
                ("run", " = source[1];"),
            ][..],
        ),
        (
            "m0",
            &[
                ("Box::area", area),
                ("Box::small", small),
                ("Box::twice", twice),
            ],
        ),
        (
            "ma64",
            &[
                ("Box::area", area),
                ("Box::small", small),
                ("Box::twice", twice),
                (
                    "Box::spread",
                    "void __cdecl Box::spread(struct vec3 *__return_storage_ptr__, long long value, long long bonus) {",
                ),
            ],
        ),
        (
            "m32",
            &[
                (
                    "Box::deep",
                    "long long __thiscall Box::deep(const struct Box *this) {",
                ),
                (
                    "Left::first",
                    "long long __thiscall Left::first(struct Left *this, long long n) {",
                ),
                (
                    "Box::area",
                    "long long __thiscall Box::area(const struct Box *this, long long factor) {",
                ),
                // Any structure of a member function comes back through an
                // address, the first word on the stack.
                (
                    "Box::small",
                    "struct plain *__thiscall Box::small(const struct Box *this, struct plain *__return_storage_ptr__, long long factor) {",
                ),
                (
                    "Box::scaled",
                    "struct vec3 *__thiscall Box::scaled(const struct Box *this, struct vec3 *__return_storage_ptr__, long long factor) {",
                ),
                (
                    "Box::spread",
                    "struct vec3 *__cdecl Box::spread(struct vec3 *__return_storage_ptr__, long long value, long long bonus) {",
                ),
                // With `source` in ecx the code would have no fourth word.
                (
                    "make_token",
                    "struct token *__cdecl make_token(struct token *__return_storage_ptr__, const long long *source, long long bonus) {",
                ),
                // The third is not used; in ecx and edx the first two would
                // leave one word on the stack.
                (
                    "run",
                    "void __cdecl run(const struct Box *box, const long long *source, struct Both *both) {",
                ),
                // Two ways fit these, so the words keep their names.
                (
                    "make_plain",
                    "struct plain __cdecl make_plain(const long long *source, long long bonus) {",
                ),
                (
                    "copy_unused",
                    "struct vec3 __cdecl copy_unused(const struct vec3 *input, long long unused) {",
                ),
            ],
        ),
        // Rust, optimized and not: `self` came as its field, and the results
        // of `find` and `plain_pair` take 16 bytes.
        (
            "r64",
            &[
                ("r::Meter::area", "    return rcx * factor;"),
                ("r::Meter::find", "    return rcx == wanted;"),
                ("r::plain_pair", "    rcx->field_8 = bonus;"),
            ],
        ),
        (
            "r0",
            &[
                ("r::Meter::area", "self, unsigned long long factor) {"),
                ("r::Meter::triple", "self->depth"),
                ("r::text", "    return v2 + r9;"),
            ],
        ),
    ] {
        let exe = fixture(&format!("pdb/{stem}.exe"), &input);
        let pdb = fixture(&format!("pdb/{stem}.pdb"), &input);
        let exe = exe.to_str().unwrap();
        let loaded = run(&store, &["types-load", exe, pdb.to_str().unwrap()]);
        assert_eq!(loaded["debug_file"]["match"]["result"], "match", "{loaded}");
        let id = loaded["binary_id"].as_str().unwrap();
        for (name, line) in shown {
            let answer = run(&store, &["decompile", id, name]);
            let text = answer["pseudocode"].as_str().unwrap();
            assert!(text.contains(line), "{stem} {name}: {line}\n{text}");
            // No name of 32-bit code depends on where the result goes.
            let withheld = &answer["types"]["signature"]["withheld"];
            assert!(stem != "m32" || withheld.is_null(), "{name}: {withheld}");
            // A name the header does not declare has a reason.
            let (header, body) = text.split_once(") {\n").unwrap();
            let words = |text: &str| -> std::collections::BTreeSet<String> {
                text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .filter(|word| ["ecx", "edx"].contains(word) || word.starts_with("stack_"))
                    .map(str::to_owned)
                    .collect()
            };
            let reason = answer["types"]["signature"]["header_partial"].as_str();
            let said = words(reason.unwrap_or_default());
            for word in words(body).difference(&words(header)) {
                assert!(said.contains(word), "{name}: {word}\n{text}\n{reason:?}");
            }
        }
    }
}

/// The prototype is shown wherever the result goes: hard float ARM has
/// `struct pair` in d0 and d1 and the address of `struct three` in r0, soft
/// float ARM and i386 have an address for both. ARM code has the names of the
/// registers behind it. The other bodies are those without types.
#[test]
fn a_structure_result_hides_no_prototype_of_32_bit_code() {
    let scratch = fixtures::Scratch::new("types-results-32");
    let store = scratch.0.join("store");
    let input = scratch.0.join("in");
    for target in ["armhf", "armsf", "i386"] {
        let elf = fixture(&format!("dwarf/results32_{target}.elf"), &input);
        let elf = elf.to_str().unwrap();
        for (decl, arm) in [
            ("struct pair pair_turn(struct pair a, double y)", ""),
            (
                "struct pair pair_at(const struct pair *from, int index)",
                " v1 = (char*)from + ((uint32_t)index << 4);",
            ),
            (
                "struct three three_make(int first, int second)",
                "    __return_storage_ptr__->a = (uint32_t)second;",
            ),
            (
                "struct two two_make(int first, int second)",
                "    __return_storage_ptr__->a = (uint32_t)second;",
            ),
            (
                "struct one one_make(int first, int second)",
                "    return (uint32_t)first - (uint32_t)second;",
            ),
            (
                "int three_sum(const struct three *of, int more)",
                "    return (uint32_t)of->a + (uint32_t)more + (uint32_t)of->b + (uint32_t)of->c;",
            ),
        ] {
            let name = decl.split('(').next().unwrap();
            let name = name.rsplit(' ').next().unwrap();
            let plain = run(&store, &["decompile", elf, name, "--no-types"]);
            let typed = run(&store, &["decompile", elf, name]);
            let signature = &typed["types"]["signature"];
            assert_eq!(signature["decl"], decl, "{target}: {typed}");
            assert!(signature["withheld"].is_null(), "{target}: {signature}");
            let body = |answer: &Value| {
                let text = answer["pseudocode"].as_str().unwrap();
                let lines = text.lines().skip_while(|line| !line.ends_with(") {"));
                lines.skip(1).map(str::to_owned).collect::<Vec<_>>()
            };
            assert!(!body(&plain).is_empty(), "{target}: {plain}");
            if target == "armsf" && name == "pair_turn" {
                // The file says soft float, so r0 is the address of the
                // result. `a` lies in r2, r3 and on the stack.
                let address = |line: String| {
                    line.replace("(arm_r0 +", "((char*)__return_storage_ptr__ +")
                        .replace("arm_r0", "__return_storage_ptr__")
                };
                let named: Vec<_> = body(&plain).into_iter().map(address).collect();
                assert_eq!(body(&typed), named);
                let reason = signature["header_partial"].as_str().unwrap();
                assert!(reason.contains("arm_r2 for a, arm_r3 for a,"), "{reason}");
                assert_eq!(typed["status"], "partial");
                continue;
            }
            if target == "armhf" && name == "pair_turn" {
                // `y` is in d2, and the text returns its bits.
                let named = |line: String| line.replace("arm_d2", "zw_bits64(y)");
                let named: Vec<_> = body(&plain).into_iter().map(named).collect();
                assert_ne!(named, body(&plain));
                assert_eq!(body(&typed), named);
                continue;
            }
            if target == "i386" {
                assert_eq!(body(&typed), body(&plain), "{target} {name}");
                continue;
            }
            let steps = &typed["types"]["pointer_steps"]["unresolved"];
            assert!(steps.is_null(), "{target} {name}: {steps}");
            let shown = body(&typed);
            assert!(shown[0].ends_with(arm), "{target} {name}: {shown:?}");
            let register = |line: &String| line.contains("arm_r");
            assert!(!shown.iter().any(register), "{target} {name}: {shown:?}");
        }
    }
}

/// Eight bytes come back in two registers of 32-bit ARM code. A text that
/// returns one of them, as `return low;` for `wide_join`, is not complete, and
/// one that returns both is not blamed.
#[test]
fn a_result_of_two_registers_is_whole_or_the_answer_says_so() {
    let scratch = fixtures::Scratch::new("types-results-wide");
    let store = scratch.0.join("store");
    let input = scratch.0.join("in");
    for target in ["armhf", "armsf"] {
        let elf = fixture(&format!("dwarf/wide32_{target}.elf"), &input);
        let elf = elf.to_str().unwrap();
        let shown = |decl: &str, name: &str| {
            let typed = run(&store, &["decompile", elf, name]);
            let signature = &typed["types"]["signature"];
            assert_eq!(signature["decl"], decl, "{target}: {typed}");
            let text = typed["pseudocode"].as_str().unwrap();
            let returned = text.lines().filter(|line| line.contains("return "));
            let returned: Vec<_> = returned.map(str::to_owned).collect();
            assert_eq!(returned.len(), 1, "{target}: {text}");
            let reason = signature["result_partial"].as_str().map(str::to_owned);
            if let Some(reason) = &reason {
                assert!(reason.contains("fewer bits"), "{target}: {reason}");
                assert_eq!(typed["status"], "partial", "{target}: {typed}");
                let reasons = typed["partial_reasons"].to_string();
                assert!(reasons.contains("fewer bits"), "{target}: {reasons}");
            }
            (returned[0].clone(), reason, typed)
        };
        let decl = "long long wide_join(int high, int low)";
        let (line, reason, typed) = shown(decl, "wide_join");
        // A comment may name the other half: `return low; /* arm_r1 = high: ... */`.
        let code = line.split("/*").next().unwrap();
        let whole = code.contains("high") && code.contains("low");
        assert_eq!(reason.is_none(), whole, "{target}: {line}");
        assert_eq!(typed["status"] == "complete", whole, "{target}: {typed}");
        let decl = "double wide_double(const double *from, int index)";
        let (line, reason, _) = shown(decl, "wide_double");
        let whole = line.contains("return zw_as_double(");
        assert!(whole || target == "armsf", "{line}");
        assert_eq!(reason.is_none(), whole, "{target}: {line}");
        let decl = "int wide_low(const long long *from, int index)";
        let (line, reason, _) = shown(decl, "wide_low");
        assert_eq!(reason, None, "{target}: {line}");
    }
}

/// A log of saved annotations that lost a batch does not say whether the PDB
/// was removed once: it is not loaded by itself, and nothing else is lost.
#[test]
fn a_damaged_log_costs_the_pdb_and_not_the_answer() {
    use zword::annotations::{self, Edit, NOTE, WriteOptions};
    let scratch = fixtures::Scratch::new("types-pdb-damaged-log");
    let store = scratch.0.join("store");
    let input = scratch.0.join("in");
    let exe = fixture("pdb/t64.exe", &input);
    let exe = exe.to_str().unwrap();
    let plain = run(&store, &["decompile", exe, "0x1400011c0", "--assume-entry"]);
    let id = plain["binary_id"].as_str().unwrap();
    // A snapshot of the set is written at revision 32, so that the set
    // itself does not need the batch.
    for n in 0..32 {
        let note = [Edit::set(NOTE, format!("n{n}"), "text")];
        annotations::apply(&store, id, &note, &WriteOptions::default()).unwrap();
    }
    let log = ["objects", &id[..2], id, "annotations", "v1", "log"];
    let log = store.join(log.iter().collect::<PathBuf>());
    std::fs::remove_file(log.join("0000000005.json")).unwrap();
    let pdb = fixture("pdb/t64.pdb", &input);
    let answer = run(&store, &["decompile", exe, "0x1400011c0", "--assume-entry"]);
    let block = &answer["pdb"];
    assert_eq!(block["state"], "failed", "{answer}");
    let reason = block["reason"].as_str().unwrap();
    assert!(reason.contains("revision 5"), "{answer}");
    let message = block["message"].as_str().unwrap();
    assert!(message.contains("types-load"), "{answer}");
    assert_eq!(answer["pseudocode"], plain["pseudocode"], "{answer}");
    let loaded = run(&store, &["types-load", exe, pdb.to_str().unwrap()]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    let answer = run(&store, &["decompile", exe, "0x1400011c0", "--assume-entry"]);
    assert_eq!(answer["pdb"]["state"], "loaded", "{answer}");
}

/// The PDB beside the input is found with a relative --store (the default
/// `.zword` under the working directory is relative).
#[test]
fn a_pdb_beside_the_input_is_found_with_a_relative_store() {
    let scratch = fixtures::Scratch::new("types-pdb-relative-store");
    fixture("pdb/t64.exe", &scratch.0.join("in"));
    fixture("pdb/t64.pdb", &scratch.0.join("in"));
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .current_dir(&scratch.0)
        .args([
            "decompile",
            "in/t64.exe",
            "helper",
            "--store",
            "relative-store",
        ])
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let helper: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(helper["pdb"]["state"], "loaded", "{}", helper["pdb"]);
    assert!(scratch.0.join("relative-store").is_dir());
}
