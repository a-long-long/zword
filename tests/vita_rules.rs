//! Rules a PlayStation Vita module (src/vita.rs) is read by, through the
//! command line: what `vita-elf-create` of the VitaSDK writes, and modules
//! whose tables are wrong or say less than one could think. `tool.velf` and
//! `tool.self` follow the tool's conventions (tests/fixtures/vita); the
//! other modules are put together here, instruction by instruction.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use zword::image::Image;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

mod common;

#[global_allocator]
static ALLOCATOR: common::CountingAllocator = common::CountingAllocator;

const TEXT: u32 = 0x8100_0000;
const DATA: u32 = 0x8101_0000;
const BX_LR: u32 = 0xe12f_ff1e;
const MODULE_START: u32 = 0x935c_d196;
/// `mvn r0, #0; bx lr; mov r0, r0` and a spare word: an import stub.
const STUB: [u32; 4] = [0xe3e0_0000, BX_LR, 0xe1a0_0000, 0];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vita")
        .join(name)
}

/// A folder for the inputs of one test, and a store in it.
struct Work {
    dir: common::Scratch,
    store: String,
}

impl Work {
    fn new(name: &str) -> Self {
        let dir = common::Scratch::new(&format!("vita-{name}"));
        let store = dir.path().join("store").to_str().unwrap().to_owned();
        Self { dir, store }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> String {
        self.dir.file(name, bytes).to_str().unwrap().to_owned()
    }

    /// Run with the store; exit status and output.
    fn run(&self, arguments: &[&str]) -> (bool, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(arguments)
            .args(["--store", &self.store])
            .answer()
            .unwrap();
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        (output.status.success(), text)
    }

    /// The answer.
    fn json(&self, arguments: &[&str]) -> Value {
        let (_, text) = self.run(arguments);
        let line = text.lines().next().unwrap_or_default();
        serde_json::from_str(line).unwrap_or_else(|error| panic!("{arguments:?} {error}: {text}"))
    }

    /// Status and text of a function.
    fn decompile(&self, path: &str, function: &str) -> (String, String) {
        let reply = self.json(&["decompile", path, function]);
        let field = |name: &str| reply[name].as_str().unwrap_or_default().to_owned();
        (field("status"), field("pseudocode"))
    }

    /// The functions a sweep finds: address to status and text.
    fn sweep(&self, path: &str) -> Vec<(u32, String, String)> {
        use base64::Engine as _;
        let table = self.dir.path().join("sweep.tsv");
        let _ = std::fs::remove_file(&table);
        let (ok, text) = self.run(&["sweep-export", path, "--output", table.to_str().unwrap()]);
        assert!(ok, "{text}");
        let rows = std::fs::read_to_string(&table).unwrap();
        rows.lines()
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                let text = base64::engine::general_purpose::STANDARD
                    .decode(fields[2])
                    .unwrap();
                (
                    u32::from_str_radix(&fields[0][2..], 16).unwrap(),
                    fields[1].to_owned(),
                    String::from_utf8(text).unwrap(),
                )
            })
            .collect()
    }
}

/// What `inspect` says of a Vita file.
fn inspect(path: &str) -> Value {
    let page = zword::vita::inspect::inspect(Path::new(path), 0, 200).unwrap();
    serde_json::to_value(page.unwrap()).unwrap()
}

fn gaps(page: &Value) -> Vec<String> {
    let rows = page["module"]["gaps"].as_array().unwrap();
    rows.iter()
        .map(|row| row.as_str().unwrap().to_owned())
        .collect()
}

/// Function symbols of the laid-out image: address with bit 0 for Thumb.
fn image_functions(bytes: &[u8]) -> Vec<(u32, String)> {
    use object::{Object, ObjectSymbol};
    let built = zword::vita::layout::layout(bytes, "test").unwrap();
    object::File::parse(&built.bytes[..])
        .unwrap()
        .symbols()
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text)
        .map(|symbol| (symbol.address() as u32, symbol.name().unwrap().to_owned()))
        .collect()
}

fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn movw(register: u32, value: u32) -> u32 {
    0xe300_0000 | (value >> 12 & 15) << 16 | register << 12 | value & 0xfff
}

/// `return value;` in A32.
fn returns(value: u32) -> Vec<u8> {
    words(&[movw(0, value), BX_LR])
}

fn short(kind: u32, symbol: u32, data: u32, offset: u32, addend: u32) -> Vec<u8> {
    words(&[
        1 | symbol << 4 | kind << 8 | data << 16 | (offset & 0xfff) << 20,
        offset >> 12 | addend << 20,
    ])
}

fn long(
    kind: u32,
    symbol: u32,
    data: u32,
    offset: u32,
    addend: u32,
    second: (u32, u32),
) -> Vec<u8> {
    let head = symbol << 4 | kind << 8 | data << 16 | second.0 << 20 | second.1 << 28;
    words(&[head, addend, offset])
}

type Rows = Vec<(u32, u32)>;

/// A module with its code and tables at [`TEXT`] and 64 bytes at [`DATA`].
struct Module {
    text: Vec<u8>,
    at: usize,
    data: Vec<u8>,
    relocations: Vec<u8>,
    /// Name, NID, attributes, functions, variables.
    exports: Vec<(&'static str, u32, u16, Rows, Rows)>,
    /// Name, NID, functions, variables.
    imports: Vec<(&'static str, u32, Rows, Rows)>,
    /// How often the import rows are written.
    repeat: usize,
    start: u32,
    exidx: (u32, u32),
    kind: u16,
    flags: u32,
    /// Addresses the segments are linked at, when not [`TEXT`] and [`DATA`].
    /// The pointers of the tables are relocated then.
    linked_at: Option<[u32; 2]>,
    /// Offset of the module information, once built.
    info: u32,
}

impl Module {
    /// The first function, at [`TEXT`], is `module_start`.
    fn new(code: &[u8]) -> Self {
        let mut text = vec![0; 0x4000];
        text[..code.len()].copy_from_slice(code);
        Self {
            text,
            at: (code.len() + 63) & !15,
            data: vec![0; 64],
            relocations: Vec::new(),
            exports: vec![("", 0, 0x8000, vec![(MODULE_START, TEXT)], vec![])],
            imports: Vec::new(),
            repeat: 1,
            start: 0,
            exidx: (0, 0),
            kind: 0xfe04,
            flags: 0x0500_0400,
            linked_at: None,
            info: 0,
        }
    }

    /// Append bytes after the code; their address.
    fn put(&mut self, bytes: &[u8], align: usize) -> u32 {
        self.at = self.at.next_multiple_of(align);
        self.text[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
        TEXT + (self.at - bytes.len()) as u32
    }

    fn columns(&mut self, rows: &Rows) -> (u32, u32) {
        if rows.is_empty() {
            return (0, 0);
        }
        let (nids, entries): (Vec<u32>, Vec<u32>) = rows.iter().copied().unzip();
        (self.put(&words(&nids), 4), self.put(&words(&entries), 4))
    }

    /// An unwind table for functions at these offsets, all `cantunwind`.
    fn unwind(&mut self, offsets: &[u32]) {
        let table = self.put(&vec![0; offsets.len() * 8], 4) - TEXT;
        for (index, offset) in offsets.iter().enumerate() {
            let at = table + 8 * index as u32;
            let row = words(&[offset.wrapping_sub(at) & 0x7fff_ffff, 1]);
            self.text[at as usize..at as usize + 8].copy_from_slice(&row);
        }
        self.exidx = (table, table + 8 * offsets.len() as u32);
    }

    fn build(&mut self) -> Vec<u8> {
        let tables = self.at;
        let half = |value: usize| (value as u16).to_le_bytes();
        let (mut exports, mut imports) = (Vec::new(), Vec::new());
        for (name, nid, attributes, functions, variables) in self.exports.clone() {
            let name = if name.is_empty() {
                0
            } else {
                self.put(&[name.as_bytes(), b"\0"].concat(), 4)
            };
            // One array each: the functions, then the variables.
            let counts = [functions.len(), variables.len()];
            let (nids, entries) = self.columns(&[functions, variables].concat());
            let head = [
                0x20,
                1,
                usize::from(attributes),
                counts[0],
                counts[1],
                0,
                0,
                0,
            ];
            exports.extend(head.iter().flat_map(|&value| half(value)));
            exports.extend(words(&[nid, name, nids, entries]));
        }
        for (name, nid, functions, variables) in self.imports.clone() {
            let name = self.put(&[name.as_bytes(), b"\0"].concat(), 4);
            let counts = [functions.len(), variables.len()];
            let (functions, variables) = (self.columns(&functions), self.columns(&variables));
            let head = [0x34, 1, 0, counts[0], counts[1], 0];
            imports.extend(head.iter().flat_map(|&value| half(value)));
            imports.extend(words(&[
                0,
                nid,
                name,
                0,
                functions.0,
                functions.1,
                variables.0,
                variables.1,
                0,
                0,
            ]));
        }
        let first = self.put(&exports, 4) - TEXT;
        let imports = imports.repeat(self.repeat);
        let second = self.put(&imports, 4) - TEXT;
        let mut info = vec![0, 0, 1, 1];
        info.extend(b"module");
        info.resize(32, 0);
        info.extend(words(&[
            0,
            first,
            first + exports.len() as u32,
            second,
            second + imports.len() as u32,
            0x1234,
            0,
            0,
            0,
            self.start,
            0,
            self.exidx.0,
            self.exidx.1,
            0,
            0,
        ]));
        self.info = self.put(&info, 4) - TEXT;
        let bases = self.linked_at.unwrap_or([TEXT, DATA]);
        for at in (tables..self.at).step_by(4) {
            let value = word_at(&self.text, at);
            let segment = u32::from(value >= DATA);
            let offset = value.wrapping_sub([TEXT, DATA][segment as usize]);
            if self.linked_at.is_some() && offset < 0x4000 {
                let moved = bases[segment as usize] + offset;
                self.text[at..at + 4].copy_from_slice(&moved.to_le_bytes());
                self.relocations
                    .extend(long(2, segment, 0, at as u32, offset, (0, 0)));
            }
        }
        let mut file = b"\x7fELF\x01\x01\x01".to_vec();
        file.resize(16, 0);
        file.extend([self.kind.to_le_bytes(), 40_u16.to_le_bytes()].concat());
        file.extend(words(&[1, self.info, 52, 0, self.flags]));
        file.extend([52, 32, 3, 40, 0, 0].iter().flat_map(|&value| half(value)));
        let mut body = Vec::new();
        for (kind, address, bytes, flags) in [
            (1, bases[0], &self.text, 5),
            (1, bases[1], &self.data, 6),
            (0x6000_0000, 0, &self.relocations, 0),
        ] {
            let size = bytes.len() as u32;
            let memory = if kind == 1 { size } else { 0 };
            let offset = 0x1000 + body.len() as u32;
            file.extend(words(&[
                kind, offset, address, 0, size, memory, flags, 0x1000,
            ]));
            body.extend(bytes);
            body.resize(body.len().next_multiple_of(0x1000), 0);
        }
        file.resize(0x1000, 0);
        file.extend(body);
        file
    }
}

fn word_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Address of a function in the linker's symbol table.
fn linked(name: &str) -> u32 {
    let table = std::fs::read_to_string(fixture("linked.txt")).unwrap();
    let line = table
        .lines()
        .find(|line| line.starts_with("F ") && line.ends_with(&format!(" {name}")));
    u32::from_str_radix(line.unwrap().split(' ').nth(1).unwrap(), 16).unwrap()
}

/// The tool's files: branch addends with a `BLX` at an address that is not a
/// multiple of 4, unwind words without their sign, no `module_stop`, short
/// import rows and segments padded in the SELF. All of it is read whole, and
/// every relocation gives what the file already holds.
#[test]
fn files_as_the_toolchain_writes_them_have_no_gap() {
    for name in ["tool.velf", "tool.self", "rows24.velf"] {
        let page = inspect(fixture(name).to_str().unwrap());
        assert_eq!(
            page["status"],
            "laid_out_on_analysis",
            "{name}: {:?}",
            gaps(&page)
        );
        assert!(gaps(&page).is_empty(), "{name}: {:?}", gaps(&page));
        let module = &page["module"];
        assert_eq!(module["relocations"]["unapplied"], 0, "{name}");
        assert_eq!(module["total_imports"], 3, "{name}");
        if name == "rows24.velf" {
            continue;
        }
        assert!(module["module_stop"].is_null(), "{name}");
        let relocations = &module["relocations"];
        assert_eq!(relocations["applied"], relocations["sites_already_linked"]);
        let names: Vec<&str> = module["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"module_process_param"), "{names:?}");
    }
}

/// A value in the file that contradicts the relocation is not overwritten by
/// a guess: the relocation is refused and what uses it is partial.
#[test]
fn a_relocation_the_file_contradicts_is_a_gap() {
    let work = Work::new("contradicted");
    let mut bytes = std::fs::read(fixture("tool.velf")).unwrap();
    // The relocations, by their program header: long entries, 12 bytes each.
    let header = 52 + 64;
    let table = word_at(&bytes, header + 4) as usize;
    let count = word_at(&bytes, header + 16) as usize / 12;
    let text = word_at(&bytes, 52 + 4) as usize;
    let start = linked("classify") - TEXT;
    let site = (0..count)
        .map(|index| table + 12 * index)
        .find(|&at| {
            // R_ARM_THM_CALL in segment 0, inside `classify`.
            word_at(&bytes, at) & 0xfff00 == 10 << 8
                && (start..start + 116).contains(&word_at(&bytes, at + 8))
        })
        .unwrap();
    let place = word_at(&bytes, site + 8) as usize;
    // Two bytes further in the instruction: the call goes elsewhere.
    bytes[text + place + 2] ^= 2;
    let path = work.file("wrong.velf", &bytes);
    let page = inspect(&path);
    assert_eq!(page["module"]["relocations"]["unapplied"], 1);
    assert_eq!(page["status"], "partial");
    let gaps = gaps(&page).join("\n");
    assert!(gaps.contains("the file holds another value"), "{gaps}");
    assert_eq!(work.decompile(&path, "classify").0, "partial");
    // One that does not touch it stays whole.
    assert_eq!(work.decompile(&path, "triple").0, "complete");
}

/// The entry of an imported variable is a list of the places that use it.
/// A function that reads one names the variable, as code of a linked program
/// would, instead of the zeros the file holds there.
#[test]
fn an_imported_variable_is_named_where_it_is_read() {
    let work = Work::new("variable");
    let name = "SceLibKernel_0x0BADF00D";
    for file in ["tool.self", "rows24.velf", "module.velf"] {
        let path = fixture(file).to_str().unwrap().to_owned();
        for function in ["read_imported", "read_far"] {
            let address = format!("0x{:x}", linked(function));
            let (status, text) = work.decompile(&path, &address);
            assert_eq!(status, "complete", "{file} {function}: {text}");
            assert!(!text.contains("*(uint32_t*)0"), "{file} {function}: {text}");
            if function == "read_imported" {
                assert!(text.contains(name), "{file} {function}: {text}");
            }
        }
    }
    // As the review built it: f loads the address with MOVW and MOVT, g from
    // a literal; both list entries are short.
    let ldr = 0xe593_0000; // ldr r0, [r3]
    let mut code = words(&[movw(0, 0x40), BX_LR, 0, 0]);
    code.extend(words(&[movw(3, 0), 0xe340_3000, ldr, BX_LR]));
    code.extend(words(&[0xe59f_3004, ldr, BX_LR, 0]));
    let mut module = Module::new(&code);
    let uses = [(43, 0x10), (44, 0x14), (2, 0x2c)];
    let mut list = words(&[(4 + 8 * uses.len() as u32) << 4]);
    for (kind, offset) in uses {
        list.extend(words(&[1 | kind << 8, offset]));
    }
    let list = module.put(&list, 4);
    module.imports = vec![(
        "SceLibKernel",
        0xcae9_ace6,
        vec![],
        vec![(0x93b8_aa67, list)],
    )];
    module.exports.push((
        "MyLib",
        0x11,
        1,
        vec![(1, TEXT + 0x10), (2, TEXT + 0x20)],
        vec![],
    ));
    let whole = module.build();
    let path = work.file("list.velf", &whole);
    for function in ["MyLib_0x00000001", "MyLib_0x00000002"] {
        let (status, text) = work.decompile(&path, function);
        assert_eq!(status, "complete", "{function}: {text}");
        assert!(
            text.contains("SceLibKernel_0x93B8AA67"),
            "{function}: {text}"
        );
    }
    // A list that cannot be read: nothing says which functions use the
    // variable, so none is complete.
    let at = 0x1000 + (list - TEXT) as usize;
    for (offset, value) in [(0, 0x1234_5670), (0, 0x1d << 4), (4, 3 | 43 << 8), (0, 1)] {
        let mut bytes = whole.clone();
        bytes[at + offset..at + offset + 4].copy_from_slice(&u32::to_le_bytes(value));
        let path = work.file(&format!("bad-{offset}-{value:x}.velf"), &bytes);
        for function in ["module_start", "MyLib_0x00000001", "MyLib_0x00000002"] {
            let (status, text) = work.decompile(&path, function);
            assert_eq!(status, "partial", "{offset} {value:x} {function}: {text}");
        }
        assert_eq!(inspect(&path)["status"], "partial");
    }
    // A use outside the module, and one whose type is no data relocation.
    for (offset, value) in [(8, 0x00ff_0000), (4, 1 | 10 << 8)] {
        let mut bytes = whole.clone();
        bytes[at + offset..at + offset + 4].copy_from_slice(&u32::to_le_bytes(value));
        let path = work.file(&format!("use-{offset}.velf"), &bytes);
        let (status, text) = work.decompile(&path, "MyLib_0x00000001");
        assert_eq!(status, "partial", "{text}");
    }
}

/// Part of the `// assumes:` line of a function whose text rests on it.
const UNDECLARED: &str = "in VFP registers, which the file does not declare";

/// `vita-make-fself` drops the float convention from the ELF flags. The code
/// is the same, so a SELF reads as the module it was made from.
#[test]
fn a_self_without_a_float_convention_takes_vfp_registers() {
    let work = Work::new("float");
    let path = fixture("module.self").to_str().unwrap().to_owned();
    let bytes = std::fs::read(&path).unwrap();
    let flags = word_at(&bytes, 0x40) as usize + 36;
    assert_eq!(word_at(&bytes, flags), 0x0500_0000);
    let (_, text) = work.decompile(&path, &format!("0x{:x}", linked("blend")));
    let module = fixture("module.velf").to_str().unwrap().to_owned();
    let (_, declared) = work.decompile(&module, &format!("0x{:x}", linked("blend")));
    assert!(declared.contains("arm_d0"), "{declared}");
    assert!(!declared.contains(UNDECLARED), "{declared}");
    assert!(text.contains(UNDECLARED), "{text}");
    let statement = |text: &str| -> Vec<String> {
        let rows = text.lines().filter(|line| !line.contains("assumes"));
        rows.map(str::to_owned).collect()
    };
    assert_eq!(statement(&text), statement(&declared));
    // One that declares the base convention keeps it.
    let mut soft = bytes;
    soft[flags..flags + 4].copy_from_slice(&0x0500_0200_u32.to_le_bytes());
    let soft = work.file("soft.self", &soft);
    let (_, text) = work.decompile(&soft, &format!("0x{:x}", linked("blend")));
    assert_ne!(text, declared);
    let (_, text) = work.decompile(&soft, &format!("0x{:x}", linked("read_imported")));
    assert!(text.contains("SceLibKernel_0x0BADF00D"), "{text}");
}

/// Past the limit of symbols, what was read before is not read again: a
/// function's stub is no list of uses, and thousands of rows that name the
/// same arrays take no time.
#[test]
fn rows_past_the_symbol_limit_are_not_read() {
    let mut module = Module::new(&returns(1));
    module.text.resize(0x10000, 0);
    let stub = module.put(&words(&STUB), 16);
    let empty = module.put(&words(&[4 << 4]), 4);
    let functions = (0..4000).map(|index| (0x0f00_0000 + index, stub)).collect();
    let variables = (0..8).map(|index| (index, empty)).collect();
    module.imports = vec![("Lib", 5, functions, variables)];
    module.repeat = 300;
    let work = Work::new("rows");
    let page = inspect(&work.file("rows.velf", &module.build()));
    assert_eq!(page["status"], "partial");
    let gaps = gaps(&page).join("\n");
    assert!(gaps.contains("more than 50000"), "{gaps}");
    assert!(!gaps.contains("list of uses"), "{gaps}");
}

/// What a version of zword from before the format left in a store
/// (tests/fixtures/vita/store-before-layout): the function index, strings,
/// references and sweep plan of the raw file do not answer for the module.
#[test]
fn a_store_used_before_the_format_was_read_is_not_served_stale() {
    let work = Work::new("stale");
    let path = fixture("tool.velf").to_str().unwrap().to_owned();
    let imported = work.json(&["import", &path]);
    let id = imported["binary_id"].as_str().unwrap().to_owned();
    let object = Path::new(&work.store)
        .join("objects")
        .join(&id[..2])
        .join(&id);
    let old = fixture("store-before-layout");
    let sweep = Path::new(&work.store)
        .join("sweeps")
        .join(&id)
        .join(word_of(&old.join("manifest.json"), "sweep_id"));
    for folder in ["claims", "results"] {
        private_directory(&sweep.join(folder));
    }
    let mut old_strings = String::new();
    for entry in std::fs::read_dir(&old).unwrap() {
        let from = entry.unwrap().path();
        let name = from.file_name().unwrap().to_str().unwrap().to_owned();
        if let Some(id) = name.strip_prefix("strings-") {
            old_strings = id.trim_end_matches(".bin").to_owned();
        }
        let folder = if name.starts_with("manifest") || name.starts_with("inventory") {
            &sweep
        } else {
            &object
        };
        copy_private(&from, &folder.join(&name));
    }

    // It is not the module's sweep: there is none yet.
    let listed = work.json(&["functions", &id]);
    assert_eq!(listed["status"], "sweep_not_prepared", "{listed}");
    let found = work.json(&["find-function", &path, "module_start"]);
    let start = format!("0x{:x}", linked("module_start"));
    assert_eq!(found["matches"][0]["address"], start.as_str(), "{found}");
    let (status, text) = work.decompile(&path, "module_start");
    assert_ne!(status, "not_found", "{text}");
    let callers = work.json(&["callers", &path, "SceLibKernel_0x12345678"]);
    assert!(
        callers["callers"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "{callers}"
    );
    let strings = work.json(&["strings", &path]);
    assert_eq!(strings["index"]["file_offset_base"], "vita_module_layout");
    assert_ne!(strings["index"]["index_id"], old_strings.as_str());
    let symbols = work.json(&["symbols", &path]);
    assert_eq!(symbols["file_offset_base"], "vita_module_layout");
    // A plan and references made now are the module's.
    let plan = work.json(&["sweep-prepare", &id]);
    assert!(plan["candidate_count"].as_u64().unwrap() > 20, "{plan}");
    let listed = work.json(&["functions", &id]);
    assert_eq!(listed["sweep_id"], plan["sweep_id"], "{listed}");
    let (ok, text) = work.run(&["sweep-run", &id, plan["sweep_id"].as_str().unwrap()]);
    assert!(ok, "{text}");
    let references = work.json(&["xref-build", &id, plan["sweep_id"].as_str().unwrap()]);
    assert!(
        references["coverage"]["references"].as_u64().unwrap() > 0,
        "{references}"
    );
}

/// A string field of a JSON file.
fn word_of(path: &Path, field: &str) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    let json = text.lines().nth(1).unwrap();
    let mut rows = serde_json::Deserializer::from_str(json).into_iter::<Value>();
    rows.next().unwrap().unwrap()[field]
        .as_str()
        .unwrap()
        .to_owned()
}

fn private_directory(path: &Path) {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).unwrap();
}

/// Copy a fixture into a store with the mode zword gives its files.
fn copy_private(from: &Path, to: &Path) {
    use std::io::Write;
    let bytes = std::fs::read(from).unwrap();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(to).unwrap().write_all(&bytes).unwrap();
}

/// One unwind row covers an A32 function without any evidence and a Thumb
/// function with a relocated instruction. The row's start is not Thumb code:
/// read as Thumb, the first function is other, wrong code.
#[test]
fn an_unwind_row_gives_no_mode_to_its_first_function() {
    let work = Work::new("mode");
    // movw r0, #0; movt r0, #0; bx lr; padding
    let thumb = [0x40, 0xf2, 0, 0, 0xc0, 0xf2, 0, 0, 0x70, 0x47, 0, 0];
    for (name, first) in [
        ("plain", [0xe280_0001, 0xe080_0000, BX_LR]),
        // and r4, r0, r0, asr #14: `bx lr` when read as Thumb.
        ("return", [0xe000_4770, BX_LR, 0]),
    ] {
        let mut code = returns(3);
        code.extend(words(&first));
        code.extend(thumb);
        code.extend(returns(4));
        let mut module = Module::new(&code);
        module.unwind(&[0, 8, 0x20, 0x28]);
        module.relocations = long(47, 1, 0, 0x14, 0, (48, 2));
        let bytes = module.build();
        let functions = image_functions(&bytes);
        assert!(
            functions.iter().all(|row| row.0 & !1 != TEXT + 8),
            "{name}: {functions:x?}"
        );
        let path = work.file(&format!("{name}.velf"), &bytes);
        let warnings = work.json(&["sweep-prepare", &path])["discovery_warnings"].to_string();
        assert!(warnings.contains("left out"), "{warnings}");
        for (address, _, text) in work.sweep(&path) {
            assert_ne!(address, TEXT + 8, "{name}: {text}");
        }
    }
}

/// A pointer to an odd address of a string, between code and a stub.
#[test]
fn an_odd_string_pointer_is_no_thumb_function() {
    let work = Work::new("string");
    let mut module = Module::new(&returns(1));
    let string = module.put(b"Xhello pG pG pG world\0", 4);
    let stub = module.put(&words(&STUB), 16);
    module.imports = vec![("Lib", 5, vec![(7, stub)], vec![])];
    module.relocations = short(2, 0, 1, 0, string + 1 - TEXT);
    let path = work.file("string.velf", &module.build());
    // Nothing in the string is a function; the stub of the import is one.
    let mut starts: Vec<u32> = work.sweep(&path).iter().map(|row| row.0).collect();
    starts.sort_unstable();
    assert_eq!(starts, [TEXT, stub]);
    // The pointer itself is still one.
    let strings = work.json(&["strings", &path]);
    assert!(strings.to_string().contains("Xhello pG"), "{strings}");
}

/// Exports do not disappear: a table range over code is refused, and an
/// export that cannot be placed is a gap.
#[test]
fn a_refused_export_or_table_is_a_gap() {
    let work = Work::new("exports");
    let code = [returns(1), returns(2), returns(3)].concat();
    let mut module = Module::new(&code);
    module.exidx = (0, 0x18);
    module
        .exports
        .push(("My", 9, 1, vec![(1, TEXT + 8), (2, TEXT + 16)], vec![]));
    let bytes = module.build();
    let path = work.file("exidx.velf", &bytes);
    let page = inspect(&path);
    assert_eq!(page["status"], "partial");
    assert!(gaps(&page).join("\n").contains(".ARM.exidx"), "{page}");
    let starts: Vec<u32> = work.sweep(&path).iter().map(|row| row.0).collect();
    assert_eq!(starts, [TEXT, TEXT + 8, TEXT + 16]);

    let mut module = Module::new(&code);
    module.exports.push((
        "My",
        9,
        1,
        // Good, in the data, and an A32 function at a multiple of 2.
        vec![(1, TEXT + 8), (2, DATA), (3, TEXT + 0x12)],
        vec![(4, 0x1234_5678)],
    ));
    let path = work.file("bad.velf", &module.build());
    let page = inspect(&path);
    assert_eq!(page["status"], "partial");
    let gaps = gaps(&page).join("\n");
    for nid in 2..5 {
        assert!(gaps.contains(&format!("My_0x0000000{nid}")), "{gaps}");
    }
    assert!(!gaps.contains("My_0x00000001"), "{gaps}");
}

/// The names of the file's own symbol table are in the image, at the address
/// the segment has there.
#[test]
fn the_symbols_of_an_sce_elf_are_kept() {
    let work = Work::new("symbols");
    let whole = std::fs::read(fixture("tool.velf")).unwrap();
    let names = ["classify", "apply", "arm_pick", "leaf_b", "triple"];
    let moved = {
        // Both segments at 0: the module is placed by zword.
        let mut bytes = whole.clone();
        for index in 0..2 {
            let address = 52 + 32 * index + 8;
            bytes[address..address + 4].fill(0);
        }
        bytes
    };
    let functions = image_functions(&whole);
    for name in names {
        let row = functions.iter().find(|row| row.1 == name);
        assert_eq!(row.map(|row| row.0 & !1), Some(linked(name)), "{name}");
    }
    // The sections still give the linked addresses, which are then not
    // certain to be of either segment: no symbol, and a note.
    let functions = image_functions(&moved);
    assert!(
        names
            .iter()
            .all(|name| functions.iter().all(|row| row.1 != *name))
    );
    let page = inspect(&work.file("moved.velf", &moved));
    assert!(
        gaps(&page).join("\n").contains("own symbol table"),
        "{page}"
    );
    // A mark of the linker that is not in the module, as `_stack` in the
    // toolchain's own files, is no gap; a function there is one.
    let value = |bytes: &[u8], address: u32| {
        let row = [&address.to_le_bytes()[..], &[0, 0, 0, 0, 0x10]].concat();
        let mut found = bytes.windows(9).enumerate().filter(|at| at.1 == row);
        let at = found.next().unwrap().0;
        assert!(found.next().is_none());
        at
    };
    let mut mark = whole.clone();
    let at = value(&whole, 0x8100_04d8); // import_end
    mark[at..at + 4].copy_from_slice(&0x80000_u32.to_le_bytes());
    let page = inspect(&work.file("mark.velf", &mark));
    assert!(gaps(&page).is_empty(), "{page}");
    mark[at + 8] = 0x12; // STB_GLOBAL, STT_FUNC
    let page = inspect(&work.file("function.velf", &mark));
    assert!(
        gaps(&page).join("\n").contains("own symbol table"),
        "{page}"
    );
    // A table that runs out of the file, or one of nonsense.
    for (at, value) in [(32, 0xffff_ff00_u32), (32, 0x40)] {
        let mut bytes = whole.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        let functions = image_functions(&bytes);
        assert!(functions.iter().any(|row| row.1 == "module_start"));
    }
}

/// Files that are recognized and not loaded say so for every question, and
/// an SCE ELF of another type keeps its own tables.
#[test]
fn unsupported_files_are_unsupported_everywhere() {
    let work = Work::new("unsupported");
    let mut stub = std::fs::read(fixture("tool.velf")).unwrap();
    stub[16..18].copy_from_slice(&0xfe0c_u16.to_le_bytes());
    let mut security = std::fs::read(fixture("tool.self")).unwrap();
    let header = word_at(&security, 0x40) as usize;
    security[header + 18..header + 20].copy_from_slice(&0xf00d_u16.to_le_bytes());
    let encrypted = fixture("encrypted.self").to_str().unwrap().to_owned();
    for (path, reason) in [
        (encrypted, "encrypted"),
        (work.file("f00d.self", &security), "0xf00d"),
    ] {
        let page = inspect(&path);
        assert_eq!(page["status"], "unsupported", "{page}");
        assert!(page["reason"].as_str().unwrap().contains(reason), "{page}");
        for command in ["strings", "symbols"] {
            let (ok, text) = work.run(&[command, &path]);
            assert!(text.contains("\"unsupported\""), "{command}: {text}");
            assert!(text.contains(reason), "{command}: {text} ({ok})");
        }
    }
    let path = work.file("stub.velf", &stub);
    assert_eq!(inspect(&path)["status"], "unsupported");
    let symbols = work.json(&["symbols", &path, "--limit", "200"]);
    assert!(symbols.to_string().contains("\"classify\""), "{symbols}");
    let strings = work.json(&["strings", &path]);
    assert!(
        strings.to_string().contains("hello from a vita module"),
        "{strings}"
    );
}

/// Gaps that the layout finds are in `inspect` too, and an import whose stub
/// is not taken over gives no function its name.
#[test]
fn a_stub_over_an_export_is_a_gap_and_takes_no_database_name() {
    let work = Work::new("overlap");
    let mut module = Module::new(&[returns(1), returns(2), returns(3)].concat());
    module
        .exports
        .push(("My", 9, 1, vec![(1, TEXT + 8)], vec![]));
    module.imports = vec![(
        "SceLibKernel",
        0xcae9_ace6,
        vec![(0x1234_5678, TEXT + 8)],
        vec![],
    )];
    let path = work.file("overlap.velf", &module.build());
    let page = inspect(&path);
    assert_eq!(page["status"], "partial");
    assert!(gaps(&page).join("\n").contains("stub"), "{page}");
    let database = work.file(
        "db.yml",
        database("sceKernelExitProcess: 0x12345678").as_bytes(),
    );
    let named = work.json(&["annotations-import", &path, &database]);
    assert_eq!(named["names"], 0, "{named}");
    let found = work.json(&["find-function", &path, "sceKernelExitProcess"]);
    assert_eq!(found["matches"].as_array().unwrap().len(), 0, "{found}");
}

/// A refused relocation on the module information: the field it is on is
/// not used, and the module is not whole.
#[test]
fn a_refused_relocation_on_the_module_information_counts() {
    let work = Work::new("info");
    let build = |relocations: Vec<u8>| {
        let mut module = Module::new(&[returns(1), returns(2)].concat());
        module.start = 8;
        module.relocations = relocations;
        (module.build(), module.info)
    };
    let info = build(Vec::new()).1;
    let (bytes, _) = build(short(200, 0, 0, info + 68, 0));
    let page = inspect(&work.file("info.velf", &bytes));
    assert_eq!(page["status"], "partial");
    assert!(gaps(&page).join("\n").contains("module_start"), "{page}");
    // Without the refused relocation, two functions still are not both
    // module_start.
    for bytes in [bytes, build(Vec::new()).0] {
        let starts = image_functions(&bytes);
        let named = starts.iter().filter(|row| row.1 == "module_start").count();
        assert_eq!(named, 1, "{starts:x?}");
    }
}

/// Libraries whose names become the same symbol prefix keep distinct names.
#[test]
fn libraries_that_would_share_a_name_do_not() {
    let work = Work::new("collide");
    let mut module = Module::new(&returns(1));
    let stubs = [module.put(&words(&STUB), 16), module.put(&words(&STUB), 16)];
    module.imports = vec![
        ("Sce-A", 5, vec![(7, stubs[0])], vec![]),
        ("Sce.A", 6, vec![(7, stubs[1])], vec![]),
    ];
    let page = inspect(&work.file("collide.velf", &module.build()));
    let symbols = page["module"]["symbols"].as_array().unwrap();
    assert_ne!(symbols[0]["name"], symbols[1]["name"], "{page}");
}

/// The module information of an ET_SCE_EXEC, whose place the specification
/// and the toolchain give differently.
#[test]
fn the_information_of_an_exec_module_is_found_either_way() {
    let work = Work::new("exec");
    for from in [0x1000, 0] {
        let mut module = Module::new(&returns(1));
        module.kind = 0xfe00;
        let mut bytes = module.build();
        bytes[52 + 12..52 + 16].copy_from_slice(&(module.info + from).to_le_bytes());
        bytes[24..28].fill(0);
        let page = inspect(&work.file(&format!("exec-{from}.velf"), &bytes));
        assert_eq!(page["status"], "laid_out_on_analysis", "{page}");
        assert_eq!(page["module"]["info"]["name"], "module", "{page}");
    }
}

fn database(rows: &str) -> String {
    let rows = rows.replace('\n', "\n          ");
    format!(
        "modules:\n  M:\n    nid: 1\n    libraries:\n      SceLibKernel:\n        nid: \
         0xCAE9ACE6\n        functions:\n          {rows}\n"
    )
}

/// What a NID database may and may not give a function.
#[test]
fn names_of_a_nid_database_are_checked() {
    let work = Work::new("names");
    let path = fixture("module.velf").to_str().unwrap().to_owned();
    let import = |name: &str, text: &str| {
        let file = work.file(name, text.as_bytes());
        work.run(&["annotations-import", &path, &file])
    };
    // A name of the form zword generates would claim another function, and a
    // C keyword is no name.
    for name in ["SceOther_0x87654321", "return"] {
        let (ok, text) = import("one.yml", &database(&format!("{name}: 0x12345678")));
        assert!(ok, "{text}");
        let reply: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(
            (&reply["names"], &reply["names_refused"]),
            (&0.into(), &1.into())
        );
    }
    // Two names for one function: neither is saved, and both are said.
    let (ok, text) = import(
        "two.yml",
        &database("first: 0x12345678\nsecond: 0x12345678"),
    );
    assert!(ok, "{text}");
    let reply: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(reply["names"], 0, "{reply}");
    let conflicts = reply["conflicting_names"].to_string();
    assert!(
        conflicts.contains("first") && conflicts.contains("second"),
        "{reply}"
    );
    // Not YAML zword reads one way: octal or decimal, a merge key, a key
    // twice.
    for (index, rows) in ["real: 010", "real: 0x12345678\n<<: 5", "real: 0x"]
        .iter()
        .enumerate()
    {
        let (ok, text) = import(&format!("bad-{index}.yml"), &database(rows));
        assert!(!ok || text.contains("\"failed\""), "{rows}: {text}");
    }
    let twice = format!("{}        nid: 0x5\n", database("real: 0x12345678"));
    let (ok, text) = import("twice.yml", &twice);
    assert!(!ok || text.contains("\"failed\""), "{text}");
}

/// A database is often a folder of files, one a module: the folder is taken
/// as it is, and so are the files put after one another.
#[test]
fn a_folder_of_databases_is_one_database() {
    let work = Work::new("folder");
    let path = fixture("module.velf").to_str().unwrap().to_owned();
    let first = database("sceKernelPuts: 0x12345678");
    let second = first
        .replace("SceLibKernel", "SceOther")
        .replace("0xCAE9ACE6", "0x55667788")
        .replace("sceKernelPuts: 0x12345678", "sceOtherCall: 0x87654321");
    let folder = work.dir.path().join("db");
    std::fs::create_dir(&folder).unwrap();
    // The last line of a file may have no end.
    std::fs::write(folder.join("a.yml"), first.trim_end()).unwrap();
    // Nor is a byte order mark part of the text.
    std::fs::write(folder.join("b.yaml"), format!("\u{feff}{second}")).unwrap();
    std::fs::write(folder.join("README.md"), "not a database").unwrap();
    let named = work.json(&["annotations-import", &path, folder.to_str().unwrap()]);
    assert_eq!(named["names"], 2, "{named}");
    let joined = work.file(
        "joined.yml",
        format!("\u{feff}---\n{first}---\n{second}").as_bytes(),
    );
    let again = work.json(&["annotations-import", &path, &joined]);
    assert_eq!(again["already_named"], 2, "{again}");
}

/// Offsets of the image zword made are said to be such by every command
/// that prints one.
#[test]
fn offsets_of_the_layout_are_labelled() {
    let work = Work::new("offsets");
    let path = fixture("tool.velf").to_str().unwrap().to_owned();
    let id = work.json(&["import", &path])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let start = format!("0x{:x}", linked("module_start"));
    for arguments in [
        vec!["search-bytes", id.as_str(), "68 65 6c 6c 6f 20 66 72 6f 6d"],
        vec!["search-const", id.as_str(), "0x63"],
        vec!["instructions-at", id.as_str(), start.as_str()],
        vec!["read-native-bytes", id.as_str(), start.as_str()],
        vec!["find-string", id.as_str(), "hello from"],
    ] {
        let (ok, text) = work.run(&arguments);
        assert!(
            ok && text.contains("vita_module_layout"),
            "{arguments:?}: {text}"
        );
    }
}

/// The reader takes the image of every module above.
#[test]
fn the_images_open() {
    let work = Work::new("open");
    for name in ["tool.velf", "tool.self", "rows24.velf"] {
        let bytes = std::fs::read(fixture(name)).unwrap();
        let built = zword::vita::layout::layout(&bytes, "test").unwrap();
        let path = work.dir.file(name, &built.bytes);
        assert_eq!(Image::open(&path).unwrap().info.architecture, "arm");
    }
}

/// The value a relocated site gives: an address, or for the halves of a
/// `MOVW` and `MOVT` their part of one.
fn site_value(kind: u32, field: u32, place: u32) -> u32 {
    let (first, second) = (field & 0xffff, field >> 16);
    let half = if matches!(kind, 47 | 48) {
        (first & 15) << 12 | (first >> 10 & 1) << 11 | (second >> 12 & 7) << 8 | second & 0xff
    } else {
        (field >> 16 & 15) << 12 | field & 0xfff
    };
    match kind {
        2 | 38 => field,
        3 | 41 => field.wrapping_add(place),
        42 => (((field << 1) as i32 >> 1) as u32).wrapping_add(place),
        28 | 29 => (((field << 8) as i32 >> 6) as u32).wrapping_add(place + 8),
        10 => {
            let sign = first >> 10 & 1;
            let bit = |at: u32| 1 ^ (second >> at & 1) ^ sign;
            let upper = sign << 24 | bit(13) << 23 | bit(11) << 22;
            let offset = upper | (first & 0x3ff) << 12 | (second & 0x7ff) << 1;
            (((offset << 7) as i32 >> 7) as u32).wrapping_add(place + 4)
        }
        43 | 47 => half,
        44 | 48 => half << 16,
        _ => panic!("type {kind}"),
    }
}

/// What a site of a type holds when it is linked to `target`.
fn linked_site(kind: u32, target: u32, place: u32) -> u32 {
    let half = if matches!(kind, 44 | 48) {
        target >> 16
    } else {
        target & 0xffff
    };
    match kind {
        2 | 38 => target,
        3 | 41 => target.wrapping_sub(place),
        42 => target.wrapping_sub(place) & 0x7fff_ffff,
        28 => 0xeb00_0000 | target.wrapping_sub(place + 8) >> 2 & 0xff_ffff,
        29 => 0xea00_0000 | target.wrapping_sub(place + 8) >> 2 & 0xff_ffff,
        10 => {
            let offset = target.wrapping_sub(place + 4);
            let sign = offset >> 24 & 1;
            let bit = |at: u32| 1 ^ (offset >> at & 1) ^ sign;
            let second = 0xd000 | bit(23) << 13 | bit(22) << 11 | offset >> 1 & 0x7ff;
            0xf000 | sign << 10 | offset >> 12 & 0x3ff | second << 16
        }
        43 | 44 => {
            let opcode = if kind == 43 { 0xe300_1000 } else { 0xe340_1000 };
            opcode | (half >> 12) << 16 | half & 0xfff
        }
        47 | 48 => {
            let opcode = if kind == 47 { 0xf240 } else { 0xf2c0 };
            let first = opcode | (half >> 11 & 1) << 10 | half >> 12;
            first | ((half >> 8 & 7) << 12 | 1 << 8 | half & 0xff) << 16
        }
        _ => panic!("type {kind}"),
    }
}

/// The addend the toolchain writes for a use of `symbol` that is linked to
/// `target` (`vita-elf.c`): of a `MOVW` and a `MOVT`, what the part of the
/// address in the instruction adds to the same part of the symbol.
fn toolchain_addend(kind: u32, target: u32, symbol: u32) -> u32 {
    match kind {
        43 | 47 => (target & 0xffff).wrapping_sub(symbol & 0xffff),
        44 | 48 => (target & 0xffff_0000).wrapping_sub(symbol & 0xffff_0000),
        28 | 29 => target.wrapping_sub(symbol).wrapping_sub(8),
        10 => target.wrapping_sub(symbol).wrapping_sub(4),
        _ => target.wrapping_sub(symbol),
    }
}

const DATA_TYPES: [u32; 9] = [2, 38, 3, 41, 42, 43, 44, 47, 48];

/// Every resolved address of a module is that of the linked program, moved
/// with what it points at: for each relocation type and use of an imported
/// variable, with fields before, after and far from a symbol, whether the
/// segments stay where they were linked or are moved.
#[test]
fn addresses_are_the_linked_ones_wherever_a_module_is_placed() {
    struct Site {
        kind: u32,
        /// 0 and 1 for a segment, from 2 on an imported variable.
        base: usize,
        /// The target, from the start of the segment or variable.
        offset: u32,
    }
    let mut sites = Vec::new();
    // Symbols in the segments, each with fields around it.
    let symbols = [(0, 0x10_u32), (0, 0x3ff0), (1, 0), (1, 0x1234), (1, 0x1ffc)];
    let fields = [0_u32, 8, 0x1000, 0x1_2344, 0xffff_fffc];
    for (base, symbol) in symbols {
        for field in fields {
            for kind in DATA_TYPES {
                sites.push((
                    symbol,
                    Site {
                        kind,
                        base,
                        offset: symbol.wrapping_add(field),
                    },
                ));
            }
        }
    }
    for kind in [28, 29, 10] {
        for offset in [0, 0x20, 0x3000] {
            sites.push((
                0x20,
                Site {
                    kind,
                    base: 0,
                    offset,
                },
            ));
        }
    }
    // The low halves the variables had where the program was linked.
    let variables = [0_u32, 0xf010, 0x8000, 0xfff8, 0x0010].map(|low| 0x9000_0000 | low);
    for index in 0..variables.len() {
        for offset in fields {
            for kind in DATA_TYPES {
                sites.push((
                    0,
                    Site {
                        kind,
                        base: index + 2,
                        offset,
                    },
                ));
            }
        }
    }
    for (bases, moved) in [
        ([TEXT, DATA], false),
        ([0x8234_5000, 0x8235_f900], false),
        ([0, 0x1_0000], true),
        ([0, 0], true),
        ([0x3000, 0x5900], true),
        ([0x8100_f000, 0x8101_0800], true),
        ([0x8101_0000, 0x8100_f000], true),
    ] {
        for keeps_values in [false, true] {
            let what = format!("{bases:x?} {keeps_values}");
            let mut code = returns(1);
            code.resize(0x20 + 4 * sites.len(), 0);
            let mut module = Module::new(&code);
            module.data.resize(0x2000, 0);
            module.linked_at = Some(bases);
            let mut lists = vec![Vec::new(); variables.len()];
            for (index, (symbol, site)) in sites.iter().enumerate() {
                let at = 0x20 + 4 * index as u32;
                let place = bases[0] + at;
                let field = if let Some(index) = site.base.checked_sub(2) {
                    let target = variables[index].wrapping_add(site.offset);
                    let addend = toolchain_addend(site.kind, target, variables[index]);
                    lists[index].extend(words(&[2 | site.kind << 8, at, addend]));
                    // As if the variable were at 0.
                    linked_site(site.kind, 0, place)
                } else {
                    let base = bases[site.base];
                    let target = base.wrapping_add(site.offset);
                    let symbol = base + symbol;
                    let addend = toolchain_addend(site.kind, target, symbol)
                        .wrapping_add(symbol)
                        .wrapping_sub(base);
                    let row = long(site.kind, site.base as u32, 0, at, addend, (0, 0));
                    module.relocations.extend(row);
                    match site.kind {
                        _ if keeps_values => linked_site(site.kind, target, place),
                        3 | 41 | 42 => 0,
                        10 | 28 | 29 => linked_site(site.kind, place, place),
                        _ => linked_site(site.kind, 0, 0),
                    }
                };
                let at = at as usize;
                module.text[at..at + 4].copy_from_slice(&field.to_le_bytes());
            }
            let rows = lists.iter().zip(0..).map(|(list, nid)| {
                let head = words(&[(4 + list.len() as u32) << 4]);
                (nid, module.put(&[head, list.clone()].concat(), 4))
            });
            let rows: Rows = rows.collect();
            module.imports = vec![("Lib", 5, vec![], rows)];
            let loaded = zword::vita::layout::Module::load(&module.build()).unwrap();
            assert!(loaded.complete(), "{what}: {:?}", loaded.tables.gaps);
            assert_eq!(loaded.rebased, moved, "{what}");
            let mut placed: Vec<u32> = loaded.memory.segments[..2]
                .iter()
                .map(|segment| segment.as_ref().unwrap().address)
                .collect();
            placed.extend(loaded.tables.imports.iter().map(|row| row.placed.unwrap()));
            for (index, (_, site)) in sites.iter().enumerate() {
                let place = placed[0] + 0x20 + 4 * index as u32;
                let value = site_value(site.kind, loaded.memory.word(place).unwrap(), place);
                let target = placed[site.base].wrapping_add(site.offset);
                let expected = match site.kind {
                    43 | 47 => target & 0xffff,
                    44 | 48 => target & 0xffff_0000,
                    _ => target,
                };
                assert_eq!(
                    value, expected,
                    "{what}: type {} base {} + {:x}",
                    site.kind, site.base, site.offset
                );
            }
        }
    }
}

/// A module that uses the imported variable `Lib_0x00000009` at the offsets
/// of `code` that `uses` gives, with a type and an addend; the functions at
/// `starts` are exports 1, 2 and so on.
fn uses_variable(code: &[u8], starts: &[u32], uses: &[(u32, u32, i32)]) -> Module {
    let mut module = Module::new(code);
    let mut list = words(&[(4 + 12 * uses.len() as u32) << 4]);
    for &(kind, offset, addend) in uses {
        list.extend(words(&[2 | kind << 8, offset, addend as u32]));
    }
    let list = module.put(&list, 4);
    module.imports = vec![("Lib", 5, vec![], vec![(9, list)])];
    let rows = starts
        .iter()
        .zip(1..)
        .map(|(start, nid)| (nid, TEXT + start));
    module.exports.push(("My", 9, 1, rows.collect(), vec![]));
    module
}

/// The address of an imported variable, and of a field of one, is printed as
/// that and not as the address zword made up, and no command says what the
/// variable holds.
#[test]
fn an_address_of_an_imported_variable_is_named() {
    let work = Work::new("address");
    let movt = |register: u32| 0xe340_0000 | register << 12;
    let mut code = returns(7);
    code.resize(16, 0);
    code.extend(words(&[movw(0, 0), movt(0), BX_LR, 0])); // return &v;
    code.extend(words(&[movw(0, 0), movt(0), BX_LR, 0])); // return &v + 0x1000;
    code.extend(words(&[movw(3, 0), movt(3), 0xe593_0000, BX_LR])); // return *(&v + 8);
    code.extend(words(&[0xe59f_3004, 0xe593_0000, BX_LR, 0])); // the same, from a literal
    code.extend(words(&[movw(0, 0), movt(0), BX_LR, 0])); // return &v - 8;
    code.extend(words(&[0xe59f_0000, BX_LR, 0, 0])); // return &v + 12, from a literal
    code.extend(words(&[movw(3, 0), movt(3), 0xe593_0000, BX_LR])); // return v;
    // return *(uint8_t *)&v + v;
    code.extend(words(&[movw(3, 0), movt(3), 0xe5d3_0000, 0xe593_1000]));
    code.extend(words(&[0xe080_0001, BX_LR, 0, 0]));
    let starts = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let uses = [
        (43, 0x10, 0),
        (44, 0x14, 0),
        (43, 0x20, 0x1000),
        (44, 0x24, 0),
        (43, 0x30, 8),
        (44, 0x34, 0),
        (2, 0x4c, 8),
        (43, 0x50, -8),
        (44, 0x54, 0),
        (2, 0x68, 12),
        (43, 0x70, 0),
        (44, 0x74, 0),
        (43, 0x80, 0),
        (44, 0x84, 0),
    ];
    let bytes = uses_variable(&code, &starts, &uses).build();
    let path = work.file("address.velf", &bytes);
    let page = inspect(&path);
    assert!(gaps(&page).is_empty(), "{page}");
    let base = zword::vita::layout::Module::load(&bytes)
        .unwrap()
        .tables
        .imports[0]
        .placed
        .unwrap();
    let name = "Lib_0x00000009";
    for (function, expected) in [
        (1, format!("return (uint32_t)&{name}")),
        (2, format!("(uint32_t)&{name} + 0x1000")),
        (3, format!("(uint32_t)&{name} + 0x8")),
        (4, format!("{name}_plus_0x8_ptr")),
        (5, format!("(uint32_t)&{name} - 0x8")),
        (6, format!("{name}_plus_0xc_ptr")),
        (7, format!("return {name};")),
        (8, name.to_owned()),
    ] {
        // The second reply is written from the store.
        for _ in 0..2 {
            let (status, text) = work.decompile(&path, &format!("My_0x{function:08X}"));
            assert_eq!(status, "complete", "{function}: {text}");
            assert!(text.contains(&expected), "{function}: {text}");
            let code: String = text
                .split("/*")
                .map(|part| part.split_once("*/").map_or(part, |part| part.1))
                .collect();
            assert!(!code.contains("0x81"), "{function}: {text}");
            assert!(!code.contains("g_81"), "{function}: {text}");
        }
    }
    let id = work.json(&["import", &path])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for offset in [0_i64, 8, -8] {
        let address = format!("0x{:x}", i64::from(base) + offset);
        let at = work.json(&["function-at", &path, &address]);
        let symbol = &at["data_symbol"];
        assert_eq!(symbol["name"], name, "{at}");
        assert_eq!(symbol["offset_in_symbol"], offset, "{at}");
        assert_eq!(symbol["pointee"]["kind"], "imported_variable", "{at}");
        assert!(!at.to_string().contains("zeros"), "{at}");
        let (ok, text) = work.run(&["read-native-bytes", &id, &address]);
        assert!(
            !ok && text.contains(name) && text.contains("imported variable"),
            "{text}"
        );
    }
    let found = work.json(&["find-function", &path, name]);
    assert!(!found.to_string().contains("zeros"), "{found}");
}

/// A use of a variable changes no byte that a relocation or another use
/// changes, and none that holds something else.
#[test]
fn a_use_of_a_variable_that_cannot_be_one_is_refused() {
    let work = Work::new("uses");
    let mut code = returns(7);
    code.resize(16, 0);
    code.extend(words(&[0xe59f_0000, BX_LR, 0, 0, 0, 0]));
    let build = |uses: &[(u32, u32, i32)], relocations: Vec<u8>, word: u32| {
        let mut module = uses_variable(&code, &[0x10], uses);
        module.text[0x18..0x1c].copy_from_slice(&word.to_le_bytes());
        module.relocations = relocations;
        module.build()
    };
    let good = build(&[(2, 0x18, 0)], Vec::new(), 0);
    assert_eq!(
        inspect(&work.file("good.velf", &good))["status"],
        "laid_out_on_analysis"
    );
    for (index, (uses, relocations, word)) in [
        (vec![(2, 0x18, 0), (2, 0x1a, 0)], Vec::new(), 0),
        (vec![(2, 0x18, 0), (2, 0x18, 4)], Vec::new(), 0),
        (vec![(2, 0x18, 0)], long(3, 0, 0, 0x18, 0, (0, 0)), 0),
        (vec![(2, 0x18, 0)], long(2, 0, 0, 0x16, 0, (0, 0)), 0),
        (vec![(2, 0x18, 0)], Vec::new(), 0x1234_5678),
    ]
    .into_iter()
    .enumerate()
    {
        let path = work.file(
            &format!("bad{index}.velf"),
            &build(&uses, relocations, word),
        );
        let page = inspect(&path);
        assert_eq!(page["status"], "partial", "{index}");
        let gaps = gaps(&page).join("\n");
        assert!(gaps.contains("were not written"), "{index}: {gaps}");
        let (status, text) = work.decompile(&path, "My_0x00000001");
        assert_eq!(status, "partial", "{index}: {text}");
    }
}

/// Reading the lists of uses has one limit for the module, also when no list
/// is one, and a list is of one variable.
#[test]
fn lists_of_uses_are_read_within_a_limit() {
    let mut module = Module::new(&returns(1));
    module.text.resize(0x1_0000, 0);
    // One list for all.
    let list = module.put(&words(&[12 << 4, 1 | 2 << 8, 0x40]), 4);
    let rows = (0..4000).map(|nid| (nid, list)).collect();
    module.imports = vec![("Lib", 5, vec![], rows)];
    let loaded = zword::vita::layout::Module::load(&module.build()).unwrap();
    assert_eq!(loaded.tables.uses.len(), 1);
    let gaps = loaded.tables.gaps.join("\n");
    assert!(
        gaps.contains("another variable has the same list"),
        "{gaps}"
    );

    // The addend of each entry is the head of a list of all that follow. The
    // last entry has no form, so none of them is read.
    let mut module = Module::new(&returns(1));
    module.text.resize(0x1_0000, 0);
    let count = 2500_u32;
    let mut chain = Vec::new();
    for left in (0..count).rev() {
        chain.extend(words(&[2 | 2 << 8, 0x40, (4 + 12 * left + 4) << 4]));
    }
    chain.extend(words(&[3]));
    let first = module.put(&chain, 4);
    let rows = (0..count).map(|row| (row, first + 12 * row + 8)).collect();
    module.imports = vec![("Lib", 5, vec![], rows)];
    let loaded = zword::vita::layout::Module::load(&module.build()).unwrap();
    assert!(loaded.tables.uses.is_empty());
    let read = loaded.tables.entries_read();
    assert_eq!(read, 1 << 17);
}

/// The unwind table is in the segment where it is one: its offsets are from
/// the start of that one, and the module information does not say which.
#[test]
fn an_unwind_table_in_the_data_segment_is_found_there() {
    let work = Work::new("exidx");
    let code = [returns(1), returns(2), returns(3)].concat();
    let mut module = Module::new(&code);
    module.data = (0..3_u32)
        .flat_map(|row| {
            words(&[
                (TEXT + 8 * row).wrapping_sub(DATA + 8 * row) & 0x7fff_ffff,
                1,
            ])
        })
        .collect();
    module.exidx = (0, 24);
    let bytes = module.build();
    let path = work.file("data.velf", &bytes);
    let page = inspect(&path);
    assert_eq!(page["status"], "laid_out_on_analysis", "{page}");
    let loaded = zword::vita::layout::Module::load(&bytes).unwrap();
    assert_eq!(loaded.tables.info.unwrap().exidx, (DATA, DATA + 24));
    let starts: Vec<u32> = work.sweep(&path).iter().map(|row| row.0).collect();
    assert!(starts.contains(&TEXT), "{starts:x?}");
    let built = zword::vita::layout::layout(&bytes, "test").unwrap();
    let file = object::File::parse(&built.bytes[..]).unwrap();
    let section = object::Object::section_by_name(&file, ".ARM.exidx").unwrap();
    assert_eq!(object::ObjectSection::address(&section), u64::from(DATA));
}

/// `symbols --view imports` and `exports` list what the module's tables do.
#[test]
fn imports_and_exports_are_listed_as_such() {
    let work = Work::new("views");
    let mut code = returns(7);
    code.resize(16, 0);
    code.extend(words(&[0xe59f_0000, BX_LR, 0, 0]));
    let mut module = uses_variable(&code, &[0x10], &[(2, 0x18, 0)]);
    module.exports[1].4.push((0x20, DATA + 4));
    let stub = module.put(&words(&STUB), 16);
    module.imports[0].2.push((8, stub));
    let path = work.file("views.velf", &module.build());
    let names = |view: &str| -> Vec<(String, String)> {
        let page = work.json(&["symbols", &path, "--view", view]);
        let rows = page["symbols"].as_array().unwrap();
        let field = |row: &Value, name: &str| row[name].as_str().unwrap().to_owned();
        let mut names: Vec<_> = rows
            .iter()
            .map(|row| (field(row, "name"), field(row, "role")))
            .collect();
        names.sort();
        assert_eq!(page["total"], names.len());
        names
    };
    let row = |name: &str, role: &str| (name.to_owned(), role.to_owned());
    assert_eq!(
        names("imports"),
        [
            row("Lib_0x00000008", "import"),
            row("Lib_0x00000009", "import")
        ]
    );
    assert_eq!(
        names("exports"),
        [
            row("My_0x00000001", "export"),
            row("My_0x00000020", "export"),
            row("module_start", "export")
        ]
    );
    // A module that only exports.
    let path = work.file("one.velf", &Module::new(&returns(1)).build());
    let page = work.json(&["symbols", &path, "--view", "exports"]);
    assert_eq!(page["total"], 1, "{page}");
}

/// A function that passes floating-point values rests on an assumption when
/// the file does not declare how they are passed; one that does not, does not.
#[test]
fn an_undeclared_float_convention_is_stated_where_it_counts() {
    let work = Work::new("convention");
    let mut code = returns(7);
    code.resize(16, 0);
    code.extend(words(&[0xee30_0b01, BX_LR, 0, 0])); // vadd.f64 d0, d0, d1
    code.extend(words(&[0xe080_0001, BX_LR, 0, 0])); // add r0, r0, r1
    code.extend(words(&[0xee30_0a20, BX_LR, 0, 0])); // vadd.f32 s0, s0, s1
    // Neither touches a VFP register: the first passes on what the caller
    // gave and what the function returns, the second does so in the middle.
    code.extend(words(&[0xeaff_fff2, 0, 0, 0])); // b 0x10
    code.extend(words(&[0xe92d_4010, 0xebff_ffed, 0xe8bd_8010, 0]));
    let mut module = Module::new(&code);
    let rows = [0x10, 0x20, 0x30, 0x40, 0x50]
        .iter()
        .zip(1..)
        .map(|(at, nid)| (nid, TEXT + at));
    module.exports.push(("My", 9, 1, rows.collect(), vec![]));
    let declared = work.file("declared.velf", &module.build());
    module.at = 0x1000;
    module.flags = 0x0500_0000;
    let open = work.file("open.velf", &module.build());
    assert_eq!(inspect(&declared)["module"]["float_convention"], "declared");
    assert_eq!(
        inspect(&open)["module"]["float_convention"],
        "assumed_vfp_registers"
    );
    for (path, function, stated) in [
        (&declared, 1, false),
        (&declared, 3, false),
        (&open, 1, true),
        (&open, 2, false),
        (&open, 3, true),
        (&open, 4, true),
        (&open, 5, true),
    ] {
        let name = format!("My_0x0000000{function}");
        let reply = work.json(&["decompile", path, &name]);
        for extra in [None, Some("--text")] {
            let mut arguments = vec!["decompile", path, &name];
            arguments.extend(extra);
            let (_, reply) = work.run(&arguments);
            assert_eq!(reply.contains(UNDECLARED), stated, "{arguments:?}: {reply}");
        }
        let text = reply["pseudocode"].as_str().unwrap();
        if matches!(function, 1 | 3) {
            assert!(text.contains("arm_d0"), "{text}");
            assert_eq!(
                reply["decompilation"]["confidence"]["min"] == "high",
                !stated,
                "{reply}"
            );
        }
    }
}

/// The open question about a result and the assumed convention are stated in
/// one line, neither in place of the other, and each only where it holds.
#[test]
fn an_undecided_result_and_an_assumed_convention_are_stated_together() {
    const UNDECIDED: &str = "whether it returns a result is not decided";
    let work = Work::new("both");
    let mut code = returns(7);
    code.resize(16, 0);
    // *b = d0; if (a) g(a);
    code.extend(words(&[0xe92d_4010, 0xe350_0000, 0xed81_0b00, 0x1b00_000b]));
    code.extend(words(&[0xe8bd_8010, 0, 0, 0]));
    // while (a >= b) a -= b;
    code.extend(words(&[0xe150_0001, 0x312f_ff1e, 0xe040_0001, 0xeaff_fffb]));
    code.extend(words(&[0, 0, 0, 0]));
    // 0x50: g returns the byte at a, and f may only leave that in r0.
    code.extend(words(&[0xe5d0_0000, BX_LR, 0, 0]));
    let mut module = Module::new(&code);
    let rows = vec![(1, TEXT + 0x10), (2, TEXT + 0x30), (3, TEXT + 0x50)];
    module.exports.push(("My", 9, 1, rows, vec![]));
    module.flags = 0x0500_0000;
    let path = work.file("both.velf", &module.build());
    for (function, floats) in [(1, true), (2, false)] {
        let name = format!("My_0x0000000{function}");
        let reply = work.json(&["decompile", &path, &name]);
        let text = reply["pseudocode"].as_str().unwrap();
        let line = text.lines().next().unwrap();
        assert!(line.starts_with("// assumes: "), "{text}");
        assert!(line.contains(UNDECIDED), "{text}");
        assert_eq!(line.contains(UNDECLARED), floats, "{text}");
        let confidence = &reply["decompilation"]["confidence"];
        assert_eq!(confidence["undecided_result"], true, "{reply}");
        let (_, plain) = work.run(&["decompile", &path, &name, "--text"]);
        assert!(plain.contains(line), "{plain}");
    }
}

/// A plan reads the A32 extra loads the instruction decoder refuses, as
/// `decompile` does: a function that is called only after one is found.
#[test]
fn a_function_called_after_an_extra_load_is_swept() {
    let work = Work::new("extra");
    let mut code = returns(7);
    code.resize(16, 0);
    // ldrsb r0, [r0]; bl 0x40
    code.extend(words(&[0xe92d_4010, 0xe1d0_00d0, 0xeb00_0008, 0xe8bd_8010]));
    code.resize(0x40, 0);
    code.extend(words(&[0xe280_0003, BX_LR]));
    let mut module = Module::new(&code);
    module
        .exports
        .push(("My", 9, 1, vec![(1, TEXT + 0x10)], vec![]));
    let path = work.file("extra.velf", &module.build());
    let rows = work.sweep(&path);
    for start in [TEXT + 0x10, TEXT + 0x40] {
        let row = rows.iter().find(|row| row.0 == start);
        let Some((_, status, text)) = row else {
            panic!("no row for {start:#x}: {rows:?}");
        };
        let one = work.decompile(&path, &format!("{start:#x}"));
        assert_eq!(
            (status.as_str(), text.trim_end()),
            (&*one.0, one.1.trim_end())
        );
        assert_eq!(status, "complete", "{text}");
    }
}

/// The small ones: the transient inventory reads the laid-out image,
/// `inspect` does not call the raw file unsupported, and zword's own mark is
/// no string of the module.
#[test]
fn a_moved_module_is_the_same_to_every_command() {
    let work = Work::new("moved");
    let path = fixture("zero.velf").to_str().unwrap().to_owned();
    let preview = work.json(&["preview-function-inventory", &path, "--limit", "100"]);
    let start = format!("0x{:x}", linked("module_start"));
    assert!(preview.to_string().contains(&start), "{preview}");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["inspect", &path])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("unsupported"), "{text}");
    let strings = work.json(&["find-string", &path, "vita"]);
    assert_eq!(strings["total"], 1, "{strings}");
}

/// An A32 stub that a jump cannot take to its import slot is a trap, and the
/// module says so.
#[test]
fn a_stub_too_far_from_its_slot_is_a_gap() {
    let work = Work::new("far");
    let mut module = Module::new(&returns(1));
    let stub = module.put(&words(&STUB), 16);
    module.imports = vec![("Lib", 5, vec![(7, stub)], vec![])];
    module.linked_at = Some([TEXT, 0x9200_0000]);
    let path = work.file("far.velf", &module.build());
    let page = inspect(&path);
    assert_eq!(page["status"], "partial", "{page}");
    let gaps = gaps(&page).join("\n");
    assert!(
        gaps.contains("too far") && gaps.contains("Lib_0x00000007"),
        "{gaps}"
    );
}
