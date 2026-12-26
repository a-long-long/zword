//! Bit 98 over whole C++ images: every function and callee name the
//! pseudocode of every function prints, against the text of the profile
//! before the layer.
//!
//! Each name is held to the module's rules ("One name, one table
//! spelling", "A symbol named from elsewhere", "A stub's own name"): it
//! is printed as before, or decoded, or decoded with a tag that a name
//! with another table spelling makes necessary, or it is the released
//! name of its one symbol, or it keeps its mangled spelling for a rule
//! that the test names. No name is less readable than the earlier profile
//! printed it, a call prints the name the header of its target prints,
//! and a PLT stub prints the name of what it jumps to and `_plt`, or its
//! generated name for a reason the test names.

use super::{identifier, tagged};
use crate::decompile::callees::{CalleeNames, c_identifier, display_name};
use crate::decompile::pipeline::{self, Context};
use crate::decompile::profile;
use crate::decompile::tokens::{EntityRef, TokenKind};
use std::collections::{BTreeMap, BTreeSet};

/// How bit 98 prints a name of a mangled Itanium symbol.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Printed {
    /// The decoded spelling, which no other table spelling prints or is.
    Decoded,
    /// The decoded spelling with its tag: the table spelling given shares
    /// the spelling.
    Tagged(String),
    /// The name every released profile prints for the symbol where the
    /// tables name it, which no other table spelling prints or is.
    Released,
    /// The own name of a symbol the tables do not hold at its address,
    /// which nothing else prints or is spelled as.
    Own,
    /// The mangled spelling, as before, for the rule given.
    Mangled(Rule),
}

/// Why a name keeps its mangled spelling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    /// A symbol named from elsewhere whose released name is a C library
    /// function's.
    CLibraryName,
    /// The decoder gives the name no spelling within the image's bound on
    /// that work, or the spelling is a name of the printer's own.
    NoSpelling,
    /// The spelling and its tagged form are both another name's.
    TaggedSpellingShared,
}

/// Why a PLT stub keeps its generated name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Generated {
    /// The slot the stub jumps through is bound to no name.
    NoTarget,
    /// What the stub jumps to prints mangled.
    MangledTarget,
    /// The stub given jumps to a symbol that prints the same name.
    SameTarget(u64),
    /// The name would have the shape of one the pseudocode generates
    /// (`__cxa_finalize_plt`) or be longer than a printed name.
    NoSpelling,
    /// A name of the image prints as the stub's would.
    NameOfTheImage,
}

/// A name of the tables: kind and key, table spelling, released printed
/// name.
type Row = (u8, u64, String, String);

/// A function or import name of a text and the address it names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Name {
    kind: TokenKind,
    text: String,
    target: Option<u64>,
}

/// The names of one function's text, before the layer and under it.
struct Text {
    entry: u64,
    before: Vec<Name>,
    after: Vec<Name>,
}

struct Census {
    /// The function and slot names of the tables.
    rows: Vec<Row>,
    /// The data names of the tables: names are compared with them too.
    data: Vec<Row>,
    /// The symbol of each PLT stub of an export, and its definition.
    stubs: BTreeMap<u64, (String, u64)>,
    /// Every PLT stub of the tables and the name of its own it prints.
    stub_names: BTreeMap<u64, Option<String>>,
    texts: Vec<Text>,
}

/// What a census finds: how each name of a mangled symbol is printed
/// (`(symbol, name under bit 98)`), and why each stub that keeps its
/// generated name does.
struct Found {
    names: BTreeMap<(String, String), Printed>,
    generated: BTreeMap<u64, Generated>,
}

/// The function and import name tokens of a text, in order.
fn names_of(decompilation: &crate::decompile::Decompilation) -> Vec<Name> {
    let mut names = Vec::new();
    for line in &decompilation.lines {
        for token in &line.tokens {
            if matches!(token.kind, TokenKind::Function | TokenKind::Import) {
                let start = token.start as usize;
                names.push(Name {
                    kind: token.kind,
                    text: line.text[start..start + token.len as usize].to_owned(),
                    target: match token.entity {
                        Some(EntityRef::Address { address }) => Some(address),
                        _ => None,
                    },
                });
            }
        }
    }
    names
}

/// The texts of the functions of the image at `path` that the tables
/// name, of its PLT stubs and of the stubs they reach: all of them, or
/// with `sample` those `sample` picks and the stubs they reach.
fn census(path: &std::path::Path, sample: Option<&dyn Fn(u64) -> bool>) -> Census {
    let bytes = std::fs::read(path).unwrap();
    let scratch = crate::strings::fixtures::Scratch::new("itanium-names-image");
    let root = &scratch.0;
    let id = crate::store::snapshot_input(path, root, 1 << 30)
        .unwrap()
        .binary_id;
    let snapshot = crate::store::open_snapshot(root, &id).unwrap();
    let image = crate::image::Image::open_snapshot_bytes(&snapshot, bytes.into()).unwrap();
    let names = CalleeNames::build(&image, Some((root, &snapshot)));
    let (rows, data): (Vec<Row>, Vec<Row>) =
        names.table_rows().into_iter().partition(|row| row.0 < 2);
    let limits = crate::analysis::Limits {
        max_instructions: 250_000,
        max_blocks: 20_000,
    };
    let stub_names: BTreeMap<u64, Option<String>> = names.plt_stub_names().into_iter().collect();
    let mut entries: Vec<u64> = rows
        .iter()
        .filter(|row| row.0 == 0 && sample.is_none_or(|sample| sample(row.1)))
        .map(|row| row.1)
        .collect();
    // Every stub, in a sample too: a stub is held against the others.
    entries.extend(stub_names.keys());
    let mut seen = BTreeSet::new();
    // The stubs of the image's exports, as the tables hold them; the
    // evidence of each graph read below says the same of the stubs it
    // reaches.
    let mut stubs: BTreeMap<u64, (String, u64)> = names
        .plt_stub_exports()
        .into_iter()
        .map(|(stub, symbol, definition)| (stub, (symbol, definition)))
        .collect();
    let mut texts = Vec::new();
    let mut next = 0;
    while next < entries.len() {
        let entry = entries[next];
        next += 1;
        if !seen.insert(entry) {
            continue;
        }
        let Ok(graph) = crate::analysis::analyze_function(&image, entry, limits) else {
            continue;
        };
        for warning in &graph.warnings {
            if let Some(export) = crate::analysis::parse_plt_export(warning) {
                let export_of = (export.name.to_owned(), export.definition);
                if let Some(held) = stubs.insert(export.stub, export_of.clone()) {
                    assert_eq!(held, export_of, "{:#x}", export.stub);
                }
                entries.push(export.stub);
            }
        }
        let text = |dispatcher| {
            let output = pipeline::run_with(&graph, &Context::for_profile(dispatcher), &names);
            names_of(&output.decompilation)
        };
        texts.push(Text {
            entry,
            before: text(profile::before_itanium_names()),
            after: text(profile::current()),
        });
    }
    Census {
        rows,
        data,
        stubs,
        stub_names,
        texts,
    }
}

impl Census {
    /// The table spellings other than `symbol` that print `text` in the
    /// released profiles or are `text`.
    fn printers(&self, text: &str, symbol: &str) -> Vec<&str> {
        self.rows
            .iter()
            .chain(&self.data)
            .filter(|row| row.2 != symbol && (row.3 == text || row.2 == text))
            .map(|row| row.2.as_str())
            .collect()
    }

    /// Whether the census decides the name of `row`: the tables print it
    /// mangled, or decoded as another table spelling prints or is.
    fn decided(&self, row: &Row) -> bool {
        row.3.starts_with("_Z")
            || (row.2.starts_with("_Z") && !self.printers(&row.3, &row.2).is_empty())
    }

    /// [`Self::printers`], and the table spellings whose decoded spelling
    /// is `text`: the names `symbol` shares the spelling `text` with.
    fn sharers(&self, text: &str, symbol: &str) -> Vec<&str> {
        let spelled = self.rows.iter().chain(&self.data).filter(|row| {
            row.2 != symbol && self.decided(row) && identifier(&row.2).as_deref() == Some(text)
        });
        let mut sharers = self.printers(text, symbol);
        sharers.extend(spelled.map(|row| row.2.as_str()));
        sharers
    }

    /// The table spelling a name of the text stands for: the symbol
    /// itself when the tables hold it, and for a symbol only a stub
    /// names, the one the tables hold at its definition.
    fn table_symbol<'a>(&'a self, symbol: &'a str) -> &'a str {
        if self.rows.iter().any(|row| row.2 == symbol) {
            return symbol;
        }
        self.stubs
            .values()
            .find(|stub| stub.0 == symbol)
            .and_then(|stub| self.rows.iter().find(|row| (row.0, row.1) == (0, stub.1)))
            .map_or(symbol, |row| row.2.as_str())
    }

    /// The symbol the earlier profile printed as `before`: the text
    /// itself, or for a name of an import transfer the earlier profile
    /// cut short, the one symbol of the tables that begins so.
    fn whole<'a>(&'a self, before: &'a str) -> &'a str {
        if self.rows.iter().any(|row| row.2 == before) {
            return before;
        }
        let mut longer = self
            .rows
            .iter()
            .filter(|row| row.2.len() > before.len() && row.2.starts_with(before));
        match (longer.next(), longer.next()) {
            (Some(row), None) => &row.2,
            _ => before,
        }
    }

    /// The symbol the name `before` of the function at `entry` stands
    /// for: the one of the stub or table entry the name's address is, and
    /// otherwise the name as the earlier profile printed it.
    fn symbol_of<'a>(&'a self, entry: u64, before: &'a Name) -> &'a str {
        let row = |kind: u8, key: u64| {
            self.rows
                .iter()
                .find(|row| (row.0, row.1) == (kind, key))
                .map(|row| row.2.as_str())
        };
        let named = match (before.kind, before.target) {
            (TokenKind::Function, Some(target)) => self
                .stubs
                .get(&target)
                .map(|stub| stub.0.as_str())
                .or_else(|| row(0, target)),
            // The transfer of a stub's own body.
            (_, Some(slot)) => {
                row(1, slot).or_else(|| self.stubs.get(&entry).map(|stub| stub.0.as_str()))
            }
            _ => None,
        };
        named.unwrap_or_else(|| self.whole(&before.text))
    }

    /// How `after` is the name of `symbol`, which the earlier profile
    /// printed `before`. None for a symbol that is no mangled Itanium
    /// name. Panics for a text no rule gives.
    fn printed(&self, symbol: &str, before: &str, after: &str) -> Option<Printed> {
        const NONE: [&str; 0] = [];
        let own = self.table_symbol(symbol);
        if !own.starts_with("_Z") {
            assert_eq!(before, after, "{symbol}");
            return None;
        }
        // The name-only decoder's text, or the symbol where it reads
        // none (it hands back the mangled name, cut when long).
        let released = display_name(own, "elf");
        let released = match released.starts_with("_Z") {
            true => own.to_owned(),
            false => released,
        };
        let spelled = identifier(own);
        if after.starts_with("_Z") {
            assert_eq!(after, before, "{symbol} was printed {before}");
            if released != own && self.printers(&released, own).is_empty() {
                // The entry's released name is its alone, and the symbol
                // named from elsewhere does not take it.
                let family = crate::decompile::protos::Family::Posix;
                assert!(
                    crate::decompile::protos::lookup_exact(family, &released).is_some(),
                    "{symbol} stays mangled and {released} is its name alone"
                );
                return Some(Printed::Mangled(Rule::CLibraryName));
            }
            let Some(spelled) = spelled else {
                return Some(Printed::Mangled(Rule::NoSpelling));
            };
            assert!(
                !self.sharers(&spelled, own).is_empty()
                    && !self.sharers(&tagged(&spelled, own), own).is_empty(),
                "{symbol} stays mangled and {spelled} is its spelling alone"
            );
            return Some(Printed::Mangled(Rule::TaggedSpellingShared));
        }
        if symbol != own {
            // A symbol the tables hold another name for at its address:
            // its own name where that is its alone.
            let own_name = display_name(symbol, "elf");
            let own_name = match own_name.starts_with("_Z") {
                true => identifier(symbol),
                false => Some(own_name),
            };
            if own_name.as_deref() == Some(after) {
                match self.entry_prints(own, after) {
                    Some(true) => {}
                    Some(false) => {
                        assert_eq!(self.sharers(after, ""), NONE, "{symbol} as {after}");
                        return Some(Printed::Own);
                    }
                    // The entry's text was not read (a sample).
                    None if self.sharers(after, "").is_empty() => return Some(Printed::Own),
                    None => {}
                }
            }
            return self.printed(own, before, after);
        }
        if released != own && self.printers(&released, own).is_empty() {
            // What every released profile prints where the tables name
            // the symbol, and nothing else.
            assert_eq!(after, released, "{symbol}");
            return Some(Printed::Released);
        }
        let spelled = spelled.unwrap_or_else(|| panic!("{symbol} is printed {after}"));
        if after == spelled {
            assert_eq!(self.sharers(after, own), NONE, "{symbol} as {after}");
            return Some(Printed::Decoded);
        }
        assert_eq!(after, tagged(&spelled, own), "{symbol}");
        let sharers = self.sharers(&spelled, own);
        assert!(!sharers.is_empty(), "{symbol} is tagged for nothing");
        assert_eq!(self.sharers(after, own), NONE, "{symbol} as {after}");
        Some(Printed::Tagged(sharers[0].to_owned()))
    }

    /// Whether `name` is what the header of the table entry `own` prints.
    /// None where no text of the entry was read.
    fn entry_prints(&self, own: &str, name: &str) -> Option<bool> {
        let mut headers = self
            .rows
            .iter()
            .filter(|row| row.0 == 0 && row.2 == own)
            .filter_map(|row| self.header(row.1))
            .peekable();
        headers.peek()?;
        Some(headers.any(|header| header == name))
    }

    /// The names under bit 98 of the function at `entry`.
    fn after(&self, entry: u64) -> Option<&[Name]> {
        let text = self.texts.iter().find(|text| text.entry == entry)?;
        Some(&text.after)
    }

    /// The name the header of the function at `entry` prints.
    fn header(&self, entry: u64) -> Option<&str> {
        self.after(entry)?.first().map(|name| name.text.as_str())
    }

    /// Every name of every text, held to the rules.
    fn check(&self) -> Found {
        let mut names = BTreeMap::new();
        // The table spellings each name bit 98 newly prints stands for.
        let mut meant: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for text in &self.texts {
            assert_eq!(
                text.before.len(),
                text.after.len(),
                "{:#x}: {:?} {:?}",
                text.entry,
                text.before,
                text.after
            );
            for (index, (before, after)) in text.before.iter().zip(&text.after).enumerate() {
                assert_eq!(
                    (before.kind, before.target),
                    (after.kind, after.target),
                    "{:#x}",
                    text.entry
                );
                if index == 0 && before.text == format!("sub_{:x}", text.entry) {
                    // A generated name stays, but for a stub's own name
                    // (`check_stubs`).
                    if !self.stub_names.contains_key(&text.entry) {
                        assert_eq!(before.text, after.text);
                    }
                    continue;
                }
                let symbol = self.symbol_of(text.entry, before);
                let Some(how) = self.printed(symbol, &before.text, &after.text) else {
                    continue;
                };
                if after.text != before.text {
                    meant
                        .entry(&after.text)
                        .or_default()
                        .insert(self.table_symbol(symbol));
                }
                if before.text.starts_with("_Z") || before.text != after.text {
                    names.insert((symbol.to_owned(), after.text.clone()), how);
                }
            }
        }
        // One name, one table spelling, over the whole image.
        for (name, symbols) in &meant {
            let own = names
                .iter()
                .any(|(printed, how)| printed.1 == **name && *how == Printed::Own);
            assert!(
                symbols.len() == 1 || own,
                "{name} is printed for {symbols:?}"
            );
        }
        self.check_calls(&names);
        let generated = self.check_stubs();
        Found { names, generated }
    }

    /// A call prints the name the header of its target prints: a direct
    /// call that of the function, a call to a PLT stub what the stub's own
    /// jump prints, which for the stub of an export is the name of the
    /// header of the symbol's definition (or the symbol's own name, where
    /// the tables hold another at the address, or the mangled one, for a
    /// rule of `names`).
    fn check_calls(&self, names: &BTreeMap<(String, String), Printed>) {
        for text in &self.texts {
            for (index, call) in text.after.iter().enumerate().skip(1) {
                let (TokenKind::Function, Some(target)) = (call.kind, call.target) else {
                    continue;
                };
                let at = format!("{:#x}: call {index} to {target:#x}", text.entry);
                if !self.stub_names.contains_key(&target) && !self.stubs.contains_key(&target) {
                    if let Some(header) = self.header(target) {
                        assert_eq!(call.text, header, "{at}");
                    }
                    continue;
                }
                if let Some([_, jump]) = self.after(target) {
                    assert_eq!(call.text, jump.text, "{at}");
                }
                let Some((symbol, definition)) = self.stubs.get(&target) else {
                    continue;
                };
                let Some(header) = self.header(*definition) else {
                    continue;
                };
                if call.text != header {
                    let how = names.get(&(symbol.clone(), call.text.clone()));
                    assert!(
                        matches!(how, Some(Printed::Own | Printed::Mangled(_))),
                        "{at}: {} and the header of {definition:#x} prints {header}",
                        call.text
                    );
                }
            }
        }
    }

    /// A stub's header prints the name the tables give the stub, which is
    /// the name its jump prints and `_plt`, and no other header prints
    /// that name; or its generated name, for the reason returned.
    fn check_stubs(&self) -> BTreeMap<u64, Generated> {
        let mut generated = BTreeMap::new();
        let jump = |stub: u64| match self.after(stub) {
            Some([_, jump]) => Some(jump.text.as_str()),
            _ => None,
        };
        for (&stub, own) in &self.stub_names {
            let Some(header) = self.header(stub) else {
                continue;
            };
            match own {
                Some(own) => {
                    assert_eq!(header, own, "{stub:#x}");
                    assert_eq!(*own, format!("{}_plt", jump(stub).unwrap()), "{stub:#x}");
                    for text in &self.texts {
                        assert!(
                            text.entry == stub || text.after[0].text != *own,
                            "{:#x} and {stub:#x} are both {own}",
                            text.entry
                        );
                    }
                }
                None => {
                    assert_eq!(header, format!("sub_{stub:x}"));
                    let target = jump(stub).unwrap_or_else(|| panic!("{stub:#x}"));
                    let same = self
                        .stub_names
                        .keys()
                        .find(|other| **other != stub && jump(**other) == Some(target));
                    let own = format!("{target}_plt");
                    let printed = |row: &Row| {
                        [&row.2, &row.3]
                            .iter()
                            .any(|name| **name == own || c_identifier(name) == own)
                    };
                    let why = if target.starts_with("import_") {
                        Generated::NoTarget
                    } else if target.starts_with("_Z") {
                        Generated::MangledTarget
                    } else if let Some(other) = same {
                        Generated::SameTarget(*other)
                    } else if !super::may_be_spelling(&own) {
                        Generated::NoSpelling
                    } else if self.rows.iter().chain(&self.data).any(printed) {
                        Generated::NameOfTheImage
                    } else {
                        panic!("{stub:#x} jumps to {target} and prints {header}")
                    };
                    generated.insert(stub, why);
                }
            }
        }
        generated
    }

    /// The names bit 98 prints mangled, each with the rule that keeps it.
    fn mangled(&self, found: &Found) -> BTreeMap<String, Rule> {
        let mut mangled = BTreeMap::new();
        for text in &self.texts {
            for name in text.after.iter().filter(|name| name.text.starts_with("_Z")) {
                let rule = found
                    .names
                    .iter()
                    .find_map(|(printed, how)| match how {
                        Printed::Mangled(rule) if printed.1 == name.text => Some(rule.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("{:#x}: {}", text.entry, name.text));
                mangled.insert(name.text.clone(), rule);
            }
        }
        mangled
    }
}

fn fixture(directory: &str, name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(directory)
        .join(name)
}

/// The names under bit 98 of the function at `entry`.
fn after(census: &Census, entry: u64) -> Vec<&str> {
    census
        .after(entry)
        .unwrap_or_else(|| panic!("{entry:#x}"))
        .iter()
        .map(|name| name.text.as_str())
        .collect()
}

fn counts(found: &BTreeMap<(String, String), Printed>) -> [usize; 5] {
    let mut counts = [0; 5];
    for how in found.values() {
        counts[match how {
            Printed::Decoded => 0,
            Printed::Tagged(_) => 1,
            Printed::Released => 2,
            Printed::Own => 3,
            Printed::Mangled(_) => 4,
        }] += 1;
    }
    counts
}

/// The stubs of `census` that print a name of their own, with the name.
fn named_stubs(census: &Census) -> Vec<(u64, &str)> {
    census
        .stub_names
        .iter()
        .filter_map(|(stub, name)| Some((*stub, name.as_deref()?)))
        .collect()
}

#[test]
fn every_name_of_the_class_fixture_is_decoded_or_tagged_for_a_sharer() {
    let census = census(&fixture("classes", "hier-gcc-O2"), None);
    let found = census.check();
    let how = |symbol: &str, after: &str| {
        found
            .names
            .get(&(symbol.to_owned(), after.to_owned()))
            .unwrap_or_else(|| panic!("{symbol} as {after}: {:#?}", found.names))
    };
    // No name of the image stays mangled: no rule has one to explain.
    assert_eq!(census.mangled(&found), BTreeMap::new());
    assert_eq!(counts(&found.names), [8, 14, 8, 0, 0], "{:#?}", found.names);
    for text in &census.texts {
        for name in &text.after {
            assert!(
                !name.text.starts_with("_Z"),
                "{:#x}: {}",
                text.entry,
                name.text
            );
        }
    }
    // `run_all` calls its callees through their PLT stubs: each prints
    // what its definition prints.
    let run_all = after(&census, 0x3290);
    assert_eq!(run_all[0], "run_all");
    let mut callees: Vec<&str> = run_all[1..].to_vec();
    callees.sort_unstable();
    callees.dedup();
    assert_eq!(
        callees,
        [
            "drop",
            "make_and_use_dog",
            "operator_new",
            "use_animal",
            "use_base",
            "use_named",
            "use_printable",
            "use_shape",
        ]
    );
    for (symbol, name) in [
        ("_Z9use_shapePK5Shape", "use_shape"),
        ("_Z9use_namedPK5Named", "use_named"),
        ("_Z13use_printablePK9Printable", "use_printable"),
        ("_Z8use_basePK4Base", "use_base"),
        ("_Z10use_animalPK6Animal", "use_animal"),
        ("_Z16make_and_use_dogi", "make_and_use_dog"),
        ("_Z4dropP5Shape", "drop"),
        ("_Z7run_alli", "run_all"),
    ] {
        assert_eq!(how(symbol, name), &Printed::Released);
    }
    assert_eq!(how("_Znwm", "operator_new"), &Printed::Decoded);
    // The body of a stub names its symbol as the call to the stub does,
    // and the stub itself is that name and `_plt`. Only the stub that
    // resolves the others, whose slot no symbol is bound to, keeps its
    // generated name.
    assert_eq!(after(&census, 0x3130), ["run_all_plt", "run_all"]);
    assert_eq!(
        after(&census, 0x30f0),
        ["make_and_use_dog_plt", "make_and_use_dog"]
    );
    assert_eq!(after(&census, 0x30e0), ["operator_new_plt", "operator_new"]);
    assert_eq!(
        after(&census, 0x3120),
        ["operator_delete_b008bfaf_plt", "operator_delete_b008bfaf"]
    );
    assert_eq!(
        named_stubs(&census),
        [
            (0x30c0, "use_named_plt"),
            (0x30d0, "drop_plt"),
            (0x30e0, "operator_new_plt"),
            (0x30f0, "make_and_use_dog_plt"),
            (0x3100, "use_printable_plt"),
            (0x3110, "use_base_plt"),
            (0x3120, "operator_delete_b008bfaf_plt"),
            (0x3130, "run_all_plt"),
            (0x3140, "use_animal_plt"),
            (0x3150, "use_shape_plt"),
        ]
    );
    assert_eq!(
        found.generated,
        BTreeMap::from([(0x3016, Generated::NoTarget)])
    );
    // A tag is there for another table spelling: the image defines the
    // sized and the unsized `operator delete`, and the complete and the
    // deleting destructor of each class. Every released profile prints
    // the two destructors of a class under one name, so bit 98 prints
    // each with its tag, where it is defined and where it is called.
    assert_eq!(
        how("_ZdlPvm", "operator_delete_b008bfaf"),
        &Printed::Tagged("_ZdlPv".to_owned())
    );
    assert_eq!(
        how("_ZdlPv", "operator_delete_626a5998"),
        &Printed::Tagged("_ZdlPvm".to_owned())
    );
    assert_eq!(
        how("_ZN3BoxIdED0Ev", "Box_double::~Box_c7384d42"),
        &Printed::Tagged("_ZN3BoxIdED1Ev".to_owned())
    );
    assert_eq!(
        how("_ZN3BoxIdED1Ev", "Box_double::~Box_e9126319"),
        &Printed::Tagged("_ZN3BoxIdED0Ev".to_owned())
    );
    assert_eq!(census.header(0x3620), Some("Animal::~Animal_1e04c67e"));
    assert_eq!(census.header(0x3700), Some("Animal::~Animal_94b07f47"));
    assert_eq!(
        how("_ZN6AnimalD1Ev", "Animal::~Animal_1e04c67e"),
        &Printed::Tagged("_ZN6AnimalD0Ev".to_owned())
    );
    assert_eq!(
        how("_ZN6AnimalD0Ev", "Animal::~Animal_94b07f47"),
        &Printed::Tagged("_ZN6AnimalD1Ev".to_owned())
    );
}

#[test]
fn every_name_of_the_names_fixture_follows_a_rule() {
    let census = census(&fixture("itanium_names", "names-gcc-O2.so"), None);
    let found = census.check();
    let tagged_for = |other: &str| Printed::Tagged(other.to_owned());
    let expected = [
        // Names the tables print mangled: decoded, with a tag where
        // another table spelling shares the spelling (the C function
        // `pick_long`, the class `Bin_int`).
        ("_Z4pickIiET_S0_S0_", "pick_int", Printed::Decoded),
        (
            "_Z4pickIlET_S0_S0_",
            "pick_long_57c53650",
            tagged_for("pick_long"),
        ),
        (
            "_ZN3BinIiE4takeEi",
            "Bin_int::take_f10d99bd",
            tagged_for("_ZN7Bin_int4takeEi"),
        ),
        ("_ZN3BinIlE4takeEl", "Bin_long::take", Printed::Decoded),
        (
            "_ZN4shop7CounterpLEi",
            "shop::Counter::operator_add_assign",
            Printed::Decoded,
        ),
        ("_ZeqRKN4shop4ItemES2_", "operator_eq", Printed::Decoded),
        (
            "_ZN3ext5TableIiE4findEi",
            "ext::Table_int::find",
            Printed::Decoded,
        ),
        (
            "_ZN3ext5TableIlE4findEl",
            "ext::Table_long::find",
            Printed::Decoded,
        ),
        // The complete constructor is the tables' name of the address;
        // the base constructor, which only a stub names, prints as it.
        ("_ZN5StackIiEC1Ei", "Stack_int::Stack", Printed::Decoded),
        ("_ZN5StackIiEC2Ei", "Stack_int::Stack", Printed::Decoded),
        // Symbols of stubs and import transfers whose definition or slot
        // the released profiles print decoded already.
        (
            "_ZN4shop5totalEPKNS_4ItemE",
            "shop::total",
            Printed::Released,
        ),
        ("_ZN7Bin_int4takeEi", "Bin_int::take", Printed::Released),
        (
            "_ZN4shop5CrateC1Ei",
            "shop::Crate::Crate",
            Printed::Released,
        ),
        (
            "_ZN4shop5CrateC2Ei",
            "shop::Crate::Crate",
            Printed::Released,
        ),
        ("_ZN5TowerC1Ei", "Tower::Tower", Printed::Released),
        (
            "_ZN4shop6PalletC1Ei",
            "shop::Pallet::Pallet",
            Printed::Released,
        ),
        ("_ZN3ext6lookupEi", "ext::lookup", Printed::Released),
        (
            "_ZN3ext10lookup_allEPKii",
            "ext::lookup_all",
            Printed::Released,
        ),
        // Overloads, and a member function with and without `const`:
        // every released profile prints each pair under one name. Bit 98
        // tells them apart, by a tag or by the spelling's `_const`, in
        // the header of each definition and in every call of it.
        (
            "_ZN4shop5scaleEi",
            "shop::scale_686ef555",
            tagged_for("_ZN4shop5scaleEl"),
        ),
        (
            "_ZN4shop5scaleEl",
            "shop::scale_80b9ed63",
            tagged_for("_ZN4shop5scaleEi"),
        ),
        (
            "_ZN4shop7Counter3getEv",
            "shop::Counter::get_b778c129",
            tagged_for("_ZNK4shop7Counter3getEv"),
        ),
        (
            "_ZNK4shop7Counter3getEv",
            "shop::Counter::get_const",
            Printed::Decoded,
        ),
    ];
    let expected: BTreeMap<(String, String), Printed> = expected
        .into_iter()
        .map(|(symbol, after, how)| ((symbol.to_owned(), after.to_owned()), how))
        .collect();
    assert_eq!(found.names, expected);
    // No name of the image stays mangled: no rule has one to explain.
    assert_eq!(census.mangled(&found), BTreeMap::new());
    // The headers of the definitions print the names their calls print.
    for (entry, header) in [
        (0x1310, "shop::scale_686ef555"),
        (0x1320, "shop::scale_80b9ed63"),
        (0x1340, "shop::Counter::get_const"),
        (0x1350, "shop::Counter::get_b778c129"),
    ] {
        assert_eq!(census.header(entry), Some(header));
    }
    // `names_run` calls every one of them through its stub.
    let run = census
        .rows
        .iter()
        .find(|row| row.2 == "names_run")
        .expect("names_run")
        .1;
    let mut called: Vec<&str> = after(&census, run)[1..].to_vec();
    called.sort_unstable();
    assert_eq!(
        called,
        [
            "Bin_int::take",
            "Bin_int::take_f10d99bd",
            "Bin_long::take",
            "Stack_int::Stack",
            "Tower::Tower",
            "ext::Table_int::find",
            "ext::Table_long::find",
            "ext::lookup",
            "ext::lookup_all",
            "operator_eq",
            "pick_int",
            "pick_long",
            "pick_long_57c53650",
            "shop::Counter::get_b778c129",
            "shop::Counter::get_const",
            "shop::Counter::operator_add_assign",
            "shop::Crate::Crate",
            "shop::Pallet::Pallet",
            "shop::scale_686ef555",
            "shop::scale_80b9ed63",
            "shop::total",
        ]
    );
    // Every stub prints the name of what it jumps to and `_plt`. The
    // ones that keep their generated name: the stub that resolves the
    // others, and the stubs of the complete and the base constructor of
    // a class, which are two symbols that print one name.
    assert_eq!(
        named_stubs(&census),
        [
            (0x1190, "shop::Counter::operator_add_assign_plt"),
            (0x11a0, "Bin_int::take_plt"),
            (0x11b0, "shop::Counter::get_b778c129_plt"),
            (0x11c0, "pick_long_plt"),
            (0x11d0, "shop::scale_686ef555_plt"),
            (0x11e0, "ext::lookup_plt"),
            (0x11f0, "ext::lookup_all_plt"),
            (0x1210, "Bin_long::take_plt"),
            (0x1220, "shop::scale_80b9ed63_plt"),
            (0x1230, "Bin_int::take_f10d99bd_plt"),
            (0x1250, "pick_int_plt"),
            (0x1260, "ext::Table_int::find_plt"),
            (0x1270, "ext::Table_long::find_plt"),
            (0x1280, "shop::Pallet::Pallet_plt"),
            (0x1290, "shop::Counter::get_const_plt"),
            (0x12a0, "operator_eq_plt"),
            (0x12b0, "pick_long_57c53650_plt"),
            (0x12c0, "shop::total_plt"),
            (0x12d0, "Tower::Tower_plt"),
        ]
    );
    assert_eq!(
        found.generated,
        BTreeMap::from([
            (0x1006, Generated::NoTarget),
            (0x1180, Generated::SameTarget(0x1240)),
            (0x1200, Generated::SameTarget(0x12e0)),
            (0x1240, Generated::SameTarget(0x1180)),
            (0x12e0, Generated::SameTarget(0x1200)),
        ])
    );
    assert_eq!(
        after(&census, 0x11d0),
        ["shop::scale_686ef555_plt", "shop::scale_686ef555"]
    );
    assert_eq!(after(&census, 0x1180), ["sub_1180", "shop::Crate::Crate"]);
}

#[test]
#[ignore = "reads another image: set ZWORD_NAMES_IMAGE, and ZWORD_NAMES_SAMPLE to a count"]
fn the_names_of_another_image_follow_the_rules() {
    use sha2::{Digest, Sha256};
    let path = std::path::PathBuf::from(std::env::var_os("ZWORD_NAMES_IMAGE").unwrap());
    let sample: Option<u64> = std::env::var("ZWORD_NAMES_SAMPLE")
        .ok()
        .map(|count| count.parse().unwrap());
    // A sample: the functions whose address has the smallest digests.
    let whole = census(&path, Some(&|_| false));
    let mut order: Vec<([u8; 32], u64)> = whole
        .rows
        .iter()
        .filter(|row| row.0 == 0)
        .map(|row| (Sha256::digest(row.1.to_le_bytes()).into(), row.1))
        .collect();
    order.sort_unstable();
    let picked: BTreeSet<u64> = order
        .iter()
        .take(sample.map_or(usize::MAX, |count| count as usize))
        .map(|row| row.1)
        .collect();
    let census = census(&path, Some(&|entry| picked.contains(&entry)));
    if let Ok(text) = std::env::var("ZWORD_NAMES_ROWS") {
        let spelled = |row: &Row| identifier(&row.2).is_some_and(|name| name.contains(&text));
        let rows = census.rows.iter().chain(&census.data);
        for row in rows.filter(|row| row.2.contains(&text) || row.3.contains(&text) || spelled(row))
        {
            println!("row {row:?} spelled {:?}", identifier(&row.2));
        }
    }
    let found = census.check();
    let mut occurrences: BTreeMap<String, usize> = BTreeMap::new();
    let mut readable = 0;
    for text in &census.texts {
        for (before, after) in text.before.iter().zip(&text.after) {
            if before.text == after.text && !before.text.starts_with("_Z") {
                readable += 1;
                continue;
            }
            let symbol = census.symbol_of(text.entry, before).to_owned();
            let label = match found.names.get(&(symbol, after.text.clone())) {
                Some(Printed::Tagged(_)) => "tagged".to_owned(),
                Some(other) => format!("{other:?}"),
                None => "a stub's own name".to_owned(),
            };
            *occurrences.entry(label).or_default() += 1;
        }
    }
    println!(
        "{}: {} texts, {} names printed as before, of the others:",
        path.display(),
        census.texts.len(),
        readable
    );
    for (label, count) in &occurrences {
        println!("  {count:7} {label}");
    }
    println!(
        "distinct [decoded, tagged, released, own, mangled]: {:?}",
        counts(&found.names)
    );
    let mangled = census.mangled(&found);
    println!("names printed mangled: {}", mangled.len());
    for (name, rule) in &mangled {
        println!("  {name}\t{rule:?}");
    }
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for why in found.generated.values() {
        let label = match why {
            Generated::SameTarget(_) => "SameTarget".to_owned(),
            other => format!("{other:?}"),
        };
        *reasons.entry(label).or_default() += 1;
    }
    println!(
        "stubs read: {} with a name of their own, with a generated name: {reasons:?}",
        census
            .stub_names
            .iter()
            .filter(|(stub, name)| name.is_some() && census.header(**stub).is_some())
            .count()
    );
    if std::env::var_os("ZWORD_NAMES_LIST").is_some() {
        for ((symbol, after), how) in &found.names {
            println!("{symbol}\t{after}\t{how:?}");
        }
    }
}
