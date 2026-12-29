// theme-lint: 0
//! The text of a saved pseudocode file (File > Save Pseudocode… and Save
//! All Pseudocode…): a comment that says what the file is of, then each
//! function under a comment with its address, name and status.
//!
//! The code lines are the ones Copy takes ([`pseudocode::copy_text`]).
//! Every function that was asked for has its comment, also when it has no
//! pseudocode: the reason stands in its place.

use std::collections::BTreeMap;

use crate::mcp::tools::{Decompilation, Status};
use crate::theme::text;
use crate::views::pseudocode;

/// The rule above each function's comment.
const RULE: &str = "// ----------------------------------------------------------------------";

/// Which file and engine a saved text is from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Source {
    /// The file's name, without its folder.
    pub file: String,
    pub binary_id: String,
    /// The file's own SHA-256, when the app read it.
    pub digest: Option<String>,
    /// The engine's version (the app's own is always named).
    pub engine: Option<String>,
}

/// One comment line. Names and messages come from the analyzed file: a
/// line break would end the comment (it is escaped), and a backslash at the end would
/// draw the next line into it.
pub fn comment(line: &str) -> String {
    let clean = text::display_line(line, 4096);
    let clean = clean.trim_end();
    let guard = if clean.ends_with('\\') { " ." } else { "" };
    if clean.is_empty() {
        "//".to_owned()
    } else {
        format!("// {clean}{guard}")
    }
}

/// `lines` as comment lines, each ended by a line break.
fn comments(lines: &[String]) -> String {
    lines.iter().map(|line| comment(line) + "\n").collect()
}

/// The comment at the top: file, SHA-256 or binary ID, version, then
/// `about` (what the file holds).
pub fn header(source: &Source, about: &[String]) -> String {
    let mut lines = vec![format!("Pseudocode of {}", source.file)];
    match &source.digest {
        Some(digest) if *digest == source.binary_id => lines.push(format!("SHA-256: {digest}")),
        Some(digest) => {
            lines.push(format!("SHA-256: {digest}"));
            lines.push(format!("Binary ID: {}", source.binary_id));
        }
        None => lines.push(format!("Binary ID: {}", source.binary_id)),
    }
    let app = env!("CARGO_PKG_VERSION");
    lines.push(match source.engine.as_deref().filter(|e| *e != app) {
        Some(engine) => format!("Zword {app}, engine {engine}"),
        None => format!("Zword {app}"),
    });
    lines.extend(about.iter().cloned());
    lines.push(
        "Inferred from the machine code by static analysis. It is not the original source."
            .to_owned(),
    );
    comments(&lines)
}

/// The status and reasons of a decompilation in words, as the pane's
/// status row has them ("Pseudocode complete · graph partial").
fn status_lines(d: &Decompilation) -> Vec<String> {
    let row = pseudocode::status_row(d, None);
    let words = row.as_ref().map_or_else(
        || "unknown".to_owned(),
        |row| {
            row.text
                .trim_start_matches(text::WARN_GLYPH)
                .trim()
                .to_owned()
        },
    );
    let mut lines = vec![format!("Status: {words}")];
    if d.refinement.is_some() {
        lines.push("This is a first-pass answer: names and types can be missing.".to_owned());
    }
    // The reasons are written for the pane, whose Details has the rest.
    // What the index of the whole file lacks is not about this function.
    lines.extend(
        row.into_iter()
            .flat_map(|row| row.reasons)
            .filter(|reason| !reason.starts_with("The index has "))
            .map(|reason| reason.replace(" — see Details", "")),
    );
    lines
}

/// A function's comment and code. `sweep` is what the analysis recorded
/// for it, named when it differs from the status of the text.
pub fn function(
    address: u64,
    name: &str,
    sweep: Option<&Status>,
    d: &Decompilation,
    notes: &BTreeMap<u64, String>,
) -> String {
    let mut lines = vec![format!("{address:#x} {name}")];
    lines.extend(status_lines(d));
    if let Some(sweep) = sweep.filter(|sweep| **sweep != d.coverage_status) {
        lines.push(format!("The analysis recorded it as {}.", sweep.label()));
    }
    let code = match d.lines.len().checked_sub(1) {
        Some(last) => pseudocode::copy_text(&d.lines, 0..=last, notes),
        None => {
            lines.push("There is no pseudocode for it.".to_owned());
            String::new()
        }
    };
    let mut out = format!("\n{RULE}\n{}", comments(&lines));
    if !code.is_empty() {
        out.push_str(&code);
        out.push('\n');
    }
    out
}

/// The comment of a function without pseudocode, with the reason.
pub fn missing(address: u64, name: &str, status: &str, reason: &str) -> String {
    let mut lines = vec![
        format!("{address:#x} {name}"),
        format!("Status: {status}. There is no pseudocode for it."),
    ];
    lines.extend(
        reason
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned),
    );
    format!("\n{RULE}\n{}", comments(&lines))
}

/// A file name for `name`, which may hold characters a file system does
/// not take (`std::vector<int>::push_back`).
pub fn file_stem(name: &str) -> String {
    let clean: String = text::display_label(name)
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c => c,
        })
        .take(80)
        .collect();
    let clean = clean.trim_matches([' ', '.']);
    if clean.is_empty() {
        "function".to_owned()
    } else {
        clean.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_comment_stays_one_comment() {
        assert_eq!(comment("main"), "// main");
        assert_eq!(comment(""), "//");
        assert_eq!(
            comment("a\nint x;\r\u{202e}b"),
            r"// a\u{a}int x;\u{d}\u{202e}b"
        );
        // A trailing backslash would continue the comment on the next line.
        assert_eq!(comment(r"dir\"), r"// dir\ .");
        assert_eq!(comment("dir\\  "), r"// dir\ .");
    }

    #[test]
    fn the_header_names_file_digest_and_versions() {
        let mut source = Source {
            file: "ls".into(),
            binary_id: "a".repeat(64),
            digest: Some("a".repeat(64)),
            engine: Some(env!("CARGO_PKG_VERSION").into()),
        };
        let version = env!("CARGO_PKG_VERSION");
        let text = header(&source, &["2 functions".into()]);
        assert_eq!(
            text,
            format!(
                "// Pseudocode of ls\n// SHA-256: {}\n// Zword {version}\n// 2 functions\n\
                 // Inferred from the machine code by static analysis. It is not the original source.\n",
                "a".repeat(64)
            )
        );
        // A slice or a firmware view has an ID of its own.
        source.binary_id = "b".repeat(64);
        source.engine = Some("0.2.2 (commit 12)".into());
        let text = header(&source, &[]);
        assert!(text.contains(&format!("// Binary ID: {}\n", "b".repeat(64))));
        assert!(text.contains(&format!("// Zword {version}, engine 0.2.2 (commit 12)\n")));
        // Not hashed by the app (a session's binary): the ID alone.
        source.digest = None;
        assert!(!header(&source, &[]).contains("SHA-256"));
    }

    #[test]
    fn a_function_has_its_status_and_the_code_copy_takes() {
        let d = Decompilation::parse(&json!({
            "status": "partial", "address": "0x10",
            "decompilation": {"status": "partial"},
            "lines": [
                {"text": "int f() {  "},
                {"text": "  g();", "annotated_text": "  start();",
                 "source": {"address": "0x12", "size": 2, "bytes": "0102"}},
                {"text": "}"}
            ]
        }));
        let notes = BTreeMap::from([(0x12, "begins\nhere".to_owned())]);
        let text = function(0x10, "f", Some(&Status::Failed), &d, &notes);
        assert_eq!(
            text,
            format!(
                "\n{RULE}\n// 0x10 f\n// Status: Pseudocode partial\n\
                 // The engine gave no reason.\n// The analysis recorded it as failed.\n\
                 int f() {{\n  start();  // begins\n}}\n"
            )
        );
        assert!(!function(0x10, "f", Some(&Status::Partial), &d, &notes).contains("recorded"));
    }

    #[test]
    fn warnings_of_the_whole_index_stay_out_of_each_function() {
        let mut d = Decompilation::parse(&json!({
            "status": "complete", "address": "0x10",
            "decompilation": {"status": "complete", "note": "Some calls are inferred."},
            "lines": [{"text": "int f();"}]
        }));
        d.index.warnings = vec!["indirect calls have unresolved targets".into()];
        // The pane has it; its wording is what the file leaves out.
        let row = pseudocode::status_row(&d, None).unwrap();
        assert!(
            row.reasons
                .iter()
                .any(|r| r.contains("index has 1 warning"))
        );
        let text = function(0x10, "f", None, &d, &BTreeMap::new());
        assert!(!text.contains("index has"), "{text}");
        assert!(text.contains("// Some calls are inferred.\n"), "{text}");
    }

    #[test]
    fn a_function_without_pseudocode_says_why() {
        assert_eq!(
            missing(0x20, "g", "failed", "too large\n\nsee the log"),
            format!(
                "\n{RULE}\n// 0x20 g\n// Status: failed. There is no pseudocode for it.\n\
                 // too large\n// see the log\n"
            )
        );
    }

    #[test]
    fn file_names_hold_only_what_a_file_system_takes() {
        assert_eq!(file_stem("std::vector<int>::at"), "std__vector_int___at");
        assert_eq!(file_stem("a/b\\c"), "a_b_c");
        assert_eq!(file_stem(" .. "), "function");
        assert_eq!(file_stem(&"x".repeat(300)).len(), 80);
        assert!(!file_stem("a\nb").contains('\n'));
    }
}
