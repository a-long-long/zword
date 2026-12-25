//! Opt-in C presentation of one finished native decompilation. The text
//! has already gone through the usual names, types and classes layers.

use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use zword::decompile::{SourceLine, tokens::TokenKind};
use zword::onecall::MAX_DECOMPILE_BYTES;

mod addresses;
mod scan;
mod state;
#[cfg(test)]
mod tests;

/// Check the full answer before the CLI looks up the pinned graph's target.
/// A whole page can still describe partial analysis, or even an emitter
/// that ran out of room before it finished the function.
pub(super) fn validate(result: &Value) -> Result<()> {
    let decomp = &result["decompilation"];
    for stage in [
        &result["status"],
        &result["analysis_status"],
        &decomp["status"],
        &decomp["ir_status"],
        &decomp["ssa_status"],
        &result["graph"]["status"],
    ] {
        ensure!(
            matches!(stage.as_str(), Some("complete" | "partial")),
            "--emit-c requires a complete or partial native decompilation"
        );
    }
    // An unresolved typed step is still in bytes. C pointer arithmetic
    // would multiply that offset by the pointed-to element size again.
    let unresolved = &result["types"]["pointer_steps"]["unresolved"];
    ensure!(
        unresolved.is_null() || unresolved.as_array().is_some_and(Vec::is_empty),
        "--emit-c found unresolved typed pointer steps. C would scale byte offsets by the element size. Retry with --no-types."
    );
    let text = result["pseudocode"]
        .as_str()
        .context("--emit-c requires native pseudocode")?;
    ensure!(
        text.len() <= MAX_DECOMPILE_BYTES,
        "--emit-c accepts at most {MAX_DECOMPILE_BYTES} pseudocode bytes"
    );
    let lines = text.lines().count() as u64;
    ensure!(
        result["complete_text"] == true
            && result["offset"].as_u64() == Some(0)
            && result.get("next_offset") == Some(&Value::Null)
            && result["lines_returned"].as_u64() == Some(lines)
            && decomp["line_count"].as_u64() == Some(lines)
            && decomp["coverage"]["output_limited"] == false
            && lines > 0,
        "--emit-c requires the whole function without paging or truncation"
    );
    Ok(())
}

pub(super) fn render(result: &Value, architecture: &str, lines: &[SourceLine]) -> Result<String> {
    validate(result)?;
    let text = result["pseudocode"].as_str().unwrap();
    let mut addresses =
        addresses::Addresses::collect(text, architecture, lines).unwrap_or_default();
    // The displayed lines keep their tokens when a name in them changes, and
    // no intrinsic is renamed. Without them only the spelling is left; a C++
    // name of a Mach-O file starts with two underscores as well.
    let intrinsics: HashSet<&str> = lines
        .iter()
        .flat_map(|line| line.tokens.iter().map(move |token| (line, token)))
        .filter(|(_, token)| token.kind == TokenKind::Intrinsic)
        .filter_map(|(line, token)| {
            let start = token.start as usize;
            line.text.get(start..start + usize::from(token.len))
        })
        .collect();
    let scan::Found { names, inputs } = scan::references(text, &mut addresses, |name| {
        if lines.is_empty() {
            name.starts_with("__") && !name.starts_with("__Z")
        } else {
            intrinsics.contains(name)
        }
    })?;
    // This lookup accepts only concrete, supported architecture keys.
    let declarations = state::declarations(architecture, |name| names.contains(name))?;
    let status = result["status"].as_str().unwrap();
    let analysis = result["analysis_status"].as_str().unwrap();
    let note = if inputs.is_empty() {
        ""
    } else {
        " * A register in a comment behind the arguments of a call is read by the
 * function called as well. C cannot pass it, so the call here lacks it.
"
    };
    let mut out = format!(
        "/* Zword C export of inferred pseudocode for inspection.
 * architecture: {architecture}   status: {status}   analysis_status: {analysis}
 * Provide definitions for external state, calls, types and intrinsics.
 * Standalone compilation, execution and equivalence are not guaranteed.
{note} */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

"
    );
    if !declarations.is_empty() {
        out.push_str(&declarations);
        out.push('\n');
    }
    addresses.write(&mut out, &names)?;
    let mut written = 0;
    // No call gets lost: none is folded into such a value (`condense`).
    for input in inputs {
        out.push_str(&text[written..input.range.start]);
        if !out.ends_with(['(', ' ']) {
            out.push(' ');
        }
        let value = comment(&text[input.value]);
        out.push_str(&format!("/* {} = {value} */", &text[input.name]));
        written = input.range.end;
    }
    out.push_str(&text[written..]);
    Ok(out)
}

/// A value as it can stand in a comment: the printer's own comments get
/// brackets, and nothing else ends or opens one.
fn comment(value: &str) -> String {
    value
        .replace("/* ", "[")
        .replace(" */", "]")
        .replace("*/", "* /")
        .replace("/*", "/ *")
}
