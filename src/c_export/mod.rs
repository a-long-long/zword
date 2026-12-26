//! Opt-in C presentation of one finished native decompilation. The text
//! has already gone through the usual names, types and classes layers.

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use zword::decompile::SourceLine;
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
    let names = scan::references(text, &mut addresses)?;
    // This lookup accepts only concrete, supported architecture keys.
    let declarations = state::declarations(architecture, |name| names.contains(name))?;
    let status = result["status"].as_str().unwrap();
    let analysis = result["analysis_status"].as_str().unwrap();
    let mut out = format!(
        "/* Zword C export of inferred pseudocode for inspection.
 * architecture: {architecture}   status: {status}   analysis_status: {analysis}
 * Provide definitions for external state, calls, types and intrinsics.
 * Standalone compilation, execution and equivalence are not guaranteed.
 */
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
    out.push_str(text);
    Ok(out)
}
