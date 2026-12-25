//! Bounded pseudocode excerpts around listed string uses and caller sites.

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use super::{Session, answer_lines, hex};
use crate::decompile::{SourceLine, SourceSpan, tokens::EntityRef};

const MAX_SCANNED_LINES: usize = 8192;
const MAX_WINDOWS: usize = 4;
const CONTEXT_LINES: usize = 4;
const EXCERPT_BYTES: usize = 3 * 1024;
const MAX_EXTRA_EXCERPTS: usize = 4;

#[derive(Default)]
struct Uses {
    sites: HashSet<u64>,
    targets: Vec<(u64, u64)>,
    literals: Vec<String>,
}

impl Uses {
    fn matches(&self, line: &SourceLine) -> bool {
        self.source(line).is_some()
            || line.tokens.iter().any(|token| match token.entity {
                Some(EntityRef::Address { address }) => self
                    .targets
                    .iter()
                    .any(|&(start, end)| (start..end).contains(&address)),
                _ => false,
            })
            // The emitter writes the backing address after a string literal.
            // Merely printing the same number as a scalar is not evidence.
            || self.literals.iter().any(|literal| line.text.contains(literal))
    }

    fn source<'a>(&self, line: &'a SourceLine) -> Option<&'a SourceSpan> {
        line.call_sites
            .iter()
            .map(|site| &site.source)
            .chain(line.source.iter())
            .find(|source| self.sites.contains(&source.address))
    }

    fn add_string(&mut self, string: &Value) {
        let Some(start) = address(&string["address"]) else {
            return;
        };
        let len = string["byte_length"].as_u64().unwrap_or(1).max(1);
        self.targets.push((start, start.saturating_add(len)));
        for start in [Some(start), address(&string["piece"]["start"])]
            .into_iter()
            .flatten()
        {
            let comment = format!("\" /* 0x{start:x} */");
            if !self.literals.contains(&comment) {
                self.literals.push(comment);
            }
        }
    }
}

fn address(value: &Value) -> Option<u64> {
    u64::from_str_radix(value.as_str()?.strip_prefix("0x")?, 16).ok()
}

/// An inferred parent is tried before an outlined fragment. Direct owners
/// come first and users through data pointers retain their separate basis.
pub(super) fn string_rank(row: &Value) -> u8 {
    if row.get("fragment_of").is_some() {
        3
    } else if row.get("via_fragment").is_some() {
        1
    } else if row["via"] == "pointer" {
        2
    } else {
        0
    }
}

fn functions(answer: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    answer["strings"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|string| {
            string["functions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(move |func| (string, func))
        })
}

fn string_order(answer: &Value) -> Vec<u64> {
    let all: HashSet<u64> = functions(answer)
        .filter_map(|(_, row)| address(&row["address"]))
        .collect();
    let mut ranked: Vec<(u8, u64)> = functions(answer)
        .filter(|(_, row)| {
            !address(&row["fragment_of"]["address"]).is_some_and(|parent| all.contains(&parent))
        })
        .filter_map(|(_, row)| Some((string_rank(row), address(&row["address"])?)))
        .collect();
    ranked.sort_by_key(|&(rank, _)| rank);
    let mut seen = HashSet::new();
    ranked
        .into_iter()
        .filter_map(|(_, entry)| seen.insert(entry).then_some(entry))
        .collect()
}

fn pseudocode_bytes(row: &Value) -> usize {
    row["pseudocode"].as_str().map_or(0, str::len)
}

fn remaining_text(answer: &Value, total_bytes: usize) -> Option<usize> {
    let attached = answer["decompiled"]
        .as_array()
        .into_iter()
        .flatten()
        .map(pseudocode_bytes)
        .sum::<usize>();
    total_bytes.checked_sub(attached + pseudocode_bytes(&answer["target_decompilation"]))
}

fn rendered_page(
    session: &Session<'_>,
    entry: u64,
    artifact: &str,
    line_count: usize,
    offset: usize,
    lines: &[SourceLine],
    annotated: bool,
) -> Vec<String> {
    let original = || lines.iter().map(|line| line.text.clone()).collect();
    if !annotated {
        return original();
    }
    let mut text = String::new();
    for line in lines {
        text.push_str(&line.text);
        text.push('\n');
    }
    let page = json!({
        "status": "complete",
        "address": hex(entry),
        "decompilation": {"artifact_id": artifact, "line_count": line_count},
        "offset": offset,
        "lines_returned": lines.len(),
        "pseudocode": text,
    });
    let shown = crate::annotations::present::finish_in(session, page, None, true, |page| page);
    match shown["pseudocode"].as_str() {
        Some(text) if text.lines().count() == lines.len() => {
            text.lines().map(str::to_owned).collect()
        }
        _ => original(),
    }
}

/// Select a window that contains its matched line even when context would
/// exceed the byte allowance. Returns a half-open index into this page.
fn window(lines: &[String], hit: usize, floor: usize, bytes: usize) -> Option<(usize, usize)> {
    let mut used = lines[hit].len() + 1;
    if used > bytes {
        return None;
    }
    let mut start = hit;
    let mut end = hit + 1;
    while start > floor && hit - start < CONTEXT_LINES && used + lines[start - 1].len() < bytes {
        start -= 1;
        used += lines[start].len() + 1;
    }
    while end < lines.len() && end <= hit + CONTEXT_LINES && used + lines[end].len() < bytes {
        used += lines[end].len() + 1;
        end += 1;
    }
    Some((start, end))
}

fn around_uses(
    session: &Session<'_>,
    row: &Value,
    uses: &Uses,
    start: usize,
    bytes: usize,
    annotated: bool,
) -> Option<Value> {
    let bytes = bytes.min(EXCERPT_BYTES);
    let entry = address(&row["address"])?;
    let artifact = row["decompilation"]["artifact_id"].as_str()?;
    let line_count = usize::try_from(row["decompilation"]["line_count"].as_u64()?).ok()?;
    let end = line_count.min(start.saturating_add(MAX_SCANNED_LINES));
    let mut text = String::new();
    let mut shown = Vec::new();
    let mut sites = Vec::new();
    let mut first_match = None;
    let mut matches = 0;
    let mut complete = true;
    let mut offset = start;
    while offset < end && !session.budget.spent() {
        let count = (end - offset).min(crate::decomp_store::MAX_DECOMPILATION_PAGE_LINES);
        let page = answer_lines(
            session.root,
            session.binary_id,
            Some(session),
            entry,
            artifact,
            offset,
            count,
        )
        .ok()?;
        if page.is_empty() {
            break;
        }
        let mut rendered = None;
        let mut shown_through = 0;
        for (index, line) in page
            .iter()
            .enumerate()
            .filter(|(_, line)| uses.matches(line))
        {
            matches += 1;
            if index >= shown_through {
                if shown.len() == MAX_WINDOWS || text.len() == bytes {
                    complete = false;
                    continue;
                }
                let strings = rendered.get_or_insert_with(|| {
                    rendered_page(
                        session, entry, artifact, line_count, offset, &page, annotated,
                    )
                });
                let Some((from, to)) = window(strings, index, shown_through, bytes - text.len())
                else {
                    complete = false;
                    continue;
                };
                for line in &strings[from..to] {
                    text.push_str(line);
                    text.push('\n');
                }
                shown.push(format!("{}-{}", offset + from + 1, offset + to));
                shown_through = to;
            }
            first_match.get_or_insert(offset + index + 1);
            if let Some(source) = uses.source(line)
                && !sites
                    .iter()
                    .any(|site: &Value| site["address"] == hex(source.address))
                && sites.len() < super::MAX_SITES_LISTED
            {
                sites.push(json!({"address": hex(source.address), "bytes": source.bytes}));
            }
        }
        offset += page.len();
        if shown.len() == MAX_WINDOWS || text.len() == bytes {
            break;
        }
    }
    Some(json!({
        "address": hex(entry),
        "artifact_id": artifact,
        "lines": shown,
        "of": line_count,
        "first_use_line": first_match?,
        "uses": matches,
        "sites": sites,
        "pseudocode": text,
        "complete": complete && offset == line_count,
        "basis": "Saved pseudocode at indexed use sites or matching address tokens and string literals. Pseudocode and reference relationships are inferred.",
    }))
}

/// Keep the first page and its paging cursor consistent if its last lines
/// must make room for the excerpt within the caller's text budget.
fn add_excerpt(
    session: &Session<'_>,
    row: &mut Value,
    uses: &Uses,
    remaining: &mut usize,
    max_bytes: usize,
    annotated: bool,
) {
    if row["complete_text"] != false {
        return;
    }
    let Some(offset) = row["next_offset"].as_u64() else {
        return;
    };
    let head_bytes = pseudocode_bytes(row);
    if head_bytes > max_bytes {
        return;
    }
    let allowance = max_bytes.min(head_bytes + *remaining);
    let Some(excerpt) = around_uses(session, row, uses, offset as usize, allowance, annotated)
    else {
        return;
    };
    let cost = pseudocode_bytes(&excerpt);
    if head_bytes + cost > allowance {
        let mut kept = String::new();
        let mut lines = 0;
        if let Some(text) = row["pseudocode"].as_str() {
            for line in text.split_inclusive('\n') {
                if kept.len() + line.len() + cost > allowance {
                    break;
                }
                kept.push_str(line);
                lines += 1;
            }
        }
        row["pseudocode"] = json!(kept);
        row["next_offset"] = json!(lines);
        row["next_call"]["arguments"]["offset"] = json!(lines);
    }
    *remaining += head_bytes.saturating_sub(pseudocode_bytes(row));
    *remaining = remaining.saturating_sub(cost);
    row["at_uses"] = excerpt;
}

/// Keep a late call site in the first MCP reply even when its attached
/// decompilation is longer than the text allotment.
pub fn callers(
    session: &Session<'_>,
    answer: &mut Value,
    max_bytes: usize,
    total_bytes: usize,
    annotated: bool,
) {
    let Some(mut remaining) = remaining_text(answer, total_bytes) else {
        return;
    };
    let uses: HashMap<u64, Uses> = answer["callers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let sites = row["call_sites"]
                .as_array()?
                .iter()
                .filter_map(address)
                .collect::<HashSet<_>>();
            (!sites.is_empty()).then_some((
                address(&row["address"])?,
                Uses {
                    sites,
                    ..Uses::default()
                },
            ))
        })
        .collect();
    if let Some(attached) = answer["decompiled"].as_array_mut() {
        for row in attached {
            if let Some(uses) = address(&row["address"]).and_then(|entry| uses.get(&entry)) {
                add_excerpt(session, row, uses, &mut remaining, max_bytes, annotated);
            }
        }
    }
}

/// Attach the first ranked string users and excerpt other uses within
/// the same explicit per-function and total pseudocode allowances.
pub fn attach_strings(
    session: &Session<'_>,
    answer: &mut Value,
    rows: usize,
    max_bytes: usize,
    total_bytes: usize,
    annotated: bool,
) -> anyhow::Result<()> {
    let order = string_order(answer);
    let attached_count = rows.min(order.len());
    super::attach_decompilations(
        session,
        answer,
        None,
        &order[..attached_count],
        max_bytes,
        total_bytes,
    )?;
    let Some(mut remaining) = remaining_text(answer, total_bytes) else {
        return Ok(());
    };
    let mut uses = HashMap::<u64, Uses>::new();
    let mut basis = HashMap::<u64, (&str, Value)>::new();
    for (string, row) in functions(answer) {
        let Some(entry) = address(&row["address"]) else {
            continue;
        };
        let item = uses.entry(entry).or_default();
        item.add_string(string);
        item.sites.extend(
            row["sites"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(address),
        );
        for key in ["via_fragment", "fragment_of"] {
            if let Some(value) = row.get(key) {
                basis.entry(entry).or_insert_with(|| (key, value.clone()));
            }
        }
    }
    if let Some(attached) = answer["decompiled"].as_array_mut() {
        for row in attached {
            let Some(entry) = address(&row["address"]) else {
                continue;
            };
            if let Some((key, value)) = basis.get(&entry) {
                row[*key] = value.clone();
            }
            if let Some(uses) = uses.get(&entry) {
                add_excerpt(session, row, uses, &mut remaining, max_bytes, annotated);
            }
        }
    }
    let mut other = Vec::new();
    for &entry in order[attached_count..].iter().take(MAX_EXTRA_EXCERPTS) {
        if remaining == 0 || session.budget.spent() {
            break;
        }
        let Some(uses) = uses.get(&entry) else {
            continue;
        };
        let options = super::DecompileOptions {
            max_bytes: 1,
            assume_entry: true,
            ..super::DecompileOptions::default()
        };
        if let Ok(result) = super::decompile(session, &super::Subject::Address(entry), options)
            && let Some(excerpt) = around_uses(
                session,
                &result,
                uses,
                0,
                remaining.min(max_bytes),
                annotated,
            )
        {
            remaining -= pseudocode_bytes(&excerpt);
            other.push(excerpt);
        }
    }
    if !other.is_empty() {
        answer["use_excerpts"] = json!(other);
    }
    Ok(())
}
