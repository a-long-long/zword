//! The names layer can print one data address as a single token:
//! `&g_3000` or `(uint64_t)&g_3000`. An address alone gives no object
//! size, contents or type. Never bind the name where C would need one.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write;

use zword::decompile::{
    SourceLine,
    origin::{Basis, EMPTY_ORIGIN},
    tokens::{EntityRef, TokenKind},
};

// Keep both the optional header and the index into the page small. On
// missing evidence or overflow, leave the entire C presentation as before.
const MAX_ADDRESSES: usize = 64;
const MAX_SITES: usize = 4096;

// The right boundary is the opening parenthesis or the assignment gap.
// A token for "ink" in "sink(" is not evidence for the callee.
fn whole_identifier(before: &str, span: &str) -> bool {
    let part = |b: u8| b == b'_' || b.is_ascii_alphanumeric();
    !before.bytes().next_back().is_some_and(part)
        && span.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic())
        && span.bytes().all(part)
}

struct Site {
    end: usize,
    integer: bool,
    assigned_to_local: bool,
}

#[derive(Default)]
pub(super) struct Addresses {
    // Consume the sites in source order, including repeated reads.
    sites: BTreeMap<u64, VecDeque<Site>>,
    calls: HashSet<usize>,
}

impl Addresses {
    pub(super) fn collect(text: &str, architecture: &str, lines: &[SourceLine]) -> Option<Self> {
        if lines.is_empty() || !text.contains("&g_") {
            return None;
        }
        let (cast, max) = match architecture {
            "x86_64" | "aarch64" => ("(uint64_t)", u64::MAX),
            "i386" | "arm" | "aarch64_ilp32" => ("(uint32_t)", u64::from(u32::MAX)),
            _ => return None,
        };
        let mut result = Self::default();
        let mut remaining = MAX_SITES;
        let mut rest = text;
        for line in lines {
            let base = text.len() - rest.len();
            // Annotations, types and classes can rewrite the saved lines.
            // No offsets from an edited page apply to the displayed text.
            rest = rest.strip_prefix(line.text.as_str())?.strip_prefix('\n')?;
            if !line.text.contains("&g_") {
                continue;
            }
            // Include implicit conversions in the page's work bound even
            // though their citations have zero width.
            if line.tokens.len() > line.text.len() {
                return None;
            }
            let mut last = 0;
            let mut cursor = 0;
            let mut callee = false;
            let mut local = false;
            for token in &line.tokens {
                let start = token.start as usize;
                let end = start.checked_add(usize::from(token.len))?;
                if start < cursor {
                    return None;
                }
                let span = line.text.get(start..end)?;
                cursor = end;
                if span.is_empty() {
                    // emit_text::cite contributes no spelling.
                    if token.kind != TokenKind::Type
                        || token.entity.is_some()
                        || token.assumption.is_some()
                    {
                        return None;
                    }
                    continue;
                }
                let known = token.origin != EMPTY_ORIGIN
                    && !token.origin_truncated
                    && token.basis != Basis::Unknown;
                // A named call has a Function or Import token followed by
                // a Punct token for its opening parenthesis (call_with).
                if callee && last == start && known && token.kind == TokenKind::Punct && span == "("
                {
                    remaining = remaining.checked_sub(1)?;
                    result.calls.insert(base + start);
                }
                if known
                    && token.kind == TokenKind::Global
                    && token.basis == Basis::Assumed
                    && token.assumption.is_none()
                    && let Some(EntityRef::Address { address }) = token.entity
                    && address != 0
                    && address <= max
                {
                    let integer = span.strip_prefix(cast);
                    let name = integer.unwrap_or(span);
                    if name.starts_with("&g_") && name == format!("&g_{address:x}") {
                        remaining = remaining.checked_sub(1)?;
                        result.sites.entry(address).or_default().push_back(Site {
                            end: base + end,
                            integer: integer.is_some(),
                            assigned_to_local: local && &line.text[last..start] == " = ",
                        });
                        if result.sites.len() > MAX_ADDRESSES {
                            return None;
                        }
                    }
                }
                callee = known
                    && matches!(token.kind, TokenKind::Function | TokenKind::Import)
                    && whole_identifier(&line.text[..start], span);
                local = known
                    && token.kind == TokenKind::Local
                    && matches!(token.entity, Some(EntityRef::Variable { .. }))
                    && whole_identifier(&line.text[..start], span);
                last = end;
            }
        }
        rest.is_empty().then_some(result)
    }

    pub(super) fn call(&self, start: usize) -> bool {
        self.calls.contains(&start)
    }

    /// Macros have no block scope. Any other occurrence (including a
    /// declaration, member, label or callee) excludes this spelling globally.
    pub(super) fn check(
        &mut self,
        word: &str,
        end: usize,
        before: &[&str],
        after: &str,
        call: bool,
        comment: bool,
    ) {
        let Some(hex) = word.strip_prefix("g_") else {
            return;
        };
        // g_0abc and g_ABC are distinct C identifiers from g_abc.
        if hex.len() > 16 || hex.starts_with('0') || hex.bytes().any(|b| b.is_ascii_uppercase()) {
            return;
        }
        let Ok(address) = u64::from_str_radix(hex, 16) else {
            return;
        };
        let Some(sites) = self.sites.get_mut(&address) else {
            return;
        };
        let valid = sites.pop_front().is_some_and(|site| {
            if site.end != end {
                return false;
            }
            // It ends up in a comment, where no macro is expanded.
            if comment {
                return true;
            }
            let prefix = match (site.integer, before) {
                (false, [prefix @ .., "&"]) => prefix,
                (true, [prefix @ .., "(", "uint32_t" | "uint64_t", ")", "&"]) => prefix,
                _ => return false,
            };
            if call && matches!(prefix, [.., "(" | ","]) && after.starts_with([',', ')']) {
                return true;
            }
            site.integer
                && after.starts_with(';')
                && (prefix == ["return"] || (site.assigned_to_local && matches!(prefix, [_, "="])))
        });
        if !valid {
            self.sites.remove(&address);
        }
    }

    pub(super) fn write(mut self, out: &mut String, free: &HashSet<&str>) -> std::fmt::Result {
        self.sites.retain(|address, sites| {
            sites.is_empty() && free.contains(format!("g_{address:x}").as_str())
        });
        let Some(max) = self.sites.keys().next_back() else {
            return Ok(());
        };
        out.push_str("/* Inferred image addresses. No runtime relocation is applied. */\n");
        writeln!(
            out,
            "_Static_assert(UINTPTR_MAX >= 0x{max:x}ULL, \"image address does not fit target pointer\");"
        )?;
        for address in self.sites.keys() {
            // Keep the unary * immediately after the original &: C17
            // 6.5.3.2 cancels both without a load. Parenthesizing the whole
            // expansion instead would diagnose an indirection on void *.
            writeln!(
                out,
                "#define g_{address:x} *((void *)(uintptr_t)0x{address:x}ULL)"
            )?;
        }
        out.push('\n');
        Ok(())
    }
}
