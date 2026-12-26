//! Compact storage encoding of pseudocode lines (line encoding 1).
//!
//! A saved decompilation of the native pipeline stores its lines in chunks
//! of at most 128 lines. Line encoding 1 replaces the JSON array of a chunk
//! with seven separate streams, so that bytes of one kind sit together and a
//! batch container can file each stream under its own column, where the
//! same stream of other functions compresses with it:
//!
//! ```text
//! header     layout version, line count, then the byte length of each stream
//! structure  per line: text length, flags, and, when the line has tokens,
//!            the token count and per token the start and length (each
//!            relative to what a small lexer of the line's text expects
//!            after the previous token), a head byte holding kind, basis,
//!            and whether a flag word follows, the flag word, and the
//!            entity kind with one bit for a value the token's text spells
//! text       the UTF-8 text of every line, back to back
//! origins    per token: origin ID relative to the last origin of a token
//!            naming the same variable, else of a token of the same kind
//! values     per token: entity value unless its text spells it (an address
//!            relative to the previous entity address) and assumption ID,
//!            when present
//! source     per line with a source span: address relative to the end of
//!            the previous span, size, and, for hex span bytes, their count
//!            relative to the size
//! bytes      per span: the raw bytes of its hex `bytes` text
//! extra      per line: non-hex span bytes, stack accesses and (layout 3)
//!            call sites
//! ```
//!
//! Integers are LEB128 varints; signed deltas are zigzag encoded and wrap
//! modulo 2^64. Tokens are stored as the numbers of their own documented
//! array form (`decompile::tokens`). The compact writer and JSON serializer
//! share the numeric field mapping. Decoding reproduces the lines exactly. The chunk's
//! SHA-256, recorded in the manifest, covers these bytes.

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::decompile::{CallSiteEvidence, SourceLine, SourceSpan, StackAccess, Token};

pub(crate) const LINE_ENCODING: u32 = 1;
/// Layout 1 kept the byte count in the bytes stream. Layout 2 keeps it
/// in the source stream and remains the encoding of chunks without calls.
/// Layout 3 adds call spans to the extra stream.
const VERSION: u8 = 2;
const CALL_SITE_VERSION: u8 = 3;
const FIRST_VERSION: u8 = 1;
const STREAMS: usize = 7;
const STRUCTURE: usize = 0;
const TEXT: usize = 1;
const ORIGINS: usize = 2;
const VALUES: usize = 3;
const SOURCE: usize = 4;
const BYTES: usize = 5;
const EXTRA: usize = 6;

const HAS_SOURCE: u8 = 1;
/// The span's `bytes` text is not lowercase hexadecimal; it is in `extra`.
const TEXT_BYTES: u8 = 2;
const HAS_STACK: u8 = 4;
const HAS_TOKENS: u8 = 8;
const HAS_CALL_SITES: u8 = 16;

/// The token flag word bits of `decompile::tokens`.
const TOKEN_ENTITY: u64 = 2;
const TOKEN_ASSUMPTION: u64 = 4;
/// Entity kinds of a variable and of an address.
const ENTITY_VARIABLE: u64 = 1;
const ENTITY_ADDRESS: u64 = 2;

/// The first byte of a token's structure: kind in bits 0-3, basis in bits
/// 4-5, bit 6 when a flag word follows. Bit 7 alone (with bit 6) means the
/// kind and basis do not fit and follow as varints.
const HEAD_FLAGGED: u8 = 0x40;
const HEAD_WIDE: u8 = 0x80;

/// The column of a batch container that each part of an encoded chunk is
/// filed under: the header, then the streams in order. The header and the
/// structure stream share a column, so they form one part.
pub(crate) const COLUMNS: [u8; STREAMS + 1] = [
    crate::batch_pack::COLUMN_STRUCTURE,
    crate::batch_pack::COLUMN_STRUCTURE,
    crate::batch_pack::COLUMN_TEXT,
    crate::batch_pack::COLUMN_ORIGINS,
    crate::batch_pack::COLUMN_VALUES,
    crate::batch_pack::COLUMN_SOURCE,
    crate::batch_pack::COLUMN_BYTES,
    crate::batch_pack::COLUMN_EXTRA,
];

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn zigzag(value: u64) -> u64 {
    let value = value as i64;
    ((value << 1) ^ (value >> 63)) as u64
}

fn unzigzag(value: u64) -> u64 {
    (value >> 1) ^ (value & 1).wrapping_neg()
}

/// The most bytes one prediction examines, which bounds decoding work by
/// the chunk's size whatever its contents.
const MAX_LEXEME_SCAN: u64 = 64;

/// Where the next token is expected to start: the first byte at or after
/// `from` that is not a space or one of `(),;{}[]`, which the emitter
/// rarely tokenizes, looking at most [`MAX_LEXEME_SCAN`] bytes ahead. Only
/// a prediction: the encoding stores the difference.
fn next_lexeme(text: &[u8], from: u64) -> u64 {
    let mut position = from;
    while position - from < MAX_LEXEME_SCAN
        && let Some(&byte) = usize::try_from(position).ok().and_then(|at| text.get(at))
    {
        if byte != b' ' && !b"(),;{}[]".contains(&byte) {
            break;
        }
        position += 1;
    }
    position
}

/// The expected length of a token starting at `start`: an identifier or
/// number runs over `[A-Za-z0-9_]`, an operator over `+-*/%&|^!=<>~?:`, and
/// any other byte stands alone. Past the text it is 0.
fn lexeme_len(text: &[u8], start: u64) -> u64 {
    let Some(rest) = usize::try_from(start).ok().and_then(|at| text.get(at..)) else {
        return 0;
    };
    let Some(&first) = rest.first() else {
        return 0;
    };
    let word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let operator = |byte: &u8| b"+-*/%&|^!=<>~?:".contains(byte);
    let run = if word(&first) {
        rest.iter()
            .take(MAX_LEXEME_SCAN as usize)
            .take_while(|byte| word(byte))
            .count()
    } else if operator(&first) {
        rest.iter()
            .take(MAX_LEXEME_SCAN as usize)
            .take_while(|byte| operator(byte))
            .count()
    } else {
        1
    };
    run as u64
}

/// The entity value a token's text spells, if it spells one: `v` and the
/// decimal ID for a variable, a lowercase name, `_`, and the hexadecimal
/// address for an address (`sub_180071060`). Encoder and decoder compute it
/// from the same text, so it only decides whether the value is stored.
fn spelled_value(text: &[u8], start: u64, len: u64, kind: u64) -> Option<u64> {
    let start = usize::try_from(start).ok()?;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    let token = text.get(start..end)?;
    let (digits, radix) = match kind {
        ENTITY_VARIABLE => (token.strip_prefix(b"v")?, 10),
        ENTITY_ADDRESS => {
            let split = token.iter().position(|&byte| byte == b'_')?;
            let (name, digits) = (&token[..split], &token[split + 1..]);
            if name.is_empty() || !name.iter().all(u8::is_ascii_lowercase) {
                return None;
            }
            (digits, 16)
        }
        _ => return None,
    };
    if digits.is_empty() || digits.len() > 20 {
        return None;
    }
    let mut value = 0_u64;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' if radix == 16 => byte - b'a' + 10,
            _ => return None,
        };
        value = value.checked_mul(radix)?.checked_add(u64::from(digit))?;
    }
    Some(value)
}

fn is_hex(text: &str) -> bool {
    text.len() % 2 == 0
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The origin a token is expected to have: the last origin of a token
/// naming the same variable, else the last origin of a token of the same
/// kind. The emitter numbers the origins of each kind in order of use, and
/// a variable keeps the origin of its definition, so the difference is
/// usually small.
#[derive(Default)]
struct Origins {
    by_kind: [u64; 17],
    by_variable: crate::decompile::id_hash::InputMap<u64, u64>,
}

impl Origins {
    fn reference(&self, kind: u64, variable: Option<u64>) -> u64 {
        variable
            .and_then(|variable| self.by_variable.get(&variable).copied())
            .unwrap_or(self.by_kind[kind.min(16) as usize])
    }

    fn record(&mut self, kind: u64, variable: Option<u64>, origin: u64) {
        self.by_kind[kind.min(16) as usize] = origin;
        if let Some(variable) = variable {
            self.by_variable.insert(variable, origin);
        }
    }
}

/// Encode lines as the parts of one chunk, in [`COLUMNS`] order.
pub(crate) fn encode(lines: &[SourceLine]) -> Result<[Vec<u8>; STREAMS + 1]> {
    let mut streams: [Vec<u8>; STREAMS] = Default::default();
    streams[TEXT].reserve(lines.iter().map(|line| line.text.len()).sum());
    // What every line and token writes at the least: a length and flags per
    // line, a count per line with tokens, a start, length and head byte per
    // token, an origin per token, and per cited span its address, size and
    // count with the bytes it spells. The streams start at that size.
    let tokens: usize = lines.iter().map(|line| line.tokens.len()).sum();
    let token_lines = lines.iter().filter(|line| !line.tokens.is_empty()).count();
    streams[STRUCTURE].reserve(2 * lines.len() + token_lines + 3 * tokens);
    streams[ORIGINS].reserve(tokens);
    let spans = lines.iter().filter_map(|line| line.source.as_ref());
    streams[SOURCE].reserve(3 * spans.clone().count());
    streams[BYTES].reserve(
        spans
            .filter(|source| is_hex(&source.bytes))
            .map(|source| source.bytes.len() / 2)
            .sum(),
    );
    let mut scratch = Vec::new();
    let mut origins = Origins::default();
    let (mut previous_entity, mut previous_end) = (0_u64, 0_u64);
    let mut version = VERSION;
    for line in lines {
        streams[TEXT].extend_from_slice(line.text.as_bytes());
        push_varint(&mut streams[STRUCTURE], line.text.len() as u64);
        let mut flags = 0;
        if line.source.is_some() {
            flags |= HAS_SOURCE;
        }
        if line
            .source
            .as_ref()
            .is_some_and(|source| !is_hex(&source.bytes))
        {
            flags |= TEXT_BYTES;
        }
        if !line.stack_accesses.is_empty() {
            flags |= HAS_STACK;
        }
        if !line.tokens.is_empty() {
            flags |= HAS_TOKENS;
        }
        if !line.call_sites.is_empty() {
            flags |= HAS_CALL_SITES;
            version = CALL_SITE_VERSION;
        }
        streams[STRUCTURE].push(flags);
        if let Some(source) = &line.source {
            push_varint(
                &mut streams[SOURCE],
                zigzag(source.address.wrapping_sub(previous_end)),
            );
            push_varint(&mut streams[SOURCE], u64::from(source.size));
            previous_end = source.address.wrapping_add(u64::from(source.size));
            if flags & TEXT_BYTES == 0 {
                let hex = source.bytes.as_bytes();
                // The count is almost always the span size. It is kept with
                // the span, so the bytes stream holds instruction bytes only
                // and repeats the graph's bytes in the same container column.
                push_varint(
                    &mut streams[SOURCE],
                    zigzag(((hex.len() / 2) as u64).wrapping_sub(u64::from(source.size))),
                );
                for pair in hex.chunks_exact(2) {
                    let nibble = |byte: u8| match byte {
                        b'0'..=b'9' => byte - b'0',
                        _ => byte - b'a' + 10,
                    };
                    streams[BYTES].push(nibble(pair[0]) << 4 | nibble(pair[1]));
                }
            } else {
                push_varint(&mut streams[EXTRA], source.bytes.len() as u64);
                streams[EXTRA].extend_from_slice(source.bytes.as_bytes());
            }
        }
        if flags & HAS_STACK != 0 {
            scratch.clear();
            serde_json::to_writer(&mut scratch, &line.stack_accesses)?;
            push_varint(&mut streams[EXTRA], scratch.len() as u64);
            streams[EXTRA].extend_from_slice(&scratch);
        }
        if flags & HAS_CALL_SITES != 0 {
            scratch.clear();
            serde_json::to_writer(&mut scratch, &line.call_sites)?;
            push_varint(&mut streams[EXTRA], scratch.len() as u64);
            streams[EXTRA].extend_from_slice(&scratch);
        }
        if flags & HAS_TOKENS != 0 {
            push_varint(&mut streams[STRUCTURE], line.tokens.len() as u64);
            let mut previous_token_end = 0_u64;
            for token in &line.tokens {
                let start = u64::from(token.start);
                let length = u64::from(token.len);
                let origin = u64::from(token.origin);
                let fields = token.wire_fields();
                let structure = &mut streams[STRUCTURE];
                let predicted = next_lexeme(line.text.as_bytes(), previous_token_end);
                push_varint(structure, zigzag(start.wrapping_sub(predicted)));
                push_varint(
                    structure,
                    zigzag(length.wrapping_sub(lexeme_len(line.text.as_bytes(), start))),
                );
                previous_token_end = start.wrapping_add(length);
                // kind, basis, and whether a flag word follows, in one byte.
                let flagged = if fields.flags != 0 { HEAD_FLAGGED } else { 0 };
                if fields.kind < 16 && fields.basis < 4 {
                    structure.push(fields.kind as u8 | (fields.basis as u8) << 4 | flagged);
                } else {
                    structure.push(HEAD_WIDE | flagged);
                    push_varint(structure, fields.kind);
                    push_varint(structure, fields.basis);
                }
                if fields.flags != 0 {
                    push_varint(structure, fields.flags);
                }
                let variable = fields
                    .entity
                    .and_then(|(kind, value)| (kind == ENTITY_VARIABLE).then_some(value));
                let reference = origins.reference(fields.kind, variable);
                push_varint(
                    &mut streams[ORIGINS],
                    zigzag(origin.wrapping_sub(reference)),
                );
                origins.record(fields.kind, variable, origin);
                if let Some((kind, value)) = fields.entity {
                    // A value the token's own text spells is not stored.
                    let spelled =
                        spelled_value(line.text.as_bytes(), start, length, kind) == Some(value);
                    push_varint(&mut streams[STRUCTURE], kind << 1 | u64::from(spelled));
                    if spelled {
                        if kind == ENTITY_ADDRESS {
                            previous_entity = value;
                        }
                    } else if kind == ENTITY_ADDRESS {
                        push_varint(
                            &mut streams[VALUES],
                            zigzag(value.wrapping_sub(previous_entity)),
                        );
                        previous_entity = value;
                    } else {
                        push_varint(&mut streams[VALUES], value);
                    }
                }
                if let Some(assumption) = token.assumption {
                    push_varint(&mut streams[VALUES], u64::from(assumption));
                }
            }
        }
    }
    let mut header = vec![version];
    push_varint(&mut header, lines.len() as u64);
    for stream in &streams {
        push_varint(&mut header, stream.len() as u64);
    }
    let [structure, text, origins, values, source, bytes, extra] = streams;
    Ok([
        header, structure, text, origins, values, source, bytes, extra,
    ])
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= count, "line chunk is truncated");
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            ensure!(shift < 63 || byte <= 1, "line chunk varint overflows");
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("line chunk varint is too long")
    }

    fn length(&mut self) -> Result<usize> {
        let value = self.varint()?;
        ensure!(
            value <= self.0.len() as u64,
            "line chunk length exceeds its data"
        );
        Ok(value as usize)
    }
}

/// Decode a chunk that [`encode`] wrote, whose bytes the caller has verified.
pub(crate) fn decode(bytes: &[u8], max_lines: usize) -> Result<Vec<SourceLine>> {
    let mut header = Reader(bytes);
    let version = header.byte()?;
    ensure!(
        matches!(version, FIRST_VERSION | VERSION | CALL_SITE_VERSION),
        "unsupported pseudocode line encoding"
    );
    let counts = if version == FIRST_VERSION {
        BYTES
    } else {
        SOURCE
    };
    let allowed_flags = HAS_SOURCE
        | TEXT_BYTES
        | HAS_STACK
        | HAS_TOKENS
        | if version == CALL_SITE_VERSION {
            HAS_CALL_SITES
        } else {
            0
        };
    let line_count = header.varint()?;
    ensure!(
        line_count <= max_lines as u64,
        "line chunk holds too many lines"
    );
    let mut lengths = [0_usize; STREAMS];
    for length in &mut lengths {
        *length = header.length()?;
    }
    ensure!(
        lengths.iter().sum::<usize>() == header.0.len(),
        "line chunk streams do not match their lengths"
    );
    let mut rest = header.0;
    let mut streams: [Reader<'_>; STREAMS] = std::array::from_fn(|_| Reader(&[]));
    for (stream, &length) in streams.iter_mut().zip(&lengths) {
        let (head, tail) = rest.split_at(length);
        *stream = Reader(head);
        rest = tail;
    }
    let mut lines = Vec::with_capacity(line_count as usize);
    let mut origins = Origins::default();
    let (mut previous_entity, mut previous_end) = (0_u64, 0_u64);
    let mut numbers = Vec::new();
    let mut has_call_sites = false;
    for _ in 0..line_count {
        let text_len = streams[STRUCTURE].varint()?;
        ensure!(
            text_len <= streams[TEXT].0.len() as u64,
            "line text exceeds its stream"
        );
        let text = std::str::from_utf8(streams[TEXT].take(text_len as usize)?)
            .context("line text is not UTF-8")?
            .to_owned();
        let flags = streams[STRUCTURE].byte()?;
        ensure!(
            flags & !allowed_flags == 0 && (flags & TEXT_BYTES == 0 || flags & HAS_SOURCE != 0),
            "invalid line flags"
        );
        let source = if flags & HAS_SOURCE != 0 {
            let address = previous_end.wrapping_add(unzigzag(streams[SOURCE].varint()?));
            let size = u32::try_from(streams[SOURCE].varint()?).context("span size")?;
            previous_end = address.wrapping_add(u64::from(size));
            let bytes = if flags & TEXT_BYTES == 0 {
                let count = u64::from(size).wrapping_add(unzigzag(streams[counts].varint()?));
                ensure!(
                    count <= streams[BYTES].0.len() as u64,
                    "span bytes exceed their stream"
                );
                let count = count as usize;
                let raw = streams[BYTES].take(count)?;
                let mut hex = String::with_capacity(count * 2);
                for byte in raw {
                    use std::fmt::Write;
                    let _ = write!(hex, "{byte:02x}");
                }
                hex
            } else {
                let length = streams[EXTRA].length()?;
                std::str::from_utf8(streams[EXTRA].take(length)?)
                    .context("span bytes are not UTF-8")?
                    .to_owned()
            };
            Some(SourceSpan {
                address,
                size,
                bytes,
            })
        } else {
            None
        };
        let stack_accesses: Vec<StackAccess> = if flags & HAS_STACK != 0 {
            let length = streams[EXTRA].length()?;
            serde_json::from_slice(streams[EXTRA].take(length)?)
                .context("decoding stack accesses")?
        } else {
            Vec::new()
        };
        let call_sites = if flags & HAS_CALL_SITES != 0 {
            let length = streams[EXTRA].length()?;
            let sites: Vec<CallSiteEvidence> = serde_json::from_slice(streams[EXTRA].take(length)?)
                .context("decoding call sites")?;
            ensure!(
                !sites.is_empty(),
                "empty call site list with call site flag"
            );
            has_call_sites = true;
            sites
        } else {
            Vec::new()
        };
        let mut tokens = Vec::new();
        if flags & HAS_TOKENS != 0 {
            let count = streams[STRUCTURE].varint()?;
            // Each token takes at least three structure bytes.
            ensure!(
                count > 0 && count <= streams[STRUCTURE].0.len() as u64 / 3,
                "token count exceeds its stream"
            );
            tokens.reserve(count as usize);
            let mut previous_token_end = 0_u64;
            for _ in 0..count {
                let structure = &mut streams[STRUCTURE];
                let predicted = next_lexeme(text.as_bytes(), previous_token_end);
                let start = predicted.wrapping_add(unzigzag(structure.varint()?));
                let len =
                    lexeme_len(text.as_bytes(), start).wrapping_add(unzigzag(structure.varint()?));
                previous_token_end = start.wrapping_add(len);
                let head = structure.byte()?;
                let (kind, basis) = match head & !HEAD_FLAGGED {
                    HEAD_WIDE => (structure.varint()?, structure.varint()?),
                    packed if packed < HEAD_FLAGGED => {
                        (u64::from(packed & 0x0f), u64::from(packed >> 4))
                    }
                    _ => bail!("invalid token head"),
                };
                let token_flags = if head & HEAD_FLAGGED != 0 {
                    let token_flags = structure.varint()?;
                    ensure!(token_flags != 0, "a flagged token has an empty flag word");
                    token_flags
                } else {
                    0
                };
                // The entity comes first: a variable's origin is expected
                // from the variable.
                let entity = if token_flags & TOKEN_ENTITY != 0 {
                    let coded = streams[STRUCTURE].varint()?;
                    let entity_kind = coded >> 1;
                    let value = if coded & 1 != 0 {
                        let value = spelled_value(text.as_bytes(), start, len, entity_kind)
                            .context("token entity is not spelled by its text")?;
                        if entity_kind == ENTITY_ADDRESS {
                            previous_entity = value;
                        }
                        value
                    } else if entity_kind == ENTITY_ADDRESS {
                        let value =
                            previous_entity.wrapping_add(unzigzag(streams[VALUES].varint()?));
                        previous_entity = value;
                        value
                    } else {
                        streams[VALUES].varint()?
                    };
                    Some((entity_kind, value))
                } else {
                    None
                };
                let variable = entity
                    .filter(|&(entity_kind, _)| entity_kind == ENTITY_VARIABLE)
                    .map(|(_, value)| value);
                let origin = origins
                    .reference(kind, variable)
                    .wrapping_add(unzigzag(streams[ORIGINS].varint()?));
                origins.record(kind, variable, origin);
                numbers.clear();
                numbers.extend_from_slice(&[start, len, kind, origin, basis]);
                if token_flags != 0 {
                    numbers.push(token_flags);
                    if let Some((entity_kind, value)) = entity {
                        numbers.extend_from_slice(&[entity_kind, value]);
                    }
                    if token_flags & TOKEN_ASSUMPTION != 0 {
                        numbers.push(streams[VALUES].varint()?);
                    }
                }
                let deserializer =
                    serde::de::value::SeqDeserializer::<_, serde::de::value::Error>::new(
                        numbers.iter().copied(),
                    );
                tokens.push(Token::deserialize(deserializer).context("decoding a token")?);
            }
        }
        lines.push(SourceLine {
            text,
            source,
            call_sites,
            stack_accesses,
            tokens,
        });
    }
    ensure!(
        streams.iter().all(|stream| stream.0.is_empty()),
        "line chunk has unused bytes"
    );
    ensure!(
        version != CALL_SITE_VERSION || has_call_sites,
        "call site layout has no call sites"
    );
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines() -> Vec<SourceLine> {
        // Lines in the documented JSON form of `SourceLine`, written by hand:
        // tokens are `[start, len, kind, origin, basis, flags, ...]`.
        serde_json::from_str(
            r#"[
            {"text":"// assumes: microsoft_x64","source":null,"tokens":[[0,24,14,0,2,4,0]]},
            {"text":"uint64_t sub_140002958() {","source":null,"tokens":[[0,8,9,0,2],[9,13,4,0,1,2,2,5368719704]]},
            {"text":"    return f(); /* tail */","source":{"address":5368719704,"size":6,"bytes":"ff2522790200"},"tokens":[[4,6,0,1,2],[11,1,5,1,0,2,2,5368881792],[16,1,14,1,2,6,1,7,3]]},
            {"text":"    x = y;","source":{"address":5368719700,"size":2,"bytes":"NOTHEX"}},
            {"text":"    é ünïcode ✓","source":{"address":18446744073709551615,"size":1,"bytes":""}},
            {"text":"}","source":null}
        ]"#,
        )
        .unwrap()
    }

    fn joined(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn lines_round_trip_exactly() {
        let lines = lines();
        let encoded = joined(&encode(&lines).unwrap());
        let decoded = decode(&encoded, 128).unwrap();
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            serde_json::to_string(&lines).unwrap()
        );
        // The empty chunk is the header alone: version, zero lines, and
        // seven zero lengths.
        let empty = joined(&encode(&[]).unwrap());
        assert_eq!(empty, [2, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(decode(&empty, 128).unwrap().is_empty());
    }

    /// A chunk of layout 1 keeps its span byte counts in the bytes stream
    /// and still decodes. One line "x" whose span is two bytes "abcd" at
    /// 0x10: structure (text length 1, flags HAS_SOURCE), text "x", source
    /// (zigzag 0x10 = 0x20, size 2), bytes (count delta 0, 0xab, 0xcd).
    #[test]
    fn chunks_of_the_first_layout_still_decode() {
        let expected: Vec<SourceLine> = serde_json::from_str(
            r#"[{"text":"x","source":{"address":16,"size":2,"bytes":"abcd"}}]"#,
        )
        .unwrap();
        let first = [
            1, 1, 2, 1, 0, 0, 2, 3, 0, 1, 1, b'x', 0x20, 2, 0, 0xab, 0xcd,
        ];
        assert_eq!(
            serde_json::to_string(&decode(&first, 128).unwrap()).unwrap(),
            serde_json::to_string(&expected).unwrap()
        );
        let second = [
            2, 1, 2, 1, 0, 0, 3, 2, 0, 1, 1, b'x', 0x20, 2, 0, 0xab, 0xcd,
        ];
        assert_eq!(joined(&encode(&expected).unwrap()), second);
        assert_eq!(
            serde_json::to_string(&decode(&second, 128).unwrap()).unwrap(),
            serde_json::to_string(&expected).unwrap()
        );
        let mut unknown = second;
        unknown[0] = 3;
        assert!(decode(&unknown, 128).is_err());
    }

    #[test]
    fn instruction_bytes_are_stored_raw_and_deltas_are_small() {
        // Line 3's span: address 0x140002958 relative to 0 is zigzag
        // 2 * 0x140002958, size 6, and six bytes for a six-byte span: count
        // delta 0. The bytes stream holds the six raw bytes of its hex text
        // and nothing else.
        let parts = encode(&lines()[2..3]).unwrap();
        let mut expected = Vec::new();
        push_varint(&mut expected, 2 * 0x1_4000_2958);
        expected.extend_from_slice(&[6, 0]);
        assert_eq!(parts[5], expected);
        assert_eq!(parts[6], [0xff, 0x25, 0x22, 0x79, 0x02, 0x00]);
        // Origins 1, 1, 1 of a keyword, an import, and a punctuation token
        // (kinds 0, 5, 14), each the first of its kind and naming no
        // variable seen before, are deltas 1, 1, 1 from 0: zigzag 2, 2, 2.
        assert_eq!(parts[3], [2, 2, 2]);
        // A variable's next token is expected to keep its origin, and the
        // next token of a kind to follow that kind's last origin: origins
        // 5 (v1), 9 (keyword), 5 (v1 again), 10 (keyword) are deltas 5, 9,
        // 0, 1 from 0, 0, 5, 9.
        let lines: Vec<SourceLine> = serde_json::from_str(
            r#"[{"text":"v1 if v1 if","source":null,"tokens":[[0,2,1,5,1,2,1,1],[3,2,0,9,1],[6,2,1,5,1,2,1,1],[9,2,0,10,1]]}]"#,
        )
        .unwrap();
        let parts = encode(&lines).unwrap();
        assert_eq!(parts[3], [10, 18, 0, 2]);
        let decoded = decode(&parts.concat(), 128).unwrap();
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            serde_json::to_string(&lines).unwrap()
        );
    }

    #[test]
    fn values_the_token_text_spells_are_not_stored() {
        // `sub_140002958` spells its entity, address 0x140002958 =
        // 5368719704, and `v12` spells variable 12. A variable token whose
        // text is `v12` but whose ID is 13 keeps its ID, as does an address
        // whose name has uppercase letters.
        let lines: Vec<SourceLine> = serde_json::from_str(
            r#"[
            {"text":"uint64_t sub_140002958() {","source":null,"tokens":[[9,13,4,0,1,2,2,5368719704]]},
            {"text":"    v12 = v12;","source":null,"tokens":[[4,3,1,0,1,2,1,12],[10,3,1,0,1,2,1,13]]},
            {"text":"    SUB_10();","source":null,"tokens":[[4,6,4,0,1,2,2,16]]}
        ]"#,
        )
        .unwrap();
        let parts = encode(&lines).unwrap();
        // Values: only the unspelled variable 13 and the address 16, as a
        // zigzag delta from the last address 5368719704.
        let mut expected = vec![13];
        push_varint(&mut expected, zigzag(16_u64.wrapping_sub(5_368_719_704)));
        assert_eq!(parts[4], expected);
        let decoded = decode(&parts.concat(), 128).unwrap();
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            serde_json::to_string(&lines).unwrap()
        );
        assert_eq!(spelled_value(b"v007", 0, 4, ENTITY_VARIABLE), Some(7));
        assert_eq!(spelled_value(b"loc_ff", 0, 6, ENTITY_ADDRESS), Some(0xff));
        assert_eq!(spelled_value(b"_ff", 0, 3, ENTITY_ADDRESS), None);
        assert_eq!(spelled_value(b"v", 0, 1, ENTITY_VARIABLE), None);
        assert_eq!(spelled_value(b"v1", 1, 5, ENTITY_VARIABLE), None);
        assert_eq!(
            spelled_value(b"v99999999999999999999", 0, 21, ENTITY_VARIABLE),
            None
        );
    }

    #[test]
    fn damaged_chunks_are_rejected_not_misread() {
        let encoded = joined(&encode(&lines()).unwrap());
        assert!(decode(&encoded, 5).is_err());
        for length in 0..encoded.len() {
            assert!(decode(&encoded[..length], 128).is_err(), "length {length}");
        }
        let mut longer = encoded.clone();
        longer.push(0);
        assert!(decode(&longer, 128).is_err());
        let mut version = encoded.clone();
        version[0] = 3;
        assert!(decode(&version, 128).is_err());
        // Any single changed byte either fails or decodes to other lines;
        // the manifest digest is what rejects the latter.
        for position in 0..encoded.len() {
            let mut damaged = encoded.clone();
            damaged[position] ^= 0x41;
            let _ = decode(&damaged, 128);
        }
    }
}
