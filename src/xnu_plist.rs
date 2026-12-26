//! Bounded reader for the XML property lists embedded in Apple kernelcaches
//! (`__PRELINK_INFO,__info`). It accepts the subset the prelinker writes:
//! `dict`, `array`, `key`, `string`, `integer` (decimal or `0x` hexadecimal,
//! optionally with a `size` attribute), `true`, `false`, `data`, `date` and
//! `real`, plus the kernel's `ID`/`IDREF` sharing attributes. Every limit
//! (input bytes, nesting, value count, expanded references) yields an
//! explicit error instead of unbounded work, so a hostile plist fails
//! rather than exhausting memory.

use std::collections::HashMap;

use anyhow::{Result, bail, ensure};

pub const MAX_PLIST_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_VALUES: usize = 4_000_000;
const MAX_KEY_BYTES: usize = 4096;
/// Text bytes that cost one value of the budget when a value is cloned (an
/// `ID` copy or an `IDREF` expansion): clones are bounded to about
/// `MAX_VALUES * WEIGHT_BYTES` bytes.
const WEIGHT_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq)]
pub enum PlistValue {
    Dict(Vec<(String, PlistValue)>),
    Array(Vec<PlistValue>),
    String(String),
    Integer(u64),
    Bool(bool),
    /// Base64 data: only its encoded length is kept.
    Data(usize),
    /// The fileset reader can request exact UUID-sized data for KC IDs.
    Data16([u8; 16]),
    /// `date` and `real` text, kept verbatim.
    Other(String),
}

impl PlistValue {
    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        match self {
            Self::Dict(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    values: usize,
    ids: HashMap<String, PlistValue>,
    keep_uuid_data: bool,
}

enum Token<'a> {
    Open {
        name: &'a str,
        attributes: Vec<(&'a str, String)>,
        empty: bool,
    },
    Close(&'a str),
    Text(String),
    End,
}

/// Parse an XML property list. Leading NUL padding and trailing NULs (the
/// prelinker pads the section) are ignored.
pub fn parse(bytes: &[u8]) -> Result<PlistValue> {
    parse_with_uuid_data(bytes, false)
}

pub(crate) fn parse_with_uuid_data(bytes: &[u8], keep_uuid_data: bool) -> Result<PlistValue> {
    ensure!(
        bytes.len() <= MAX_PLIST_BYTES,
        "plist is {} bytes, above the {MAX_PLIST_BYTES}-byte limit",
        bytes.len()
    );
    let end = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |last| last + 1);
    let mut parser = Parser {
        bytes: &bytes[..end],
        position: 0,
        values: 0,
        ids: HashMap::new(),
        keep_uuid_data,
    };
    // Skip to the root value: the optional `plist` element wraps it.
    loop {
        match parser.token()? {
            Token::Open {
                name: "plist",
                empty: false,
                ..
            } => {
                let value = parser.value_from_next(0)?;
                loop {
                    match parser.token()? {
                        Token::Close("plist") => return Ok(value),
                        Token::Text(text) if text.trim().is_empty() => continue,
                        _ => bail!("plist element holds more than one root value"),
                    }
                }
            }
            Token::Open {
                name,
                attributes,
                empty,
            } => return parser.value(name, attributes, empty, 0),
            Token::Text(text) if text.trim().is_empty() => continue,
            Token::Text(_) => bail!("text outside the plist root"),
            Token::Close(_) => bail!("unexpected closing tag"),
            Token::End => bail!("plist has no root value"),
        }
    }
}

impl<'a> Parser<'a> {
    fn count(&mut self) -> Result<()> {
        self.values += 1;
        ensure!(
            self.values <= MAX_VALUES,
            "plist has more than {MAX_VALUES} values"
        );
        Ok(())
    }

    fn value_from_next(&mut self, depth: usize) -> Result<PlistValue> {
        loop {
            match self.token()? {
                Token::Open {
                    name,
                    attributes,
                    empty,
                } => return self.value(name, attributes, empty, depth),
                Token::Text(text) if text.trim().is_empty() => continue,
                Token::Text(_) => bail!("unexpected text where a plist value belongs"),
                Token::Close(_) => bail!("unexpected closing tag"),
                Token::End => bail!("plist ends inside a value"),
            }
        }
    }

    fn value(
        &mut self,
        name: &str,
        attributes: Vec<(&str, String)>,
        empty: bool,
        depth: usize,
    ) -> Result<PlistValue> {
        ensure!(depth < MAX_DEPTH, "plist nesting exceeds {MAX_DEPTH}");
        self.count()?;
        let attribute = |key: &str| {
            attributes
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.clone())
        };
        if let Some(reference) = attribute("IDREF") {
            if !empty {
                self.expect_close(name)?;
            }
            let Some(value) = self.ids.get(&reference) else {
                bail!("IDREF names no earlier ID");
            };
            // A shared value is cloned: count its size against the budget
            // so repeated references to a large value cannot amplify work.
            let size = clone_weight(value, depth)?;
            self.values = self.values.saturating_add(size);
            ensure!(
                self.values <= MAX_VALUES,
                "plist references expand past {MAX_VALUES} values"
            );
            return Ok(value.clone());
        }
        let value = match name {
            "dict" => {
                let mut entries = Vec::new();
                if !empty {
                    loop {
                        match self.token()? {
                            Token::Close("dict") => break,
                            Token::Open {
                                name: "key", empty, ..
                            } => {
                                let key = if empty {
                                    String::new()
                                } else {
                                    self.text_until("key")?
                                };
                                ensure!(key.len() <= MAX_KEY_BYTES, "plist key is too long");
                                let value = self.value_from_next(depth + 1)?;
                                entries.push((key, value));
                            }
                            Token::Text(text) if text.trim().is_empty() => {}
                            _ => bail!("dict entry is not a key followed by a value"),
                        }
                    }
                }
                PlistValue::Dict(entries)
            }
            "array" => {
                let mut values = Vec::new();
                if !empty {
                    loop {
                        match self.token()? {
                            Token::Close("array") => break,
                            Token::Open {
                                name,
                                attributes,
                                empty,
                            } => values.push(self.value(name, attributes, empty, depth + 1)?),
                            Token::Text(text) if text.trim().is_empty() => {}
                            _ => bail!("malformed array"),
                        }
                    }
                }
                PlistValue::Array(values)
            }
            "string" => PlistValue::String(if empty {
                String::new()
            } else {
                self.text_until("string")?
            }),
            "integer" => {
                ensure!(!empty, "empty integer");
                let text = self.text_until("integer")?;
                PlistValue::Integer(parse_integer(text.trim())?)
            }
            "true" | "false" => {
                if !empty {
                    self.expect_close(name)?;
                }
                PlistValue::Bool(name == "true")
            }
            "data" if empty => PlistValue::Data(0),
            "data" => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let text = self.text_until("data")?;
                let encoded = text.trim();
                let mut uuid = [0; 16];
                if self.keep_uuid_data
                    && encoded.len() == 24
                    && matches!(STANDARD.decode_slice(encoded, &mut uuid), Ok(16))
                {
                    PlistValue::Data16(uuid)
                } else {
                    PlistValue::Data(encoded.len())
                }
            }
            "date" | "real" => PlistValue::Other(if empty {
                String::new()
            } else {
                self.text_until(name)?
            }),
            _ => bail!("unsupported plist element"),
        };
        if let Some(id) = attribute("ID") {
            ensure!(self.ids.len() < MAX_VALUES, "too many plist IDs");
            // The saved copy is a clone too: nested IDs would otherwise copy
            // each enclosing value once per level.
            self.values = self.values.saturating_add(clone_weight(&value, depth)?);
            ensure!(
                self.values <= MAX_VALUES,
                "plist IDs copy past {MAX_VALUES} values"
            );
            self.ids.insert(id, value.clone());
        }
        Ok(value)
    }

    fn expect_close(&mut self, name: &str) -> Result<()> {
        match self.token()? {
            Token::Close(close) if close == name => Ok(()),
            _ => bail!("expected matching closing tag"),
        }
    }

    fn text_until(&mut self, name: &str) -> Result<String> {
        let mut text = String::new();
        loop {
            match self.token()? {
                Token::Text(part) => text.push_str(&part),
                Token::Close(close) if close == name => return Ok(text),
                _ => bail!("<{name}> holds markup"),
            }
        }
    }

    fn token(&mut self) -> Result<Token<'a>> {
        loop {
            let rest = &self.bytes[self.position..];
            if rest.is_empty() {
                return Ok(Token::End);
            }
            if rest[0] != b'<' {
                let end = rest.iter().position(|&b| b == b'<').unwrap_or(rest.len());
                self.position += end;
                return Ok(Token::Text(unescape(&rest[..end])?));
            }
            if rest.starts_with(b"<?") {
                self.skip_past(b"?>")?;
                continue;
            }
            if rest.starts_with(b"<!--") {
                self.skip_past(b"-->")?;
                continue;
            }
            if rest.starts_with(b"<![CDATA[") {
                let start = self.position + 9;
                self.skip_past(b"]]>")?;
                let text = std::str::from_utf8(&self.bytes[start..self.position - 3])?;
                return Ok(Token::Text(text.to_owned()));
            }
            if rest.starts_with(b"<!") {
                self.skip_past(b">")?;
                continue;
            }
            let Some(close) = rest.iter().position(|&b| b == b'>') else {
                bail!("unterminated tag");
            };
            let tag = std::str::from_utf8(&rest[1..close])?;
            self.position += close + 1;
            if let Some(name) = tag.strip_prefix('/') {
                return Ok(Token::Close(name.trim()));
            }
            let (tag, empty) = match tag.strip_suffix('/') {
                Some(tag) => (tag, true),
                None => (tag, false),
            };
            let tag = tag.trim();
            let name_end = tag
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(tag.len());
            let name = &tag[..name_end];
            ensure!(!name.is_empty(), "empty tag name");
            let attributes = parse_attributes(&tag[name_end..])?;
            return Ok(Token::Open {
                name,
                attributes,
                empty,
            });
        }
    }

    fn skip_past(&mut self, marker: &[u8]) -> Result<()> {
        let rest = &self.bytes[self.position..];
        let Some(index) = rest
            .windows(marker.len())
            .position(|window| window == marker)
        else {
            bail!("unterminated markup");
        };
        self.position += index + marker.len();
        Ok(())
    }
}

/// Check the subtree at its destination depth before cloning. A chain of
/// sibling IDs can nest far deeper than the XML. Each visited node costs at
/// least one unit of the copy budget, plus one per `WEIGHT_BYTES` of text.
fn clone_weight(value: &PlistValue, depth: usize) -> Result<usize> {
    ensure!(depth < MAX_DEPTH, "plist nesting exceeds {MAX_DEPTH}");
    let text = |text: &str| 1 + text.len() / WEIGHT_BYTES;
    match value {
        PlistValue::Dict(entries) => entries.iter().try_fold(1usize, |sum, (key, value)| {
            Ok(sum
                .saturating_add(text(key))
                .saturating_add(clone_weight(value, depth + 1)?))
        }),
        PlistValue::Array(values) => values.iter().try_fold(1usize, |sum, value| {
            Ok(sum.saturating_add(clone_weight(value, depth + 1)?))
        }),
        PlistValue::String(value) | PlistValue::Other(value) => Ok(text(value)),
        _ => Ok(1),
    }
}

fn parse_attributes(mut text: &str) -> Result<Vec<(&str, String)>> {
    let mut attributes = Vec::new();
    loop {
        text = text.trim_start();
        if text.is_empty() {
            return Ok(attributes);
        }
        ensure!(attributes.len() < 16, "too many attributes");
        let Some(equals) = text.find('=') else {
            bail!("malformed attribute");
        };
        let name = text[..equals].trim();
        let rest = text[equals + 1..].trim_start();
        let quote = rest.chars().next().unwrap_or(' ');
        ensure!(quote == '"' || quote == '\'', "unquoted attribute");
        let Some(end) = rest[1..].find(quote) else {
            bail!("unterminated attribute");
        };
        attributes.push((name, unescape(rest[1..1 + end].as_bytes())?));
        text = &rest[end + 2..];
    }
}

fn unescape(bytes: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(bytes)?;
    if !text.contains('&') {
        return Ok(text.to_owned());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let Some(semi) = rest[amp..].find(';').filter(|&semi| semi <= 12) else {
            bail!("malformed entity");
        };
        let entity = &rest[amp + 1..amp + semi];
        let character = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)?
                } else if let Some(decimal) = entity.strip_prefix('#') {
                    decimal.parse()?
                } else {
                    bail!("unknown entity");
                };
                char::from_u32(code).ok_or_else(|| anyhow::anyhow!("invalid character"))?
            }
        };
        out.push(character);
        rest = &rest[amp + semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_integer(text: &str) -> Result<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return Ok(u64::from_str_radix(hex, 16)?);
    }
    if let Some(negative) = text.strip_prefix('-') {
        let magnitude: u64 = negative.parse()?;
        return Ok(magnitude.wrapping_neg());
    }
    Ok(text.parse()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fileset_reader_keeps_validated_uuid_data() {
        let bytes = b"<data>AQEBAQEBAQEBAQEBAQEBAQ==</data>";
        assert_eq!(parse(bytes).unwrap(), PlistValue::Data(24));
        assert_eq!(
            parse_with_uuid_data(bytes, true).unwrap(),
            PlistValue::Data16([1; 16])
        );
    }

    #[test]
    fn parses_prelink_style_ids_and_hex_integers() {
        let text = br#"<?xml version="1.0"?><plist version="1.0"><dict>
            <key>_PrelinkInfoDictionary</key><array>
              <dict><key>CFBundleIdentifier</key><string ID="1">com.example.a</string>
                <key>_PrelinkExecutableLoadAddr</key><integer size="64">0xfffffff007004000</integer>
                <key>Flag</key><true/></dict>
              <dict><key>CFBundleIdentifier</key><string IDREF="1"/>
                <key>N</key><integer>42</integer></dict>
            </array></dict></plist>"#;
        let value = parse(text).unwrap();
        let list = value
            .get("_PrelinkInfoDictionary")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(
            list[0].get("_PrelinkExecutableLoadAddr").unwrap().as_u64(),
            Some(0xffff_fff0_0700_4000)
        );
        assert_eq!(
            list[1].get("CFBundleIdentifier").unwrap().as_str(),
            Some("com.example.a")
        );
        assert_eq!(list[1].get("N").unwrap().as_u64(), Some(42));
        assert_eq!(list[0].get("Flag"), Some(&PlistValue::Bool(true)));
    }

    #[test]
    fn accepts_whitespace_around_the_root_like_apple_plists() {
        let text =
            b"<?xml version=\"1.0\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
            \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\
            \t<key>A</key>\n\t<integer>9223372036854775807</integer>\n</dict>\n</plist>\n";
        let value = parse(text).unwrap();
        assert_eq!(value.get("A").unwrap().as_u64(), Some(i64::MAX as u64));
    }

    #[test]
    fn rejects_dangling_reference_and_deep_nesting() {
        assert!(parse(b"<plist><string IDREF=\"9\"/></plist>").is_err());
        let deep = "<array>".repeat(200) + &"</array>".repeat(200);
        assert!(parse(deep.as_bytes()).is_err());
        assert!(parse(b"<plist><dict><key>a</key></dict></plist>").is_err());
    }

    #[test]
    fn depth_limit_counts_expanded_references() {
        // The root, initial array, dict and flag account for four levels.
        // Each sibling wraps the previous array without nesting the XML.
        let mut text =
            String::from("<array><array ID='0'><dict><key>flag</key><true/></dict></array>");
        for id in 1..=60 {
            text.push_str(&format!(
                "<array ID='{id}'><array IDREF='{}'/><false/></array>",
                id - 1
            ));
        }
        assert!(parse(format!("{text}</array>").as_bytes()).is_ok());
        // The last wrapper has no ID. Checking only when saving an ID
        // would allow this 65-level tree into the returned value.
        text.push_str("<array><array IDREF='60'/></array></array>");
        let error = parse(text.as_bytes()).unwrap_err().to_string();
        assert!(error.contains("nesting exceeds 64"), "{error}");
    }

    #[test]
    fn diagnostics_do_not_echo_untrusted_names_or_references() {
        let name = "MARKER".repeat(1024);
        for (text, reason) in [
            (format!("</{name}>"), "unexpected closing tag"),
            (format!("<plist></{name}>"), "unexpected closing tag"),
            (format!("<{name}/>"), "unsupported plist element"),
            (
                format!("<array IDREF='{name}'/>"),
                "IDREF names no earlier ID",
            ),
            (
                format!("<{name} IDREF='0'></bad>"),
                "expected matching closing tag",
            ),
            (String::from("<string>&MARKER;</string>"), "unknown entity"),
        ] {
            let error = format!("{:#}", parse(text.as_bytes()).unwrap_err());
            assert!(error.contains(reason));
            assert!(error.len() < 128 && !error.contains("MARKER"));
        }
    }

    /// One 1 MiB string referenced 100,000 times would clone 100 GiB; the
    /// reference budget counts its bytes and fails the parse instead.
    #[test]
    fn references_to_a_large_string_are_charged_by_size() {
        let mut text = String::from("<array><string ID=\"1\">");
        text.push_str(&"x".repeat(1 << 20));
        text.push_str("</string>");
        text.push_str(&"<string IDREF=\"1\"/>".repeat(100_000));
        text.push_str("</array>");
        let error = parse(text.as_bytes()).unwrap_err().to_string();
        assert!(error.contains("references expand"), "{error}");
        // A few references to the same string still parse.
        let small = "<array><string ID=\"1\">abc</string>".to_owned()
            + &"<string IDREF=\"1\"/>".repeat(3)
            + "</array>";
        let value = parse(small.as_bytes()).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 4);
    }

    #[test]
    fn unescapes_entities() {
        let value = parse(b"<string>a&lt;b&amp;&#x41;</string>").unwrap();
        assert_eq!(value.as_str(), Some("a<b&A"));
    }
}
