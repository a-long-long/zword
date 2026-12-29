//! Field types of [`super::InstructionRecord`] that keep the common case off
//! the heap. Each serializes exactly as the `String` or `Vec<u64>` field it
//! replaced, so artifacts, IDs and exports do not change.
//!
//! - [`RecordBytes`] holds the original bytes inline (up to 16, every
//!   instruction of every supported architecture) and spells them as
//!   lower-case hexadecimal only when serialized or asked for text.
//! - [`Flow`] holds an analyzer flow label as a `&'static str`; a label
//!   outside the known set (from a stored graph) keeps its own `String`.
//! - [`Successors`] holds up to two successors inline.

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use smallvec::SmallVec;

/// Instruction-level and block-level successor addresses. Up to two live
/// inline; a resolved jump table spills to the heap.
pub type Successors = SmallVec<[u64; 2]>;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const INLINE_BYTES: usize = 16;

/// The original file bytes of one instruction. Serialized, displayed and
/// compared as text in lower-case hexadecimal, the form the field had as a
/// `String`.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct RecordBytes(SmallVec<[u8; INLINE_BYTES]>);

impl RecordBytes {
    pub fn new(bytes: &[u8]) -> Self {
        Self(SmallVec::from_slice(bytes))
    }

    /// Parses hexadecimal text of either case; `None` if it is not an even
    /// number of hexadecimal digits.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if !digits.len().is_multiple_of(2) {
            return None;
        }
        let mut bytes = SmallVec::with_capacity(digits.len() / 2);
        for pair in digits.chunks_exact(2) {
            bytes.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
        }
        Some(Self(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The number of bytes (half the length of the hexadecimal text).
    pub fn byte_len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The lower-case hexadecimal text, without a heap allocation for an
    /// instruction of up to 16 bytes.
    pub fn as_str(&self) -> HexText {
        HexText::new(&self.0)
    }

    /// The lower-case hexadecimal text as an owned `String`.
    pub fn to_hex(&self) -> String {
        super::hex(&self.0)
    }

    /// Copies the bytes that fit into `buffer` and returns the full byte
    /// count, as [`crate::ir::decode_hex_into`] does for valid text.
    pub fn copy_into(&self, buffer: &mut [u8]) -> usize {
        let count = self.0.len().min(buffer.len());
        buffer[..count].copy_from_slice(&self.0[..count]);
        self.0.len()
    }
}

impl RecordBytes {
    /// Whether `text` is exactly the lower-case hexadecimal text of these
    /// bytes, as comparing the `String` field to it did.
    fn spells(&self, text: &str) -> bool {
        let digits = text.as_bytes();
        digits.len() == 2 * self.0.len()
            && digits
                .chunks_exact(2)
                .zip(self.0.iter())
                .all(|(pair, byte)| {
                    pair[0] == HEX_DIGITS[usize::from(byte >> 4)]
                        && pair[1] == HEX_DIGITS[usize::from(byte & 0x0f)]
                })
    }
}

impl PartialEq<str> for RecordBytes {
    fn eq(&self, other: &str) -> bool {
        self.spells(other)
    }
}

impl PartialEq<&str> for RecordBytes {
    fn eq(&self, other: &&str) -> bool {
        self.spells(other)
    }
}

impl PartialEq<String> for RecordBytes {
    fn eq(&self, other: &String) -> bool {
        self.spells(other)
    }
}

impl PartialEq<RecordBytes> for String {
    fn eq(&self, other: &RecordBytes) -> bool {
        other.spells(self)
    }
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for RecordBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

impl fmt::Debug for RecordBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.as_str(), f)
    }
}

impl Serialize for RecordBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_str())
    }
}

impl<'de> Deserialize<'de> for RecordBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HexVisitor;
        impl Visitor<'_> for HexVisitor {
            type Value = RecordBytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("instruction bytes as hexadecimal text")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
                RecordBytes::from_hex(text)
                    .ok_or_else(|| E::custom("instruction bytes are not hexadecimal text"))
            }
        }
        deserializer.deserialize_str(HexVisitor)
    }
}

/// Lower-case hexadecimal text of [`RecordBytes`], on the stack for up
/// to 16 bytes. It dereferences to `str` and is deliberately not `Clone`,
/// so `bytes.as_str().to_owned()` still makes a `String`.
pub struct HexText(HexStorage);

enum HexStorage {
    Inline {
        digits: [u8; 2 * INLINE_BYTES],
        len: u8,
    },
    Heap(String),
}

impl HexText {
    fn new(bytes: &[u8]) -> Self {
        if bytes.len() > INLINE_BYTES {
            return Self(HexStorage::Heap(super::hex(bytes)));
        }
        let mut digits = [0; 2 * INLINE_BYTES];
        for (pair, byte) in digits.chunks_exact_mut(2).zip(bytes) {
            pair[0] = HEX_DIGITS[usize::from(byte >> 4)];
            pair[1] = HEX_DIGITS[usize::from(byte & 0x0f)];
        }
        Self(HexStorage::Inline {
            digits,
            len: (2 * bytes.len()) as u8,
        })
    }
}

impl HexText {
    /// The digits, without the check that they are text.
    pub(crate) fn digits(&self) -> &[u8] {
        match &self.0 {
            HexStorage::Inline { digits, len } => &digits[..usize::from(*len)],
            HexStorage::Heap(text) => text.as_bytes(),
        }
    }
}

impl Deref for HexText {
    type Target = str;
    fn deref(&self) -> &str {
        match &self.0 {
            HexStorage::Inline { digits, len } => {
                std::str::from_utf8(&digits[..usize::from(*len)]).unwrap_or_default()
            }
            HexStorage::Heap(text) => text,
        }
    }
}

impl PartialEq<&str> for HexText {
    fn eq(&self, other: &&str) -> bool {
        **self == **other
    }
}

impl PartialEq<str> for HexText {
    fn eq(&self, other: &str) -> bool {
        **self == *other
    }
}

impl fmt::Display for HexText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

impl fmt::Debug for HexText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// Inputs [`crate::ir::decode_hex`] and [`crate::ir::decode_hex_into`]
/// accept: hexadecimal text, or instruction bytes already decoded.
pub(crate) trait HexArg {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize>;
    fn decode(self) -> Option<Vec<u8>>;
}

impl HexArg for &str {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize> {
        self.as_bytes().decode_into(buffer)
    }

    fn decode(self) -> Option<Vec<u8>> {
        self.as_bytes().decode()
    }
}

/// The digits as bytes: anything that is no digit has no value.
impl HexArg for &[u8] {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize> {
        if !self.len().is_multiple_of(2) {
            return None;
        }
        for (index, pair) in self.chunks_exact(2).enumerate() {
            let byte = decode_hex_pair(pair)?;
            if let Some(output) = buffer.get_mut(index) {
                *output = byte;
            }
        }
        Some(self.len() / 2)
    }

    fn decode(self) -> Option<Vec<u8>> {
        if !self.len().is_multiple_of(2) {
            return None;
        }
        let mut bytes = Vec::with_capacity(self.len() / 2);
        for pair in self.chunks_exact(2) {
            bytes.push(decode_hex_pair(pair)?);
        }
        Some(bytes)
    }
}

impl HexArg for &String {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize> {
        self.as_str().decode_into(buffer)
    }

    fn decode(self) -> Option<Vec<u8>> {
        self.as_str().decode()
    }
}

impl HexArg for &RecordBytes {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize> {
        Some(self.copy_into(buffer))
    }

    fn decode(self) -> Option<Vec<u8>> {
        Some(self.0.to_vec())
    }
}

impl HexArg for HexText {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize> {
        self.digits().decode_into(buffer)
    }

    fn decode(self) -> Option<Vec<u8>> {
        self.digits().decode()
    }
}

impl HexArg for &HexText {
    fn decode_into(self, buffer: &mut [u8]) -> Option<usize> {
        self.digits().decode_into(buffer)
    }

    fn decode(self) -> Option<Vec<u8>> {
        self.digits().decode()
    }
}

fn decode_hex_pair(pair: &[u8]) -> Option<u8> {
    let hi = (pair[0] as char).to_digit(16)?;
    let lo = (pair[1] as char).to_digit(16)?;
    Some(((hi << 4) | lo) as u8)
}

/// Flow labels the analyzer and its passes write. A deserialized label in
/// this list borrows the static spelling.
const KNOWN_FLOWS: &[&str] = &[
    "next",
    "call",
    "indirect_call",
    "conditional_branch",
    "branch",
    "indirect_branch",
    "return",
    "trap",
    "transaction",
    "thumb_it",
    "thumb_it_invalid",
    "thumb_it_conflict",
    "opaque",
    "invalid",
    "mips_delay_end",
    "sparc_delay_end",
];

/// An instruction's flow label. Compares, dereferences, displays and
/// serializes as the `str` it spells.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Flow(Cow<'static, str>);

impl Flow {
    pub const fn from_static(label: &'static str) -> Self {
        Self(Cow::Borrowed(label))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn interned(label: &str) -> Option<Self> {
        KNOWN_FLOWS
            .iter()
            .find(|known| **known == label)
            .map(|known| Self::from_static(known))
    }
}

impl Default for Flow {
    fn default() -> Self {
        Self::from_static("")
    }
}

impl From<&'static str> for Flow {
    fn from(label: &'static str) -> Self {
        Self::from_static(label)
    }
}

impl From<String> for Flow {
    fn from(label: String) -> Self {
        Self::interned(&label).unwrap_or(Self(Cow::Owned(label)))
    }
}

impl From<Flow> for String {
    fn from(flow: Flow) -> Self {
        flow.0.into_owned()
    }
}

impl Deref for Flow {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Flow {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for Flow {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for Flow {
    fn eq(&self, other: &str) -> bool {
        *self.0 == *other
    }
}

impl PartialEq<&str> for Flow {
    fn eq(&self, other: &&str) -> bool {
        *self.0 == **other
    }
}

impl PartialEq<String> for Flow {
    fn eq(&self, other: &String) -> bool {
        *self.0 == **other
    }
}

impl PartialEq<Flow> for &str {
    fn eq(&self, other: &Flow) -> bool {
        **self == *other.0
    }
}

impl PartialEq<Flow> for str {
    fn eq(&self, other: &Flow) -> bool {
        *self == *other.0
    }
}

impl PartialEq<Flow> for String {
    fn eq(&self, other: &Flow) -> bool {
        **self == *other.0
    }
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

impl Serialize for Flow {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Flow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FlowVisitor;
        impl Visitor<'_> for FlowVisitor {
            type Value = Flow;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an instruction flow label")
            }
            fn visit_str<E: de::Error>(self, label: &str) -> Result<Self::Value, E> {
                Ok(Flow::interned(label).unwrap_or_else(|| Flow(Cow::Owned(label.to_owned()))))
            }
            fn visit_string<E: de::Error>(self, label: String) -> Result<Self::Value, E> {
                Ok(Flow::from(label))
            }
        }
        deserializer.deserialize_string(FlowVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_serialize_as_the_hex_string_they_replace() {
        for bytes in [
            &[][..],
            &[0xc3],
            &[0x48, 0x8d, 0x05, 0, 0, 0, 0],
            &[0xab; 15],
            &[7; 40],
        ] {
            let field = RecordBytes::new(bytes);
            let text = super::super::hex(bytes);
            assert_eq!(
                serde_json::to_string(&field).unwrap(),
                serde_json::to_string(&text).unwrap()
            );
            assert_eq!(format!("{field}"), text);
            assert_eq!(format!("{field:?}"), format!("{text:?}"));
            assert_eq!(&*field.as_str(), text);
            assert!(field == text.as_str() && field == text && text == field);
            assert!(field != "zz" && field != format!("{text}00"));
            let back: RecordBytes =
                serde_json::from_str(&serde_json::to_string(&text).unwrap()).unwrap();
            assert_eq!(back, field);
            let mut buffer = [0; 4];
            assert_eq!(
                crate::ir::decode_hex_into(&field, &mut buffer),
                Some(bytes.len())
            );
            assert_eq!(
                crate::ir::decode_hex_into(text.as_str(), &mut buffer),
                Some(bytes.len())
            );
            assert_eq!(crate::ir::decode_hex(&field), Some(bytes.to_vec()));
            assert_eq!(crate::ir::decode_hex(field.as_str()), Some(bytes.to_vec()));
        }
        assert!(serde_json::from_str::<RecordBytes>("\"zz\"").is_err());
        assert!(serde_json::from_str::<RecordBytes>("\"abc\"").is_err());
    }

    #[test]
    fn flows_serialize_as_the_string_they_replace() {
        for label in KNOWN_FLOWS.iter().copied().chain(["custom_label"]) {
            let flow: Flow = serde_json::from_str(&serde_json::to_string(label).unwrap()).unwrap();
            assert_eq!(flow, label);
            assert_eq!(
                serde_json::to_string(&flow).unwrap(),
                serde_json::to_string(label).unwrap()
            );
            assert_eq!(format!("{flow:?}"), format!("{label:?}"));
            assert_eq!(Flow::from(label.to_owned()), Flow::from_static(label));
        }
        assert!(matches!(Flow::from("next".to_owned()).0, Cow::Borrowed(_)));
    }

    #[test]
    fn successors_serialize_as_a_vec() {
        let inline: Successors = smallvec::smallvec![1, 2];
        let spilled: Successors = (0..9).collect();
        assert_eq!(
            serde_json::to_string(&inline).unwrap(),
            serde_json::to_string(&vec![1u64, 2]).unwrap()
        );
        assert_eq!(
            serde_json::to_string(&spilled).unwrap(),
            serde_json::to_string(&(0..9).collect::<Vec<u64>>()).unwrap()
        );
    }
}
