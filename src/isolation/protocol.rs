//! Parent-worker messages: one JSON document per frame, each frame a
//! little-endian `u32` length followed by that many bytes, over the
//! worker's stdin (parent to worker) and stdout (worker to parent).
//!
//! Both sides check the length against a cap before allocating, parse
//! strictly (unknown fields and unknown message types are errors), and
//! treat any violation as the end of the connection. The parent turns a
//! violation into a failed worker and kills it.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Version of these messages; the worker refuses a different one.
pub const VERSION: u32 = 2;
/// Largest parent-to-worker frame: tool arguments are small (the HTTP
/// transport accepts 16 KiB request bodies).
pub const MAX_REQUEST_FRAME: usize = 1024 * 1024;
/// Largest worker-to-parent frame. Tool results are bounded to 3 MiB of
/// text by the server; the text, an optional structured copy and JSON
/// escaping stay well inside this.
pub const MAX_REPLY_FRAME: usize = 32 * 1024 * 1024;

/// Parent to worker.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToWorker {
    /// Sent once, after the parent has placed the worker under its limits.
    Start { version: u32 },
    /// Run one tool call.
    Call {
        id: u64,
        tool: String,
        arguments: Option<Map<String, Value>>,
    },
    /// The caller went away; stop the call if it can stop.
    Cancel { id: u64 },
    /// The worker has been idle: exit if nothing runs in it, background
    /// jobs included. Answered with `Retiring`; the parent closes stdin
    /// after an acceptance and sends nothing else.
    Retire,
    /// Whether anything runs in the worker, background jobs included.
    /// Answered with `Status`; changes nothing.
    Status,
}

/// Worker to parent.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FromWorker {
    /// The worker applied its limits and is ready for calls.
    Ready {
        version: u32,
        pid: u32,
        notes: Vec<String>,
    },
    /// The result of call `id`: an MCP `CallToolResult` document.
    Reply { id: u64, result: Value },
    /// The answer to `Retire`: `accepted` when the worker will exit at the
    /// end of its stdin, refused while a call or a background job runs.
    Retiring { accepted: bool },
    /// The answer to `Status`: `quiescent` when no call and no background
    /// job runs.
    Status { quiescent: bool },
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// A frame length of zero or above the cap.
    Length(u64),
    /// The stream ended inside a frame.
    Truncated,
    /// The frame is not a valid message.
    Malformed(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "pipe error: {error}"),
            Self::Length(length) => write!(formatter, "frame length {length} out of bounds"),
            Self::Truncated => write!(formatter, "stream ended inside a frame"),
            Self::Malformed(message) => write!(formatter, "malformed message: {message}"),
        }
    }
}

/// Write one frame.
pub fn write_frame(writer: &mut impl Write, payload: &[u8], max: usize) -> io::Result<()> {
    if payload.is_empty() || payload.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of {} bytes is out of bounds", payload.len()),
        ));
    }
    writer.write_all(&(payload.len() as u32).to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Read one frame. `Ok(None)` is a clean end of stream between frames.
pub fn read_frame(reader: &mut impl Read, max: usize) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0_u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > max {
        return Err(FrameError::Length(length as u64));
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::Truncated
        } else {
            FrameError::Io(error)
        }
    })?;
    Ok(Some(payload))
}

/// Read and parse one message.
pub fn read_message<T: for<'de> Deserialize<'de>>(
    reader: &mut impl Read,
    max: usize,
) -> Result<Option<T>, FrameError> {
    let Some(payload) = read_frame(reader, max)? else {
        return Ok(None);
    };
    serde_json::from_slice(&payload)
        .map(Some)
        .map_err(|error| FrameError::Malformed(error.to_string()))
}

/// Serialize and write one message.
pub fn write_message(
    writer: &mut impl Write,
    message: &impl Serialize,
    max: usize,
) -> io::Result<()> {
    let payload = serde_json::to_vec(message).map_err(io::Error::other)?;
    write_frame(writer, &payload, max)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn frames_round_trip_and_reject_bad_lengths() {
        let mut bytes = Vec::new();
        let call = ToWorker::Call {
            id: 7,
            tool: "decompile".into(),
            arguments: json!({"path": "a.elf"}).as_object().cloned(),
        };
        write_message(&mut bytes, &call, MAX_REQUEST_FRAME).unwrap();
        let read: ToWorker = read_message(&mut bytes.as_slice(), MAX_REQUEST_FRAME)
            .unwrap()
            .unwrap();
        assert_eq!(read, call);
        assert!(read_frame(&mut [].as_slice(), 16).unwrap().is_none());
        assert!(matches!(
            read_frame(&mut [0, 0, 0, 0].as_slice(), 16),
            Err(FrameError::Length(0))
        ));
        assert!(matches!(
            read_frame(&mut [0xff, 0xff, 0xff, 0xff].as_slice(), 16),
            Err(FrameError::Length(_))
        ));
        assert!(matches!(
            read_frame(&mut [4, 0, 0, 0, b'{'].as_slice(), 16),
            Err(FrameError::Truncated)
        ));
        assert!(matches!(
            read_frame(&mut [1, 0].as_slice(), 16),
            Err(FrameError::Truncated)
        ));
        assert!(write_frame(&mut Vec::new(), &[0; 17], 16).is_err());
    }

    #[test]
    fn messages_parse_strictly() {
        let parse = |text: &str| -> Result<FromWorker, _> {
            let mut bytes = Vec::new();
            write_frame(&mut bytes, text.as_bytes(), MAX_REPLY_FRAME).unwrap();
            read_message::<FromWorker>(&mut bytes.as_slice(), MAX_REPLY_FRAME).map(Option::unwrap)
        };
        assert!(parse(r#"{"type":"reply","id":1,"result":{}}"#).is_ok());
        assert_eq!(
            parse(r#"{"type":"retiring","accepted":false}"#).unwrap(),
            FromWorker::Retiring { accepted: false }
        );
        assert!(matches!(
            parse(r#"{"type":"retiring"}"#),
            Err(FrameError::Malformed(_))
        ));
        let mut bytes = Vec::new();
        write_message(&mut bytes, &ToWorker::Retire, MAX_REQUEST_FRAME).unwrap();
        assert_eq!(&bytes[4..], br#"{"type":"retire"}"#);
        for bad in [
            r#"{"type":"reply","id":1,"result":{},"extra":1}"#,
            r#"{"type":"replies","id":1,"result":{}}"#,
            r#"{"type":"reply","id":-1,"result":{}}"#,
            r#"{"type":"reply","result":{}}"#,
            r#"[1,2]"#,
            "not json",
        ] {
            assert!(matches!(parse(bad), Err(FrameError::Malformed(_))), "{bad}");
        }
    }
}
