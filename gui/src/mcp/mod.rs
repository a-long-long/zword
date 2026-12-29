// theme-lint: 0
//! The MCP boundary to the engine. Nothing outside this module knows the
//! wire format; the rest of the GUI uses the typed requests and replies in
//! [`tools`].

pub mod calls;
pub mod classes;
pub mod client;
pub mod debug;
pub mod diff;
pub mod emulate;
pub mod firmware;
pub mod framing;
pub mod inspection;
pub mod interop;
pub mod types;
pub mod xrefs;

pub mod locate;
pub mod session;
pub mod states;
pub(crate) mod text;
pub mod tools;

pub use client::{CallError, McpClient, McpNotification, ServerConfig};
