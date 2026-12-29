// theme-lint: 0
//! zword-gui: a desktop front end that drives the zword engine only through
//! the `zword-mcp` stdio interface.
//!
//! - [`mcp`]: protocol (framing, client, typed tool requests and replies,
//!   locating the server executable).
//! - [`worker`]: runs MCP calls on background threads and reports events.
//! - [`model`]: application state the views read and the worker updates.
//! - [`views`]: one module per pane.
//! - [`theme`]: the classic look (tokens, palette, fonts, text helpers);
//!   every size and colour comes from here.

mod analysis_job;
pub mod app;
pub mod bookmarks;
pub mod debug;
pub mod debug_expr;
mod file_dialog;
pub mod i18n;
mod import_stage;
pub mod item_menu;
pub mod labels;
pub mod mcp;
pub mod menu;
#[cfg(target_os = "macos")]
mod menu_native;
pub mod model;
mod overview;
mod pane_layout;
pub mod paths;
pub mod pseudo_file;
#[cfg(feature = "qa")]
pub mod qa_script;
mod quick_open;
pub mod rails;
mod remote;
pub mod screenshot;
mod search;
mod session_view;
mod shelf;
pub mod shortcuts;
mod tab;
pub mod tabset;
pub mod theme;
pub mod views;
pub mod worker;
