// theme-lint: 0
//! One module per pane. Views read [`crate::model::AppState`] and return
//! actions; they never call the server.

pub mod agents_panel;
pub mod annotation;
pub mod autoscroll;
pub mod calls;
pub mod changes;
pub mod classes;
pub mod debug;
pub mod diff;
pub mod disassembly;
pub mod document_retry;
pub mod file_summary;
pub mod files_sidebar;
pub mod find;
pub mod firmware;
pub mod flow;
pub mod function_list;
pub mod global_card;
pub mod globals;
pub mod graph;
pub mod hex;
pub mod inspection;
pub mod pseudocode;
pub mod semantic;
pub mod settings;
pub mod status_bar;
pub mod style;
pub mod tab_strip;
pub mod types;
pub mod xrefs;
