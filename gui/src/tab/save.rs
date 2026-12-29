// theme-lint: 0
//! What File > Save Pseudocode… and Save All Pseudocode… save of this tab
//! ([`crate::worker::save`] reads and writes it).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use super::{Tab, function_entry};
use crate::analysis_job::Outcome;
use crate::pseudo_file::{Source, file_stem};
use crate::worker::save::{NOT_ANALYZED, SaveJob, What};

/// A save, but for the file it goes to.
#[derive(Debug)]
pub(crate) struct SaveRequest {
    /// The name the save dialog proposes.
    pub file_name: String,
    source: Source,
    what: What,
    names: HashMap<u64, String>,
}

impl SaveRequest {
    pub(crate) fn job(self, destination: PathBuf) -> SaveJob {
        SaveJob {
            source: self.source,
            what: self.what,
            names: Arc::new(self.names),
            destination,
        }
    }
}

impl Tab {
    /// The open function's pseudocode, or with `all` every function of the
    /// last finished analysis; else why there is nothing to save.
    pub(crate) fn save_request(&self, all: bool) -> Result<SaveRequest, &'static str> {
        const NOTHING: &str = "No file is open in this tab.";
        let binary = self.state.binary.as_ref().ok_or(NOTHING)?;
        let binary_id = self.binary_id().ok_or(NOTHING)?.to_owned();
        let file = self
            .path()
            .and_then(std::path::Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.label());
        let mut names = HashMap::new();
        let (what, stem) = if all {
            let sweep = match &self.analysis_progress {
                Some(progress) if progress.outcome == Outcome::Finished("finished".into()) => {
                    Some(progress.sweep_id.clone())
                }
                Some(_) => return Err(NOT_ANALYZED),
                // Not analyzed in this window: the engine may have one.
                None => None,
            };
            names = binary
                .functions
                .iter()
                .enumerate()
                .map(|(index, row)| (row.address, binary.shown_name(index).to_owned()))
                .collect();
            let of = binary
                .answered_id
                .clone()
                .unwrap_or_else(|| binary_id.clone());
            (What::All { sweep, of }, file.clone())
        } else {
            let view = self.state.view.as_ref().ok_or("No function is open.")?;
            let address = function_entry(view);
            let name = self.address_label(address);
            let stem = format!("{file}-{name}");
            (What::Function { address, name }, stem)
        };
        Ok(SaveRequest {
            file_name: format!("{}.c", file_stem(&stem)),
            source: Source {
                file,
                binary_id,
                digest: binary.source_digest.as_ref().map(super::hex_digest),
                engine: None,
            },
            what,
            names,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis_job::{NOT_FINISHED, Progress};
    use crate::app::LaunchOptions;
    use crate::mcp::tools::{FunctionPage, FunctionRow};
    use crate::worker::Event;

    #[test]
    fn a_request_names_the_file_the_digest_and_the_finished_analysis() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        assert!(tab.save_request(true).is_err(), "nothing is open");
        tab.state.begin_open(PathBuf::from("/bin/ls"), 1);
        tab.state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                binary_id: Some("a".repeat(64)),
                rows: vec![FunctionRow {
                    address: 0x1000,
                    name: Some("main".into()),
                    ..Default::default()
                }],
                ..Default::default()
            },
        });
        tab.state.binary.as_mut().unwrap().source_digest = Some([0xaa; 32]);
        assert_eq!(tab.save_request(false).unwrap_err(), "No function is open.");
        let job = |tab: &Tab| tab.save_request(true).unwrap().job("/x/ls.c".into());
        // Unknown here: the engine is asked for its finished analysis.
        let request = tab.save_request(true).unwrap();
        assert_eq!(request.file_name, "ls.c");
        let saved = job(&tab);
        assert_eq!(saved.source.file, "ls");
        assert_eq!(saved.source.digest, Some("a".repeat(64)));
        assert_eq!(saved.names[&0x1000], "main");
        assert!(matches!(saved.what, What::All { sweep: None, .. }));
        let mut progress = Progress {
            sweep_id: "c".repeat(64),
            outcome: Outcome::Finished("finished".into()),
            counts: None,
            totals: None,
            sample: None,
        };
        tab.analysis_progress = Some(progress.clone());
        assert!(
            matches!(job(&tab).what, What::All { sweep: Some(id), .. } if id == "c".repeat(64))
        );
        progress.outcome = Outcome::Finished(NOT_FINISHED.into());
        tab.analysis_progress = Some(progress);
        assert_eq!(tab.save_request(true).unwrap_err(), NOT_ANALYZED);
    }
}
