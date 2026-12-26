//! The rules a function is read by: the profile its graph is made under, and
//! the text that is asked for. The two belong together. A plan that asked for
//! the text of one release over the graphs of an earlier one showed functions
//! empty and `complete` that `decompile` shows in full.
//!
//! One-function commands use [`current`]. The plan of a new sweep of the kinds
//! of input that `sweep::common_rules_cpus` names carries the same request,
//! and takes the graphs that belong to it out of [`releases`]. Every other plan
//! has a request of its own and is read by the lists in `sweep`.

use crate::analysis::AnalysisProfile;
use crate::decompile::profile::{self, SemanticProfile};

#[derive(Clone, Copy)]
pub(crate) struct Rules {
    pub(crate) graph: AnalysisProfile,
    /// The request. What a function is shown under is this, fitted to its
    /// graph (`profile::for_graph_with_callees`).
    pub(crate) text: &'static SemanticProfile,
}

/// What one-function commands use, and the new plans that share their rules.
pub(crate) fn current() -> Rules {
    Rules {
        graph: AnalysisProfile::Current,
        text: profile::current(),
    }
}

/// What [`current`] was in each release whose plans carry it, the newest
/// first. A plan goes on by the rules it began with, so a release that changes
/// `current` adds a row for the release before it: the request as that release
/// had it, and the profile that stands since then for what
/// `AnalysisProfile::Current` was in it. If 0.2.7 has a bit and a profile for
/// its changes, the row of 0.2.6 is `current()` without the bit under
/// `AnalysisProfile::PreOutputs027`. A row stays for good.
pub(crate) fn releases() -> [Rules; 1] {
    [
        // 0.2.6
        current(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The requests that released plans carry. A change of `current` fails
    /// here until the release before it has its row in `releases`. A row is
    /// added here with each of them and never changed.
    #[test]
    fn the_request_of_every_release_is_listed() {
        const REQUEST_026: profile::ProfileId = 340_281_717_883_521_661_600_099_696_051_002_257_493;
        let released = [("0.2.6", REQUEST_026, 61)];
        let listed = releases().map(|rules| (rules.text.id, rules.text.ir_schema));
        assert_eq!(listed, released.map(|(_, id, schema)| (id, schema)));
        assert_eq!(listed[0].0, current().text.id);
        assert!(releases()[0].graph == AnalysisProfile::Current);
    }
}
