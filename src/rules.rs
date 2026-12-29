//! The rules a function is read by: the profile its graph is made under, and
//! the text that is asked for. The two belong together. A plan that asked for
//! the text of one release over the graphs of an earlier one showed functions
//! empty and `complete` that `decompile` shows in full.
//!
//! One-function commands use [`current`]. The plan of a new sweep carries the
//! same request, whatever the input, and takes the graphs that belong to it out
//! of [`releases`]. In 0.2.6 only the kinds that `sweep::common_rules_cpus_026`
//! names did so: every other plan of that release or an earlier one has a request
//! of its own, and is read by the lists in `sweep`.

use crate::analysis::AnalysisProfile;
use crate::decompile::profile::{self, SemanticProfile};

#[derive(Clone, Copy)]
pub(crate) struct Rules {
    pub(crate) graph: AnalysisProfile,
    /// The request. What a function is shown under is this, fitted to its
    /// graph (`profile::for_graph_with_callees`).
    pub(crate) text: &'static SemanticProfile,
}

/// What one-function commands use, and every new plan.
pub(crate) fn current() -> Rules {
    Rules {
        graph: AnalysisProfile::Current,
        text: profile::current(),
    }
}

/// What [`current`] is and was, the newest first: what plans of this version
/// carry, and those of each release before it that shared the rules. A row is the
/// request as its release had it, and the profile that stands since then for what
/// `AnalysisProfile::Current` was in it.
///
/// A release does not go on with the plan of another one, whose names all begin
/// with the version it was made by: it says so (`unsupported`, with `made_by`),
/// and a new plan has to be made. The rows of earlier releases are for plans whose
/// names begin alike, as those of two builds between releases do.
pub(crate) fn releases() -> [Rules; 2] {
    [
        // 0.2.7
        current(),
        // 0.2.6
        Rules {
            graph: AnalysisProfile::PreOutputs027,
            text: profile::before_outputs_027(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The requests that released plans carry. A change of `current` that is not
    /// taken out of the rows of earlier releases fails here. The number of this
    /// release is added on the day it is made, and none is changed after that.
    #[test]
    fn the_request_of_every_release_is_listed() {
        const REQUEST_026: profile::ProfileId = 340_281_717_883_521_661_600_099_696_051_002_257_493;
        let released = [("0.2.6", REQUEST_026, 61)];
        let [newest, earlier @ ..] = releases();
        let listed = earlier.map(|rules| (rules.text.id, rules.text.ir_schema));
        assert_eq!(listed, released.map(|(_, id, schema)| (id, schema)));
        assert_eq!(newest.text.id, current().text.id);
        assert!(newest.graph == AnalysisProfile::Current);
        assert!(earlier[0].graph == AnalysisProfile::PreOutputs027);
    }
}
