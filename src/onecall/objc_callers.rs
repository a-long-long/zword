//! Objective-C message sends as callers of a method implementation.
//!
//! A method's IMP is not called directly: code sends its selector through
//! `objc_msgSend` (or a variant, or an `objc_msgSend$<selector>` stub), and
//! the runtime picks the implementation from the receiver's class. The
//! reference index sees the selector reference load and the call to the
//! runtime, not an edge to the IMP. This module adds those edges for
//! `callers` and `xrefs`, labelled `objc_message_send`:
//!
//! 1. The IMPs at the subject address and their selectors come from the
//!    image's Objective-C metadata (observed).
//! 2. Functions that load one of the selector's selector references, or
//!    call one of its selector stubs, are found in the reference index.
//! 3. Each such function (at most [`MAX_FUNCTIONS`]) is decompiled and its
//!    sends recovered by `decompile::objc_messages`: the selector and what
//!    is known of the receiver.
//! 4. A send of the selector is an edge with confidence
//!    `receiver_class_known` when the receiver's class is known and, by the
//!    class and category tables of the image, the lookup reaches this IMP
//!    (the class or a superclass implements it first, or for `self` a
//!    subclass of the method's class implements it); `selector_only` when
//!    the receiver is unknown, so any implementor of the selector could be
//!    the target. A send whose known class reaches another implementation
//!    is counted as excluded and not listed.
//!
//! Every edge is inferred. The selector reference slots, stub addresses
//! and class tables are the observed anchors.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{Session, brief, hex};
use crate::decompile::objc_messages::{self, MessageSend, Receiver};
use crate::decompile::{callees, calls, pipeline};
use crate::function_index::{Containing, FunctionIndex};
use crate::lookup::{self, QuickOutcome};
use crate::objc::{ClassTarget, ObjcMetadata};
use crate::quick_refs::{RefKind, ReferenceSource};

/// Candidate functions decompiled for one answer.
pub(super) const MAX_FUNCTIONS: usize = 32;
/// Wall time spent decompiling candidates for one answer.
const MAX_ANALYSIS: Duration = Duration::from_secs(20);
/// Reference rows read per selector reference or stub.
const MAX_ROWS_PER_ANCHOR: usize = 4096;
/// Selector references and stubs read per selector.
const MAX_ANCHORS: usize = 64;
/// Sites listed in one answer.
pub(super) const MAX_SITES: usize = 256;
const MAX_SUPERCLASS_DEPTH: usize = crate::objc::MAX_SUPERCLASS_DEPTH;

pub(super) const RECEIVER_CLASS_KNOWN: &str = "receiver_class_known";
pub(super) const SELECTOR_ONLY: &str = "selector_only";

/// One method implementation at the subject address.
#[derive(Debug, Clone)]
struct Implementation {
    class: String,
    category: Option<String>,
    class_method: bool,
    selector: String,
}

impl Implementation {
    fn name(&self) -> String {
        crate::objc::method_name(
            &self.class,
            self.category.as_deref(),
            self.class_method,
            &self.selector,
        )
    }
}

/// One message send that may reach the subject.
#[derive(Debug, Clone)]
pub(super) struct Edge {
    /// The function holding the send, by index ordinal.
    pub function: Option<u32>,
    /// The function's start, or the site when no function holds it.
    pub key: u64,
    pub site: u64,
    pub row: Value,
}

/// The message-send edges to an IMP, and the summary of how they were
/// found.
#[derive(Debug, Clone)]
pub(super) struct Edges {
    pub edges: Vec<Edge>,
    pub summary: Value,
    /// Every candidate function was analysed.
    pub complete: bool,
}

/// What the class tables say a lookup reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    Found(u64),
    /// No class in the chain implements the selector.
    Absent,
    /// The chain leaves the image (an imported or unresolved superclass)
    /// before an implementation is found.
    Outside,
}

struct Classes<'a> {
    objc: &'a ObjcMetadata,
    by_name: HashMap<&'a str, usize>,
}

impl<'a> Classes<'a> {
    fn new(objc: &'a ObjcMetadata) -> Self {
        let mut by_name = HashMap::new();
        for (position, class) in objc.classes.iter().enumerate() {
            if let Some(name) = class.name.as_deref() {
                by_name.entry(name).or_insert(position);
            }
        }
        Self { objc, by_name }
    }

    /// The IMP `name` itself has for the selector: a category's (which the
    /// runtime attaches in front of the class's own list) or the class's.
    fn own(&self, name: &str, class_method: bool, selector: &str) -> Option<u64> {
        let pick = |group: &'a crate::objc::MethodGroup| {
            let list = if class_method {
                &group.class
            } else {
                &group.instance
            };
            list.iter()
                .find(|method| method.selector == selector)
                .and_then(|method| method.imp)
        };
        self.objc
            .categories
            .iter()
            .filter(|category| category.class.name() == Some(name))
            .find_map(|category| pick(&category.methods))
            .or_else(|| {
                self.by_name
                    .get(name)
                    .and_then(|&index| pick(&self.objc.classes[index].methods))
            })
    }

    /// The superclass of a class of the image: `Ok(Some(name))`, `Ok(None)`
    /// for a root class, `Err(())` when it is not in the image.
    fn superclass(&self, name: &str) -> Result<Option<&'a str>, ()> {
        let index = *self.by_name.get(name).ok_or(())?;
        match &self.objc.classes[index].superclass {
            ClassTarget::Local { name, .. } => name.as_deref().map(Some).ok_or(()),
            ClassTarget::Null => Ok(None),
            ClassTarget::OtherImage { .. }
            | ClassTarget::Imported { .. }
            | ClassTarget::Unresolved { .. } => Err(()),
        }
    }

    /// The method lookup of `objc_msgSend` from class `start`.
    fn lookup(&self, start: &str, class_method: bool, selector: &str) -> Lookup {
        let mut name = start;
        for _ in 0..MAX_SUPERCLASS_DEPTH {
            if let Some(imp) = self.own(name, class_method, selector) {
                return Lookup::Found(imp);
            }
            match self.superclass(name) {
                Ok(Some(next)) => name = next,
                Ok(None) => {
                    // A root metaclass's superclass is the root class: a
                    // class method lookup ends in its instance methods.
                    return if class_method {
                        self.own(name, false, selector)
                            .map_or(Lookup::Absent, Lookup::Found)
                    } else {
                        Lookup::Absent
                    };
                }
                Err(()) => return Lookup::Outside,
            }
        }
        Lookup::Outside
    }

    /// Whether `class` is a strict subclass of `of` by the image's tables.
    fn is_subclass(&self, class: &str, of: &str) -> bool {
        let mut name = class;
        for _ in 0..MAX_SUPERCLASS_DEPTH {
            match self.superclass(name) {
                Ok(Some(next)) if next == of => return true,
                Ok(Some(next)) => name = next,
                _ => return false,
            }
        }
        false
    }
}

/// How a send relates to one implementation: an edge with its confidence,
/// or excluded by the receiver's class.
fn classify(
    classes: &Classes<'_>,
    imp: u64,
    implementation: &Implementation,
    send: &MessageSend,
) -> Option<(&'static str, String)> {
    let reached = |lookup: Lookup, how: &str| match lookup {
        Lookup::Found(found) if found == imp => Some((RECEIVER_CLASS_KNOWN, how.to_owned())),
        Lookup::Found(_) | Lookup::Absent => None,
        Lookup::Outside => Some((
            SELECTOR_ONLY,
            "the receiver's superclass chain leaves the image before an implementation".to_owned(),
        )),
    };
    match &send.receiver {
        Receiver::Unknown => Some((
            SELECTOR_ONLY,
            "receiver class unknown: any implementor of the selector".to_owned(),
        )),
        // A class object's lookup is its class methods (ending in the root
        // class's instance methods, which `lookup` covers).
        Receiver::ClassObject { class, .. } => reached(
            classes.lookup(class, true, &send.selector),
            &format!("class method lookup from {class}"),
        ),
        // An allocated instance is of exactly the class, unless a class of
        // the image in its chain overrides allocation (a class cluster can
        // return an instance of another class).
        Receiver::Allocated { class, .. } => {
            if implementation.class_method {
                return None;
            }
            let overrides = ["alloc", "allocWithZone:"]
                .iter()
                .any(|selector| matches!(classes.lookup(class, true, selector), Lookup::Found(_)));
            if overrides {
                return Some((
                    SELECTOR_ONLY,
                    format!("{class} or a superclass in the image overrides +alloc"),
                ));
            }
            reached(
                classes.lookup(class, false, &send.selector),
                &format!("instance method lookup from {class}, the allocated class"),
            )
        }
        Receiver::SelfOf {
            class,
            class_method,
        } => {
            if *class_method != implementation.class_method {
                return None;
            }
            match classes.lookup(class, *class_method, &send.selector) {
                Lookup::Found(found) if found == imp => Some((
                    RECEIVER_CLASS_KNOWN,
                    format!("lookup from {class}, the class of self"),
                )),
                lookup => {
                    if classes.is_subclass(&implementation.class, class) {
                        Some((
                            RECEIVER_CLASS_KNOWN,
                            format!(
                                "self may be a {}, a subclass of {class}",
                                implementation.class
                            ),
                        ))
                    } else {
                        reached(lookup, "")
                    }
                }
            }
        }
        Receiver::Super {
            class,
            class_method,
        } => {
            if *class_method != implementation.class_method {
                return None;
            }
            match classes.superclass(class) {
                Ok(Some(superclass)) => reached(
                    classes.lookup(superclass, *class_method, &send.selector),
                    &format!("super lookup from {superclass}, the superclass of {class}"),
                ),
                Ok(None) => None,
                Err(()) => Some((
                    SELECTOR_ONLY,
                    format!("the superclass of {class} is not in the image"),
                )),
            }
        }
    }
}

fn implementations(objc: &ObjcMetadata, imp: u64) -> Vec<Implementation> {
    let mut out = Vec::new();
    let mut push = |class: &str, category: Option<&str>, group: &crate::objc::MethodGroup| {
        for (class_method, list) in [(false, &group.instance), (true, &group.class)] {
            for method in list.iter().filter(|method| method.imp == Some(imp)) {
                out.push(Implementation {
                    class: class.to_owned(),
                    category: category.map(str::to_owned),
                    class_method,
                    selector: method.selector.clone(),
                });
            }
        }
    };
    for class in &objc.classes {
        if let Some(name) = class.name.as_deref() {
            push(name, None, &class.methods);
        }
    }
    for category in &objc.categories {
        if let Some(name) = category.class.name() {
            push(name, category.name.as_deref(), &category.methods);
        }
    }
    out
}

/// A decompiled candidate: its sends, or why it has none.
fn analyse(
    session: &Session<'_>,
    entry: u64,
    names: &callees::CalleeNames,
) -> Result<(Vec<MessageSend>, usize), String> {
    let outcome = lookup::decompile_at_keeping(session.root, session.binary_id, entry, 1, || {
        Ok(match session.image()? {
            Ok((_, image)) => Ok(image.clone()),
            Err(message) => Err(message.clone()),
        })
    });
    let (quick, kept) = match outcome {
        Ok((QuickOutcome::Decompiled(quick), kept)) => (*quick, kept),
        Ok((QuickOutcome::Unsupported { message, .. }, _)) => return Err(message),
        Err(error) => return Err(format!("{error:#}")),
    };
    let output = match kept {
        Some(output) => output,
        None => {
            let (graph, _) = crate::store::load_function_graph(
                session.root,
                session.binary_id,
                quick.address,
                Some(&quick.graph.artifact_id),
                65_536,
                4_096,
            )
            .map_err(|error| format!("{error:#}"))?;
            pipeline::run_owned_with(graph, &pipeline::Context::current(), names)
        }
    };
    let pipeline::SsaDocument::Pruned(ssa) = output.ssa else {
        return Err("no SSA value graph for this function".to_owned());
    };
    let table = match output.emitted {
        Some(emitted) => emitted.calls,
        None => calls::recover(&ssa.function, names),
    };
    Ok(objc_messages::sends(&ssa.function, &table, names))
}

/// The message-send edges to the IMP at `imp`, or `None` when the image
/// has no Objective-C metadata naming an IMP there.
pub(super) fn edges(
    session: &Session<'_>,
    index: &FunctionIndex,
    refs: &dyn ReferenceSource,
    imp: u64,
) -> Option<Edges> {
    if index.header.format != "macho" {
        return None;
    }
    let image = match session.image().ok()? {
        Ok((_, image)) => image.clone(),
        Err(_) => return None,
    };
    let parsed = crate::macho_meta_query::for_binary(session.binary_id, &image);
    let Ok(Some(md)) = parsed.as_ref() else {
        return None;
    };
    let objc = &md.objc;
    let found = implementations(objc, imp);
    if found.is_empty() {
        return None;
    }
    let classes = Classes::new(objc);
    let selectors: BTreeSet<&str> = found.iter().map(|i| i.selector.as_str()).collect();

    // Candidate functions: those that load a selector reference of one of
    // the selectors or call one of its stubs.
    let mut candidates: BTreeMap<u64, Option<u32>> = BTreeMap::new();
    let mut anchors = 0;
    let mut anchors_truncated = false;
    let mut rows_truncated = false;
    let mut add_rows = |anchor: u64, transfers_only: bool| {
        let (total, rows) = refs.references_to(anchor, anchor + 1, 0, MAX_ROWS_PER_ANCHOR);
        rows_truncated |= total > rows.len();
        for row in rows {
            if transfers_only && !matches!(row.kind, RefKind::Call | RefKind::Jump) {
                continue;
            }
            let (key, ordinal) = match row.function {
                Some(ordinal) => (index.function(ordinal as usize).address, Some(ordinal)),
                None => match index.containing(row.source) {
                    Containing::Inside(function) => {
                        (function.address, Some(function.ordinal as u32))
                    }
                    _ => continue,
                },
            };
            candidates.entry(key).or_insert(ordinal);
        }
    };
    for selector in &selectors {
        let slots = objc
            .selrefs
            .iter()
            .filter(|(_, held)| held.as_str() == *selector)
            .map(|(slot, _)| (*slot, false));
        let stubs = objc
            .stubs
            .iter()
            .filter(|stub| stub.selector.as_deref() == Some(*selector))
            .map(|stub| (stub.address, true));
        for (anchor, transfers_only) in slots.chain(stubs) {
            if anchors >= MAX_ANCHORS {
                anchors_truncated = true;
                break;
            }
            anchors += 1;
            add_rows(anchor, transfers_only);
        }
    }

    let names = {
        let image = session.opened.get().and_then(|opened| opened.as_ref().ok());
        callees::for_binary(
            session.root,
            session.binary_id,
            image.map(|(_, image)| image.as_ref()),
        )
    };
    let started = Instant::now();
    let mut edges = Vec::new();
    let mut known = 0usize;
    let mut selector_only = 0usize;
    let mut excluded = 0usize;
    let mut other_selector_sends = 0usize;
    let mut unresolved_sends = 0usize;
    let mut analysed = 0usize;
    let mut failed: Vec<Value> = Vec::new();
    let mut skipped = 0usize;
    for (&key, &ordinal) in &candidates {
        if analysed >= MAX_FUNCTIONS || started.elapsed() > MAX_ANALYSIS {
            skipped += 1;
            continue;
        }
        analysed += 1;
        let (sends, unresolved) = match analyse(session, key, &names) {
            Ok(found) => found,
            Err(message) => {
                if failed.len() < 8 {
                    failed.push(json!({"function": hex(key), "message": message}));
                }
                continue;
            }
        };
        unresolved_sends += unresolved;
        for send in &sends {
            if !selectors.contains(send.selector.as_str()) {
                other_selector_sends += 1;
                continue;
            }
            // The first implementation the send may reach decides its row.
            let decided = found
                .iter()
                .filter(|implementation| implementation.selector == send.selector)
                .find_map(|implementation| {
                    classify(&classes, imp, implementation, send)
                        .map(|(confidence, basis)| (implementation, confidence, basis))
                });
            let Some((implementation, confidence, basis)) = decided else {
                excluded += 1;
                continue;
            };
            if confidence == RECEIVER_CLASS_KNOWN {
                known += 1;
            } else {
                selector_only += 1;
            }
            let function = ordinal.map(|ordinal| index.function(ordinal as usize));
            let mut receiver = json!({ "kind": send.receiver.label() });
            if let Some(class) = send.receiver.class() {
                receiver["class"] = json!(class);
            }
            match &send.receiver {
                Receiver::ClassObject { slot, .. } => {
                    receiver["class_reference"] = json!(hex(*slot));
                }
                Receiver::Allocated {
                    slot, allocator, ..
                } => {
                    receiver["class_reference"] = json!(hex(*slot));
                    receiver["allocator"] = json!(allocator);
                }
                _ => {}
            }
            let mut row = json!({
                "kind": "objc_message_send",
                "via": "objc_message_send",
                "source": hex(send.address),
                "target": hex(imp),
                "function": function.as_ref().map_or(Value::Null, |f| brief(index, f)),
                "runtime_entry": send.entry.name(),
                "selector": send.selector,
                "selector_basis": send.selector_basis.label(),
                "selector_observed": send.selector_basis.observed(),
                "receiver": receiver,
                "implementation": implementation.name(),
                "confidence": confidence,
                "basis": basis,
            });
            if send.tail {
                row["tail_call"] = json!(true);
            }
            edges.push(Edge {
                function: ordinal,
                key,
                site: send.address,
                row,
            });
        }
    }
    edges.sort_by_key(|edge| (edge.site, edge.key));
    let listed = edges.len().min(MAX_SITES);
    let complete = skipped == 0
        && failed.is_empty()
        && !anchors_truncated
        && !rows_truncated
        && edges.len() <= MAX_SITES;
    let summary = json!({
        "edge_kind": "objc_message_send",
        "implementations": found.iter().map(|i| json!({
            "name": i.name(),
            "selector": i.selector,
            "class_method": i.class_method,
        })).collect::<Vec<_>>(),
        "status": if complete { "complete" } else { "partial" },
        "candidate_functions": candidates.len(),
        "analysed_functions": analysed,
        "skipped_functions": skipped,
        "failed_functions": failed,
        "sites": {
            RECEIVER_CLASS_KNOWN: known,
            SELECTOR_ONLY: selector_only,
            "excluded_by_receiver_class": excluded,
            "listed": listed,
        },
        "other_selector_sends": other_selector_sends,
        "sends_without_selector": unresolved_sends,
        "truncated": edges.len() > listed || skipped > 0 || anchors_truncated || rows_truncated,
        "analysis_ms": started.elapsed().as_millis() as u64,
        "note": "Inferred edges: functions that load a selector reference of the method's \
                 selector or call its objc_msgSend$ stub were decompiled, and each send of the \
                 selector is listed. receiver_class_known: the receiver's class (a class \
                 reference, self of a method, or super) reaches this IMP by the image's class \
                 and category tables; selector_only: the receiver is unknown and any \
                 implementor of the selector could be the target. Sends whose known class \
                 reaches another implementation are counted, not listed.",
    });
    edges.truncate(MAX_SITES);
    Some(Edges {
        edges,
        summary,
        complete,
    })
}
