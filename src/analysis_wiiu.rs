//! What the layout of a Wii U RPX or RPL (`wiiu_rpx`) adds to a function
//! graph: relocation sites that were not applied, and import stubs that are
//! not in the file.

use std::collections::BTreeMap;

use super::{
    AnalysisStatus, FunctionGraph, UNAPPLIED_RELOCATION_WARNING_PREFIX, push_kept, push_reason,
};
use crate::image::Image;
use crate::wiiu_rpx::{LaidOut, relocation_name};

/// Make `graph` partial when it holds, or reads at a constant address, a
/// relocation site that was not applied, and say so when it is a stub zword
/// synthesized. No other image has a layout to read this from.
pub(super) fn annotate(image: &Image, graph: &mut FunctionGraph) {
    let Some(layout) = image.wiiu_layout() else {
        return;
    };
    if layout
        .stubs
        .iter()
        .any(|range| range.contains(&graph.entry))
    {
        push_kept(
            &mut graph.warnings,
            "synthesized import stub: zword wrote this code to stand for a function the \
             console's loader binds; its bytes are not in the RPX/RPL"
                .to_owned(),
        );
    }
    let reason = if layout.unlisted {
        Some(
            "some relocations of this file were not applied and are not listed, so this function \
             can hold one"
                .to_owned(),
        )
    } else {
        held(layout, graph).or_else(|| read(image, layout, graph))
    };
    if let Some(reason) = reason {
        graph.status = AnalysisStatus::Partial;
        push_reason(
            &mut graph.warnings,
            format!("{UNAPPLIED_RELOCATION_WARNING_PREFIX}{reason}"),
        );
    }
}

/// Sites in the instructions of the function.
fn held(layout: &LaidOut, graph: &FunctionGraph) -> Option<String> {
    if layout.sites.is_empty() {
        return None;
    }
    let mut sites = BTreeMap::new();
    for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
        let end = record.address + u64::from(record.size);
        if let Some((site, kind)) = layout.site_in(record.address, end) {
            sites.insert(site, kind);
        }
    }
    listed(
        &sites,
        "relocation sites in this function were not applied: their instructions hold the file's \
         stored value, or a branch to the unresolved-relocation marker",
    )
}

/// Data sites that the decompiler's own values make the function read.
fn read(image: &Image, layout: &LaidOut, graph: &FunctionGraph) -> Option<String> {
    use crate::decompile::pipeline;
    if !layout.data_sites {
        return None;
    }
    let output = pipeline::run(graph, &pipeline::Context::current());
    let pipeline::SsaDocument::Pruned(ssa) = &output.ssa else {
        return None;
    };
    let stored = |address: u64, bytes: u16| {
        let read = image.read_mapped_bytes(address, usize::from(bytes)).ok()?;
        let whole = read.bytes.len() == usize::from(bytes) && bytes <= 16;
        whole.then(|| {
            read.bytes
                .iter()
                .fold(0, |value, &byte| value << 8 | u128::from(byte))
        })
    };
    let sites = ssa
        .function
        .constant_reads(&stored)
        .into_iter()
        .filter_map(|(address, bytes)| layout.site_in(address, address.saturating_add(bytes)))
        .collect();
    listed(
        &sites,
        "relocation sites that this function reads were not applied: what is read there is the \
         file's stored value",
    )
}

fn listed(sites: &BTreeMap<u64, u32>, what: &str) -> Option<String> {
    if sites.is_empty() {
        return None;
    }
    let first: Vec<String> = sites
        .iter()
        .take(4)
        .map(|(site, &kind)| format!("{} at {site:#x}", relocation_name(kind)))
        .collect();
    let more = if sites.len() > first.len() {
        "; ..."
    } else {
        ""
    };
    Some(format!(
        "{} {what} ({}{more})",
        sites.len(),
        first.join("; ")
    ))
}
