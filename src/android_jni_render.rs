//! A bounded typed view of one pinned native body under a saved static JNI declaration.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::ops::Range;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::analysis::AnalysisStatus;
use crate::android_jni::{BindingStatus, DeclaredSignature, NativeCandidate, RuntimeResolution};
use crate::android_jni_ioctl::AndroidIoctlEvidence;
use crate::decomp_store::{self, DecompilationPage};
use crate::decompile::{
    CallSiteEvidence, ConfidenceSummary, DecompilationStatus, SourceLine, SourceSpan,
    origin::Basis,
    tokens::{EntityRef, Token, TokenKind},
};
use crate::store::{self, AndroidJniBinding, FunctionPage};

const MAX_LINES: usize = 128;
const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_INSTRUCTIONS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AndroidJniRenderStatus {
    Complete,
    Partial,
    Unsupported,
}

#[derive(Debug, Serialize)]
pub struct JniTypeSource {
    pub dex_binary_id: String,
    pub dex_member_index: usize,
    pub class_index: usize,
    pub method_index: u32,
    pub method_file_offset: usize,
    pub prototype_file_offset: usize,
    pub return_descriptor_file_offset: usize,
    pub jni_signature: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JniLineOrigin {
    DexDeclaration,
    Native {
        native_line: usize,
    },
    DiscardedReturnValue {
        native_line: usize,
    },
    ValidatedAndroidIoctl {
        native_line: usize,
        discarded_return_value: bool,
    },
}

#[derive(Debug, Serialize)]
pub struct JniLine {
    pub text: String,
    pub origin: JniLineOrigin,
    /// Original transfer instructions from the native line. This evidence
    /// applies to the calls, independently of how their arguments were inferred.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub original_call_sites: Vec<CallSiteEvidence>,
}

/// The saved Bionic request proof applied to one specific native call line.
#[derive(Debug, Serialize)]
pub struct RenderedAndroidIoctl {
    pub call: SourceSpan,
    pub request_definition: SourceSpan,
    pub request: u64,
    pub native_line: usize,
    pub argument_count: usize,
    pub removed_inferred_arguments: usize,
    pub scope: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AndroidJniRendering {
    pub schema_version: u32,
    pub status: AndroidJniRenderStatus,
    pub binding_id: String,
    pub native_artifact_id: String,
    pub native_graph_artifact_id: String,
    pub binary_id: String,
    pub address: String,
    pub runtime_resolution: RuntimeResolution,
    pub native_status: DecompilationStatus,
    pub native_ir_status: AnalysisStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_confidence: Option<ConfidenceSummary>,
    pub type_source: JniTypeSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub android_ioctl: Option<RenderedAndroidIoctl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<&'static str>,
    pub lines: Vec<JniLine>,
}

/// Read the saved static binding and native pseudocode pins. No artifacts are
/// created or changed. Unsupported bodies retain their raw pins for fallback.
pub fn render(
    root: &Path,
    binding_id: &str,
    native_artifact_id: &str,
) -> Result<AndroidJniRendering> {
    let binding = store::read_android_jni_binding(root, binding_id)?;
    let candidate = binding
        .evidence
        .candidate
        .as_ref()
        .context("saved JNI binding lacks a native candidate")?;
    let declaration = binding
        .evidence
        .declaration
        .as_ref()
        .context("saved JNI binding lacks a DEX declaration")?;
    let binary_id = &binding.elf_member.binary_id;
    let (address, page) = read_bound_body(root, binary_id, candidate, native_artifact_id)?;
    let source = &declaration.method.method;
    let mut reply = AndroidJniRendering {
        schema_version: 1,
        status: AndroidJniRenderStatus::Unsupported,
        binding_id: binding
            .binding_id
            .clone()
            .context("JNI binding is not pinned")?,
        native_artifact_id: page.artifact.artifact_id.clone(),
        native_graph_artifact_id: page.artifact.graph_artifact_id.clone(),
        binary_id: binary_id.clone(),
        address: format!("0x{address:x}"),
        runtime_resolution: binding.evidence.runtime_resolution,
        native_status: page.artifact.status,
        native_ir_status: page.artifact.ir_status,
        native_confidence: page.artifact.confidence.clone(),
        type_source: JniTypeSource {
            dex_binary_id: binding.dex_member.binary_id.clone(),
            dex_member_index: binding.dex_member.index,
            class_index: binding.class_index,
            method_index: binding.method_index,
            method_file_offset: source.method_id_offset,
            prototype_file_offset: source.prototype_id_offset,
            return_descriptor_file_offset: source.return_descriptor.string_data_offset,
            jni_signature: declaration.jni_signature.clone(),
        },
        android_ioctl: None,
        diagnostic: None,
        lines: Vec::new(),
    };
    if let Err(reason) = supported_page(&binding, declaration, &page) {
        reply.diagnostic = Some(reason);
        return Ok(reply);
    }
    let graph = store::read_function_page_artifact(
        root,
        binary_id,
        address,
        0,
        1,
        Some(&page.artifact.graph_artifact_id),
    )?;
    if !linear_export(&graph, candidate, address) {
        reply.diagnostic = Some(
            "Typed JNI rendering requires one verified block covering the full export and ending in a return.",
        );
        return Ok(reply);
    }
    match rewrite(
        &page.lines,
        declaration,
        candidate,
        address,
        &graph,
        binding.evidence.android_ioctl.as_ref(),
    ) {
        Ok((lines, android_ioctl)) => {
            reply.android_ioctl = android_ioctl;
            let assumed = reply.native_confidence.as_ref().is_some_and(|confidence| {
                confidence.abi_assumed_calls > 0
                    || confidence.heuristic_arity_calls > 0
                    || confidence.alias_assumptions > 0
            });
            reply.status = if reply.native_ir_status != AnalysisStatus::Complete || assumed {
                reply.diagnostic = Some(
                    "The signature follows the DEX declaration. The body retains partial IR or native inference assumptions.",
                );
                AndroidJniRenderStatus::Partial
            } else {
                AndroidJniRenderStatus::Complete
            };
            reply.lines = lines;
        }
        Err(reason) => reply.diagnostic = Some(reason),
    }
    Ok(reply)
}

fn read_bound_body(
    root: &Path,
    binary_id: &str,
    candidate: &NativeCandidate,
    native_artifact_id: &str,
) -> Result<(u64, DecompilationPage)> {
    let address = u64::from_str_radix(
        candidate
            .address
            .strip_prefix("0x")
            .context("invalid JNI address")?,
        16,
    )
    .context("invalid JNI address")?;
    let page = decomp_store::read_decompilation_page(
        root,
        binary_id,
        address,
        native_artifact_id,
        0,
        MAX_LINES,
    )?;
    Ok((address, page))
}

fn supported_page(
    binding: &AndroidJniBinding,
    declaration: &DeclaredSignature,
    page: &DecompilationPage,
) -> Result<(), &'static str> {
    let artifact = &page.artifact;
    if binding.evidence.status != BindingStatus::Complete
        || declaration.return_type != "void"
        || declaration.method.method.return_descriptor.value != "V"
    {
        return Err(
            "Typed JNI rendering currently supports static declarations with a void return.",
        );
    }
    if page.offset != 0 || page.next_offset.is_some() || page.lines.len() != artifact.line_count {
        return Err("The pinned native body exceeds the typed JNI rendering limit.");
    }
    if artifact.status != DecompilationStatus::Complete
        || artifact.unknown_count != 0
        || artifact.omitted_unknowns != 0
        || artifact.coverage.output_limited
        || artifact.coverage.rendered_opaque != 0
        || artifact.coverage.blocks != 1
        || artifact.coverage.recorded_instructions > MAX_INSTRUCTIONS
        || artifact.schema_version
            != crate::decompile::profile::CALL_SITE_DECOMPILATION_SCHEMA_VERSION
        || page.lines.iter().map(|line| line.text.len()).sum::<usize>() > MAX_TEXT_BYTES
    {
        return Err(
            "The pinned native result is outside the supported complete, straight-line rendering form.",
        );
    }
    Ok(())
}

fn linear_export(graph: &FunctionPage, candidate: &NativeCandidate, address: u64) -> bool {
    let architecture = match candidate.abi.as_str() {
        "arm64-v8a" => "aarch64",
        "x86_64" => "x86_64",
        _ => return false,
    };
    let [block] = graph.blocks.as_slice() else {
        return false;
    };
    let Some((last, earlier)) = block.instructions.split_last() else {
        return false;
    };
    if graph.status != "complete"
        || graph.format != "elf"
        || graph.architecture != architecture
        || graph.block_count != 1
        || graph.next_offset.is_some()
        || graph.instruction_count != block.instructions.len()
        || graph.instruction_count > MAX_INSTRUCTIONS
        || block.start != address
        || !block.successors.is_empty()
        || last.flow != "return"
        || !last.successors.is_empty()
        || earlier
            .iter()
            .any(|instruction| !matches!(instruction.flow.as_str(), "next" | "call"))
        || candidate.entry_bytes.is_empty()
        || candidate.entry_bytes.len() > 16
    {
        return false;
    }
    let mut expected_prefix = String::new();
    for byte in &candidate.entry_bytes {
        write!(expected_prefix, "{byte:02x}").expect("a string write cannot fail");
    }
    let mut recorded_prefix = String::new();
    let mut pc = address;
    for insn in &block.instructions {
        if insn.address != pc
            || insn.size == 0
            || insn.bytes.byte_len() as u64 != u64::from(insn.size)
        {
            return false;
        }
        let take = expected_prefix.len().saturating_sub(recorded_prefix.len());
        let hex = insn.bytes.as_str();
        recorded_prefix.push_str(&hex[..take.min(hex.len())]);
        let Some(next) = pc.checked_add(u64::from(insn.size)) else {
            return false;
        };
        pc = next;
    }
    address.checked_add(candidate.size) == Some(pc) && recorded_prefix == expected_prefix
}

fn token_text<'a>(line: &'a SourceLine, token: &Token) -> Option<&'a str> {
    let start = token.start as usize;
    line.text.get(start..start.checked_add(token.len as usize)?)
}

fn typed_header(
    header: &SourceLine,
    declaration: &DeclaredSignature,
    candidate: &NativeCandidate,
    address: u64,
) -> Option<String> {
    // The existing emitter records each parameter name as an assumption. Map
    // only a verified prefix of this ABI's location names. Any inferred
    // additional parameter or unsupported location leaves the raw body intact.
    let names = match candidate.abi.as_str() {
        "arm64-v8a" => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"][..],
        "x86_64" => &["rdi", "rsi", "rdx", "rcx", "r8", "r9", "stack_8"][..],
        _ => return None,
    };
    let parameters = &declaration.method.method.parameter_types;
    let names = names.get(..parameters.len().checked_add(2)?)?;
    let mut types = vec![
        "JNIEnv*",
        if declaration.method.access_flags & 8 != 0 {
            "jclass"
        } else {
            "jobject"
        },
    ];
    for parameter in parameters {
        types.push(match parameter.descriptor.value.as_str() {
            "Z" => "jboolean",
            "B" => "jbyte",
            "C" => "jchar",
            "S" => "jshort",
            "I" => "jint",
            "J" => "jlong",
            _ => return None,
        });
    }
    if declaration.jni_signature != format!("void ({})", types.join(", ")) {
        return None;
    }
    let [return_type, function, params @ ..] = header.tokens.as_slice() else {
        return None;
    };
    let original_type = token_text(header, return_type)?;
    if return_type.kind != TokenKind::Type
        || !matches!(original_type, "uint64_t" | "void")
        || function.kind != TokenKind::Function
        || function.basis != Basis::Observed
        || function.entity != Some(EntityRef::Address { address })
        || token_text(header, function)? != candidate.symbol
        || !header.call_sites.is_empty()
    {
        return None;
    }
    let original_params = generic_parameters(header, params, names)?;
    if header.text != format!("{original_type} {}({original_params}) {{", candidate.symbol) {
        return None;
    }
    let typed = types
        .iter()
        .zip(names)
        .map(|(kind, name)| format!("{kind} {name}"))
        .collect::<Vec<_>>();
    Some(format!(
        "void {}({}) {{",
        candidate.symbol,
        typed.join(", ")
    ))
}

/// The parameter list of a header without types: `params` are the first of
/// `names`. A register the code only hands on carries the mark `/*?*/`; the
/// declaration settles it.
fn generic_parameters(line: &SourceLine, params: &[Token], names: &[&str]) -> Option<String> {
    let mut list = Vec::with_capacity(params.len());
    for (token, name) in params.iter().zip(names.get(..params.len())?) {
        if token.kind != TokenKind::Param || token_text(line, token)? != *name {
            return None;
        }
        let before = line.text.get(..token.start as usize)?;
        let mark = if before.ends_with("/*?*/ uint64_t ") {
            "/*?*/ "
        } else {
            ""
        };
        list.push(format!("{mark}uint64_t {name}"));
    }
    Some(list.join(", "))
}

fn discarded_return(line: &SourceLine) -> Option<String> {
    let keyword = line.tokens.first()?;
    if keyword.kind != TokenKind::Keyword
        || keyword.start != 4
        || token_text(line, keyword)? != "return"
    {
        return None;
    }
    let expr = line.text.strip_prefix("    return ")?.strip_suffix(';')?;
    if expr.is_empty() {
        return None;
    }
    Some(format!("    (void)({expr});"))
}

fn trimmed_operand(text: &str, range: Range<usize>) -> Option<Range<usize>> {
    let region = text.get(range.clone())?;
    let trimmed = region.trim_ascii();
    let start = range.start + region.len() - region.trim_ascii_start().len();
    (!trimmed.is_empty()).then_some(start..start + trimmed.len())
}

fn call_operands(text: &str, start: usize, end: usize) -> Option<Vec<Range<usize>>> {
    let arguments = text.get(start..end)?;
    if !arguments.is_ascii() || arguments.contains("/*") || arguments.contains("//") {
        return None;
    }
    let mut stack = Vec::new();
    let mut operands = Vec::new();
    let mut operand_start = start;
    for (index, byte) in arguments.bytes().enumerate() {
        match byte {
            b'(' | b'[' if stack.len() == 16 => return None,
            b'(' => stack.push(b')'),
            b'[' => stack.push(b']'),
            b')' | b']' if stack.pop() != Some(byte) => return None,
            b'{' | b'}' | b'"' | b'\'' | b';' => return None,
            b',' if stack.is_empty() => {
                operands.push(trimmed_operand(text, operand_start..start + index)?);
                if operands.len() == 8 {
                    return None;
                }
                operand_start = start + index + 1;
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return None;
    }
    operands.push(trimmed_operand(text, operand_start..end)?);
    Some(operands)
}

fn exact_request_literal(line: &SourceLine, operand: &Range<usize>, request: u64) -> bool {
    line.tokens.iter().any(|token| {
        if token.kind != TokenKind::Literal
            || token.start as usize != operand.start
            || token.len as usize != operand.len()
        {
            return false;
        }
        token_text(line, token).is_some_and(|literal| {
            literal
                .strip_prefix("0x")
                .map_or_else(|| literal.parse(), |hex| u64::from_str_radix(hex, 16))
                == Ok(request)
        })
    })
}

fn scalar_read_only(line: &SourceLine, operand: &Range<usize>) -> bool {
    // Heuristic extras can be suppressed only when their original textual
    // operands are simple scalar reads. Do not drop a load or other effect.
    let mut at = operand.start;
    for token in &line.tokens {
        let start = token.start as usize;
        if start < at {
            continue;
        }
        if start != at {
            return false;
        }
        let Some(text) = token_text(line, token) else {
            return false;
        };
        at += text.len();
        match token.kind {
            TokenKind::Type
                if matches!(
                    text,
                    "(uint8_t)"
                        | "(uint16_t)"
                        | "(uint32_t)"
                        | "(uint64_t)"
                        | "(int8_t)"
                        | "(int16_t)"
                        | "(int32_t)"
                        | "(int64_t)"
                ) && at < operand.end => {}
            TokenKind::Local | TokenKind::Param
                if at == operand.end
                    && !text.is_empty()
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') =>
            {
                return true;
            }
            _ => return false,
        }
    }
    false
}

fn ioctl_expression(line: &SourceLine, call: &SourceSpan, request: u64) -> Option<(String, usize)> {
    let [site] = line.call_sites.as_slice() else {
        return None;
    };
    if site.indirect || site.tail || site.source != *call {
        return None;
    }
    let function_start = if line.text.starts_with("    return ioctl(") {
        "    return ".len()
    } else if line.text.starts_with("    ioctl(") {
        4
    } else {
        return None;
    };
    if !line.text.ends_with(");")
        || !line.tokens.iter().any(|token| {
            matches!(token.kind, TokenKind::Function | TokenKind::Import)
                && token.basis == Basis::Observed
                && token.start as usize == function_start
                && token_text(line, token) == Some("ioctl")
        })
    {
        return None;
    }
    let operands = call_operands(
        &line.text,
        function_start + "ioctl(".len(),
        line.text.len() - ");".len(),
    )?;
    let [_, request_operand, last, extras @ ..] = operands.as_slice() else {
        return None;
    };
    if !exact_request_literal(line, request_operand, request)
        || !extras.iter().all(|operand| scalar_read_only(line, operand))
    {
        return None;
    }
    Some((
        format!("{})", &line.text[function_start..last.end]),
        extras.len(),
    ))
}

fn ioctl_proof_matches(
    proof: &AndroidIoctlEvidence,
    instructions: &[crate::analysis::InstructionRecord],
) -> bool {
    let matches = |span: &SourceSpan, flow: &str| {
        instructions.iter().any(|instruction| {
            instruction.flow == flow
                && instruction.address == span.address
                && instruction.size == span.size
                && instruction.bytes == span.bytes
        })
    };
    proof.request == 0x5414
        && proof.import_name == "ioctl"
        && proof.library == "libc.so"
        && proof.symbol_version == "LIBC"
        && proof.request_definition.address < proof.call.address
        && matches(&proof.request_definition, "next")
        && proof.argument_pointer_definition.address < proof.call.address
        && matches(&proof.argument_pointer_definition, "next")
        && proof
            .argument_stores
            .iter()
            .all(|span| span.address < proof.call.address && matches(span, "next"))
        && matches(&proof.call, "call")
}

fn rewrite(
    source: &[SourceLine],
    declaration: &DeclaredSignature,
    candidate: &NativeCandidate,
    address: u64,
    graph: &FunctionPage,
    android_ioctl: Option<&AndroidIoctlEvidence>,
) -> Result<(Vec<JniLine>, Option<RenderedAndroidIoctl>), &'static str> {
    let header = source
        .iter()
        .position(|line| !line.text.starts_with("// "))
        .ok_or("The pinned native body has no structured signature.")?;
    let typed = typed_header(&source[header], declaration, candidate, address)
        .ok_or("The native signature does not match a supported JNI calling convention or argument layout.")?;
    let close = source.len() - 1;
    if close <= header || source[close].text != "}" {
        return Err("The pinned native body does not have a complete straight-line layout.");
    }
    let mut lines = Vec::with_capacity(source.len());
    let mut bytes = 0;
    let mut seen_calls = BTreeSet::new();
    let instructions = &graph.blocks[0].instructions;
    let ioctl = android_ioctl.filter(|proof| ioctl_proof_matches(proof, instructions));
    let mut applied_ioctl = None;
    for (index, line) in source.iter().enumerate() {
        if line.call_sites.iter().any(|site| {
            site.tail
                || !seen_calls.insert(site.source.address)
                || !instructions.iter().any(|instruction| {
                    instruction.flow == "call"
                        && instruction.address == site.source.address
                        && instruction.size == site.source.size
                        && instruction.bytes == site.source.bytes
                })
        }) {
            return Err("The pinned native call evidence does not match the verified graph.");
        }
        let (mut text, mut origin) = if index == header {
            (typed.clone(), JniLineOrigin::DexDeclaration)
        } else if index > header && index < close {
            if !line.text.starts_with("    ") || !line.text.ends_with(';') {
                return Err("The pinned native body contains an unsupported statement shape.");
            }
            if line.text.starts_with("    return ") || line.text == "    return;" {
                if index + 1 != close {
                    return Err("The pinned native body contains an early return.");
                }
                if line.text == "    return;" {
                    (
                        line.text.clone(),
                        JniLineOrigin::Native { native_line: index },
                    )
                } else {
                    let expression = discarded_return(line).ok_or(
                        "The pinned native return is outside the supported expression form.",
                    )?;
                    (
                        expression,
                        JniLineOrigin::DiscardedReturnValue { native_line: index },
                    )
                }
            } else {
                (
                    line.text.clone(),
                    JniLineOrigin::Native { native_line: index },
                )
            }
        } else {
            (
                line.text.clone(),
                JniLineOrigin::Native { native_line: index },
            )
        };
        if index > header
            && index < close
            && let Some(proof) = ioctl
            && let Some((expression, removed)) = ioctl_expression(line, &proof.call, proof.request)
        {
            if removed != 0 {
                let discarded = matches!(origin, JniLineOrigin::DiscardedReturnValue { .. });
                text = if discarded {
                    format!("    (void)({expression});")
                } else {
                    format!("    {expression};")
                };
                origin = JniLineOrigin::ValidatedAndroidIoctl {
                    native_line: index,
                    discarded_return_value: discarded,
                };
            }
            applied_ioctl = Some(RenderedAndroidIoctl {
                call: proof.call.clone(),
                request_definition: proof.request_definition.clone(),
                request: proof.request,
                native_line: index,
                argument_count: 3,
                removed_inferred_arguments: removed,
                scope: "The Bionic request proof establishes this call's argument count. Operand expressions retain native inference.",
            });
        }
        bytes += text.len();
        if bytes > MAX_TEXT_BYTES {
            return Err("The typed JNI view exceeds its byte limit.");
        }
        lines.push(JniLine {
            text,
            origin,
            original_call_sites: line.call_sites.clone(),
        });
    }
    if seen_calls.len()
        != instructions
            .iter()
            .filter(|instruction| instruction.flow == "call")
            .count()
    {
        return Err("The pinned native text omits an original call.");
    }
    Ok((lines, applied_ioctl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::origin::EMPTY_ORIGIN;
    use crate::strings::{fixtures, import_fixture};

    fn return_line(text: &str, at: u32) -> SourceLine {
        SourceLine {
            text: text.to_owned(),
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: vec![Token {
                start: at,
                len: 6,
                kind: TokenKind::Keyword,
                origin: EMPTY_ORIGIN,
                basis: Basis::Assumed,
                origin_truncated: false,
                entity: None,
                assumption: None,
            }],
        }
    }

    #[test]
    fn a_void_projection_discards_the_value_and_keeps_expression_evaluation() {
        for (original, projected) in [
            (
                "    return ioctl(3, 0x5414, sp - 8);",
                "    (void)(ioctl(3, 0x5414, sp - 8));",
            ),
            (
                "    return *(uint64_t*)(rsp - 8);",
                "    (void)(*(uint64_t*)(rsp - 8));",
            ),
        ] {
            assert_eq!(
                discarded_return(&return_line(original, 4)).as_deref(),
                Some(projected)
            );
        }
        assert!(discarded_return(&return_line("    if (v0) return call();", 12)).is_none());
        assert!(
            discarded_return(&return_line("    return target(); /* tail call */", 4)).is_none()
        );
    }

    #[test]
    fn a_header_is_read_with_its_marks() {
        let names = ["x0", "x1", "x2", "x3"];
        let read = |text: &str| {
            let mut line = return_line(text, 0);
            let token = line.tokens.remove(0);
            for name in names {
                let Some(at) = text.find(&format!(" {name}")) else {
                    break;
                };
                line.tokens.push(Token {
                    start: at as u32 + 1,
                    len: 2,
                    kind: TokenKind::Param,
                    ..token.clone()
                });
            }
            generic_parameters(&line, &line.tokens, &names)
        };
        for list in [
            "uint64_t x0, uint64_t x1",
            "uint64_t x0, uint64_t x1, /*?*/ uint64_t x2, /*?*/ uint64_t x3",
            "/*?*/ uint64_t x0",
        ] {
            assert_eq!(read(&format!("void f({list}) {{")).as_deref(), Some(list));
        }
        // A type of its own is not a header without types.
        assert_ne!(
            read("void f(uint32_t x0) {").as_deref(),
            Some("uint32_t x0")
        );
    }

    fn ioctl_line(text: &str, extra_tokens: &[(&str, TokenKind)]) -> SourceLine {
        let call = SourceSpan {
            address: 0x1100,
            size: 5,
            bytes: "e800000000".to_owned(),
        };
        let mut cursor = 0;
        let mut tokens = Vec::new();
        for &(text_token, kind) in [
            ("ioctl", TokenKind::Function),
            ("0x5414", TokenKind::Literal),
        ]
        .iter()
        .chain(extra_tokens)
        {
            let start = cursor + text[cursor..].find(text_token).unwrap();
            tokens.push(Token {
                start: start as u32,
                len: text_token.len() as u16,
                kind,
                origin: EMPTY_ORIGIN,
                basis: Basis::Observed,
                origin_truncated: false,
                entity: None,
                assumption: None,
            });
            cursor = start + text_token.len();
        }
        SourceLine {
            text: text.to_owned(),
            source: None,
            call_sites: vec![CallSiteEvidence {
                source: call,
                indirect: false,
                tail: false,
            }],
            stack_accesses: Vec::new(),
            tokens,
        }
    }

    #[test]
    fn proven_ioctl_preserves_three_operands_and_refuses_other_transfers() {
        let mut line = ioctl_line(
            "    ioctl((uint64_t)(uint32_t)rdx, 0x5414, &slot[(i + 1)], (uint64_t)v2, r8, (uint64_t)v1);",
            &[
                ("(uint64_t)", TokenKind::Type),
                ("v2", TokenKind::Local),
                ("r8", TokenKind::Param),
                ("(uint64_t)", TokenKind::Type),
                ("v1", TokenKind::Local),
            ],
        );
        let call = line.call_sites[0].source.clone();
        let (rendered, removed) = ioctl_expression(&line, &call, 0x5414).unwrap();
        assert_eq!(
            rendered,
            "ioctl((uint64_t)(uint32_t)rdx, 0x5414, &slot[(i + 1)])"
        );
        assert_eq!(removed, 3);
        assert!(ioctl_expression(&line, &call, 0x5413).is_none());
        let mut wrong = call.clone();
        wrong.bytes = "e801000000".to_owned();
        assert!(ioctl_expression(&line, &wrong, 0x5414).is_none());
        wrong.bytes = call.bytes.clone();
        wrong.address += 1;
        assert!(ioctl_expression(&line, &wrong, 0x5414).is_none());
        line.call_sites[0].indirect = true;
        assert!(ioctl_expression(&line, &call, 0x5414).is_none());
    }

    #[test]
    fn ioctl_keeps_effectful_or_unproven_operands() {
        let line = ioctl_line("    return ioctl((uint64_t)x2, 0x5414, sp - 0x18);", &[]);
        let call = &line.call_sites[0].source;
        let (expression, removed) = ioctl_expression(&line, call, 0x5414).unwrap();
        assert_eq!(expression, "ioctl((uint64_t)x2, 0x5414, sp - 0x18)");
        assert_eq!(removed, 0);
        for (text, extras) in [
            (
                "    ioctl(fd, 0x5414, sp - 8, *(uint64_t*)sp);",
                vec![("sp", TokenKind::Param)],
            ),
            (
                "    ioctl(fd, 0x5414, sp - 8, f());",
                vec![("f", TokenKind::Function)],
            ),
            (
                "    ioctl(fd, 0x5414, slot[i}, v);",
                vec![("v", TokenKind::Local)],
            ),
        ] {
            let line = ioctl_line(text, &extras);
            assert!(ioctl_expression(&line, call, 0x5414).is_none(), "{text}");
        }
    }

    #[test]
    fn a_native_pin_cannot_be_selected_for_a_different_elf_or_entry() -> Result<()> {
        let scratch = fixtures::Scratch::new("jni-render-pin");
        let root = &scratch.0;
        let bytes = fixtures::elf64();
        let binary = import_fixture(root, &bytes);
        let open = || {
            let snapshot = store::open_snapshot(root, &binary)?;
            let image = crate::lookup::open_image(&snapshot, |path| {
                crate::native_view::ImageSource::resolve_in_store(root, path)
            })?;
            Ok((snapshot, image))
        };
        let entry = 0x400100;
        let session = crate::onecall::Session::new(root, &binary, &open);
        let result = crate::onecall::answered(&session, |session| {
            crate::onecall::decompile(
                session,
                &crate::onecall::Subject::Address(entry),
                crate::onecall::DecompileOptions::default(),
            )
        });
        let pin = result["decompilation"]["artifact_id"]
            .as_str()
            .with_context(|| format!("no pin in {result}"))?;
        let mut candidate = NativeCandidate {
            abi: "x86_64".to_owned(),
            symbol: "main".to_owned(),
            address: format!("0x{entry:x}"),
            size: 8,
            symbol_file_offset: 0,
            symbol_name_file_offset: 0,
            code_file_offset: 0x100,
            entry_bytes: bytes[0x100..0x108].to_vec(),
        };
        let (address, page) = read_bound_body(root, &binary, &candidate, pin)?;
        assert_eq!(address, entry);
        assert_eq!(page.artifact.artifact_id, pin);

        let other = import_fixture(root, &fixtures::elf64_code(&[0xc3]));
        assert!(read_bound_body(root, &other, &candidate, pin).is_err());
        candidate.address = "0x400110".to_owned();
        assert!(read_bound_body(root, &binary, &candidate, pin).is_err());
        Ok(())
    }
}
