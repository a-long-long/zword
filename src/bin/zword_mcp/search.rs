//! Requests of the code search tools (search_bytes, search_instructions,
//! search_constants). The tools themselves are methods of the server.

use anyhow::Result;
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use serde_json::{Value, json};
use zword::search;

use super::BinaryRef;

#[derive(Deserialize, JsonSchema)]
pub(super) struct SearchPaging {
    /// next_cursor of the previous reply, to continue. Pass the other
    /// arguments unchanged.
    pub cursor: Option<String>,
    /// Hits per page, from 1 to 256. Defaults to 32.
    pub limit: Option<usize>,
    /// Build the function index in this call when the store has none, so
    /// rows name their function. Defaults to false: rows then have no
    /// function key.
    #[serde(default)]
    pub build_functions: bool,
    /// Reply shape: brief (default) or full. full adds the parsed query,
    /// scanned ranges, source, work counters, function index summary and
    /// notes.
    pub detail: Option<String>,
    /// Instruction and constant searches: auto (default: use the binary's
    /// saved search index; build it in the call when the code is at most
    /// 16 MiB, and across calls up to 1 GiB of code, replying status
    /// preparing with progress until it is done), build (build it within budget_ms, resumable; replies
    /// status preparing until it is done, then answers), or off (scan).
    /// Answers are the same either way; the index only makes large binaries
    /// fast. Ignored by search_bytes.
    pub index: Option<String>,
}

impl SearchPaging {
    pub(super) fn paging(&self) -> Result<search::Paging> {
        Ok(search::Paging {
            cursor: self.cursor.clone(),
            limit: self.limit.unwrap_or(search::DEFAULT_LIMIT),
            detail: self.detail.as_deref().unwrap_or("brief").parse()?,
            build_functions: self.build_functions,
            index: self.index.as_deref().unwrap_or("auto").parse()?,
        })
    }

    pub(super) fn arguments(&self, mut arguments: Value) -> Value {
        arguments["cursor"] = json!(self.cursor);
        arguments["limit"] = json!(self.limit);
        arguments["build_functions"] = json!(self.build_functions);
        arguments["detail"] = json!(self.detail);
        if self.index.is_some() {
            arguments["index"] = json!(self.index);
        }
        arguments
    }
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct SearchBytesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// Hex bytes, two characters per byte, spaces optional: "48 8b ?? 05".
    /// ?? is any byte; ? in one nibble masks that nibble ("4?", "?8").
    /// 1 to 256 bytes with at least one fixed nibble.
    pub pattern: String,
    /// mapped (default: every file-backed byte a loader maps) or file
    /// (every byte of the file, also headers and overlays; rows then may
    /// have no address).
    pub scope: Option<String>,
    /// Only the sections of this exact name, for example .rdata or __cstring.
    pub section: Option<String>,
    /// Only mapped bytes at virtual addresses "0xSTART..0xEND" (end exclusive).
    pub range: Option<String>,
    #[serde(flatten)]
    pub paging: SearchPaging,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct SearchInstructionsRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// One to eight instructions separated by ";", each "mnemonic op, op".
    /// Mnemonic: lower-case decoder name (x86 iced-x86: mov, call, jne,
    /// with jz/jnz-style aliases; AArch64: movz, bl, b.ne, or the alias the
    /// disassembly shows such as mov, cmp), "*" for any, "a|b" for
    /// alternatives. Operands are positional; omitted ones are free. "_" any;
    /// "reg" any register; a class r8 r16 r32 r64 xmm ymm zmm seg (x86) or x w
    /// simd (AArch64); "reg=<name>" for an exact register (for example
    /// reg=r8, reg=rax, reg=x0); bare x86 "r8" means any 8-bit register;
    /// an unambiguous register name (rax, x0, wzr, sp); "imm" any
    /// immediate; "imm=<n>" or a bare number (0x hex or decimal, negative
    /// allowed) for that value at the operand's width; "mem" any memory
    /// operand; "mem:disp=<n>", "mem:base=<reg>", "mem:addr=<n>" (combine with
    /// ":", as mem:base=rbp:disp=-8); "->0x<address>" or "-><name>" for a direct
    /// call/branch target or a call/jump through that import slot. Example:
    /// "mov ecx, imm; call ->CreateFileW".
    pub pattern: String,
    /// auto (default: stored function graphs of the binary's sweep when one
    /// exists, else a linear decode), functions (sweep graphs only), linear.
    pub source: Option<String>,
    /// Linear source only: decode just this executable section.
    pub section: Option<String>,
    #[serde(flatten)]
    pub paging: SearchPaging,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct SearchConstantsRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The value: decimal or 0x hexadecimal, negative allowed. Provide
    /// value or name.
    pub value: Option<String>,
    /// A well-known constant: crc32, crc32c, crc64, md5_init, md5_t,
    /// sha1_init, sha1_k, sha256_init, sha256_k, sha512_init, sha512_k,
    /// sha3_rc, aes_sbox, aes_inv_sbox, aes_te0, aes_rcon, chacha_sigma,
    /// tea_delta, blowfish_p, fnv, murmur3, siphash, zlib, base64_alphabet,
    /// and magic_ gzip zip xz zstd lz4 bzip2 png elf sqlite 7z. list true
    /// lists them with their forms.
    pub name: Option<String>,
    /// List the well-known constants instead of searching. Defaults to false.
    #[serde(default)]
    pub list: bool,
    /// Data width in bits for value: 8, 16, 32 or 64. Defaults to 32 when
    /// the value fits, else 64. Code immediates match at their own width.
    pub width: Option<u32>,
    /// Data byte order: little, big or both. Defaults to the image's for a
    /// value, both for the word tables of a name.
    pub endian: Option<String>,
    /// code, data or both (default).
    #[serde(rename = "where")]
    pub place: Option<String>,
    /// Also match memory displacements in code. Defaults to false.
    #[serde(default)]
    pub displacements: bool,
    /// Also search executable sections for data words. Defaults to false.
    #[serde(default)]
    pub data_in_code: bool,
    /// Code hits: auto (default), functions, or linear, as in search_instructions.
    pub source: Option<String>,
    #[serde(flatten)]
    pub paging: SearchPaging,
}

pub(super) fn byte_search(request: &SearchBytesRequest) -> Result<(search::ByteSearch, Value)> {
    let search = search::ByteSearch {
        pattern: request.pattern.clone(),
        scope: search::Scope::parse(
            request.scope.as_deref(),
            request.section.as_deref(),
            request.range.as_deref(),
        )?,
        paging: request.paging.paging()?,
    };
    let arguments = request.paging.arguments(json!({
        "pattern": request.pattern, "scope": request.scope,
        "section": request.section, "range": request.range,
    }));
    Ok((search, arguments))
}

pub(super) fn insn_search(
    request: &SearchInstructionsRequest,
) -> Result<(search::InsnSearch, Value)> {
    let search = search::InsnSearch {
        pattern: request.pattern.clone(),
        source: request.source.as_deref().unwrap_or("auto").parse()?,
        section: request.section.clone(),
        paging: request.paging.paging()?,
    };
    let arguments = request.paging.arguments(json!({
        "pattern": request.pattern, "source": request.source, "section": request.section,
    }));
    Ok((search, arguments))
}

pub(super) fn const_search(
    request: &SearchConstantsRequest,
) -> Result<(search::ConstSearch, Value)> {
    let search = search::ConstSearch {
        value: request.value.clone(),
        name: request.name.clone(),
        list: request.list,
        width: request.width,
        endian: request.endian.clone(),
        place: request.place.clone(),
        displacements: request.displacements,
        data_in_code: request.data_in_code,
        source: request.source.as_deref().unwrap_or("auto").parse()?,
        paging: request.paging.paging()?,
    };
    let arguments = request.paging.arguments(json!({
        "value": request.value, "name": request.name, "list": request.list,
        "width": request.width, "endian": request.endian, "where": request.place,
        "displacements": request.displacements, "data_in_code": request.data_in_code,
        "source": request.source,
    }));
    Ok((search, arguments))
}
