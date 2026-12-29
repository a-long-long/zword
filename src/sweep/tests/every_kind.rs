//! A new sweep and one function decompiled alone read a file by the same
//! rules, whatever kind of file it is.
//!
//! The files are small programs of our own, one for each kind of input
//! (`tests/fixtures/every_kind`), and images built here around their code.
//! Every function of each is decompiled twice: by a new sweep, and alone in a
//! store that holds nothing of the sweep. Texts and status must be equal.
//!
//! A kind is not named by its plan: the plan's name comes out of the file, and
//! [`PLAN_NAMES`] holds the names that must have occurred. A new kind of plan
//! fails here until it has a file.

use super::*;
use crate::{
    arm32::ArmMode,
    decompile::DecompilationStatus,
    image::fileset_starts,
    lookup::{OpenedImage, QuickOutcome},
};
use anyhow::bail;
use std::collections::BTreeSet;

#[path = "../../../tests/dyld_builder/mod.rs"]
mod dyld_builder;

macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!("../../../tests/fixtures/", $name)).as_slice()
    };
    (every $name:literal) => {
        (
            $name,
            include_bytes!(concat!("../../../tests/fixtures/every_kind/", $name)).as_slice(),
        )
    };
}

const MAC_X64: &[u8] = file!("every_kind/mx64.dylib");
const MAC_ARM64: &[u8] = file!("every_kind/ma64.dylib");

/// The [`digest`] of the plan 0.2.6 made of each file, and where its new plans
/// shared the rules of one-function commands already, that of the plan which
/// such a file had before.
const PLANS_OF_026: &str = include_str!("../../../tests/fixtures/every_kind/plans-026.txt");

/// What the file holds that is analyzed.
#[derive(Clone, Copy)]
enum View {
    File,
    /// The slice the command line picks when none is named, or this one.
    Slice(Option<&'static str>),
    /// The first image of a kernel collection.
    Member,
    /// This image of a dyld shared cache.
    CacheImage(u64),
    Raw(crate::firmware_base::RawArch, u64),
    M68k(u64),
    /// A DOS program without a header.
    Com,
}

struct Kind {
    name: String,
    bytes: Vec<u8>,
    view: View,
}

fn kind(name: impl Into<String>, bytes: &[u8], view: View) -> Kind {
    Kind {
        name: name.into(),
        bytes: bytes.to_vec(),
        view,
    }
}

/// A call that reads a string with `lodsb`, and an exit.
const DOS_COM: &[u8] = &[
    0xbe, 0x0e, 0x01, // mov si, 10e
    0xe8, 0x04, 0x00, // call 10a
    0xb8, 0x00, 0x4c, 0xcd, 0x21, // mov ax, 4c00; int 21h
    0xfc, 0xac, 0xc3, // cld; lodsb; ret
    b'H', b'i',
];

fn dos_program() -> crate::mz::tests::Dos {
    crate::mz::tests::sample()
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn long(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn put(bytes: &mut [u8], at: usize, code: &[u8]) {
    bytes[at..at + code.len()].copy_from_slice(code);
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// `dylib` as it stands at an offset in another file whose addresses begin at
/// `base`, and the size of its memory.
fn moved(dylib: &[u8], at: u64, base: u64) -> (Vec<u8>, u64) {
    let mut out = dylib.to_vec();
    let offset = |bytes: &mut [u8], field: usize| {
        let value = word(bytes, field);
        if value != 0 {
            put(bytes, field, &(value + at as u32).to_le_bytes());
        }
    };
    let wide = word(dylib, 0) == 0xfeed_facf;
    let (mut command, mut end) = (if wide { 32 } else { 28 }, 0);
    for _ in 0..word(dylib, 16) {
        // The fields that hold file offsets.
        let fields = match word(&out, command) & 0x7fff_ffff {
            // LC_SEGMENT_64 and LC_SEGMENT: name, address, size, offset, size;
            // then the sections, which name an address and an offset.
            0x19 => {
                for (field, by) in [(24, base + at), (40, at)] {
                    let value = long(&out, command + field) + by;
                    put(&mut out, command + field, &value.to_le_bytes());
                }
                end = end.max(long(&out, command + 24) + long(&out, command + 32));
                for section in 0..word(&out, command + 64) as usize {
                    let section = command + 72 + 80 * section;
                    let value = long(&out, section + 32) + base + at;
                    put(&mut out, section + 32, &value.to_le_bytes());
                    offset(&mut out, section + 48);
                }
                &[][..]
            }
            1 => {
                for (field, by) in [(24, base + at), (32, at)] {
                    let value = word(&out, command + field) + by as u32;
                    put(&mut out, command + field, &value.to_le_bytes());
                }
                let last = word(&out, command + 24) + word(&out, command + 28);
                end = end.max(u64::from(last));
                for section in 0..word(&out, command + 48) as usize {
                    let section = command + 56 + 68 * section;
                    let value = word(&out, section + 32) + (base + at) as u32;
                    put(&mut out, section + 32, &value.to_le_bytes());
                    offset(&mut out, section + 40);
                }
                &[][..]
            }
            2 => &[8, 16],
            0xb => &[32, 40, 48, 56, 64, 72],
            0x22 => &[8, 16, 24, 32, 40],
            0x1d | 0x1e | 0x26 | 0x29 | 0x2b | 0x33 | 0x34 => &[8],
            _ => &[],
        };
        for field in fields {
            offset(&mut out, command + field);
        }
        command += word(&out, command + 4) as usize;
    }
    (out, end - base - at)
}

/// A kernel collection of one image: `dylib` as a kernel extension at file
/// offset 0x4000.
fn kernel_collection(dylib: &[u8], subtype: Option<u32>) -> Vec<u8> {
    const AT: u64 = 0x4000;
    const BASE: u64 = 0xffff_ff80_0000_0000;
    let (mut member, size) = moved(dylib, AT, BASE);
    if let Some(subtype) = subtype {
        put(&mut member, 8, &subtype.to_le_bytes());
    }
    let cpu = [word(&member, 4), word(&member, 8)];
    put(&mut member, 12, &11_u32.to_le_bytes()); // MH_KEXT_BUNDLE
    let segment = |name: &[u8], address: u64, size: u64, offset: u64, file: u64| {
        let mut out = words(&[0x19, 72]);
        out.extend(name);
        out.resize(24, 0);
        for value in [address, size, offset, file] {
            out.extend(value.to_le_bytes());
        }
        out.extend(words(&[5, 5, 0, 0]));
        out
    };
    let name = b"com.example.mix\0";
    let size = size.next_multiple_of(0x1000);
    let mut commands = segment(b"__TEXT", BASE, AT, 0, AT);
    commands.extend(segment(
        b"__REGION0",
        BASE + AT,
        size,
        AT,
        member.len() as u64,
    ));
    commands.extend(words(&[0x8000_0035, 32 + name.len() as u32]));
    commands.extend((BASE + AT).to_le_bytes());
    commands.extend(AT.to_le_bytes());
    commands.extend(words(&[32, 0]));
    commands.extend(name);
    let size = commands.len() as u32;
    let mut out = words(&[0xfeed_facf, cpu[0], cpu[1], 12, 3, size, 0, 0]);
    out.extend(commands);
    out.resize(AT as usize, 0);
    out.extend(member);
    out
}

/// A universal file of these thin images.
fn universal(slices: &[&[u8]]) -> Vec<u8> {
    const PAGE: usize = 0x4000;
    let mut out = Vec::new();
    let mut header = |words: &[u32]| out.extend(words.iter().flat_map(|word| word.to_be_bytes()));
    header(&[0xcafe_babe, slices.len() as u32]);
    let mut at = PAGE;
    for slice in slices {
        let size = slice.len() as u32;
        header(&[word(slice, 4), word(slice, 8), at as u32, size, 14]);
        at = (at + slice.len()).next_multiple_of(PAGE);
    }
    for slice in slices {
        out.resize(out.len().next_multiple_of(PAGE), 0);
        out.extend(*slice);
    }
    out
}

const RET: u32 = 0xd65f_03c0;
/// Results in a floating-point register: fadd d0, d0, d1 and scvtf d0, w0.
const FLOATS: [[u32; 2]; 2] = [[0x1e61_2800, RET], [0x1e62_0000, RET]];

fn kinds() -> Vec<Kind> {
    use crate::firmware_base::RawArch;
    let mut kinds: Vec<Kind> = [
        file!(every "x64.elf"),
        file!(every "x64.o"),
        file!(every "x32.elf"),
        file!(every "orbis.elf"),
        file!(every "i386.elf"),
        file!(every "a64.elf"),
        file!(every "a64.o"),
        file!(every "a64be.elf"),
        file!(every "ilp32.elf"),
        file!(every "ilp32be.elf"),
        file!(every "a32.elf"),
        file!(every "m7.elf"),
        file!(every "rv64.elf"),
        file!(every "ppc32.elf"),
        file!(every "ppc64.elf"),
        file!(every "ppc64le.elf"),
        file!(every "ppu.elf"),
        file!(every "spu.elf"),
        file!(every "mips1.elf"),
        file!(every "mips1.psx"),
        file!(every "mips2.elf"),
        file!(every "mips64el.elf"),
        file!(every "sparc64.elf"),
        file!(every "avr.elf"),
        file!(every "xtensa.elf"),
        file!(every "pe64.exe"),
        file!(every "pea64.exe"),
        file!(every "peec.exe"),
        file!(every "pe32.exe"),
        file!(every "pe64.obj"),
        file!(every "pea64.obj"),
        file!(every "ne.exe"),
        file!(every "mix.xbe"),
        file!(every "mx64.dylib"),
        file!(every "mx64.macho"),
        file!(every "ma64.dylib"),
        file!(every "mwatch.dylib"),
        ("wiiu.elf", file!("wiiu/demo-gnu.elf")),
        ("wiiu.rpx", file!("wiiu/demo-gnu.rpx")),
        ("vita.velf", file!("vita/module.velf")),
        ("mixed.gba", file!("gba/mixed.gba")),
        ("r5900.elf", file!("no_convention/r5900.elf")),
    ]
    .into_iter()
    .map(|(name, bytes)| kind(name, bytes, View::File))
    .collect();
    let (a64, a32) = (
        View::Raw(RawArch::Aarch64, 0x8000),
        View::Raw(RawArch::Arm32, 0x8000),
    );
    kinds.push(kind("a64.raw", file!("every_kind/a64.raw"), a64));
    kinds.push(kind("a32.raw", file!("every_kind/a32.raw"), a32));
    let m68k = file!("every_kind/m68k.raw");
    kinds.push(kind("m68k.raw", m68k, View::M68k(0x40_0000)));
    kinds.push(kind("dos.exe", &dos_program().file(), View::File));
    kinds.push(kind("dos.com", DOS_COM, View::Com));

    // The only chained word of this file is a plain bind, the same in formats
    // 2 and 6. With 6 its loader's slots are known early.
    kinds.push(kind("stack check in a case", &stack_check(), View::File));
    let large = kind("the same over 8 MiB", &large(&stack_check()), View::File);
    kinds.push(large);
    let mut early = file!("macho_scalar/stack.macho").to_vec();
    early[8192 + 32 + 24 + 6] = 6;
    kinds.push(kind("early stack failure", &early, View::File));
    let mut x1 = MAC_ARM64.to_vec();
    put(&mut x1, 8, &0xc000_000c_u32.to_le_bytes());
    kinds.push(kind("arm64e.x1", &x1, View::File));

    let both = universal(&[MAC_X64, MAC_ARM64]);
    for (name, bytes, slice) in [
        ("universal", &both, None),
        ("universal, x86-64 named", &both, Some("x86_64")),
        ("universal, only x86-64", &universal(&[MAC_X64]), None),
    ] {
        kinds.push(kind(name, bytes, View::Slice(slice)));
    }
    for (name, dylib, subtype) in [
        ("x86-64", MAC_X64, None),
        ("arm64", MAC_ARM64, None),
        ("arm64e", MAC_ARM64, Some(0x8000_0002)),
        ("arm64e.x1", MAC_ARM64, Some(0xc000_000c)),
    ] {
        let bytes = kernel_collection(dylib, subtype);
        kinds.push(kind(
            format!("{name} kernel collection"),
            &bytes,
            View::Member,
        ));
    }

    // A kernel whose function starts follow the order of its sections.
    for (name, subtype) in [
        ("arm64e kernel, ordered starts", None),
        ("arm64e.x1 kernel, ordered starts", Some(0xc000_000c_u32)),
    ] {
        let mut bytes = fileset_starts::tests::kernel();
        put(&mut bytes, 0x4000, &words(&FLOATS[0]));
        put(&mut bytes, 0x5000, &words(&FLOATS[1]));
        if let Some(subtype) = subtype {
            put(&mut bytes, 8, &subtype.to_le_bytes());
        }
        kinds.push(kind(name, &bytes, View::Member));
    }
    // A kernelcache split into segments for its extensions, with two
    // instructions in the kernel's own code.
    let mut split = crate::discovery::prelinked::tests::fixture();
    for field in [32, 48, 72 + 40] {
        put(&mut split, 32 + 152 + field, &8_u64.to_le_bytes());
    }
    put(&mut split, 0x1000, &words(&FLOATS[0]));
    kinds.push(kind("split arm64 kernelcache", &split, View::File));

    use dyld_builder::{Arch, B, FOO, Slide, Spec, build};
    let arm: [Vec<u8>; 4] = [
        vec![],
        words(&FLOATS[0]),
        words(&FLOATS[1]),
        words(&[0x1e61_2000, 0x1e61_4c00, RET]), // fcmp d0, d1; fcsel d0, d0, d1, mi
    ];
    let intel: [Vec<u8>; 4] = [
        vec![],
        vec![0xf2, 0x0f, 0x58, 0xc1, 0xc3], // addsd xmm0, xmm1
        vec![0xf2, 0x0f, 0x2a, 0xc7, 0xc3], // cvtsi2sd xmm0, edi
        // maxsd xmm1, xmm0; movapd xmm0, xmm1
        vec![0xf2, 0x0f, 0x5f, 0xc8, 0x66, 0x0f, 0x28, 0xc1, 0xc3],
    ];
    for (arch, slide, samples) in [
        (Arch::Arm64, Slide::V2, &arm),
        (Arch::Arm64e, Slide::V3, &arm),
        (Arch::X86_64, Slide::V2, &intel),
    ] {
        for (index, code) in samples.iter().enumerate() {
            let mut bytes = build(&Spec::new(arch, slide)).files.remove(0).1;
            put(&mut bytes, (FOO - B) as usize, code);
            let name = format!("{arch:?} cache image {index}");
            kinds.push(kind(name, &bytes, View::CacheImage(1)));
        }
    }
    kinds
}

/// A store with the file, and the id of the image in it that is analyzed.
fn stored(kind: &Kind) -> Result<(Fixture, String)> {
    let fixture = Fixture::build_with_bytes(&kind.bytes);
    let (root, id) = (&fixture.root, &fixture.binary_id);
    let parent = open_snapshot(root, id)?;
    let image = match kind.view {
        View::File => id.clone(),
        View::Slice(name) => {
            let view = crate::macho_slice_view::select_for_analysis(root, &parent, id, name)?;
            view.0.binary_id
        }
        View::Member => {
            let view = crate::fileset_view::select(root, &parent, id, 0)?;
            view.0.binary_id
        }
        View::CacheImage(index) => {
            let view = crate::dyld_view::select_cache_aware(root, &parent, id, index, &[], None)?;
            view.0.binary_id
        }
        View::Raw(arch, base) => {
            let options = crate::raw_firmware::SelectOptions {
                base: Some(base),
                arch: Some(arch),
                child: None,
                iv_key: None,
                code: Vec::new(),
            };
            let view = crate::raw_firmware::select(root, &parent, id, &options)?;
            view.0.binary_id
        }
        View::Com => {
            let path = root.join("fixture.elf");
            let report = crate::dos_view::firmware(&path, Some((root, id)))?;
            report["binary_id"].as_str().context("no view")?.to_owned()
        }
        View::M68k(base) => {
            let options = crate::raw_firmware::M68kOptions {
                cpu: crate::m68k::Cpu::M68020,
                base,
                entries: &[base],
                vectors: false,
                others: &[],
            };
            let report = crate::raw_firmware::m68k(
                &kind.bytes,
                Some(&options),
                crate::m68k::Abi::None,
                Some((root, id)),
            )?;
            report["binary_id"].as_str().context("no view")?.to_owned()
        }
    };
    Ok((fixture, image))
}

/// What is shown of a function, and the request it was really made under: that
/// of the plan or of one-function commands, fitted to the graph.
#[derive(Debug)]
struct Answer {
    request: semantic_profiles::ProfileId,
    status: DecompilationStatus,
    text: String,
}

impl PartialEq for Answer {
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status && self.text == other.text
    }
}

fn answer(root: &Path, page: crate::decomp_store::DecompilationPage) -> Result<Answer> {
    ensure!(page.next_offset.is_none(), "more than a page of text");
    let (saved, lines) = (&page.artifact, page.lines.iter());
    let lines: Vec<&str> = lines.map(|line| line.text.as_str()).collect();
    Ok(Answer {
        request: crate::decomp_store::stored_semantic_profile(
            root,
            &saved.binary_id,
            saved.address,
            &saved.artifact_id,
        )?,
        status: page.artifact.status,
        text: lines.join("\n"),
    })
}

/// One function alone. `mode` is that of the sweep's candidate, for a start
/// whose instruction set only calls from other code show.
fn alone(root: &Path, id: &str, address: u64, mode: Option<ArmMode>) -> Result<Answer> {
    let open = || {
        Ok(match crate::lookup::open_image_in_store(root, id)? {
            OpenedImage::Image(image) => Ok(Arc::from(image)),
            OpenedImage::Unsupported(message) => Err(message),
        })
    };
    let run = |mode| {
        crate::lookup::decompile_at_keeping_in_mode(root, id, address, 128, mode, false, open)
    };
    let outcome = match run(None) {
        Err(_) if mode.is_some() => run(mode)?,
        outcome => outcome?,
    };
    match outcome.0 {
        QuickOutcome::Decompiled(found) => answer(root, found.decompilation),
        QuickOutcome::Unsupported { message, .. } => bail!("{message}"),
    }
}

/// The rows of a finished sweep: the candidate, and its answer.
fn swept(root: &Path, id: &str, sweep: &str) -> Result<Vec<(SweepEntry, Answer)>> {
    while run_sweep_slice(root, id, sweep, 32)?.pending > 0 {}
    let page = read_sweep_page(root, id, sweep, 0, 100)?;
    ensure!(page.next_offset.is_none(), "more than a page of functions");
    let mut rows = Vec::new();
    for entry in page.entries {
        let address = entry.candidate.address;
        let row = entry.result.as_ref().context("no row")?;
        let Some(pin) = &row.decompilation_artifact_id else {
            bail!("0x{address:x}: {:?} {:?}", row.status, row.error);
        };
        let page = crate::decomp_store::read_decompilation_page(root, id, address, pin, 0, 128)?;
        rows.push((entry, answer(root, page)?));
    }
    ensure!(!rows.is_empty(), "no function");
    Ok(rows)
}

/// The start of a digest of a plan and of the names of all it has stored: the
/// same number says the same key, candidates, graphs and texts.
fn digest(plan: &str, rows: &[(SweepEntry, Answer)]) -> String {
    let mut hash = Sha256::new();
    hash.update(plan);
    for (entry, _) in rows {
        let row = entry.result.as_ref();
        let pins = row.map(|row| (&row.graph_artifact_id, &row.decompilation_artifact_id));
        hash.update(format!("{:x} {pins:?}", entry.candidate.address));
    }
    format!("{:x}", hash.finalize())[..12].to_owned()
}

/// A new sweep of a file against each of its functions alone.
struct Compared {
    key: ProfileKey,
    /// [`digest`] of the plan.
    digest: String,
    functions: usize,
    /// Both answers of each function they differ in.
    differ: Vec<String>,
    /// The pairs of requests the functions are shown under: by the sweep, and
    /// alone. That they are equal holds for every program of the kind, not only
    /// for this one.
    requests: BTreeSet<[semantic_profiles::ProfileId; 2]>,
}

fn compared(kind: &Kind) -> Result<Compared> {
    let (sweep, id) = stored(kind)?;
    let root = &sweep.root;
    let plan = prepare_sweep(root, &id, DiscoveryLimits::default())?.sweep_id;
    let key = open_sweep(root, &id, &plan)?.1.profile.context("no key")?;
    let rows = swept(root, &id, &plan)?;
    let (single, same) = stored(kind)?;
    ensure!(id == same, "one image, two ids");
    let mut differ = Vec::new();
    let mut requests = BTreeSet::new();
    for (entry, swept) in &rows {
        let at = entry.candidate.address;
        let alone = alone(&single.root, &id, at, entry.candidate.arm_mode)
            .with_context(|| format!("0x{at:x} alone"))?;
        requests.insert([swept.request, alone.request]);
        if *swept != alone {
            differ.push(format!(
                "0x{at:x}\n--- sweep, {:?}\n{}\n--- alone, {:?}\n{}",
                swept.status, swept.text, alone.status, alone.text
            ));
        }
    }
    Ok(Compared {
        key,
        digest: digest(&plan, &rows),
        functions: rows.len(),
        differ,
        requests,
    })
}

/// The names new plans have. Each must come out of a file above.
pub(super) const PLAN_NAMES: [&str; 37] = [
    SWEEP_PROFILE,
    XBE_SWEEP_PROFILE,
    PE_I386_CALLER_CLEANUP_SWEEP_PROFILE,
    MACHO_SLICE_SWEEP_PROFILE,
    PE_X64_SIGNED_DISPATCH_SWEEP_PROFILE,
    COFF_X64_OBJECT_SWEEP_PROFILE,
    ELF_X64_UNGUARDED_TABLES_SWEEP_PROFILE,
    ORBIS_SWEEP_PROFILE,
    MACHO_X64_DISPATCH_SWEEP_PROFILE,
    MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE,
    MACHO_VIEW_SWEEP_PROFILE,
    ARM32_ELF_CORE_SWEEP_PROFILE,
    RAW_ARM32_INDIRECT_SWEEP_PROFILE,
    GBA_SWEEP_PROFILE,
    VITA_SWEEP_PROFILE,
    ELF_AARCH64_LINUX_SYSCALLS_SWEEP_PROFILE,
    AARCH64_VECTOR_COMPARE_ADD_SWEEP_PROFILE,
    PE_AARCH64_FLOAT_CHECKS_SWEEP_PROFILE,
    RAW_AARCH64_SWEEP_PROFILE,
    MACHO_FLOAT_CHECKS_SWEEP_PROFILE,
    MACHO_ARM64E_X1_FLOAT_CHECKS_SWEEP_PROFILE,
    MACHO_BRANCH_PROOFS_SWEEP_PROFILE,
    MACHO_ARM64E_X1_SWEEP_PROFILE,
    MACHO_AARCH64_OBJC_MESSAGES_SWEEP_PROFILE,
    M68K_SWEEP_PROFILE,
    PPU_SWEEP_PROFILE,
    SPU_SWEEP_PROFILE,
    R5900_QUADWORD_MEMORY_SWEEP_PROFILE,
    DOS_SWEEP_PROFILE,
    RISCV_SWEEP_PROFILE,
    POWER_SWEEP_PROFILE,
    WIIU_RPX_SWEEP_PROFILE,
    MIPS_SWEEP_PROFILE,
    SPARC_SWEEP_PROFILE,
    AVR_SWEEP_PROFILE,
    XTENSA_SWEEP_PROFILE,
    // A 16-bit NE module plans the newest NE sweep profile.
    NE_LITERAL_FAR_CALLS_SWEEP_PROFILE,
];

#[test]
fn a_new_sweep_and_one_function_alone_give_the_same_answer_for_every_kind_of_file() {
    let mut names = BTreeSet::new();
    let mut wrong = Vec::new();
    for kind in kinds() {
        let found = match compared(&kind) {
            Ok(found) => found,
            Err(error) => {
                wrong.push(format!("{}: {error:#}", kind.name));
                continue;
            }
        };
        let Compared { key, differ, .. } = found;
        let short = key.name.rsplit('-').next().unwrap_or_default();
        let (name, count) = (&kind.name, found.functions);
        println!(
            "{name} | {short} | {} | {count} functions | {} differ",
            found.digest,
            differ.len()
        );
        if common_rules(&key).is_none() {
            wrong.push(format!("{name} ({short}): a request of its own"));
        }
        // Another request could lose a value in some other program.
        for [sweep, alone] in &found.requests {
            if sweep != alone {
                wrong.push(format!("{name} ({short}): {sweep:x}, alone {alone:x}"));
            }
        }
        if !differ.is_empty() {
            wrong.push(format!(
                "{name} ({short}): {} of {count} functions differ\n{}",
                differ.len(),
                differ.join("\n")
            ));
        }
        names.insert(key.name);
    }
    let expected: BTreeSet<String> = PLAN_NAMES.map(str::to_owned).into();
    if names != expected {
        wrong.push(format!(
            "plan names without a file: {:?}; not listed: {:?}",
            expected.difference(&names).collect::<Vec<_>>(),
            names.difference(&expected).collect::<Vec<_>>()
        ));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// What a new plan of this image was chosen by.
fn cpu_of(root: &Path, id: &str, key: &ProfileKey) -> Result<SnapshotCpu> {
    if *key == thumb_calls_key() {
        return Ok(SnapshotCpu::ThumbElf);
    }
    let cpu = snapshot_sweep_profile_for_id(root, &open_snapshot(root, id)?, id)?.2;
    ensure!(
        cpu.rendering_key(&key.name) == *key,
        "not chosen by {cpu:?}"
    );
    Ok(cpu)
}

/// The key of the plan 0.2.6 made of such an image, and the one before its kind
/// shared the rules of one-function commands, if it did in 0.2.6.
fn keys_of_026(name: &str, cpu: SnapshotCpu) -> (ProfileKey, Option<ProfileKey>) {
    let own = cpu.outputs_026_rendering_key(name);
    if common_rules_cpus_026(name).contains(&cpu) {
        (cpu.common_key(name, rules::releases()[1]), Some(own))
    } else {
        (own, None)
    }
}

fn plan_with(root: &Path, id: &str, key: ProfileKey) -> Result<String> {
    let snapshot = open_snapshot(root, id)?;
    let limits = plan_limits(DiscoveryLimits::default(), &key);
    let plan = prepare_sweep_profile(root, id, limits, key, Some(&snapshot), || {
        ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored)
    })?;
    Ok(plan.sweep_id)
}

/// The analyzer and the pin of the graph a row was made from.
fn graph_of(root: &Path, id: &str, entry: &SweepEntry) -> Result<(String, String)> {
    let row = entry.result.as_ref().context("no row")?;
    let pin = row.graph_artifact_id.clone().context("no graph")?;
    let at = entry.candidate.address;
    let page = crate::store::read_function_page_artifact(root, id, at, 0, 1, Some(&pin))?;
    Ok((page.analyzer_version, pin))
}

/// A plan of 0.2.6 goes on by its own rules in a store where a new plan of the
/// same image is finished: every graph and every text has the name it had in
/// 0.2.6. So does one with the request its kind had before it shared the rules.
/// Where the two releases read an image differently, their graphs have two
/// analyzer names, and a graph under one name is the same for both.
#[test]
fn a_plan_of_026_goes_on_by_its_own_rules_beside_a_new_one() -> Result<()> {
    let mut plans = BTreeSet::new();
    let mut found = String::new();
    for kind in kinds() {
        let (fixture, id) = stored(&kind)?;
        let (root, name) = (&fixture.root, &kind.name);
        let new = prepare_sweep(root, &id, DiscoveryLimits::default())?.sweep_id;
        let key = open_sweep(root, &id, &new)?.1.profile.context("no key")?;
        // 0.2.6 did not open DOS programs.
        if key.name == DOS_SWEEP_PROFILE {
            continue;
        }
        let cpu = cpu_of(root, &id, &key).with_context(|| name.clone())?;
        let graphs = |plan: &str| -> Result<AnalysisProfile> {
            let runner = SweepRunner::open(root, &id, plan)?;
            assert!(runner.writable, "{name}");
            Ok(runner.context.analysis_profile)
        };
        assert!(graphs(&new)? == AnalysisProfile::Current, "{name}");
        let rows = swept(root, &id, &new)?;
        let (last, before) = keys_of_026(&key.name, cpu);
        let shared = before.is_some();
        found += name;
        for (index, key) in [last].into_iter().chain(before).enumerate() {
            let old = plan_with(root, &id, key)?;
            assert_ne!(old, new, "{name}");
            let profile = graphs(&old)?;
            assert!(profile != AnalysisProfile::Current, "{name}");
            if shared && index == 0 {
                assert!(profile == AnalysisProfile::PreOutputs027, "{name}");
            }
            let old_rows = swept(root, &id, &old)?;
            // Since 0.2.7 discovery reads a raw ARM32 image as its graphs do. In
            // this one it reaches four more calls, behind floating-point
            // instructions the plans of 0.2.6 end at.
            let more = if name == "a32.raw" { 4 } else { 0 };
            assert_eq!(rows.len(), old_rows.len() + more, "{name}");
            let known: BTreeSet<_> = old_rows
                .iter()
                .map(|(earlier, _)| earlier.candidate.address)
                .collect();
            let same: Vec<_> = rows
                .iter()
                .filter(|(entry, _)| more == 0 || known.contains(&entry.candidate.address))
                .collect();
            assert_eq!(same.len(), old_rows.len(), "{name}");
            for ((entry, _), (earlier, _)) in same.into_iter().zip(&old_rows) {
                if more == 0 {
                    assert_eq!(entry.candidate, earlier.candidate, "{name}");
                } else {
                    let start =
                        |entry: &SweepEntry| (entry.candidate.address, entry.candidate.arm_mode);
                    assert_eq!(start(entry), start(earlier), "{name}");
                }
                let new = graph_of(root, &id, entry)?;
                let old = graph_of(root, &id, earlier)?;
                assert_eq!(new.0 == old.0, new.1 == old.1, "{name}: {new:?} {old:?}");
            }
            found += &format!(" | {}", digest(&old, &old_rows));
        }
        found.push('\n');
        plans.insert((key.name, key.discovery));
    }
    // Every name, and every way to find functions, that a new plan can have.
    let mut expected = BTreeSet::new();
    for name in PLAN_NAMES {
        if name == DOS_SWEEP_PROFILE {
            continue;
        }
        for cpu in common_rules_cpus(name) {
            expected.insert((name.to_owned(), cpu.rendering_key(name).discovery));
        }
    }
    assert_eq!(plans, expected);
    let wanted = PLANS_OF_026.replace("\r\n", "\n");
    assert_eq!(found, wanted, "plans-026.txt should be:\n{found}<end>");
    Ok(())
}

/// A sweep of Mach-O arm64 code and one function alone show what a read of a
/// memory tag (`ldg`) does. Until 0.2.7 only the sweep of an arm64e.x1 kernel
/// read as such (v200) did.
#[test]
fn tag_reads_are_shown_by_a_sweep_and_alone() -> Result<()> {
    let tag_read = words(&[0xd960_0129, RET]); // ldg x9, [x9]
    let mut kernel = fileset_starts::tests::kernel();
    put(&mut kernel, 0x4000, &words(&FLOATS[0]));
    put(&mut kernel, 0x5000, &tag_read);
    put(&mut kernel, 8, &0xc000_000c_u32.to_le_bytes());
    // The first function of a library, whose code stands at its address.
    let mut library = MAC_ARM64.to_vec();
    let (fixture, id) = stored(&kind("library", &library, View::File))?;
    let plan = prepare_sweep(&fixture.root, &id, DiscoveryLimits::default())?.sweep_id;
    let first = read_sweep_page(&fixture.root, &id, &plan, 0, 1)?.entries[0]
        .candidate
        .address;
    put(&mut library, first as usize, &tag_read);

    for (name, bytes, view) in [
        ("kernel", kernel, View::Member),
        ("library", library, View::File),
    ] {
        let kind = kind(name, &bytes, view);
        let (fixture, id) = stored(&kind)?;
        let root = &fixture.root;
        let plan = prepare_sweep(root, &id, DiscoveryLimits::default())?.sweep_id;
        let key = open_sweep(root, &id, &plan)?.1.profile.context("no key")?;
        assert_eq!(plans_fileset_x1(&key), name == "kernel");
        let image = ImageSource::resolve_in_store(root, &open_snapshot(root, &id)?)?.open()?;
        let (single, _) = stored(&kind)?;
        let mut tagged = 0;
        for (entry, swept) in swept(root, &id, &plan)? {
            let at = entry.candidate.address;
            assert_eq!(swept, alone(&single.root, &id, at, None)?, "{name}");
            if !swept.text.contains("__aarch64_ldg") {
                continue;
            }
            assert_eq!(swept.status, DecompilationStatus::Partial, "{name}");
            let graph = crate::analysis::analyze_function(&image, at, FUNCTION_LIMITS)?;
            let request = semantic_profiles::before_aarch64_ldg();
            let context = pipeline::Context::for_profile(request);
            let before = pipeline::run(&graph, &context).decompilation;
            assert_eq!(before.status, DecompilationStatus::Partial, "{name}");
            assert!(!before.text().contains("__aarch64_ldg"), "{name}");
            tagged += 1;
        }
        assert_eq!(tagged, 1, "{name}");
    }
    Ok(())
}

/// An x32 program of one function: enough padding to pass the limit of a
/// sweep, and an addition behind it.
fn long_function() -> Vec<u8> {
    let mut code = vec![0x90; FUNCTION_LIMITS.max_instructions + 300];
    code.extend([0xf2, 0x0f, 0x58, 0xc1, 0xc3]); // addsd xmm0, xmm1; ret
    let size = code.len() as u32;
    let mut out = b"\x7fELF\x01\x01\x01".to_vec();
    out.resize(16, 0);
    out.extend(words(&[2 | 62 << 16, 1, 0x40_1000, 52, 0, 0]));
    out.extend(words(&[52 | 32 << 16, 1, 0]));
    out.extend(words(&[1, 0x1000, 0x40_1000, 0x40_1000]));
    out.extend(words(&[size, size, 5, 0x1000]));
    out.resize(0x1000, 0);
    out.extend(code);
    out
}

/// The one difference that stays is one of size: a sweep reads at most 8,192
/// instructions of a function, and one function alone more. What a sweep cuts
/// there is `partial` and names the limit, whatever its text shows.
#[test]
fn a_function_past_the_limit_of_a_sweep_is_partial_and_names_the_limit() -> Result<()> {
    assert_eq!(FUNCTION_LIMITS.max_instructions, 8192);
    let kind = kind("long x32", &long_function(), View::File);
    let (fixture, id) = stored(&kind)?;
    let root = &fixture.root;
    let plan = prepare_sweep(root, &id, DiscoveryLimits::default())?.sweep_id;
    let key = open_sweep(root, &id, &plan)?.1.profile.context("no key")?;
    assert!(common_rules(&key).is_some());
    let rows = swept(root, &id, &plan)?;
    let [(entry, cut)] = rows.as_slice() else {
        bail!("{} functions", rows.len());
    };
    let text = &cut.text;
    assert_eq!(cut.status, DecompilationStatus::Partial, "{text}");
    let row = entry.result.as_ref().context("no row")?;
    assert_eq!(row.status, SweepResultStatus::Partial);
    let pin = row.graph_artifact_id.as_deref();
    let at = entry.candidate.address;
    let graph = crate::store::read_function_page_artifact(root, &id, at, 0, 1, pin)?;
    let reason = "instruction limit 8192 reached".to_owned();
    assert!(graph.warnings.contains(&reason), "{:?}", graph.warnings);
    let (single, _) = stored(&kind)?;
    let alone = alone(&single.root, &id, at, None)?;
    assert_eq!(alone.status, DecompilationStatus::Complete);
    assert!(alone.text.contains("_add_"), "{}", alone.text);
    Ok(())
}

const STACK: &[u8] = file!("every_kind/mx64.macho");
/// `table` of `mix.c` in it.
const TABLE: u64 = 0x1_0000_0610;

/// `STACK` with another case in the `switch` of `table`: a call of
/// `___stack_chk_fail`, and behind it, where nothing runs, a jump to the `jmp`
/// through the table. A case that leaves for a function with a stack check of
/// its own looks like this. Who reads on behind the call finds a way to the
/// `jmp` without the test of its index, and gives the `switch` up.
fn stack_check() -> Vec<u8> {
    let mut bytes = STACK.to_vec();
    let case = &mut bytes[0x668..0x673];
    // mov eax, [rip + sink]; lea eax, [rax + 2 * rax]; jmp
    assert_eq!(case[..6], [0x8b, 5, 0x92, 0x19, 0, 0]);
    // call ___stack_chk_fail; jmp to the dispatch; nop
    case.copy_from_slice(&[0xe8, 0x8b, 1, 0, 0, 0xeb, 0xcf, 0x90, 0x90, 0x90, 0x90]);
    bytes
}

/// The same file with unused data at its end: too large to be read whole for
/// the choice of a sweep's profile.
fn large(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes.resize(bytes.len() + (9 << 20), 0);
    bytes
}

/// The places in `STACK` that bind `___stack_chk_fail`: the command and the
/// header of the chained fixups, the import, its name and its pointer.
struct Binding {
    command: usize,
    import: usize,
    name: usize,
    pointer: usize,
}

fn binding(bytes: &[u8]) -> Binding {
    let mut command = 32;
    while word(bytes, command) != 0x8000_0034 {
        command += word(bytes, command + 4) as usize;
    }
    let fixups = word(bytes, command + 8) as usize;
    let [imports, names, count] = [8, 12, 16].map(|at| word(bytes, fixups + at) as usize);
    let name = |index: usize| {
        let import = word(bytes, fixups + imports + 4 * index);
        fixups + names + (import >> 9) as usize
    };
    let wanted = b"___stack_chk_fail\0";
    let index = (0..count).find(|&index| bytes[name(index)..].starts_with(wanted));
    let index = index.expect("the import");
    // The pointers are in the first page of `__DATA_CONST`.
    let pointer = (0x1000..0x2000)
        .step_by(8)
        .find(|&at| long(bytes, at) >> 63 == 1 && long(bytes, at) & 0xff_ffff == index as u64);
    Binding {
        command,
        import: fixups + imports + 4 * index,
        name: name(index),
        pointer: pointer.expect("the pointer"),
    }
}

/// `bytes` with a weak import of `___stack_chk_fail`: it is found by its name,
/// but nothing is proven.
fn weak_import(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let at = binding(&bytes).import;
    let import = word(&bytes, at);
    put(&mut bytes, at, &words(&[import | 1 << 8]));
    bytes
}

/// A sweep and one function alone end a path at a call of `___stack_chk_fail`
/// before they look for tables, but only where the file proves that the stub
/// goes there. Both read that proof from the bytes they read the code from. In
/// a file too large to choose the profile of the sweep by it, the answers are
/// the same.
#[test]
fn a_proven_stack_check_ends_a_path_before_tables_are_read() -> Result<()> {
    let answers = |bytes: &[u8]| -> Result<(String, bool, [Answer; 2])> {
        let kind = kind("stack check", bytes, View::File);
        let (fixture, id) = stored(&kind)?;
        let root = &fixture.root;
        // What one-function commands read, and what a sweep chooses by.
        let path = open_snapshot(root, &id)?;
        let file = Image::open(&path)?;
        let owned = Image::open_snapshot_bytes(&path, Arc::from(bytes))?;
        assert!(!file.has_owned_snapshot() && owned.has_owned_snapshot());
        assert!(file.macho_early_stack_failure_slots().is_empty());
        let proven = !file.macho_stack_failure_slots().is_empty();
        assert_eq!(
            file.macho_stack_failure_slots(),
            owned.macho_early_stack_failure_slots()
        );
        let plan = prepare_sweep(root, &id, DiscoveryLimits::default())?.sweep_id;
        let key = open_sweep(root, &id, &plan)?.1.profile.context("no key")?;
        let (single, _) = stored(&kind)?;
        let mut table = None;
        for (entry, swept) in swept(root, &id, &plan)? {
            let at = entry.candidate.address;
            let alone = alone(&single.root, &id, at, None)?;
            assert_eq!(swept, alone, "0x{at:x}");
            if at == TABLE {
                table = Some([swept, alone]);
            }
        }
        Ok((key.name, proven, table.context("no `table`")?))
    };
    let cases = |answer: &Answer| answer.text.matches("case ").count();

    let bytes = stack_check();
    let (name, proven, small) = answers(&bytes)?;
    assert!(proven);
    assert_eq!(name, MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE);
    let (name, proven, big) = answers(&large(&bytes))?;
    assert!(proven);
    assert_eq!(name, MACHO_X64_DISPATCH_SWEEP_PROFILE);
    for answer in small.iter().chain(&big) {
        assert_eq!(answer.status, DecompilationStatus::Complete);
        assert_eq!(cases(answer), 6, "{}", answer.text);
        assert_eq!(answer.text, small[0].text);
    }

    // Anything else at the stub proves nothing: the path goes on behind the
    // call, as it did, and the `switch` is given up.
    let at = binding(&bytes);
    let pointer = long(&bytes, at.pointer);
    let import = word(&bytes, at.import);
    let library = b"/usr/lib/libSystem.B.dylib";
    let library = bytes
        .windows(library.len())
        .position(|found| found == library);
    let library = library.context("no library")? + b"/usr/lib/libSystem.".len();
    let changes: [(&str, usize, Vec<u8>); 6] = [
        // Another command of the same shape in place of the chained fixups.
        ("no bindings at the start", at.command, words(&[0x2b])),
        ("another name", at.name + 16, b"n".to_vec()),
        ("another library", library, b"C".to_vec()),
        ("a weak import", at.import, words(&[import | 1 << 8])),
        (
            "an addend",
            at.pointer,
            (pointer | 1 << 24).to_le_bytes().into(),
        ),
        // The offset of `add`, with the place of the next pointer kept.
        (
            "an address in the file",
            at.pointer,
            (pointer & 0xfff << 51 | 0x4e0).to_le_bytes().into(),
        ),
    ];
    for (change, place, new) in changes {
        let mut changed = bytes.clone();
        assert_ne!(changed[place..place + new.len()], new[..], "{change}");
        put(&mut changed, place, &new);
        let files = if change == "an addend" {
            vec![large(&changed), changed]
        } else {
            vec![changed]
        };
        for file in files {
            let (name, proven, table) = answers(&file).with_context(|| change.to_owned())?;
            assert!(!proven, "{change}");
            assert_eq!(name, MACHO_X64_DISPATCH_SWEEP_PROFILE, "{change}");
            for answer in &table {
                assert_eq!(answer.status, DecompilationStatus::Partial, "{change}");
                assert_eq!(cases(answer), 0, "{change}: {}", answer.text);
            }
        }
    }
    Ok(())
}

/// The analyzer and the pin of the graph of `table` that a store has for
/// `profile`.
fn graph_for(root: &Path, id: &str, profile: AnalysisProfile) -> Result<Option<(String, String)>> {
    let found = cached_graph_with_profile(root, id, TABLE, FUNCTION_LIMITS, profile)?;
    let Some(pin) = found.map(|saved| saved.artifact_id()).transpose()? else {
        return Ok(None);
    };
    let page = crate::store::read_function_page_artifact(root, id, TABLE, 0, 1, Some(&pin))?;
    Ok(Some((page.analyzer_version, pin)))
}

/// A plan as 0.2.6 made it.
fn plan_of_026(root: &Path, id: &str) -> Result<String> {
    let (name, _, cpu) = snapshot_sweep_profile(root, &open_snapshot(root, id)?)?;
    plan_with(root, id, keys_of_026(name, cpu).0)
}

/// Leaves in a store what one-function commands showed of `table` before they
/// knew the proof: they read on behind the call, and saved the graph under the
/// name that 0.2.6 has for all other x86-64 Mach-O code. `unproven` holds the
/// same code without the proof.
fn leave_earlier_answer(root: &Path, id: &str, unproven: &[u8]) -> Result<String> {
    let earlier = Fixture::build_with_bytes(unproven);
    let image = Image::open(&open_snapshot(&earlier.root, &earlier.binary_id)?)?;
    let graph = crate::analysis::analyze_function(&image, TABLE, FUNCTION_LIMITS)?;
    assert_eq!(graph.status, AnalysisStatus::Partial);
    let unnamed = AnalysisProfile::PreMachoStackFailure;
    let saved = crate::store::stage_function(root, id, &graph, unnamed)?.publish()?;
    assert!(saved.analyzer_version.ends_with("-outputs-026-v1"));
    let pin = saved.artifact_id;
    let output = pipeline::run(&graph, &pipeline::Context::current());
    crate::decomp_store::save_output(root, id, &pin, &output)?;
    let found = cached_graph_with_profile(root, id, TABLE, FUNCTION_LIMITS, unnamed)?;
    assert!(found.is_some());
    Ok(pin)
}

/// A store may hold graphs of such a program from before its graphs had a name
/// of their own in 0.2.6. No plan of 0.2.6 takes one, and no one-function
/// command: each answers as in a new store.
#[test]
fn earlier_graphs_of_a_program_with_a_proven_stack_check_are_not_read() -> Result<()> {
    let at_026 = AnalysisProfile::PreOutputs027;
    for bytes in [stack_check(), large(&stack_check())] {
        let unproven = weak_import(&bytes);
        let kind = kind("stack check", &bytes, View::File);
        let (fresh, id) = stored(&kind)?;
        let wanted = alone(&fresh.root, &id, TABLE, None)?;
        assert_eq!(wanted.status, DecompilationStatus::Complete);
        assert_eq!(wanted.text.matches("case ").count(), 6, "{}", wanted.text);
        let graph = graph_for(&fresh.root, &id, AnalysisProfile::Current)?;
        let (name, own) = graph.context("no graph")?;
        assert!(name.ends_with("-outputs-027-v1"), "{name}");
        assert!(graph_for(&fresh.root, &id, at_026)?.is_none());
        let sweep = |root: &Path| -> Result<Vec<(SweepEntry, Answer)>> {
            swept(root, &id, &plan_of_026(root, &id)?)
        };
        let table = |rows: &[(SweepEntry, Answer)]| -> Result<(String, String)> {
            let row = rows.iter().find(|row| row.0.candidate.address == TABLE);
            let (entry, answer) = row.context("no `table`")?;
            let result = entry.result.as_ref().context("no row")?;
            let pin = result.graph_artifact_id.clone().context("no graph")?;
            Ok((pin, answer.text.clone()))
        };
        let all = sweep(&fresh.root)?;
        let (pin, text) = table(&all)?;
        assert_eq!(text, wanted.text);
        let (name, saved) = graph_for(&fresh.root, &id, at_026)?.context("no graph")?;
        assert!(name.ends_with("-outputs-026-stack-failure-v1"), "{name}");
        assert_eq!(saved, pin);
        // The graph of one function alone was made under larger limits, and a
        // complete one serves a new sweep as well.
        let new = prepare_sweep(&fresh.root, &id, DiscoveryLimits::default())?.sweep_id;
        let new = table(&swept(&fresh.root, &id, &new)?)?;
        assert_eq!(new, (own, wanted.text.clone()));

        // An earlier graph, then one function alone.
        let (store, _) = stored(&kind)?;
        let earlier = leave_earlier_answer(&store.root, &id, &unproven)?;
        for profile in [AnalysisProfile::Current, at_026] {
            assert!(graph_for(&store.root, &id, profile)?.is_none());
        }
        assert_eq!(alone(&store.root, &id, TABLE, None)?, wanted);

        // An earlier graph, then a sweep of 0.2.6, then one function alone.
        let (store, _) = stored(&kind)?;
        leave_earlier_answer(&store.root, &id, &unproven)?;
        let rows = sweep(&store.root)?;
        for ((entry, now), (_, then)) in rows.iter().zip(&all) {
            assert_eq!(now, then, "0x{:x}", entry.candidate.address);
        }
        assert_eq!(table(&rows)?.0, pin);
        assert_ne!(pin, earlier);
        assert_eq!(alone(&store.root, &id, TABLE, None)?, wanted);

        // A sweep of 0.2.6, then an earlier build.
        let (store, _) = stored(&kind)?;
        sweep(&store.root)?;
        leave_earlier_answer(&store.root, &id, &unproven)?;
        let shared = graph_for(&store.root, &id, at_026)?.context("no graph")?;
        assert_eq!(shared.1, pin);
        assert_eq!(alone(&store.root, &id, TABLE, None)?, wanted);
    }

    // Without the proof the name is the one it was, and a plan of 0.2.6 reads
    // the graph.
    let bytes = weak_import(&stack_check());
    let (store, id) = stored(&kind("stack check", &bytes, View::File))?;
    let earlier = leave_earlier_answer(&store.root, &id, &bytes)?;
    let (name, pin) = graph_for(&store.root, &id, at_026)?.context("no graph")?;
    assert!(name.ends_with("-outputs-026-v1"), "{name}");
    assert_eq!(pin, earlier);
    Ok(())
}

/// The plan 0.2.6 made of a program over 8 MiB (v206) is no other one than before
/// the name. One that was left half done goes on: the rows it has stay, the
/// others name their graphs anew, and the texts are those of a sweep in one go.
#[test]
fn a_half_finished_sweep_of_a_large_program_goes_on_under_the_new_name() -> Result<()> {
    let kind = kind("stack check", &large(&stack_check()), View::File);
    let (whole, id) = stored(&kind)?;
    let plan = plan_of_026(&whole.root, &id)?;
    let all = swept(&whole.root, &id, &plan)?;

    let (store, _) = stored(&kind)?;
    let root = &store.root;
    assert_eq!(plan_of_026(root, &id)?, plan);
    let mut runner = SweepRunner::open(root, &id, &plan)?;
    let context = Arc::get_mut(&mut runner.context).context("shared")?;
    assert!(context.stored_profile == AnalysisProfile::PreOutputs027);
    context.stored_profile = AnalysisProfile::PreMachoStackFailure;
    let first = all.len() / 2;
    let done = runner.run(first, || {
        ImageSource::resolve_in_store(root, &open_snapshot(root, &id)?)?.open()
    })?;
    assert_eq!(done.pending, all.len() - first);
    drop(runner);

    let rows = swept(root, &id, &plan)?;
    assert_eq!(rows.len(), all.len());
    let mut names = Vec::new();
    for ((entry, now), (_, then)) in rows.iter().zip(&all) {
        let at = entry.candidate.address;
        assert_eq!(now, then, "0x{at:x}");
        let result = entry.result.as_ref().context("no row")?;
        let pin = result.graph_artifact_id.as_deref();
        let page = crate::store::read_function_page_artifact(root, &id, at, 0, 1, pin)?;
        names.push(page.analyzer_version.ends_with("-stack-failure-v1"));
    }
    assert_eq!(names.iter().filter(|new| !**new).count(), first);
    Ok(())
}
