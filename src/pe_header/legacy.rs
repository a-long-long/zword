//! Recognition of the pre-PE executable formats an MZ stub can lead to: NE
//! (16-bit Windows 3.x and OS/2 1.x), LE (Windows 3.x/9x virtual device
//! drivers, OS/2 2.x) and LX (32-bit OS/2). zword decodes none of them; it
//! reports the format with an explicit unsupported state and a few header
//! fields read with bounds.

use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyFormat {
    Ne,
    Le,
    Lx,
}

impl LegacyFormat {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Ne => {
                "16-bit NE (Windows 3.x / OS/2): decoded as 16-bit x86 over a segment-linearized address space"
            }
            Self::Le => {
                "unsupported executable format: LE linear executable (Windows 3.x/9x VxD, OS/2 2.x)"
            }
            Self::Lx => "unsupported executable format: 32-bit LX (OS/2 2.x and later)",
        }
    }

    /// The inspection state of this format's code.
    pub fn status(self) -> &'static str {
        match self {
            Self::Ne => "decoded",
            Self::Le | Self::Lx => "unsupported",
        }
    }
}

/// The new-executable signature after an MZ stub, when it is NE, LE or LX.
pub fn probe(file: &mut File) -> io::Result<Option<(LegacyFormat, u32)>> {
    let length = file.metadata()?.len();
    let mut dos = [0_u8; 0x40];
    file.seek(SeekFrom::Start(0))?;
    if length < 0x40 {
        return Ok(None);
    }
    file.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]);
    if u64::from(lfanew) + 2 > length || lfanew < 0x40 {
        return Ok(None);
    }
    let mut signature = [0_u8; 2];
    file.seek(SeekFrom::Start(u64::from(lfanew)))?;
    file.read_exact(&mut signature)?;
    Ok(match &signature {
        b"NE" => Some((LegacyFormat::Ne, lfanew)),
        b"LE" => Some((LegacyFormat::Le, lfanew)),
        b"LX" => Some((LegacyFormat::Lx, lfanew)),
        _ => None,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct LegacyExecutable {
    pub format: LegacyFormat,
    /// Always `unsupported`: no code of these formats is decoded.
    pub status: &'static str,
    pub reason: &'static str,
    /// File offset of the NE/LE/LX header (e_lfanew).
    pub header_file_offset: u32,
    /// `header` when every field below was read, `partial` when the header
    /// is truncated.
    pub fields: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_os: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linker_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_windows_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_flags: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_count: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_count: Option<u32>,
    /// NE-only entry, name, import and resource metadata. It is a bounded
    /// inspection page; the full export rows are kept by the function index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ne: Option<crate::ne::NeInspection>,
}

/// Header bytes read after e_lfanew.
const HEADER_BYTES: usize = 0xc4;
/// A resident-name entry is at most a length byte and 255 characters.
const NAME_BYTES: usize = 256;

fn ne_target_os(value: u8) -> &'static str {
    match value {
        0 => "unknown",
        1 => "os2",
        2 => "windows",
        3 => "european_dos_4",
        4 => "windows_386",
        5 => "boss",
        _ => "other",
    }
}

fn le_target_os(value: u16) -> &'static str {
    match value {
        0 => "unknown",
        1 => "os2",
        2 => "windows",
        3 => "dos_4",
        4 => "windows_386",
        _ => "other",
    }
}

fn le_cpu(value: u16) -> &'static str {
    match value {
        1 => "i286",
        2 => "i386",
        3 => "i486",
        4 => "pentium",
        0x20 => "i860_n10",
        0x21 => "i860_n11",
        0x40 => "mips_r2000_r3000",
        0x41 => "mips_r6000",
        0x42 => "mips_r4000",
        _ => "other",
    }
}

fn le_module_type(flags: u32) -> &'static str {
    match flags & 0x38000 {
        0x00000 => "program",
        0x08000 => "library",
        0x18000 => "protected_memory_library",
        0x20000 => "physical_device_driver",
        0x28000 => "virtual_device_driver",
        _ => "other",
    }
}

/// A Pascal string (length byte, then text) at `offset`, bounded to the file.
fn pascal(file: &mut File, length: u64, offset: u64) -> io::Result<Option<String>> {
    if offset >= length {
        return Ok(None);
    }
    let available = (length - offset).min(NAME_BYTES as u64) as usize;
    let mut bytes = vec![0; available];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    let count = usize::from(*bytes.first().unwrap_or(&0));
    // A module name is printable ASCII; anything else is not a name table.
    Ok(bytes
        .get(1..1 + count)
        .filter(|name| !name.is_empty() && name.iter().all(|byte| (0x21..0x7f).contains(byte)))
        .map(|name| String::from_utf8_lossy(name).into_owned()))
}

/// Read the cheap, safe header fields of an NE, LE or LX executable.
pub fn read(file: &mut File, format: LegacyFormat, lfanew: u32) -> io::Result<LegacyExecutable> {
    let length = file.metadata()?.len();
    let start = u64::from(lfanew);
    let available = length.saturating_sub(start).min(HEADER_BYTES as u64) as usize;
    let mut header = vec![0; available];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut header)?;
    let byte = |at: usize| header.get(at).copied();
    let word = |at: usize| Some(u16::from_le_bytes([byte(at)?, byte(at + 1)?]));
    let dword = |at: usize| {
        Some(u32::from_le_bytes([
            byte(at)?,
            byte(at + 1)?,
            byte(at + 2)?,
            byte(at + 3)?,
        ]))
    };
    let mut report = LegacyExecutable {
        format,
        status: format.status(),
        reason: format.reason(),
        header_file_offset: lfanew,
        fields: "header",
        target_os: None,
        module_name: None,
        linker_version: None,
        expected_windows_version: None,
        module_flags: None,
        library: None,
        module_type: None,
        segment_count: None,
        cpu: None,
        object_count: None,
        ne: None,
    };
    match format {
        LegacyFormat::Ne => {
            if header.len() < 0x40 {
                report.fields = "partial";
            }
            report.linker_version = byte(2)
                .zip(byte(3))
                .map(|(major, minor)| format!("{major}.{minor}"));
            if let Some(flags) = word(0x0c) {
                report.module_flags = Some(format!("0x{flags:04x}"));
                report.library = Some(flags & 0x8000 != 0);
            }
            report.segment_count = word(0x1c);
            report.target_os = byte(0x36).map(ne_target_os);
            report.expected_windows_version = byte(0x3f)
                .zip(byte(0x3e))
                .filter(|&(major, minor)| major != 0 || minor != 0)
                .map(|(major, minor)| format!("{major}.{minor}"));
            // The resident-name table follows the 0x40-byte header.
            if let Some(resident) = word(0x26).filter(|&offset| offset >= 0x40) {
                report.module_name = pascal(file, length, start + u64::from(resident))?;
            }
            report.ne = match crate::ne::read_ne_inspection(file) {
                Ok(inspection) => Some(inspection),
                Err(error) => {
                    report.fields = "partial";
                    Some(crate::ne::NeInspection::unreadable(format!("{error:#}")))
                }
            };
        }
        LegacyFormat::Le | LegacyFormat::Lx => {
            if header.len() < 0x5c {
                report.fields = "partial";
            }
            report.cpu = word(0x08).map(le_cpu);
            report.target_os = word(0x0a).map(le_target_os);
            if let Some(flags) = dword(0x10) {
                report.module_flags = Some(format!("0x{flags:08x}"));
                report.module_type = Some(le_module_type(flags));
                report.library = Some(flags & 0x8000 != 0);
            }
            report.object_count = dword(0x44);
            if let Some(resident) = dword(0x58).filter(|&offset| offset >= 0xc4) {
                report.module_name = pascal(file, length, start + u64::from(resident))?;
            }
        }
    }
    Ok(report)
}
