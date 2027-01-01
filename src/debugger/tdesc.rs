//! Register layouts: read from the server's target description
//! (`qXfer:features:read:target.xml`, with its `xi:include` files), or a
//! built-in default for x86, x86-64 and AArch64 when the server offers none. The
//! XML is untrusted: total bytes, include depth and count, register count
//! and width are bounded.

use anyhow::{Result, bail, ensure};
use quick_xml::{Reader, XmlVersion, events::Event};

/// Bytes of target-description XML read in all.
pub const MAX_XML_BYTES: usize = 1 << 20;
pub const MAX_INCLUDE_DEPTH: usize = 4;
pub const MAX_INCLUDES: usize = 64;
pub const MAX_REGISTERS: usize = 1024;
/// SVE vector registers are up to 2048 bits.
pub const MAX_REGISTER_BITS: u32 = 2048;
const MAX_REGNUM: u32 = 4096;

/// The architectures zword maps stops for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// 32-bit x86 (i386), the layout of Win32 processes and XP-era images.
    X86,
    X86_64,
    Aarch64,
    Other,
}

impl Arch {
    /// From a target description's `<architecture>` text.
    pub fn from_tdesc(text: &str) -> Self {
        match text.trim() {
            "i386:x86-64" | "x86-64" | "x86_64" | "i386:x86-64:intel" => Self::X86_64,
            "i386" | "i386:intel" | "i386:x86" | "i386:x86-32" | "i686" | "x86" => Self::X86,
            name if name.starts_with("aarch64") => Self::Aarch64,
            _ => Self::Other,
        }
    }

    /// From zword's image architecture name.
    pub fn from_image(name: &str) -> Self {
        match name {
            "x86_64" | "x86-64" | "amd64" => Self::X86_64,
            "i386" | "i486" | "i586" | "i686" | "x86" => Self::X86,
            "aarch64" | "arm64" => Self::Aarch64,
            _ => Self::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Other => "other",
        }
    }

    /// The program counter's register name.
    pub fn pc(self) -> &'static str {
        match self {
            Self::X86 => "eip",
            Self::X86_64 => "rip",
            Self::Aarch64 | Self::Other => "pc",
        }
    }

    /// The software breakpoint `kind` of a Z0/Z1 packet.
    pub fn breakpoint_kind(self) -> u32 {
        match self {
            Self::X86 | Self::X86_64 => 1,
            Self::Aarch64 | Self::Other => 4,
        }
    }

    /// Most bytes one instruction takes.
    pub fn max_instruction(self) -> usize {
        match self {
            Self::X86 | Self::X86_64 => 15,
            Self::Aarch64 | Self::Other => 4,
        }
    }
}

/// One register of a layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    pub name: String,
    pub regnum: u32,
    pub bits: u32,
    /// `general` for the integer core registers (brief answers show these).
    pub general: bool,
    /// Byte offset of the register in the `g` packet, when the description
    /// gives one (lldb-server does; its `g` order is not regnum order).
    pub offset: Option<u32>,
}

/// Registers in `g` packet order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub arch: Arch,
    /// The `<architecture>` text, when the server sent a description.
    pub described_arch: Option<String>,
    pub registers: Vec<Register>,
    /// `target.xml`, or `builtin` when the server offered none.
    pub source: &'static str,
}

impl Layout {
    pub fn by_number(&self, regnum: u32) -> Option<&Register> {
        self.registers
            .iter()
            .find(|register| register.regnum == regnum)
    }

    pub fn by_name(&self, name: &str) -> Option<&Register> {
        self.registers
            .iter()
            .find(|register| register.name.eq_ignore_ascii_case(name))
    }

    /// The built-in layout of an architecture: GDB's default `g` order.
    pub fn builtin(arch: Arch) -> Option<Self> {
        let mut registers = Vec::new();
        let mut push = |name: &str, bits: u32, general: bool| {
            let regnum = registers.len() as u32;
            registers.push(Register {
                name: name.to_owned(),
                regnum,
                bits,
                general,
                offset: None,
            });
        };
        match arch {
            Arch::X86 => {
                for name in [
                    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags",
                ] {
                    push(name, 32, true);
                }
                for name in ["cs", "ss", "ds", "es", "fs", "gs"] {
                    push(name, 32, false);
                }
            }
            Arch::X86_64 => {
                for name in [
                    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10",
                    "r11", "r12", "r13", "r14", "r15", "rip",
                ] {
                    push(name, 64, true);
                }
                push("eflags", 32, true);
                for name in ["cs", "ss", "ds", "es", "fs", "gs"] {
                    push(name, 32, false);
                }
            }
            Arch::Aarch64 => {
                for number in 0..31 {
                    push(&format!("x{number}"), 64, true);
                }
                push("sp", 64, true);
                push("pc", 64, true);
                push("cpsr", 32, true);
            }
            Arch::Other => return None,
        }
        Some(Self {
            arch,
            described_arch: None,
            registers,
            source: "builtin",
        })
    }

    /// Build a layout from `target.xml`, fetching included files with
    /// `fetch` (annex name to bytes). `fallback` is the architecture of the
    /// stored binary, used when the description names none.
    pub fn from_target_xml(
        root: &[u8],
        fallback: Arch,
        fetch: &mut dyn FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let mut builder = Builder::default();
        builder.document(root, 0, fetch)?;
        ensure!(
            !builder.registers.is_empty(),
            "the target description names no register"
        );
        let arch = builder
            .arch
            .as_deref()
            .map(Arch::from_tdesc)
            .filter(|arch| *arch != Arch::Other)
            .unwrap_or(fallback);
        let general = general_names(arch);
        let mut registers = builder.registers;
        for register in &mut registers {
            register.general = general.contains(&register.name.as_str());
        }
        Ok(Self {
            arch,
            described_arch: builder.arch,
            registers,
            source: "target.xml",
        })
    }
}

fn general_names(arch: Arch) -> &'static [&'static str] {
    const X86: &[&str] = &[
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip", "eflags", "rflags", "fs_base", "gs_base",
    ];
    const X86_32: &[&str] = &[
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags",
    ];
    const A64: &[&str] = &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30", "sp", "pc", "cpsr",
    ];
    match arch {
        Arch::X86 => X86_32,
        Arch::X86_64 => X86,
        Arch::Aarch64 => A64,
        Arch::Other => &[],
    }
}

#[derive(Default)]
struct Builder {
    arch: Option<String>,
    registers: Vec<Register>,
    next_regnum: u32,
    bytes: usize,
    includes: usize,
}

fn attribute(element: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Result<Option<String>> {
    for attribute in element.attributes() {
        let attribute = attribute?;
        if attribute.key.as_ref() == key {
            return Ok(Some(
                attribute
                    .normalized_value(XmlVersion::Implicit1_0)?
                    .into_owned(),
            ));
        }
    }
    Ok(None)
}

impl Builder {
    fn document(
        &mut self,
        xml: &[u8],
        depth: usize,
        fetch: &mut dyn FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<()> {
        self.bytes += xml.len();
        ensure!(
            self.bytes <= MAX_XML_BYTES,
            "the target description exceeds {MAX_XML_BYTES} bytes"
        );
        let mut reader = Reader::from_reader(xml);
        let mut buffer = Vec::new();
        let mut in_architecture = false;
        loop {
            let event = reader.read_event_into(&mut buffer)?;
            match &event {
                Event::Start(element) | Event::Empty(element) => {
                    let empty = matches!(event, Event::Empty(_));
                    match element.name().as_ref() {
                        b"architecture" if !empty => in_architecture = true,
                        b"xi:include" | b"include" => {
                            let Some(href) = attribute(element, b"href")? else {
                                bail!("an include has no href");
                            };
                            ensure!(
                                depth < MAX_INCLUDE_DEPTH,
                                "target description includes nest deeper than {MAX_INCLUDE_DEPTH}"
                            );
                            self.includes += 1;
                            ensure!(
                                self.includes <= MAX_INCLUDES,
                                "the target description has more than {MAX_INCLUDES} includes"
                            );
                            ensure!(
                                href.len() <= 256
                                    && href
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                                "include name {href:?} is not a plain annex name"
                            );
                            let included = fetch(&href)?;
                            self.document(&included, depth + 1, fetch)?;
                        }
                        b"reg" => self.register(element)?,
                        _ => {}
                    }
                }
                Event::Text(text) if in_architecture => {
                    let text = text.decode()?;
                    ensure!(text.len() <= 64, "architecture name longer than 64 bytes");
                    self.arch = Some(text.trim().to_owned());
                }
                Event::End(element) if element.name().as_ref() == b"architecture" => {
                    in_architecture = false;
                }
                Event::Eof => break,
                _ => {}
            }
            buffer.clear();
        }
        Ok(())
    }

    fn register(&mut self, element: &quick_xml::events::BytesStart<'_>) -> Result<()> {
        ensure!(
            self.registers.len() < MAX_REGISTERS,
            "the target description has more than {MAX_REGISTERS} registers"
        );
        let name = attribute(element, b"name")?.unwrap_or_default();
        ensure!(
            !name.is_empty() && name.len() <= 64,
            "a register name is empty or longer than 64 bytes"
        );
        let bits: u32 = attribute(element, b"bitsize")?
            .ok_or_else(|| anyhow::anyhow!("register {name} has no bitsize"))?
            .parse()
            .map_err(|_| anyhow::anyhow!("register {name} has an invalid bitsize"))?;
        ensure!(
            bits > 0 && bits <= MAX_REGISTER_BITS && bits % 8 == 0,
            "register {name} has bitsize {bits} (8 to {MAX_REGISTER_BITS}, whole bytes)"
        );
        if let Some(regnum) = attribute(element, b"regnum")? {
            let regnum: u32 = regnum
                .parse()
                .map_err(|_| anyhow::anyhow!("register {name} has an invalid regnum"))?;
            ensure!(regnum <= MAX_REGNUM, "register {name} has regnum {regnum}");
            self.next_regnum = regnum;
        }
        ensure!(
            self.next_regnum <= MAX_REGNUM,
            "register numbers exceed {MAX_REGNUM}"
        );
        let offset = match attribute(element, b"offset")? {
            None => None,
            Some(text) => {
                let offset: u32 = text
                    .parse()
                    .map_err(|_| anyhow::anyhow!("register {name} has an invalid offset"))?;
                ensure!(
                    offset as usize <= super::rsp::MAX_PACKET / 2,
                    "register {name} has offset {offset}, past any packet"
                );
                Some(offset)
            }
        };
        self.registers.push(Register {
            name,
            regnum: self.next_regnum,
            bits,
            general: false,
            offset,
        });
        self.next_regnum += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: &str = r#"<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target><architecture>i386:x86-64</architecture>
<osabi>GNU/Linux</osabi>
<xi:include href="64bit-core.xml"/>
</target>"#;

    const CORE: &str = r#"<?xml version="1.0"?>
<feature name="org.gnu.gdb.i386.core">
  <reg name="rax" bitsize="64" type="int64"/>
  <reg name="rbx" bitsize="64" type="int64"/>
  <reg name="rip" bitsize="64" type="code_ptr" regnum="16"/>
  <reg name="eflags" bitsize="32" type="i386_eflags"/>
  <reg name="st0" bitsize="80" type="i387_ext"/>
</feature>"#;

    #[test]
    fn reads_a_description_with_includes() {
        let mut fetch = |name: &str| -> Result<Vec<u8>> {
            ensure!(name == "64bit-core.xml", "unexpected {name}");
            Ok(CORE.as_bytes().to_vec())
        };
        let layout = Layout::from_target_xml(TARGET.as_bytes(), Arch::Aarch64, &mut fetch).unwrap();
        assert_eq!(layout.arch, Arch::X86_64);
        assert_eq!(layout.described_arch.as_deref(), Some("i386:x86-64"));
        let names: Vec<_> = layout
            .registers
            .iter()
            .map(|r| (r.name.as_str(), r.regnum, r.bits))
            .collect();
        assert_eq!(
            names,
            vec![
                ("rax", 0, 64),
                ("rbx", 1, 64),
                ("rip", 16, 64),
                ("eflags", 17, 32),
                ("st0", 18, 80)
            ]
        );
        assert!(layout.by_name("RIP").unwrap().general);
        assert!(!layout.by_name("st0").unwrap().general);
    }

    #[test]
    fn hostile_descriptions_fail_cleanly() {
        // Self-include: bounded by depth.
        let looping = r#"<target><xi:include href="a.xml"/></target>"#;
        let mut fetch = |_: &str| -> Result<Vec<u8>> { Ok(looping.as_bytes().to_vec()) };
        assert!(Layout::from_target_xml(looping.as_bytes(), Arch::X86_64, &mut fetch).is_err());
        let mut none = |_: &str| -> Result<Vec<u8>> { bail!("no includes") };
        for bad in [
            r#"<target><reg name="a" bitsize="7"/></target>"#,
            r#"<target><reg name="a" bitsize="4096"/></target>"#,
            r#"<target><reg name="a"/></target>"#,
            r#"<target><reg name="a" bitsize="64" regnum="99999999"/></target>"#,
            r#"<target><xi:include href="../../etc/passwd"/></target>"#,
            r#"<target><reg name="a" bitsize="64""#,
            r#"<target></target>"#,
        ] {
            assert!(
                Layout::from_target_xml(bad.as_bytes(), Arch::X86_64, &mut none).is_err(),
                "{bad}"
            );
        }
        let mut many = String::from("<target>");
        for index in 0..=MAX_REGISTERS {
            many.push_str(&format!(r#"<reg name="r{index}" bitsize="64"/>"#));
        }
        many.push_str("</target>");
        assert!(Layout::from_target_xml(many.as_bytes(), Arch::X86_64, &mut none).is_err());
    }

    /// lldb-server places registers in the `g` packet by `offset`, not in
    /// regnum order; an offset past any packet is refused.
    #[test]
    fn register_offsets() {
        let mut none = |_: &str| -> Result<Vec<u8>> { bail!("no includes") };
        let xml = r#"<target><architecture>x86_64</architecture><feature>
            <reg name="rax" bitsize="64" regnum="0" offset="80"/>
            <reg name="rflags" bitsize="64" regnum="17" offset="144"/>
            </feature></target>"#;
        let layout = Layout::from_target_xml(xml.as_bytes(), Arch::Aarch64, &mut none).unwrap();
        assert_eq!(layout.arch, Arch::X86_64);
        assert_eq!(layout.by_name("rax").unwrap().offset, Some(80));
        assert!(layout.by_name("rflags").unwrap().general);
        let far = r#"<target><reg name="a" bitsize="64" offset="99999999"/></target>"#;
        assert!(Layout::from_target_xml(far.as_bytes(), Arch::X86_64, &mut none).is_err());
        let bad = r#"<target><reg name="a" bitsize="64" offset="-1"/></target>"#;
        assert!(Layout::from_target_xml(bad.as_bytes(), Arch::X86_64, &mut none).is_err());
    }

    #[test]
    fn builtin_layouts() {
        let x86 = Layout::builtin(Arch::X86_64).unwrap();
        assert_eq!(x86.by_name("rip").unwrap().regnum, 16);
        let i386 = Layout::builtin(Arch::X86).unwrap();
        assert_eq!(i386.by_name("eip").unwrap().regnum, 8);
        assert_eq!(i386.by_name("gs").unwrap().regnum, 15);
        assert_eq!(i386.by_name("gs").unwrap().bits, 32);
        assert!(i386.by_name("eip").unwrap().general);
        assert!(!i386.by_name("gs").unwrap().general);
        let a64 = Layout::builtin(Arch::Aarch64).unwrap();
        assert_eq!(a64.by_name("pc").unwrap().regnum, 32);
        assert!(Layout::builtin(Arch::Other).is_none());
    }

    #[test]
    fn i386_descriptions_and_image_names_map_to_x86() {
        assert_eq!(Arch::from_tdesc("i386"), Arch::X86);
        assert_eq!(Arch::from_tdesc("i386:intel"), Arch::X86);
        assert_eq!(Arch::from_tdesc("i386:x86-64"), Arch::X86_64);
        assert_eq!(Arch::from_image("i386"), Arch::X86);
        assert_eq!(Arch::from_image("x86_16"), Arch::Other);
        assert_eq!(Arch::X86.name(), "x86");
        assert_eq!(Arch::X86.pc(), "eip");
        assert_eq!(Arch::X86.breakpoint_kind(), 1);
        let mut none = |_: &str| -> Result<Vec<u8>> { bail!("no includes") };
        let xml = r#"<target><architecture>i386</architecture><feature>
            <reg name="eax" bitsize="32" regnum="0"/>
            <reg name="eip" bitsize="32" regnum="8"/>
            </feature></target>"#;
        let layout = Layout::from_target_xml(xml.as_bytes(), Arch::Other, &mut none).unwrap();
        assert_eq!(layout.arch, Arch::X86);
        assert!(layout.by_name("eip").unwrap().general);
    }
}
