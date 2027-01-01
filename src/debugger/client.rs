//! The protocol client: handshake, requests with deadlines and resends,
//! registers, memory, breakpoints, resume and stop replies, and the load
//! facts (auxv, svr4 library list, qOffsets) the server reports.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

use super::link::{Link, Lost, Received, TimedOut, Unsupported};
use super::rsp::{self, Event, Framer};
use super::tdesc::{Arch, Layout};

/// Resends of a packet the server refused (`-`) before giving up.
const MAX_RESENDS: usize = 3;
/// Packets the server may send that are not the reply (console output,
/// notifications) before a request gives up.
const MAX_INTERLEAVED: usize = 4096;
/// Acknowledgements and notifications skipped while waiting for one packet.
const MAX_SKIPPED_EVENTS: usize = 4096;
/// Bytes of console packets skipped while waiting for one answer.
const MAX_SKIPPED_BYTES: usize = 16 << 20;
/// Characters of one load-fact note: the text comes from the debug server.
const MAX_NOTE_CHARS: usize = 256;

/// A note about the load facts, cut to [`MAX_NOTE_CHARS`] characters: error
/// text can carry names the debug server chose (an XML tag of any length).
fn note(what: &str, error: &anyhow::Error) -> String {
    let text = format!("{what}: {error:#}");
    if text.chars().count() <= MAX_NOTE_CHARS {
        return text;
    }
    let mut cut: String = text.chars().take(MAX_NOTE_CHARS).collect();
    cut.push_str("...");
    cut
}
/// Console output kept per stop.
pub const MAX_CONSOLE: usize = 4096;
/// Bytes of one memory request, below any server's packet size.
const MEMORY_CHUNK: usize = 2048;
/// Most memory one call reads.
pub const MAX_MEMORY_READ: usize = 64 * 1024;
/// Most bytes of a qXfer object read (auxv, svr4 list, one XML file).
const MAX_XFER: usize = 1 << 20;
/// Registers a stop packet may carry that we keep.
const MAX_STOP_REGISTERS: usize = 1024;
/// Threads listed at most, and pages of the list.
pub const MAX_THREADS: usize = 4096;
const MAX_THREAD_PAGES: usize = 64;
/// Bytes one memory write takes at most.
pub const MAX_MEMORY_WRITE: usize = 4096;

/// A protocol thread id: hex, `-1`/`0`, or `pPID.TID`; 1 to 40 bytes.
pub fn valid_thread_id(id: &str) -> bool {
    (1..=40).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b'p' | b'.' | b'-'))
}

/// Default deadline of a request that is not a resume.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// Deadline of the handshake requests.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Why the target stopped, as the stop packet says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// `S`/`T` packets: the signal number.
    pub signal: Option<u8>,
    /// `W`: exit code; `X`: the terminating signal.
    pub exited: Option<u8>,
    pub killed: Option<u8>,
    pub thread: Option<String>,
    /// `swbreak`, `hwbreak`, `watch`, `rwatch`, `awatch`, `library`, ...
    pub flags: Vec<(String, String)>,
    /// Registers the stop packet carries, by number, as little-endian bytes.
    pub registers: Vec<(u32, Vec<u8>)>,
    /// The raw stop packet (cut to 256 bytes).
    pub packet: String,
}

impl Stop {
    pub fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn ended(&self) -> bool {
        self.exited.is_some() || self.killed.is_some()
    }
}

/// Signals GDB passes to the program without stopping by default, in GDB's
/// numbering: SIGALRM, SIGURG (Go's preemption), SIGCHLD, SIGPOLL, SIGIO,
/// SIGVTALRM, SIGPROF, SIGWINCH.
pub const QUIET_SIGNALS: &[u8] = &[14, 16, 20, 22, 23, 26, 27, 28];
/// SIGTRAP, SIGINT and SIGSTOP: the debugger's own stops, never delivered.
pub const DEBUGGER_SIGNALS: &[u8] = &[5, 2, 17];
/// The same sets in Linux's own numbering, for a server that reports
/// `native-signals+` (lldb-server): SIGALRM 14, SIGURG 23, SIGCHLD 17,
/// SIGIO 29, SIGVTALRM 26, SIGPROF 27, SIGWINCH 28; SIGTRAP 5, SIGINT 2,
/// SIGSTOP 19.
pub const NATIVE_QUIET_SIGNALS: &[u8] = &[14, 23, 17, 29, 26, 27, 28];
pub const NATIVE_DEBUGGER_SIGNALS: &[u8] = &[5, 2, 19];

/// Parse a stop reply: `S AA`, `T AA n:r;...`, `W AA[;process:pid]`,
/// `X AA[;...]`.
pub fn parse_stop(payload: &[u8]) -> Result<Stop> {
    let packet = String::from_utf8_lossy(&payload[..payload.len().min(256)]).into_owned();
    let mut stop = Stop {
        signal: None,
        exited: None,
        killed: None,
        thread: None,
        flags: Vec::new(),
        registers: Vec::new(),
        packet,
    };
    let (&kind, rest) = payload.split_first().context("empty stop reply")?;
    let code = |rest: &[u8]| -> Result<u8> {
        let digits = rest
            .get(..2)
            .context("stop reply without a two-digit code")?;
        Ok(rsp::hex_number(digits)? as u8)
    };
    match kind {
        b'S' => stop.signal = Some(code(rest)?),
        b'T' => {
            stop.signal = Some(code(rest)?);
            for field in rest[2..].split(|&byte| byte == b';') {
                if field.is_empty() {
                    continue;
                }
                let (key, value) = match field.iter().position(|&byte| byte == b':') {
                    Some(at) => (&field[..at], &field[at + 1..]),
                    None => (field, &b""[..]),
                };
                if !key.is_empty() && key.len() <= 8 && key.iter().all(u8::is_ascii_hexdigit) {
                    if stop.registers.len() < MAX_STOP_REGISTERS {
                        let number = rsp::hex_number(key)? as u32;
                        let bytes: Vec<u8> = rsp::hex_bytes(value)?
                            .into_iter()
                            .map(|byte| byte.unwrap_or(0))
                            .collect();
                        ensure!(bytes.len() <= 256, "stop register wider than 2048 bits");
                        stop.registers.push((number, bytes));
                    }
                } else {
                    let key = String::from_utf8_lossy(&key[..key.len().min(32)]).into_owned();
                    let value =
                        String::from_utf8_lossy(&value[..value.len().min(256)]).into_owned();
                    if key == "thread" {
                        stop.thread = Some(value.clone());
                    }
                    if stop.flags.len() < 32 {
                        stop.flags.push((key, value));
                    }
                }
            }
        }
        b'W' => stop.exited = Some(code(rest)?),
        b'X' => stop.killed = Some(code(rest)?),
        _ => bail!(
            "unexpected stop reply {:?}",
            String::from_utf8_lossy(&payload[..payload.len().min(64)])
        ),
    }
    Ok(stop)
}

/// What the server said in its `qSupported` reply.
#[derive(Debug, Clone, Default)]
pub struct Features {
    pub packet_size: Option<usize>,
    pub list: BTreeMap<String, String>,
}

impl Features {
    pub fn parse(reply: &[u8]) -> Self {
        let mut features = Self::default();
        for item in reply.split(|&byte| byte == b';').take(256) {
            let item = String::from_utf8_lossy(&item[..item.len().min(128)]).into_owned();
            if let Some((key, value)) = item.split_once('=') {
                if key == "PacketSize" {
                    features.packet_size = rsp::hex_number(value.as_bytes())
                        .ok()
                        .map(|size| size.min(rsp::MAX_PACKET as u64) as usize);
                }
                features.list.insert(key.to_owned(), value.to_owned());
            } else if let Some(key) = item.strip_suffix('+') {
                features.list.insert(key.to_owned(), "+".to_owned());
            } else if let Some(key) = item.strip_suffix('-') {
                features.list.insert(key.to_owned(), "-".to_owned());
            }
        }
        features
    }

    pub fn has(&self, name: &str) -> bool {
        self.list.get(name).is_some_and(|value| value == "+")
    }
}

/// Where the program's image is loaded, as the server reports it. Every
/// field is observed; none is interpreted here.
#[derive(Debug, Clone, Default)]
pub struct LoadFacts {
    /// auxv AT_ENTRY: the run-time address of the program's entry point.
    pub auxv_entry: Option<u64>,
    /// auxv AT_PHDR and AT_BASE (the interpreter's base).
    pub auxv_phdr: Option<u64>,
    /// auxv AT_PHNUM: the number of program headers at AT_PHDR.
    pub auxv_phnum: Option<u64>,
    pub auxv_base: Option<u64>,
    /// qOffsets `Text=` (QEMU and stubs for relocated images).
    pub text_offset: Option<u64>,
    /// svr4 libraries: (name, l_addr).
    pub libraries: Vec<(String, u64)>,
    /// What each source answered when it did not answer.
    pub notes: Vec<String>,
}

/// The state of the target as this connection knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Stopped,
    Running,
    Exited,
}

/// A connected protocol client.
pub struct Client {
    link: Link,
    framer: Framer,
    events: std::collections::VecDeque<Event>,
    ack: bool,
    pub features: Features,
    /// The actions the server's `vCont?` lists (c, C, s, S, t, r).
    pub vcont: Vec<String>,
    /// The thread `Hg` last selected, until the target resumes.
    pub general_thread: Option<String>,
    pub layout: Layout,
    pub state: RunState,
    /// Console output (`O` packets) seen since the last stop was taken.
    pub console: Vec<u8>,
    /// Set when the stream ended or a framing error lost synchronization.
    pub lost: Option<String>,
    /// The native Win32 debugger, when this connection drives a program
    /// with the Win32 Debug API instead of a GDB RSP server. `link` is
    /// then an idle pair of in-memory pipes that is never read or written.
    #[cfg(all(windows, target_arch = "x86_64"))]
    win32: Option<crate::debugger::win32::Win32Debugger>,
}

fn lost(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Lost(message.into()))
}

fn timed_out(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(TimedOut(message.into()))
}

fn unsupported(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Unsupported(message.into()))
}

impl Client {
    /// Handshake on a fresh link: qSupported, no-ack mode when offered, the
    /// target description (or the built-in layout of `fallback`), and the
    /// initial stop (`?`).
    pub fn handshake(link: Link, fallback: Arch) -> Result<(Self, Stop)> {
        let mut client = Self {
            link,
            framer: Framer::default(),
            events: Default::default(),
            ack: true,
            features: Features::default(),
            vcont: Vec::new(),
            general_thread: None,
            layout: Layout::builtin(Arch::X86_64).expect("builtin x86-64 layout"),
            state: RunState::Stopped,
            console: Vec::new(),
            lost: None,
            #[cfg(all(windows, target_arch = "x86_64"))]
            win32: None,
        };
        match client.handshake_steps(fallback) {
            Ok(stop) => Ok((client, stop)),
            Err(error) => {
                // What the pipe command said before it ended, if it did.
                let diagnostics = client.link.diagnostics();
                let mut said = Vec::new();
                if let Some(exit) = diagnostics["command_exit"].as_str() {
                    said.push(format!("the command exited ({exit})"));
                }
                if let Some(tail) = diagnostics["stderr_tail"].as_str() {
                    let tail = tail.trim();
                    let start = tail.len().saturating_sub(512);
                    let start = (start..=tail.len())
                        .find(|&at| tail.is_char_boundary(at))
                        .unwrap_or(tail.len());
                    said.push(format!("its standard error ends: {:?}", &tail[start..]));
                }
                Err(if said.is_empty() {
                    error
                } else {
                    error.context(said.join("; "))
                })
            }
        }
    }

    fn handshake_steps(&mut self, fallback: Arch) -> Result<Stop> {        let client = self;
        let deadline = || Instant::now() + HANDSHAKE_TIMEOUT;
        // Some servers expect an initial ack.
        client.link.write_all(b"+")?;
        let supported = client.request(
            b"qSupported:multiprocess-;swbreak+;hwbreak+;qRelocInsn-;xmlRegisters=i386",
            deadline(),
        )?;
        client.features = Features::parse(&supported);
        if client.features.has("QStartNoAckMode") {
            let reply = client.request(b"QStartNoAckMode", deadline())?;
            if reply == b"OK" {
                client.ack = false;
            }
        }
        // Which resume actions vCont offers: resuming with a signal while
        // stepping needs `vCont;S` on servers without `S` (QEMU).
        if let Ok(reply) = client.request(b"vCont?", deadline())
            && let Some(actions) = reply.strip_prefix(b"vCont")
        {
            client.vcont = actions
                .split(|&byte| byte == b';')
                .filter(|action| !action.is_empty() && action.len() <= 4)
                .take(16)
                .map(|action| String::from_utf8_lossy(action).into_owned())
                .collect();
        }
        // The stop first: gdbserver selects its current thread on `?` and
        // cannot describe the target before (it fails an internal
        // assertion and exits), and GDB asks in this order too.
        let reply = client.request(b"?", deadline())?;
        let stop = parse_stop(&reply)?;
        let layout = if client.features.has("qXfer:features:read") {
            let root = client.xfer("features", "target.xml", deadline())?;
            let mut fetch =
                |name: &str| -> Result<Vec<u8>> { client.xfer("features", name, deadline()) };
            Layout::from_target_xml(&root, fallback, &mut fetch)?
        } else {
            Layout::builtin(fallback).ok_or_else(|| {
                unsupported(
                    "the server sends no target description and zword has no built-in \
                     register layout for this architecture",
                )
            })?
        };
        client.layout = layout;
        client.state = if stop.ended() {
            RunState::Exited
        } else {
            RunState::Stopped
        };
        Ok(stop)
    }

    /// A client over the native Win32 debugger: it starts `program` with
    /// `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` and returns the first stop
    /// (the system's breakpoint at the program's entry, or an exit).
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn open_win32(program: &str, args: &[String], fallback: Arch) -> Result<(Self, Stop)> {
        let (debugger, stop) =
            crate::debugger::win32::Win32Debugger::launch(program, args, fallback)?;
        let layout = debugger.layout().clone();
        let client = Self {
            link: Link::from_parts(std::io::empty(), std::io::sink())?,
            framer: Framer::default(),
            events: Default::default(),
            ack: false,
            features: Features::default(),
            vcont: Vec::new(),
            general_thread: None,
            layout,
            state: if stop.ended() {
                RunState::Exited
            } else {
                RunState::Stopped
            },
            console: Vec::new(),
            lost: None,
            win32: Some(debugger),
        };
        Ok((client, stop))
    }

    pub fn ack_mode(&self) -> bool {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if self.win32.is_some() {
            return false;
        }
        self.ack
    }

    /// The server numbers signals as the target's system does
    /// (`native-signals+`), not as GDB does.
    pub fn native_signals(&self) -> bool {
        self.features.has("native-signals")
    }

    /// A signal GDB passes to the program without stopping by default.
    pub fn is_quiet_signal(&self, signal: u8) -> bool {
        if self.native_signals() {
            NATIVE_QUIET_SIGNALS.contains(&signal)
        } else {
            QUIET_SIGNALS.contains(&signal)
        }
    }

    /// A signal of the debugger's own stops, never delivered.
    pub fn is_debugger_signal(&self, signal: u8) -> bool {
        if self.native_signals() {
            NATIVE_DEBUGGER_SIGNALS.contains(&signal)
        } else {
            DEBUGGER_SIGNALS.contains(&signal)
        }
    }

    fn fill(&mut self, deadline: Instant) -> Result<()> {
        match self.link.read(deadline) {
            Received::Bytes(bytes) => {
                let mut events = Vec::new();
                if let Err(error) = self.framer.feed(&bytes, &mut events) {
                    self.events.extend(events);
                    let message = format!("protocol error from the debug server: {error}");
                    self.lost = Some(message.clone());
                    return Err(lost(message));
                }
                self.events.extend(events);
                Ok(())
            }
            Received::Timeout => Err(timed_out("the debug server did not answer in time")),
            Received::Closed => {
                let message = "the debug server closed the connection".to_owned();
                self.lost = Some(message.clone());
                Err(lost(message))
            }
        }
    }

    fn next_event(&mut self, deadline: Instant) -> Result<Event> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Ok(event);
            }
            self.fill(deadline)?;
        }
    }

    /// One more event of an operation that skips acks and notifications:
    /// an error once the deadline has passed or the server has sent more
    /// than [`MAX_SKIPPED_EVENTS`] of them. A server that never stops
    /// sending keeps the queue full, so the clock is read here and not
    /// only when the queue is empty.
    fn skipped_event(&mut self, skipped: &mut usize, deadline: Instant) -> Result<()> {
        *skipped += 1;
        if *skipped > MAX_SKIPPED_EVENTS {
            let message = format!(
                "the debug server sent more than {MAX_SKIPPED_EVENTS} acknowledgements or notifications instead of an answer"
            );
            self.lost = Some(message.clone());
            return Err(lost(message));
        }
        if Instant::now() >= deadline {
            return Err(timed_out("the debug server did not answer in time"));
        }
        Ok(())
    }

    fn check_usable(&self) -> Result<()> {
        if let Some(reason) = &self.lost {
            return Err(lost(reason.clone()));
        }
        Ok(())
    }

    /// Send one packet, waiting for its ack in ack mode.
    pub fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<()> {
        self.check_usable()?;
        let framed = rsp::frame(payload);
        for _ in 0..=MAX_RESENDS {
            self.link.write_all(&framed).inspect_err(|error| {
                self.lost = Some(format!("{error:#}"));
            })?;
            if !self.ack {
                return Ok(());
            }
            match self.next_event(deadline)? {
                Event::Ack => return Ok(()),
                Event::Nack => {}
                // A reply racing the ack: keep it for the reader.
                other => {
                    self.events.push_front(other);
                    return Ok(());
                }
            }
        }
        bail!(
            "the debug server refused the packet {} times",
            MAX_RESENDS + 1
        )
    }

    /// Wait for the next packet (acknowledging it in ack mode), skipping
    /// acks. Console output packets are not filtered here.
    fn receive(&mut self, deadline: Instant) -> Result<Vec<u8>> {
        let mut bad = 0;
        let mut skipped = 0;
        loop {
            match self.next_event(deadline)? {
                Event::Ack | Event::Nack | Event::Notification(_) => {
                    self.skipped_event(&mut skipped, deadline)?;
                }
                Event::BadChecksum => {
                    bad += 1;
                    if !self.ack || bad > MAX_RESENDS {
                        bail!("the debug server sent packets with bad checksums");
                    }
                    self.link.write_all(b"-")?;
                }
                Event::Packet(raw) => {
                    if self.ack {
                        self.link.write_all(b"+")?;
                    }
                    return Ok(rsp::expand(&raw)?);
                }
            }
        }
    }

    /// One request and its reply. An `O` console packet before the reply is
    /// kept (bounded) and skipped.
    pub fn request(&mut self, payload: &[u8], deadline: Instant) -> Result<Vec<u8>> {
        ensure!(
            self.state != RunState::Running,
            "the target is running: use debug_run with action wait or interrupt first"
        );
        self.send(payload, deadline)?;
        let mut skipped_bytes = 0;
        for _ in 0..MAX_INTERLEAVED {
            let reply = self.receive(deadline)?;
            if self.take_console(&reply) {
                self.skipped_packet(&mut skipped_bytes, reply.len())?;
                if Instant::now() >= deadline {
                    return Err(timed_out("the debug server did not answer in time"));
                }
                continue;
            }
            return Ok(reply);
        }
        bail!("the debug server sent more than {MAX_INTERLEAVED} packets without a reply")
    }

    /// Count the bytes of a console packet skipped while waiting for one
    /// answer: past [`MAX_SKIPPED_BYTES`] the connection is lost, so one
    /// call never decodes more than that much of the server's output.
    fn skipped_packet(&mut self, skipped: &mut usize, bytes: usize) -> Result<()> {
        *skipped = skipped.saturating_add(bytes);
        if *skipped > MAX_SKIPPED_BYTES {
            let message = format!(
                "the debug server sent more than {} MiB of console output while one answer was awaited",
                MAX_SKIPPED_BYTES >> 20
            );
            self.lost = Some(message.clone());
            return Err(lost(message));
        }
        Ok(())
    }

    /// Keep an `O` packet's text; true when the packet was one.
    fn take_console(&mut self, reply: &[u8]) -> bool {
        let Some(hex) = reply.strip_prefix(b"O") else {
            return false;
        };
        if hex.is_empty() || hex == b"K" {
            return false;
        }
        match rsp::hex_known(hex) {
            Ok(text) => {
                let room = MAX_CONSOLE.saturating_sub(self.console.len());
                self.console
                    .extend_from_slice(&text[..text.len().min(room)]);
                true
            }
            Err(_) => false,
        }
    }

    /// A request whose reply must be `OK`; an empty reply is unsupported.
    fn request_ok(&mut self, payload: &[u8], what: &str) -> Result<()> {
        let reply = self.request(payload, Instant::now() + REQUEST_TIMEOUT)?;
        match reply.as_slice() {
            b"OK" => Ok(()),
            b"" => Err(unsupported(format!(
                "the debug server does not support {what}"
            ))),
            other => match rsp::error_reply(other) {
                Some(error) => bail!("{what} failed: the server answered {error}"),
                None => bail!(
                    "{what}: unexpected reply {:?}",
                    String::from_utf8_lossy(&other[..other.len().min(64)])
                ),
            },
        }
    }

    /// Read a qXfer object to its end, bounded by [`MAX_XFER`].
    pub fn xfer(&mut self, object: &str, annex: &str, deadline: Instant) -> Result<Vec<u8>> {
        let chunk = self
            .features
            .packet_size
            .unwrap_or(4096)
            .saturating_sub(16)
            .clamp(256, 64 * 1024);
        let mut data = Vec::new();
        loop {
            let request = format!("qXfer:{object}:read:{annex}:{:x},{chunk:x}", data.len());
            let reply = self.request(request.as_bytes(), deadline)?;
            let Some((&marker, body)) = reply.split_first() else {
                return Err(unsupported(format!(
                    "the debug server does not support qXfer:{object}:read"
                )));
            };
            if marker == b'E' {
                bail!(
                    "qXfer:{object}:read:{annex} failed: {}",
                    rsp::error_reply(&reply).unwrap_or_else(|| "error".to_owned())
                );
            }
            let body = rsp::unescape(body)?;
            ensure!(
                data.len() + body.len() <= MAX_XFER,
                "qXfer:{object}:read:{annex} exceeds {MAX_XFER} bytes"
            );
            data.extend_from_slice(&body);
            match marker {
                b'l' => return Ok(data),
                b'm' if !body.is_empty() => continue,
                b'm' => bail!("qXfer:{object}:read:{annex} sent an empty partial reply"),
                _ => bail!("qXfer:{object}:read:{annex}: unexpected reply marker"),
            }
        }
    }

    /// Every register of the layout the `g` reply covers, as little-endian
    /// bytes (`None` for a register the server marks unavailable).
    pub fn read_registers(&mut self) -> Result<Vec<(usize, Option<Vec<u8>>)>> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.read_registers();
        }
        let reply = self.request(b"g", Instant::now() + REQUEST_TIMEOUT)?;
        if let Some(error) = rsp::error_reply(&reply) {
            bail!("reading registers failed: the server answered {error}");
        }
        let bytes = rsp::hex_bytes(&reply)?;
        let mut out = Vec::new();
        if self
            .layout
            .registers
            .iter()
            .any(|register| register.offset.is_some())
        {
            // The description places each register in the packet.
            for (index, register) in self.layout.registers.iter().enumerate() {
                let Some(offset) = register.offset else {
                    continue;
                };
                let (start, width) = (offset as usize, register.bits as usize / 8);
                if let Some(slice) = bytes.get(start..start + width) {
                    out.push((index, slice.iter().copied().collect::<Option<Vec<u8>>>()));
                }
            }
            return Ok(out);
        }
        let mut at = 0;
        let mut regnum = None;
        for (index, register) in self.layout.registers.iter().enumerate() {
            // `g` holds registers in regnum order without gaps; a jump in the
            // numbering ends the part it covers.
            if regnum.is_some_and(|previous: u32| register.regnum != previous + 1) {
                break;
            }
            regnum = Some(register.regnum);
            let width = register.bits as usize / 8;
            let Some(slice) = bytes.get(at..at + width) else {
                break;
            };
            at += width;
            let value = slice.iter().copied().collect::<Option<Vec<u8>>>();
            out.push((index, value));
        }
        Ok(out)
    }

    /// One register by number (`p`), for registers past the `g` reply.
    pub fn read_register(&mut self, regnum: u32) -> Result<Option<Vec<u8>>> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.read_register(regnum);
        }
        let reply = self.request(
            format!("p{regnum:x}").as_bytes(),
            Instant::now() + REQUEST_TIMEOUT,
        )?;
        if reply.is_empty() {
            return Err(unsupported(
                "the debug server does not support reading one register (p)",
            ));
        }
        if let Some(error) = rsp::error_reply(&reply) {
            bail!("reading register {regnum} failed: the server answered {error}");
        }
        let bytes = rsp::hex_bytes(&reply)?;
        ensure!(bytes.len() <= 256, "register reply wider than 2048 bits");
        Ok(bytes.into_iter().collect())
    }

    /// Read target memory. A read the server cuts short returns what it
    /// gave; an error before any byte is an error.
    pub fn read_memory(&mut self, address: u64, length: usize) -> Result<Vec<u8>> {
        ensure!(
            length <= MAX_MEMORY_READ,
            "at most {MAX_MEMORY_READ} bytes per read"
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.read_memory(address, length);
        }
        let chunk = self.features.packet_size.map_or(MEMORY_CHUNK, |size| {
            (size.saturating_sub(16) / 2).clamp(16, MEMORY_CHUNK)
        });
        let mut data = Vec::with_capacity(length);
        while data.len() < length {
            let at = address
                .checked_add(data.len() as u64)
                .context("memory read wraps the address space")?;
            let want = (length - data.len()).min(chunk);
            let reply = self.request(
                format!("m{at:x},{want:x}").as_bytes(),
                Instant::now() + REQUEST_TIMEOUT,
            )?;
            if let Some(error) = rsp::error_reply(&reply) {
                if data.is_empty() {
                    bail!("reading memory at 0x{at:x} failed: the server answered {error}");
                }
                break;
            }
            let bytes = rsp::hex_known(&reply)?;
            ensure!(
                bytes.len() <= want,
                "the server sent more memory than asked"
            );
            if bytes.is_empty() {
                break;
            }
            let short = bytes.len() < want;
            data.extend_from_slice(&bytes);
            if short {
                break;
            }
        }
        Ok(data)
    }

    /// Insert (`Z`) or remove (`z`) a breakpoint: type 0 software, 1 hardware.
    pub fn breakpoint(&mut self, insert: bool, hardware: bool, address: u64) -> Result<()> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.breakpoint(insert, hardware, address);
        }
        let kind = self.layout.arch.breakpoint_kind();
        let packet = format!(
            "{}{},{address:x},{kind:x}",
            if insert { 'Z' } else { 'z' },
            if hardware { 1 } else { 0 }
        );
        let what = format!(
            "{} a {} breakpoint",
            if insert { "inserting" } else { "removing" },
            if hardware { "hardware" } else { "software" }
        );
        self.request_ok(packet.as_bytes(), &what)
    }

    /// Resume (`c`) or single-step (`s`). The stop reply is read with
    /// [`Client::wait_stop`].
    /// `signal` is delivered to the program as it resumes (`C`/`S` packets),
    /// in GDB's signal numbering.
    pub fn resume(&mut self, step: bool, signal: Option<u8>) -> Result<()> {
        ensure!(
            self.state == RunState::Stopped,
            "the target is not stopped (it is {:?})",
            self.state
        );
        self.console.clear();
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            win32.resume(step, signal)?;
            self.state = RunState::Running;
            self.general_thread = None;
            return Ok(());
        }
        let has = |action: &str| self.vcont.iter().any(|listed| listed == action);
        let packet = match (step, signal) {
            (false, None) => "c".to_owned(),
            (true, None) => "s".to_owned(),
            (false, Some(signal)) if has("C") => format!("vCont;C{signal:02x}"),
            (true, Some(signal)) if has("S") => format!("vCont;S{signal:02x}"),
            (false, Some(signal)) => format!("C{signal:02x}"),
            (true, Some(signal)) => format!("S{signal:02x}"),
        };
        self.send(packet.as_bytes(), Instant::now() + REQUEST_TIMEOUT)?;
        self.state = RunState::Running;
        self.general_thread = None;
        Ok(())
    }

    /// Single-step one thread while the others stay stopped: `vCont;s:TID`
    /// (or `S` with a signal), or `Hc` and `s` where vCont has no `s`.
    pub fn step_thread(&mut self, thread: &str, signal: Option<u8>) -> Result<()> {
        ensure!(valid_thread_id(thread), "invalid thread id {thread:?}");
        ensure!(
            self.state == RunState::Stopped,
            "the target is not stopped (it is {:?})",
            self.state
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            self.console.clear();
            win32.step_thread(thread, signal)?;
            self.state = RunState::Running;
            self.general_thread = None;
            return Ok(());
        }
        let has = |action: &str| self.vcont.iter().any(|listed| listed == action);
        let packet = match signal {
            None if has("s") => format!("vCont;s:{thread}"),
            Some(signal) if has("S") => format!("vCont;S{signal:02x}:{thread}"),
            _ => {
                self.request_ok(
                    format!("Hc{thread}").as_bytes(),
                    "selecting the thread to step",
                )?;
                return self.resume(true, signal);
            }
        };
        self.console.clear();
        self.send(packet.as_bytes(), Instant::now() + REQUEST_TIMEOUT)?;
        self.state = RunState::Running;
        self.general_thread = None;
        Ok(())
    }

    /// The threads of the process (`qfThreadInfo` / `qsThreadInfo`), at
    /// most [`MAX_THREADS`]. `None` when the server does not list threads.
    pub fn threads(&mut self) -> Result<Option<Vec<String>>> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.threads();
        }
        let mut threads = Vec::new();
        let mut packet: &[u8] = b"qfThreadInfo";
        for _ in 0..MAX_THREAD_PAGES {
            let reply = self.request(packet, Instant::now() + REQUEST_TIMEOUT)?;
            match reply.split_first() {
                None => return Ok(None),
                Some((b'l', _)) => return Ok(Some(threads)),
                Some((b'm', list)) => {
                    for id in list.split(|&byte| byte == b',') {
                        let id = String::from_utf8_lossy(id).into_owned();
                        ensure!(
                            valid_thread_id(&id),
                            "the server listed an invalid thread id"
                        );
                        ensure!(
                            threads.len() < MAX_THREADS,
                            "the process has more than {MAX_THREADS} threads"
                        );
                        threads.push(id);
                    }
                }
                Some(_) => match rsp::error_reply(&reply) {
                    Some(error) => bail!("listing threads failed: the server answered {error}"),
                    None => bail!("listing threads: unexpected reply"),
                },
            }
            packet = b"qsThreadInfo";
        }
        bail!("the thread list did not end within {MAX_THREAD_PAGES} pages")
    }

    /// Make `thread` the one register reads and writes apply to (`Hg`).
    pub fn select_thread(&mut self, thread: &str) -> Result<()> {
        ensure!(valid_thread_id(thread), "invalid thread id {thread:?}");
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            win32.select_thread(thread)?;
            self.general_thread = Some(thread.to_owned());
            return Ok(());
        }
        if self.general_thread.as_deref() == Some(thread) {
            return Ok(());
        }
        self.request_ok(format!("Hg{thread}").as_bytes(), "selecting the thread")?;
        self.general_thread = Some(thread.to_owned());
        Ok(())
    }

    /// Insert or remove a watchpoint: kind 2 write, 3 read, 4 access.
    pub fn watchpoint(&mut self, insert: bool, kind: u8, address: u64, length: u64) -> Result<()> {
        ensure!((2..=4).contains(&kind), "watchpoint kind 2, 3 or 4");
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.watchpoint(insert, kind, address, length);
        }
        let packet = format!(
            "{}{kind},{address:x},{length:x}",
            if insert { 'Z' } else { 'z' }
        );
        let what = format!(
            "{} a {} watchpoint",
            if insert { "inserting" } else { "removing" },
            match kind {
                2 => "write",
                3 => "read",
                _ => "access",
            }
        );
        self.request_ok(packet.as_bytes(), &what)
    }

    /// Write process memory (`M`), at most [`MAX_MEMORY_WRITE`] bytes.
    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) -> Result<()> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MEMORY_WRITE,
            "a write is 1 to {MAX_MEMORY_WRITE} bytes"
        );
        ensure!(
            address.checked_add(bytes.len() as u64).is_some(),
            "the write wraps the address space"
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.write_memory(address, bytes);
        }
        for (index, chunk) in bytes.chunks(MEMORY_CHUNK).enumerate() {
            let at = address + (index * MEMORY_CHUNK) as u64;
            let packet = format!("M{at:x},{:x}:{}", chunk.len(), rsp::to_hex(chunk));
            self.request_ok(packet.as_bytes(), &format!("writing memory at 0x{at:x}"))?;
        }
        Ok(())
    }

    /// Write one register of the selected thread: `P`, or where the server
    /// lacks it, the whole register file through `g` and `G`.
    pub fn write_register(&mut self, index: usize, bytes: &[u8]) -> Result<()> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.write_register(index, bytes);
        }
        let register = self
            .layout
            .registers
            .get(index)
            .context("no such register")?
            .clone();
        ensure!(
            bytes.len() == register.bits as usize / 8,
            "register {} takes {} bytes",
            register.name,
            register.bits / 8
        );
        let packet = format!("P{:x}={}", register.regnum, rsp::to_hex(bytes));
        match self.request_ok(packet.as_bytes(), &format!("writing {}", register.name)) {
            Ok(()) => return Ok(()),
            Err(error) if error.downcast_ref::<Unsupported>().is_none() => return Err(error),
            Err(_) => {}
        }
        // `G`: the `g` image with this register replaced.
        let reply = self.request(b"g", Instant::now() + REQUEST_TIMEOUT)?;
        let mut image = rsp::hex_known(&reply)?;
        let offset = match register.offset {
            Some(offset) => offset as usize,
            None => self.layout.registers[..index]
                .iter()
                .map(|register| register.bits as usize / 8)
                .sum(),
        };
        let slot = image
            .get_mut(offset..offset + bytes.len())
            .context("the register is outside the server's register file")?;
        slot.copy_from_slice(bytes);
        let packet = format!("G{}", rsp::to_hex(&image));
        self.request_ok(packet.as_bytes(), &format!("writing {}", register.name))
    }

    /// Wait until `deadline` for the stop reply of a resumed target. `None`
    /// when the target is still running at the deadline.
    pub fn wait_stop(&mut self, deadline: Instant) -> Result<Option<Stop>> {
        ensure!(self.state == RunState::Running, "the target is not running");
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            let stop = win32.wait_stop(deadline)?;
            if let Some(stop) = &stop {
                let console = win32.take_console();
                self.console.extend_from_slice(&console);
                self.state = if stop.ended() {
                    RunState::Exited
                } else {
                    RunState::Stopped
                };
            }
            return Ok(stop);
        }
        let mut skipped_bytes = 0;
        for _ in 0..MAX_INTERLEAVED {
            let reply = match self.receive(deadline) {
                Ok(reply) => reply,
                Err(error) if error.downcast_ref::<TimedOut>().is_some() => return Ok(None),
                Err(error) => return Err(error),
            };
            if self.take_console(&reply) {
                // A program that prints without pause keeps the queue full:
                // the clock is read after every console packet.
                self.skipped_packet(&mut skipped_bytes, reply.len())?;
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                continue;
            }
            if reply.is_empty() {
                // The server declined the resume packet; the target did
                // not move.
                self.state = RunState::Stopped;
                return Err(unsupported(
                    "the debug server does not support this way of resuming (it sent an empty \
                     reply); the target did not move",
                ));
            }
            let stop = parse_stop(&reply)?;
            self.state = if stop.ended() {
                RunState::Exited
            } else {
                RunState::Stopped
            };
            return Ok(Some(stop));
        }
        bail!("the debug server sent more than {MAX_INTERLEAVED} packets without a stop")
    }

    /// Ask a running target to stop (the interrupt byte, 0x03).
    pub fn interrupt(&mut self) -> Result<()> {
        ensure!(self.state == RunState::Running, "the target is not running");
        self.check_usable()?;
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            return win32.interrupt();
        }
        self.link.write_all(&[0x03])
    }

    /// The load facts: auxv, the svr4 library list and qOffsets, each when
    /// the server offers it.
    pub fn load_facts(&mut self) -> LoadFacts {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_ref() {
            return win32.load_facts();
        }
        let mut facts = LoadFacts::default();
        if self.state != RunState::Stopped {
            facts.notes.push("the target is not stopped".to_owned());
            return facts;
        }
        let deadline = || Instant::now() + REQUEST_TIMEOUT;
        if self.features.has("qXfer:auxv:read") {
            match self.xfer("auxv", "", deadline()) {
                Ok(auxv) => {
                    // GDB sends auxv entries as two target words: 8 bytes on a
                    // 32-bit target, 16 on a 64-bit one.
                    let word = if self.layout.arch == Arch::X86 { 4 } else { 8 };
                    for pair in auxv.chunks_exact(word * 2) {
                        let (key, value) = if word == 4 {
                            (
                                u64::from(u32::from_le_bytes(pair[..4].try_into().expect("4 bytes"))),
                                u64::from(u32::from_le_bytes(pair[4..8].try_into().expect("4 bytes"))),
                            )
                        } else {
                            (
                                u64::from_le_bytes(pair[..8].try_into().expect("8 bytes")),
                                u64::from_le_bytes(pair[8..16].try_into().expect("8 bytes")),
                            )
                        };
                        match key {
                            3 => facts.auxv_phdr = Some(value),
                            5 => facts.auxv_phnum = Some(value),
                            7 => facts.auxv_base = Some(value),
                            9 => facts.auxv_entry = Some(value),
                            0 => break,
                            _ => {}
                        }
                    }
                }
                Err(error) => facts.notes.push(note("auxv", &error)),
            }
        } else {
            facts
                .notes
                .push("auxv: not offered by the server".to_owned());
        }
        if self.features.has("qXfer:libraries-svr4:read") {
            match self.xfer("libraries-svr4", "", deadline()) {
                Ok(xml) => match parse_svr4(&xml) {
                    Ok(libraries) => facts.libraries = libraries,
                    Err(error) => facts.notes.push(note("libraries-svr4", &error)),
                },
                Err(error) => facts.notes.push(note("libraries-svr4", &error)),
            }
        }
        match self.request(b"qOffsets", deadline()) {
            Ok(reply) if reply.is_empty() => {}
            Ok(reply) => {
                for field in reply.split(|&byte| byte == b';') {
                    if let Some(value) = field
                        .strip_prefix(b"Text=")
                        .or_else(|| field.strip_prefix(b"TextSeg="))
                        && let Ok(offset) = rsp::hex_number(value)
                    {
                        facts.text_offset = Some(offset);
                    }
                }
            }
            Err(error) => facts.notes.push(note("qOffsets", &error)),
        }
        facts
    }

    /// Detach (`D`) or kill (`k`), then close the transport.
    pub fn close(&mut self, kill: bool) -> Result<()> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_mut() {
            let result = win32.close(kill);
            self.lost = Some("closed".to_owned());
            return result;
        }
        let result = if self.lost.is_some() || self.link.is_closed() {
            Ok(())
        } else {
            if self.state == RunState::Running {
                let _ = self.link.write_all(&[0x03]);
                self.state = RunState::Stopped;
                // Take the stop reply of the interrupt, if it comes.
                let _ = self.receive(Instant::now() + Duration::from_millis(500));
            }
            if kill {
                // `k` has no reply in all-stop mode for most servers.
                self.send(b"k", Instant::now() + REQUEST_TIMEOUT)
            } else if self.state == RunState::Exited {
                Ok(())
            } else {
                self.request_ok(b"D", "detaching")
            }
        };
        self.link.shutdown(Duration::from_secs(1));
        self.lost = Some("closed".to_owned());
        result
    }

    pub fn diagnostics(&mut self) -> serde_json::Value {
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(win32) = self.win32.as_ref() {
            return win32.diagnostics();
        }
        self.link.diagnostics()
    }
}

/// The libraries of an svr4 list: `<library name=".." l_addr=".."/>`.
pub fn parse_svr4(xml: &[u8]) -> Result<Vec<(String, u64)>> {
    use quick_xml::{Reader, XmlVersion, events::Event as XmlEvent};
    let mut reader = Reader::from_reader(xml);
    let mut buffer = Vec::new();
    let mut libraries = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer)? {
            XmlEvent::Start(element) | XmlEvent::Empty(element)
                if element.name().as_ref() == b"library" =>
            {
                ensure!(libraries.len() < 4096, "more than 4096 libraries");
                let mut name = None;
                let mut l_addr = None;
                for attribute in element.attributes() {
                    let attribute = attribute?;
                    let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
                    match attribute.key.as_ref() {
                        b"name" => {
                            // The name is the process's own text: cut it at
                            // a character boundary.
                            let mut end = value.len().min(4096);
                            while !value.is_char_boundary(end) {
                                end -= 1;
                            }
                            name = Some(value[..end].to_owned());
                        }
                        b"l_addr" => {
                            let digits = value.trim_start_matches("0x");
                            l_addr = Some(rsp::hex_number(digits.as_bytes())?);
                        }
                        _ => {}
                    }
                }
                if let (Some(name), Some(l_addr)) = (name, l_addr) {
                    libraries.push((name, l_addr));
                }
            }
            XmlEvent::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    Ok(libraries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_replies() {
        let stop =
            parse_stop(b"T05thread:p1f.1f;06:0000000000000000;10:3011400000000000;swbreak:;")
                .unwrap();
        assert_eq!(stop.signal, Some(5));
        assert_eq!(stop.thread.as_deref(), Some("p1f.1f"));
        assert_eq!(stop.flag("swbreak"), Some(""));
        assert_eq!(stop.registers.len(), 2);
        assert_eq!(stop.registers[1].0, 0x10);
        assert_eq!(parse_stop(b"S0b").unwrap().signal, Some(11));
        assert_eq!(parse_stop(b"W00;process:1f").unwrap().exited, Some(0));
        assert_eq!(parse_stop(b"X09").unwrap().killed, Some(9));
        for bad in [&b""[..], b"T", b"T0", b"Tzz", b"Q00", b"T05ff:abc;", b"S"] {
            assert!(parse_stop(bad).is_err(), "{bad:?}");
        }
        // A huge register value is refused, not kept.
        let mut wide = b"T0501:".to_vec();
        wide.extend(std::iter::repeat_n(b'0', 600));
        assert!(parse_stop(&wide).is_err());
    }

    #[test]
    fn features_and_svr4() {
        let features =
            Features::parse(b"PacketSize=47ff;QStartNoAckMode+;qXfer:auxv:read+;vContSupported-");
        assert_eq!(features.packet_size, Some(0x47ff));
        assert!(features.has("QStartNoAckMode"));
        assert!(!features.has("vContSupported"));
        let huge = Features::parse(b"PacketSize=ffffffffffffffff");
        assert_eq!(huge.packet_size, Some(rsp::MAX_PACKET));
        let libraries = parse_svr4(
            br#"<library-list-svr4 version="1.0" main-lm="0x7f"><library name="/lib/x.so" lm="0x1" l_addr="0x7f0000" l_ld="0x2"/><library name="" lm="0x3" l_addr="0x0" l_ld="0x4"/></library-list-svr4>"#,
        )
        .unwrap();
        assert_eq!(libraries[0], ("/lib/x.so".to_owned(), 0x7f0000));
        assert!(parse_svr4(br#"<library name="a" l_addr="0xzz"/>"#).is_err());
    }
}
