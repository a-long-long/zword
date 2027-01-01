#![allow(unsafe_code)]
//! The native Win32 debugger: starts a local x86 or x86-64 Windows program
//! with `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` and drives it through the
//! Win32 Debug API (`WaitForDebugEvent`, `ContinueDebugEvent`,
//! `GetThreadContext`/`SetThreadContext`, `ReadProcessMemory`/
//! `WriteProcessMemory`). No debug server is involved; `Client` dispatches
//! to this backend when the endpoint is [`Endpoint::Win32`].
//!
//! On a 64-bit host a 32-bit (WOW64) target uses `WOW64_CONTEXT` and
//! `Wow64GetThreadContext`/`Wow64SetThreadContext`; a 64-bit target uses
//! `CONTEXT`. Software breakpoints write an `int 3` byte; hardware
//! breakpoints and watchpoints use the four x86 debug registers `DR0`-`DR3`
//! on every thread. `unsafe` is confined to this module (see Cargo.toml).
//!
//! [`Endpoint::Win32`]: crate::debugger::link::Endpoint::Win32

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_SEM_TIMEOUT,
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT, EXCEPTION_DATATYPE_MISALIGNMENT,
    EXCEPTION_FLT_DIVIDE_BY_ZERO, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_INT_DIVIDE_BY_ZERO,
    EXCEPTION_INT_OVERFLOW, EXCEPTION_IN_PAGE_ERROR, EXCEPTION_SINGLE_STEP, EXCEPTION_STACK_OVERFLOW,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64,     CONTEXT_FULL_AMD64, CREATE_PROCESS_DEBUG_EVENT,
    CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT, DebugActiveProcessStop,
    DebugBreakProcess, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, FlushInstructionCache, GetThreadContext,
    LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT, OUTPUT_DEBUG_STRING_INFO, ReadProcessMemory,
    SetThreadContext, WOW64_CONTEXT, WOW64_CONTEXT_DEBUG_REGISTERS, WOW64_CONTEXT_FULL,
    WaitForDebugEvent, Wow64GetThreadContext, Wow64SetThreadContext, WriteProcessMemory,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};

use crate::debugger::MAX_BREAKPOINTS;
use crate::debugger::client::{LoadFacts, MAX_CONSOLE, MAX_MEMORY_READ, MAX_MEMORY_WRITE, Stop};
use crate::debugger::tdesc::{Arch, Layout};

/// One debug event that has not been continued yet.
#[derive(Clone, Copy)]
struct PendingEvent {
    tid: u32,
    status: NTSTATUS,
}

/// The breakpoint and single-step exceptions a 32-bit (WOW64) thread raises:
/// a 64-bit debugger sees these in place of `EXCEPTION_BREAKPOINT` and
/// `EXCEPTION_SINGLE_STEP`.
const STATUS_WX86_BREAKPOINT: NTSTATUS = 0x4000_001F_u32 as i32;
const STATUS_WX86_SINGLE_STEP: NTSTATUS = 0x4000_001E_u32 as i32;

fn is_breakpoint(code: NTSTATUS) -> bool {
    code == EXCEPTION_BREAKPOINT || code == STATUS_WX86_BREAKPOINT
}

fn is_single_step(code: NTSTATUS) -> bool {
    code == EXCEPTION_SINGLE_STEP || code == STATUS_WX86_SINGLE_STEP
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotKind {
    HardwareBreakpoint,
    Write,
    Read,
    Access,
}

#[derive(Clone, Copy)]
struct DebugSlot {
    address: u64,
    kind: SlotKind,
    length: u8,
}

/// How the target's registers and contexts are read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    X64,
    /// A 32-bit target under WOW64 on a 64-bit host.
    X86Wow64,
}

enum TargetContext {
    X64(CONTEXT),
    X86(WOW64_CONTEXT),
}

fn handle(raw: usize) -> HANDLE {
    raw as *mut core::ffi::c_void
}

fn raw_handle(handle: HANDLE) -> usize {
    handle as usize
}

fn last_error_code() -> u32 {
    // SAFETY: GetLastError has no preconditions; it reads the calling
    // thread's last error.
    unsafe { GetLastError() }
}

fn error_text(code: u32) -> String {
    let io = std::io::Error::from_raw_os_error(code as i32);
    format!("error {code} ({io})")
}

fn last_error() -> String {
    error_text(last_error_code())
}

/// Diagnostic events on stderr when `ZWORD_WIN32_TRACE` is set.
fn trace(args: std::fmt::Arguments<'_>) {
    if std::env::var_os("ZWORD_WIN32_TRACE").is_some() {
        eprintln!("[win32] {args}");
    }
}

fn close_handle(handle: HANDLE) {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return;
    }
    // SAFETY: handle is a valid handle owned by this debugger and is closed
    // here exactly once.
    let _ = unsafe { CloseHandle(handle) };
}

fn close_raw(raw: usize) {
    close_handle(handle(raw));
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Quote one argument of a Windows command line (the `CommandLineToArgvW`
/// rules: quotes and backslashes before them are escaped).
fn quote_argument(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '\n' | '\u{b}' | '"'));
    if !needs_quotes {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

fn read_process_memory(process: HANDLE, address: u64, buffer: &mut [u8]) -> Result<usize> {
    let mut got = 0usize;
    // SAFETY: `buffer` is a writable slice of `buffer.len()` bytes, the
    // process handle is open, and `got` is a valid out pointer.
    let ok = unsafe {
        ReadProcessMemory(
            process,
            address as usize as *const core::ffi::c_void,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut got,
        )
    };
    if ok == 0 && got == 0 {
        bail!("reading memory at 0x{address:x} failed: {}", last_error());
    }
    Ok(got.min(buffer.len()))
}

fn write_process_memory(process: HANDLE, address: u64, bytes: &[u8]) -> Result<()> {
    let mut wrote = 0usize;
    // SAFETY: `bytes` is a readable slice of `bytes.len()` bytes, the
    // process handle is open, and `wrote` is a valid out pointer.
    let ok = unsafe {
        WriteProcessMemory(
            process,
            address as usize as *const core::ffi::c_void,
            bytes.as_ptr().cast(),
            bytes.len(),
            &mut wrote,
        )
    };
    ensure!(
        ok != 0 && wrote == bytes.len(),
        "writing memory at 0x{address:x} failed: {}",
        last_error()
    );
    Ok(())
}

/// A `CONTEXT` (or `WOW64_CONTEXT`) in 16-byte aligned storage: the Win32
/// API requires a 16-byte aligned context (x64 `GetThreadContext` fails
/// with `ERROR_NOACCESS` otherwise).
#[repr(align(16))]
struct AlignedContext<T>(T);

fn read_context(
    thread: HANDLE,
    kind: TargetKind,
    tid: u32,
) -> Result<TargetContext> {
    match kind {
        TargetKind::X64 => {
            let mut storage = AlignedContext(CONTEXT::default());
            storage.0.ContextFlags = CONTEXT_FULL_AMD64 | CONTEXT_DEBUG_REGISTERS_AMD64;
            // SAFETY: `thread` is an open thread handle and `storage.0` is a
            // properly aligned, properly sized CONTEXT that outlives the call.
            let ok = unsafe { GetThreadContext(thread, &mut storage.0) };
            ensure!(
                ok != 0,
                "GetThreadContext failed for thread {tid:x}: {}",
                last_error()
            );
            Ok(TargetContext::X64(storage.0))
        }
        TargetKind::X86Wow64 => {
            let mut storage = AlignedContext(WOW64_CONTEXT::default());
            storage.0.ContextFlags = WOW64_CONTEXT_FULL | WOW64_CONTEXT_DEBUG_REGISTERS;
            // SAFETY: `thread` is an open thread handle and `storage.0` is a
            // properly aligned, properly sized WOW64_CONTEXT that outlives
            // the call.
            let ok = unsafe { Wow64GetThreadContext(thread, &mut storage.0) };
            ensure!(
                ok != 0,
                "Wow64GetThreadContext failed for thread {tid:x}: {}",
                last_error()
            );
            Ok(TargetContext::X86(storage.0))
        }
    }
}

fn write_context(thread: HANDLE, tid: u32, ctx: &TargetContext) -> Result<()> {
    match ctx {
        TargetContext::X64(value) => {
            let storage = AlignedContext(*value);
            // SAFETY: `thread` is an open thread handle and `storage.0` is a
            // properly aligned, valid CONTEXT for the duration of the call.
            let ok = unsafe { SetThreadContext(thread, &storage.0) };
            ensure!(
                ok != 0,
                "SetThreadContext failed for thread {tid:x}: {}",
                last_error()
            );
            Ok(())
        }
        TargetContext::X86(value) => {
            let storage = AlignedContext(*value);
            // SAFETY: `thread` is an open thread handle and `storage.0` is a
            // properly aligned, valid WOW64_CONTEXT for the duration of the
            // call.
            let ok = unsafe { Wow64SetThreadContext(thread, &storage.0) };
            ensure!(
                ok != 0,
                "Wow64SetThreadContext failed for thread {tid:x}: {}",
                last_error()
            );
            Ok(())
        }
    }
}

fn u32_bytes(value: u32) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn u64_bytes(value: u64) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

impl TargetContext {
    fn pc(&self) -> u64 {
        match self {
            Self::X64(ctx) => ctx.Rip,
            Self::X86(ctx) => u64::from(ctx.Eip),
        }
    }

    fn set_pc(&mut self, value: u64) {
        match self {
            Self::X64(ctx) => ctx.Rip = value,
            Self::X86(ctx) => ctx.Eip = value as u32,
        }
    }

    fn set_trap_flag(&mut self, on: bool) {
        const TRAP_FLAG: u32 = 0x100;
        match self {
            Self::X64(ctx) => {
                if on {
                    ctx.EFlags |= TRAP_FLAG;
                } else {
                    ctx.EFlags &= !TRAP_FLAG;
                }
            }
            Self::X86(ctx) => {
                if on {
                    ctx.EFlags |= TRAP_FLAG;
                } else {
                    ctx.EFlags &= !TRAP_FLAG;
                }
            }
        }
    }

    fn set_debug_register(&mut self, slot: usize, value: u64) {
        match self {
            Self::X64(ctx) => match slot {
                0 => ctx.Dr0 = value,
                1 => ctx.Dr1 = value,
                2 => ctx.Dr2 = value,
                _ => ctx.Dr3 = value,
            },
            Self::X86(ctx) => {
                let value = value as u32;
                match slot {
                    0 => ctx.Dr0 = value,
                    1 => ctx.Dr1 = value,
                    2 => ctx.Dr2 = value,
                    _ => ctx.Dr3 = value,
                }
            }
        }
    }

    fn dr6(&self) -> u64 {
        match self {
            Self::X64(ctx) => ctx.Dr6,
            Self::X86(ctx) => u64::from(ctx.Dr6),
        }
    }

    fn set_dr6(&mut self, value: u64) {
        match self {
            Self::X64(ctx) => ctx.Dr6 = value,
            Self::X86(ctx) => ctx.Dr6 = value as u32,
        }
    }

    fn set_dr7(&mut self, value: u64) {
        match self {
            Self::X64(ctx) => ctx.Dr7 = value,
            Self::X86(ctx) => ctx.Dr7 = value as u32,
        }
    }

    /// A register by its built-in layout name, as little-endian bytes.
    fn register(&self, name: &str) -> Option<Vec<u8>> {
        match self {
            Self::X64(ctx) => match name {
                "rax" => Some(u64_bytes(ctx.Rax)),
                "rbx" => Some(u64_bytes(ctx.Rbx)),
                "rcx" => Some(u64_bytes(ctx.Rcx)),
                "rdx" => Some(u64_bytes(ctx.Rdx)),
                "rsi" => Some(u64_bytes(ctx.Rsi)),
                "rdi" => Some(u64_bytes(ctx.Rdi)),
                "rbp" => Some(u64_bytes(ctx.Rbp)),
                "rsp" => Some(u64_bytes(ctx.Rsp)),
                "r8" => Some(u64_bytes(ctx.R8)),
                "r9" => Some(u64_bytes(ctx.R9)),
                "r10" => Some(u64_bytes(ctx.R10)),
                "r11" => Some(u64_bytes(ctx.R11)),
                "r12" => Some(u64_bytes(ctx.R12)),
                "r13" => Some(u64_bytes(ctx.R13)),
                "r14" => Some(u64_bytes(ctx.R14)),
                "r15" => Some(u64_bytes(ctx.R15)),
                "rip" => Some(u64_bytes(ctx.Rip)),
                "eflags" => Some(u32_bytes(ctx.EFlags)),
                "cs" => Some(u32_bytes(u32::from(ctx.SegCs))),
                "ss" => Some(u32_bytes(u32::from(ctx.SegSs))),
                "ds" => Some(u32_bytes(u32::from(ctx.SegDs))),
                "es" => Some(u32_bytes(u32::from(ctx.SegEs))),
                "fs" => Some(u32_bytes(u32::from(ctx.SegFs))),
                "gs" => Some(u32_bytes(u32::from(ctx.SegGs))),
                _ => None,
            },
            Self::X86(ctx) => match name {
                "eax" => Some(u32_bytes(ctx.Eax)),
                "ecx" => Some(u32_bytes(ctx.Ecx)),
                "edx" => Some(u32_bytes(ctx.Edx)),
                "ebx" => Some(u32_bytes(ctx.Ebx)),
                "esp" => Some(u32_bytes(ctx.Esp)),
                "ebp" => Some(u32_bytes(ctx.Ebp)),
                "esi" => Some(u32_bytes(ctx.Esi)),
                "edi" => Some(u32_bytes(ctx.Edi)),
                "eip" => Some(u32_bytes(ctx.Eip)),
                "eflags" => Some(u32_bytes(ctx.EFlags)),
                "cs" => Some(u32_bytes(ctx.SegCs)),
                "ss" => Some(u32_bytes(ctx.SegSs)),
                "ds" => Some(u32_bytes(ctx.SegDs)),
                "es" => Some(u32_bytes(ctx.SegEs)),
                "fs" => Some(u32_bytes(ctx.SegFs)),
                "gs" => Some(u32_bytes(ctx.SegGs)),
                _ => None,
            },
        }
    }

    fn write_register(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        let word = |bytes: &[u8]| -> u32 {
            let mut value = 0u32;
            for (index, byte) in bytes.iter().take(4).enumerate() {
                value |= u32::from(*byte) << (8 * index);
            }
            value
        };
        let qword = |bytes: &[u8]| -> u64 {
            let mut value = 0u64;
            for (index, byte) in bytes.iter().take(8).enumerate() {
                value |= u64::from(*byte) << (8 * index);
            }
            value
        };
        match self {
            Self::X64(ctx) => {
                let wide_value = || {
                    ensure!(bytes.len() == 8, "register {name} takes 8 bytes");
                    Ok(qword(bytes))
                };
                match name {
                    "rax" => ctx.Rax = wide_value()?,
                    "rbx" => ctx.Rbx = wide_value()?,
                    "rcx" => ctx.Rcx = wide_value()?,
                    "rdx" => ctx.Rdx = wide_value()?,
                    "rsi" => ctx.Rsi = wide_value()?,
                    "rdi" => ctx.Rdi = wide_value()?,
                    "rbp" => ctx.Rbp = wide_value()?,
                    "rsp" => ctx.Rsp = wide_value()?,
                    "r8" => ctx.R8 = wide_value()?,
                    "r9" => ctx.R9 = wide_value()?,
                    "r10" => ctx.R10 = wide_value()?,
                    "r11" => ctx.R11 = wide_value()?,
                    "r12" => ctx.R12 = wide_value()?,
                    "r13" => ctx.R13 = wide_value()?,
                    "r14" => ctx.R14 = wide_value()?,
                    "r15" => ctx.R15 = wide_value()?,
                    "rip" => ctx.Rip = wide_value()?,
                    "eflags" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.EFlags = word(bytes);
                    }
                    "cs" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.SegCs = word(bytes) as u16;
                    }
                    "ss" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.SegSs = word(bytes) as u16;
                    }
                    "ds" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.SegDs = word(bytes) as u16;
                    }
                    "es" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.SegEs = word(bytes) as u16;
                    }
                    "fs" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.SegFs = word(bytes) as u16;
                    }
                    "gs" => {
                        ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                        ctx.SegGs = word(bytes) as u16;
                    }
                    _ => bail!("no such register {name:?}"),
                }
            }
            Self::X86(ctx) => {
                ensure!(bytes.len() == 4, "register {name} takes 4 bytes");
                let value = word(bytes);
                match name {
                    "eax" => ctx.Eax = value,
                    "ecx" => ctx.Ecx = value,
                    "edx" => ctx.Edx = value,
                    "ebx" => ctx.Ebx = value,
                    "esp" => ctx.Esp = value,
                    "ebp" => ctx.Ebp = value,
                    "esi" => ctx.Esi = value,
                    "edi" => ctx.Edi = value,
                    "eip" => ctx.Eip = value,
                    "eflags" => ctx.EFlags = value,
                    "cs" => ctx.SegCs = value,
                    "ss" => ctx.SegSs = value,
                    "ds" => ctx.SegDs = value,
                    "es" => ctx.SegEs = value,
                    "fs" => ctx.SegFs = value,
                    "gs" => ctx.SegGs = value,
                    _ => bail!("no such register {name:?}"),
                }
            }
        }
        Ok(())
    }
}

fn stop_signal(signal: u8, tid: u32, flags: &[(&str, &str)]) -> Stop {
    Stop {
        signal: Some(signal),
        exited: None,
        killed: None,
        thread: Some(format!("{tid:x}")),
        flags: flags
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
        registers: Vec::new(),
        packet: format!("win32 stop signal {signal} thread {tid:x}"),
    }
}

fn exit_stop(code: u32) -> Stop {
    Stop {
        signal: None,
        exited: Some((code & 0xff) as u8),
        killed: None,
        thread: None,
        flags: Vec::new(),
        registers: Vec::new(),
        packet: format!("win32 exit {code:x}"),
    }
}

fn map_exception_signal(code: NTSTATUS) -> u8 {
    if code == EXCEPTION_ACCESS_VIOLATION
        || code == EXCEPTION_IN_PAGE_ERROR
        || code == EXCEPTION_STACK_OVERFLOW
    {
        11
    } else if code == EXCEPTION_ILLEGAL_INSTRUCTION {
        4
    } else if code == EXCEPTION_INT_DIVIDE_BY_ZERO
        || code == EXCEPTION_INT_OVERFLOW
        || code == EXCEPTION_FLT_DIVIDE_BY_ZERO
    {
        8
    } else if code == EXCEPTION_DATATYPE_MISALIGNMENT {
        7
    } else {
        5
    }
}

fn parse_tid(text: &str) -> Result<u32> {
    u32::from_str_radix(text, 16).map_err(|_| anyhow!("invalid thread id {text:?}"))
}

/// A local Windows process driven through the Win32 Debug API.
pub struct Win32Debugger {
    process: usize,
    pid: u32,
    arch: Arch,
    kind: TargetKind,
    layout: Layout,
    image_base: u64,
    entry: u64,
    threads: Vec<u32>,
    handles: BTreeMap<u32, usize>,
    current: u32,
    pending: Option<PendingEvent>,
    exited: bool,
    closed: bool,
    /// Software breakpoints: address -> the byte replaced by `0xCC`.
    software: BTreeMap<u64, u8>,
    /// Hardware breakpoints and watchpoints in `DR0`-`DR3`.
    debug_regs: [Option<DebugSlot>; 4],
    interrupt_requested: bool,
    console: Vec<u8>,
}

impl Win32Debugger {
    /// Start `program` with `args` under the Win32 Debug API and wait for
    /// the system's initial breakpoint at the program's entry point (or
    /// for the program to exit).
    pub fn launch(program: &str, args: &[String], fallback: Arch) -> Result<(Self, Stop)> {
        let arch = match fallback {
            Arch::X86 => Arch::X86,
            Arch::X86_64 => Arch::X86_64,
            other => bail!(
                "the native Win32 debugger handles x86 and x86_64 programs, not {}",
                other.name()
            ),
        };
        let kind = if arch == Arch::X86 {
            TargetKind::X86Wow64
        } else {
            TargetKind::X64
        };
        let layout = Layout::builtin(arch).context("no built-in register layout")?;
        let path = std::fs::canonicalize(program).with_context(|| {
            format!(
                "cannot find the program {program:?} (the Win32 endpoint starts a local PE \
                 file, not a binary ID)"
            )
        })?;
        ensure!(path.is_file(), "the program {program:?} is not a file");
        let path_text = path
            .to_str()
            .context("the program's path is not valid UTF-8")?
            .to_owned();
        let mut cmdline = quote_argument(&path_text);
        for arg in args {
            cmdline.push(' ');
            cmdline.push_str(&quote_argument(arg));
        }
        let program_w = wide(&path_text);
        let mut cmdline_w = wide(&cmdline);
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: both wide strings are NUL-terminated and outlive the
        // call; `si` is a sized STARTUPINFOW and `pi` is valid storage for
        // the process information.
        let created = unsafe {
            CreateProcessW(
                program_w.as_ptr(),
                cmdline_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DEBUG_ONLY_THIS_PROCESS,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        ensure!(
            created != 0,
            "CreateProcessW failed for {program:?}: {}",
            last_error()
        );
        close_handle(pi.hThread);
        let mut debugger = Self {
            process: raw_handle(pi.hProcess),
            pid: pi.dwProcessId,
            arch,
            kind,
            layout,
            image_base: 0,
            entry: 0,
            threads: Vec::new(),
            handles: BTreeMap::new(),
            current: pi.dwThreadId,
            pending: None,
            exited: false,
            closed: false,
            software: BTreeMap::new(),
            debug_regs: [None; 4],
            interrupt_requested: false,
            console: Vec::new(),
        };
        let stop = debugger.wait_for_initial()?;
        Ok((debugger, stop))
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    fn wait_for_initial(&mut self) -> Result<Stop> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("the process produced no initial debug event within 15 seconds");
            }
            let millis = remaining
                .as_millis()
                .clamp(1, u128::from(u32::MAX - 1)) as u32;
            let mut event = DEBUG_EVENT::default();
            // SAFETY: `event` is valid storage for one DEBUG_EVENT.
            let ok = unsafe { WaitForDebugEvent(&mut event, millis) };
            if ok == 0 {
                let code = last_error_code();
                if code == ERROR_SEM_TIMEOUT {
                    continue;
                }
                bail!("WaitForDebugEvent failed: {}", error_text(code));
            }
            match event.dwDebugEventCode {
                EXCEPTION_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is EXCEPTION_DEBUG_EVENT, so
                    // the union holds its Exception member.
                    let info = unsafe { event.u.Exception };
                    let code = info.ExceptionRecord.ExceptionCode;
                    let address = info.ExceptionRecord.ExceptionAddress as usize as u64;
                    let tid = event.dwThreadId;
                    trace(format_args!(
                        "initial exception {code:08x} at 0x{address:x} on thread {tid:x}"
                    ));
                    self.current = tid;
                    if is_breakpoint(code) {
                        // The system breakpoint (and, for a 32-bit target,
                        // the 32-bit loader's breakpoint) comes before the
                        // program runs. Put a breakpoint on the image's
                        // entry point, let those pass, and stop there.
                        if self.breakpoint_hits(tid, address, self.entry) {
                            self.restore_entry_breakpoint();
                            if let Ok(mut ctx) = self.get_context_tid(tid) {
                                ctx.set_pc(self.entry);
                                let _ = self.set_context_tid(tid, &ctx);
                            }
                            self.pending = Some(PendingEvent {
                                tid,
                                status: DBG_CONTINUE,
                            });
                            return Ok(stop_signal(5, tid, &[]));
                        }
                        if self.entry != 0 && !self.software.contains_key(&self.entry) {
                            let armed = self.insert_software_breakpoint(self.entry).is_ok();
                            if !armed {
                                self.pending = Some(PendingEvent {
                                    tid,
                                    status: DBG_CONTINUE,
                                });
                                return Ok(stop_signal(5, tid, &[]));
                            }
                        }
                        if self.entry != 0 && self.software.contains_key(&self.entry) {
                            self.continue_event(event.dwProcessId, tid, DBG_CONTINUE)?;
                            continue;
                        }
                        self.pending = Some(PendingEvent {
                            tid,
                            status: DBG_CONTINUE,
                        });
                        return Ok(stop_signal(5, tid, &[]));
                    }
                    self.pending = Some(PendingEvent {
                        tid,
                        status: DBG_EXCEPTION_NOT_HANDLED,
                    });
                    return Ok(stop_signal(map_exception_signal(code), tid, &[]));
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is EXIT_PROCESS_DEBUG_EVENT.
                    let info = unsafe { event.u.ExitProcess };
                    self.exited = true;
                    let _ = self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
                    return Ok(exit_stop(info.dwExitCode));
                }
                CREATE_PROCESS_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is CREATE_PROCESS_DEBUG_EVENT.
                    let info = unsafe { event.u.CreateProcessInfo };
                    close_handle(info.hFile);
                    close_handle(info.hProcess);
                    self.image_base = info.lpBaseOfImage as usize as u64;
                    let start = info
                        .lpStartAddress
                        .map_or(0, |start| start as *const () as usize as u64);
                    // The system initial breakpoint is in ntdll, and the
                    // thread's start address is a loader routine rather than
                    // the image entry point. Report the image's own entry
                    // point (base + AddressOfEntryPoint) so zword's slide
                    // and the entry-byte check see the PE entry.
                    self.entry = self.pe_entry().unwrap_or(start);
                    self.add_thread(event.dwThreadId, info.hThread);
                    self.current = event.dwThreadId;
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is CREATE_THREAD_DEBUG_EVENT.
                    let info = unsafe { event.u.CreateThread };
                    self.add_thread(event.dwThreadId, info.hThread);
                    let _ = self.apply_debug_registers_to_thread(event.dwThreadId);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    self.remove_thread(event.dwThreadId);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                LOAD_DLL_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is LOAD_DLL_DEBUG_EVENT.
                    let info = unsafe { event.u.LoadDll };
                    close_handle(info.hFile);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    // SAFETY: dwDebugEventCode is OUTPUT_DEBUG_STRING_EVENT.
                    let info = unsafe { event.u.DebugString };
                    self.record_debug_string(info);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                _ => {
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
            }
        }
    }

    /// The run-time entry point of the main image, read from its mapped PE
    /// headers (base + AddressOfEntryPoint).
    fn pe_entry(&self) -> Option<u64> {
        if self.image_base == 0 {
            return None;
        }
        let process = handle(self.process);
        let mut dos = [0u8; 0x40];
        let got = read_process_memory(process, self.image_base, &mut dos).ok()?;
        if got < dos.len() || &dos[..2] != b"MZ" {
            return None;
        }
        let lfanew = u32::from_le_bytes(dos[0x3c..0x40].try_into().ok()?) as u64;
        if !(0x40..=0x10_0000).contains(&lfanew) {
            return None;
        }
        let mut nt = [0u8; 44];
        let got = read_process_memory(process, self.image_base.checked_add(lfanew)?, &mut nt).ok()?;
        if got < nt.len() || &nt[..4] != b"PE\0\0" {
            return None;
        }
        // Signature (4) + COFF file header (20) + optional header up to
        // AddressOfEntryPoint (offset 16 of either PE32 or PE32+).
        let rva = u32::from_le_bytes(nt[40..44].try_into().ok()?);
        self.image_base.checked_add(u64::from(rva))
    }

    /// Whether a breakpoint exception for `tid` at `address` is the `0xCC`
    /// this debugger placed at `target` (the context's pc is past the byte).
    fn breakpoint_hits(&self, tid: u32, address: u64, target: u64) -> bool {
        if target == 0 {
            return false;
        }
        if address == target {
            return true;
        }
        self.get_context_tid(tid).is_ok_and(|ctx| {
            let pc = ctx.pc();
            pc == target || pc.wrapping_sub(1) == target
        })
    }

    fn restore_entry_breakpoint(&mut self) {
        if self.entry != 0 && self.software.contains_key(&self.entry) {
            let _ = self.remove_software_breakpoint(self.entry);
        }
    }

    fn continue_event(&self, pid: u32, tid: u32, status: NTSTATUS) -> Result<()> {
        // SAFETY: pid and tid name the process and thread of the event the
        // debugger just received; `status` is a valid continue status.
        let ok = unsafe { ContinueDebugEvent(pid, tid, status) };
        ensure!(
            ok != 0,
            "ContinueDebugEvent failed for thread {tid:x} (process {pid:x}): {}",
            last_error()
        );
        Ok(())
    }

    fn add_thread(&mut self, tid: u32, thread: HANDLE) {
        if let Some(old) = self.handles.insert(tid, raw_handle(thread)) {
            close_raw(old);
        } else {
            self.threads.push(tid);
        }
    }

    fn remove_thread(&mut self, tid: u32) {
        self.threads.retain(|known| *known != tid);
        if let Some(old) = self.handles.remove(&tid) {
            close_raw(old);
        }
    }

    fn ensure_current(&mut self) -> Result<u32> {
        if self.handles.contains_key(&self.current) {
            return Ok(self.current);
        }
        let tid = *self
            .threads
            .first()
            .context("the process has no live thread")?;
        self.current = tid;
        Ok(tid)
    }

    fn thread_handle(&self, tid: u32) -> Result<HANDLE> {
        self.handles
            .get(&tid)
            .map(|raw| handle(*raw))
            .ok_or_else(|| anyhow!("thread {tid:x} is not known"))
    }

    fn get_context_tid(&self, tid: u32) -> Result<TargetContext> {
        read_context(self.thread_handle(tid)?, self.kind, tid)
    }

    fn set_context_tid(&self, tid: u32, ctx: &TargetContext) -> Result<()> {
        write_context(self.thread_handle(tid)?, tid, ctx)
    }

    fn current_context(&mut self) -> Result<TargetContext> {
        let tid = self.ensure_current()?;
        self.get_context_tid(tid)
    }

    fn record_debug_string(&mut self, info: OUTPUT_DEBUG_STRING_INFO) {
        let length = usize::from(info.nDebugStringLength).min(4096);
        if length == 0 || info.lpDebugStringData.is_null() {
            return;
        }
        let mut bytes = vec![0u8; length];
        let at = info.lpDebugStringData as usize as u64;
        let got = match read_process_memory(handle(self.process), at, &mut bytes) {
            Ok(got) => got,
            Err(_) => return,
        };
        bytes.truncate(got);
        if info.fUnicode != 0 {
            let text: String = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .map(|unit| char::from_u32(u32::from(unit)).unwrap_or('\u{fffd}'))
                .collect();
            self.console.extend_from_slice(text.as_bytes());
        } else {
            self.console.extend_from_slice(&bytes);
        }
        let cap = MAX_CONSOLE;
        if self.console.len() > cap {
            let cut = self.console.len() - cap;
            self.console.drain(..cut);
        }
    }

    pub fn read_registers(&mut self) -> Result<Vec<(usize, Option<Vec<u8>>)>> {
        let ctx = self.current_context()?;
        let mut out = Vec::new();
        for (index, register) in self.layout.registers.iter().enumerate() {
            out.push((index, ctx.register(&register.name)));
        }
        Ok(out)
    }

    pub fn read_register(&mut self, regnum: u32) -> Result<Option<Vec<u8>>> {
        let register = self
            .layout
            .by_number(regnum)
            .with_context(|| format!("no register number {regnum}"))?
            .clone();
        let ctx = self.current_context()?;
        Ok(ctx.register(&register.name))
    }

    pub fn read_memory(&mut self, address: u64, length: usize) -> Result<Vec<u8>> {
        ensure!(
            length <= MAX_MEMORY_READ,
            "at most {MAX_MEMORY_READ} bytes per read"
        );
        let mut data = Vec::with_capacity(length);
        while data.len() < length {
            let at = address
                .checked_add(data.len() as u64)
                .context("memory read wraps the address space")?;
            let to_page = 0x1000 - (at & 0xfff);
            let want = (length - data.len()).min(to_page as usize);
            let mut chunk = vec![0u8; want];
            let got = match read_process_memory(handle(self.process), at, &mut chunk) {
                Ok(got) => got,
                Err(error) => {
                    if data.is_empty() {
                        return Err(error);
                    }
                    break;
                }
            };
            if got == 0 {
                break;
            }
            data.extend_from_slice(&chunk[..got]);
            if got < want {
                break;
            }
        }
        Ok(data)
    }

    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) -> Result<()> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MEMORY_WRITE,
            "a write is 1 to {MAX_MEMORY_WRITE} bytes"
        );
        ensure!(
            address.checked_add(bytes.len() as u64).is_some(),
            "the write wraps the address space"
        );
        write_process_memory(handle(self.process), address, bytes)?;
        // SAFETY: the process handle is open and the address and length
        // name the bytes just written.
        let _ = unsafe {
            FlushInstructionCache(
                handle(self.process),
                address as usize as *const core::ffi::c_void,
                bytes.len(),
            )
        };
        Ok(())
    }

    pub fn write_register(&mut self, index: usize, bytes: &[u8]) -> Result<()> {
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
        let tid = self.ensure_current()?;
        let mut ctx = self.get_context_tid(tid)?;
        ctx.write_register(&register.name, bytes)?;
        self.set_context_tid(tid, &ctx)
    }

    pub fn breakpoint(&mut self, insert: bool, hardware: bool, address: u64) -> Result<()> {
        if hardware {
            if insert {
                self.insert_debug_slot(address, SlotKind::HardwareBreakpoint, 1)
            } else {
                self.remove_debug_slot(address, SlotKind::HardwareBreakpoint)
            }
        } else if insert {
            self.insert_software_breakpoint(address)
        } else {
            self.remove_software_breakpoint(address)
        }
    }

    pub fn watchpoint(
        &mut self,
        insert: bool,
        kind: u8,
        address: u64,
        length: u64,
    ) -> Result<()> {
        let slot_kind = match kind {
            2 => SlotKind::Write,
            3 => SlotKind::Read,
            4 => SlotKind::Access,
            _ => bail!("watchpoint kind 2, 3 or 4"),
        };
        if insert {
            self.insert_debug_slot(address, slot_kind, length)
        } else {
            self.remove_debug_slot(address, slot_kind)
        }
    }

    fn insert_software_breakpoint(&mut self, address: u64) -> Result<()> {
        if self.software.contains_key(&address) {
            return Ok(());
        }
        ensure!(
            self.software.len() < MAX_BREAKPOINTS,
            "at most {MAX_BREAKPOINTS} software breakpoints"
        );
        let mut original = [0u8; 1];
        let got = read_process_memory(handle(self.process), address, &mut original)?;
        ensure!(
            got == 1,
            "cannot read the byte at 0x{address:x} for a breakpoint"
        );
        write_process_memory(handle(self.process), address, &[0xCC])?;
        // SAFETY: the process handle is open and the address is the byte
        // just replaced.
        let _ = unsafe {
            FlushInstructionCache(
                handle(self.process),
                address as usize as *const core::ffi::c_void,
                1,
            )
        };
        self.software.insert(address, original[0]);
        Ok(())
    }

    fn remove_software_breakpoint(&mut self, address: u64) -> Result<()> {
        let Some(original) = self.software.remove(&address) else {
            return Ok(());
        };
        write_process_memory(handle(self.process), address, &[original])?;
        // SAFETY: the process handle is open and the address is the byte
        // just restored.
        let _ = unsafe {
            FlushInstructionCache(
                handle(self.process),
                address as usize as *const core::ffi::c_void,
                1,
            )
        };
        Ok(())
    }

    fn restore_software_breakpoints(&mut self) -> Result<()> {
        let addresses: Vec<u64> = self.software.keys().copied().collect();
        let mut first_error = None;
        for address in addresses {
            if let Err(error) = self.remove_software_breakpoint(address)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        self.debug_regs = [None; 4];
        for tid in self.threads.clone() {
            let _ = self.write_debug_registers(tid);
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn insert_debug_slot(&mut self, address: u64, kind: SlotKind, length: u64) -> Result<()> {
        if self
            .debug_regs
            .iter()
            .any(|entry| entry.is_some_and(|slot| slot.address == address && slot.kind == kind))
        {
            return Ok(());
        }
        let length = match kind {
            SlotKind::HardwareBreakpoint => 1u8,
            _ => {
                ensure!(
                    matches!(length, 1 | 2 | 4 | 8),
                    "a watchpoint is 1, 2, 4 or 8 bytes"
                );
                if length == 8 && self.arch == Arch::X86 {
                    bail!("a 32-bit target watches at most 4 bytes");
                }
                ensure!(
                    address % length == 0,
                    "a {length}-byte watchpoint must start at an address divisible by {length}"
                );
                length as u8
            }
        };
        let slot = self
            .debug_regs
            .iter()
            .position(Option::is_none)
            .context("the four x86 debug registers are all in use")?;
        self.debug_regs[slot] = Some(DebugSlot {
            address,
            kind,
            length,
        });
        self.apply_debug_registers()
    }

    fn remove_debug_slot(&mut self, address: u64, kind: SlotKind) -> Result<()> {
        let Some(slot) = self
            .debug_regs
            .iter()
            .position(|entry| entry.is_some_and(|slot| slot.address == address && slot.kind == kind))
        else {
            return Ok(());
        };
        self.debug_regs[slot] = None;
        self.apply_debug_registers()
    }

    fn dr7_value(&self) -> u64 {
        let mut value = 0u64;
        for (slot, entry) in self.debug_regs.iter().enumerate() {
            let Some(entry) = entry else { continue };
            value |= 1u64 << (slot * 2);
            let rw = match entry.kind {
                SlotKind::HardwareBreakpoint => 0u64,
                SlotKind::Write => 1,
                SlotKind::Read | SlotKind::Access => 3,
            };
            let len = match entry.length {
                1 => 0u64,
                2 => 1,
                4 => 3,
                _ => 2,
            };
            value |= rw << (16 + slot * 4);
            value |= len << (18 + slot * 4);
        }
        value
    }

    fn write_debug_registers(&self, tid: u32) -> Result<()> {
        let mut ctx = self.get_context_tid(tid)?;
        for (slot, entry) in self.debug_regs.iter().enumerate() {
            ctx.set_debug_register(slot, entry.map_or(0, |slot| slot.address));
        }
        ctx.set_dr7(self.dr7_value());
        self.set_context_tid(tid, &ctx)
    }

    fn apply_debug_registers_to_thread(&self, tid: u32) -> Result<()> {
        if self.debug_regs.iter().all(Option::is_none) {
            return Ok(());
        }
        self.write_debug_registers(tid)
    }

    fn apply_debug_registers(&mut self) -> Result<()> {
        let mut first_error = None;
        for tid in self.threads.clone() {
            if let Err(error) = self.write_debug_registers(tid)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub fn threads(&mut self) -> Result<Option<Vec<String>>> {
        Ok(Some(
            self.threads.iter().map(|tid| format!("{tid:x}")).collect(),
        ))
    }

    pub fn select_thread(&mut self, thread: &str) -> Result<()> {
        let tid = parse_tid(thread)?;
        ensure!(
            self.handles.contains_key(&tid),
            "thread {thread:?} is not known"
        );
        self.current = tid;
        Ok(())
    }

    pub fn resume(&mut self, step: bool, _signal: Option<u8>) -> Result<()> {
        ensure!(!self.exited, "the process has exited");
        let tid = self.ensure_current()?;
        let mut ctx = self.get_context_tid(tid)?;
        trace(format_args!(
            "resume thread {tid:x} step={step} pc=0x{:x} eflags=0x{:x}",
            ctx.pc(),
            match &ctx {
                TargetContext::X64(ctx) => ctx.EFlags,
                TargetContext::X86(ctx) => ctx.EFlags,
            }
        ));
        ctx.set_trap_flag(step);
        self.set_context_tid(tid, &ctx)?;
        Ok(())
    }

    pub fn step_thread(&mut self, thread: &str, signal: Option<u8>) -> Result<()> {
        self.select_thread(thread)?;
        self.resume(true, signal)
    }

    pub fn interrupt(&mut self) -> Result<()> {
        ensure!(!self.exited, "the process has exited");
        self.interrupt_requested = true;
        // SAFETY: the process handle is open and names the debugged process.
        let ok = unsafe { DebugBreakProcess(handle(self.process)) };
        if ok == 0 {
            self.interrupt_requested = false;
            bail!("DebugBreakProcess failed: {}", last_error());
        }
        Ok(())
    }

    fn on_exception(&mut self, event: &DEBUG_EVENT) -> Result<Option<Stop>> {
        // SAFETY: dwDebugEventCode is EXCEPTION_DEBUG_EVENT, so the union
        // holds its Exception member.
        let info = unsafe { event.u.Exception };
        let code = info.ExceptionRecord.ExceptionCode;
        let address = info.ExceptionRecord.ExceptionAddress as usize as u64;
        let tid = event.dwThreadId;
        self.current = tid;
        if let Ok(ctx) = self.get_context_tid(tid) {
            trace(format_args!(
                "exception {:08x} at 0x{address:x} thread {tid:x} first={} pc=0x{:x} eflags=0x{:x} dr6=0x{:x}",
                code,
                info.ExceptionRecord.ExceptionFlags,
                ctx.pc(),
                match &ctx {
                    TargetContext::X64(ctx) => ctx.EFlags,
                    TargetContext::X86(ctx) => ctx.EFlags,
                },
                ctx.dr6()
            ));
        }
        if is_breakpoint(code) {
            let mut ctx = self.get_context_tid(tid)?;
            let pc = ctx.pc();
            let hit = if self.software.contains_key(&address) {
                Some(address)
            } else if pc > 0 && self.software.contains_key(&(pc - 1)) {
                Some(pc - 1)
            } else {
                None
            };
            if let Some(hit) = hit {
                ctx.set_pc(hit);
                self.set_context_tid(tid, &ctx)?;
                self.pending = Some(PendingEvent {
                    tid,
                    status: DBG_CONTINUE,
                });
                return Ok(Some(stop_signal(5, tid, &[("swbreak", "")])));
            }
            if self.interrupt_requested {
                self.interrupt_requested = false;
                self.pending = Some(PendingEvent {
                    tid,
                    status: DBG_CONTINUE,
                });
                return Ok(Some(stop_signal(2, tid, &[])));
            }
            self.pending = Some(PendingEvent {
                tid,
                status: DBG_CONTINUE,
            });
            return Ok(Some(stop_signal(5, tid, &[])));
        }
        if is_single_step(code) {
            let mut ctx = self.get_context_tid(tid)?;
            ctx.set_trap_flag(false);
            let dr6 = ctx.dr6();
            ctx.set_dr6(0);
            self.set_context_tid(tid, &ctx)?;
            let mut flags = Vec::new();
            for (slot, entry) in self.debug_regs.iter().enumerate() {
                if dr6 & (1 << slot) == 0 {
                    continue;
                }
                let Some(entry) = entry else {
                    continue;
                };
                flags.push(match entry.kind {
                    SlotKind::HardwareBreakpoint => ("hwbreak", ""),
                    SlotKind::Write => ("watch", ""),
                    SlotKind::Read => ("rwatch", ""),
                    SlotKind::Access => ("awatch", ""),
                });
            }
            self.pending = Some(PendingEvent {
                tid,
                status: DBG_CONTINUE,
            });
            return Ok(Some(stop_signal(5, tid, &flags)));
        }
        self.pending = Some(PendingEvent {
            tid,
            status: DBG_EXCEPTION_NOT_HANDLED,
        });
        Ok(Some(stop_signal(map_exception_signal(code), tid, &[])))
    }

    pub fn wait_stop(&mut self, deadline: Instant) -> Result<Option<Stop>> {
        ensure!(!self.exited, "the process has exited");
        loop {
            if let Some(pending) = self.pending.take() {
                // SAFETY: the pending event belongs to this process and
                // thread and has not been continued yet; the status is valid.
                let ok = unsafe { ContinueDebugEvent(self.pid, pending.tid, pending.status) };
                if ok == 0 {
                    let error = last_error();
                    if self.exited {
                        return Ok(Some(exit_stop(0)));
                    }
                    bail!("ContinueDebugEvent failed: {error}");
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            let millis = remaining
                .as_millis()
                .clamp(1, u128::from(u32::MAX - 1)) as u32;
            let mut event = DEBUG_EVENT::default();
            // SAFETY: `event` is valid storage for one DEBUG_EVENT.
            let ok = unsafe { WaitForDebugEvent(&mut event, millis) };
            if ok == 0 {
                let code = last_error_code();
                if code == ERROR_SEM_TIMEOUT || Instant::now() >= deadline {
                    return Ok(None);
                }
                bail!("WaitForDebugEvent failed: {}", error_text(code));
            }
            match event.dwDebugEventCode {
                EXCEPTION_DEBUG_EVENT => {
                    if let Some(stop) = self.on_exception(&event)? {
                        return Ok(Some(stop));
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is EXIT_PROCESS_DEBUG_EVENT.
                    let info = unsafe { event.u.ExitProcess };
                    self.exited = true;
                    self.pending = None;
                    let _ = self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
                    return Ok(Some(exit_stop(info.dwExitCode)));
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is CREATE_THREAD_DEBUG_EVENT.
                    let info = unsafe { event.u.CreateThread };
                    self.add_thread(event.dwThreadId, info.hThread);
                    let _ = self.apply_debug_registers_to_thread(event.dwThreadId);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    self.remove_thread(event.dwThreadId);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                LOAD_DLL_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is LOAD_DLL_DEBUG_EVENT.
                    let info = unsafe { event.u.LoadDll };
                    close_handle(info.hFile);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    // SAFETY: dwDebugEventCode is OUTPUT_DEBUG_STRING_EVENT.
                    let info = unsafe { event.u.DebugString };
                    self.record_debug_string(info);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                CREATE_PROCESS_DEBUG_EVENT => {
                    // SAFETY: dwDebugEventCode is CREATE_PROCESS_DEBUG_EVENT.
                    let info = unsafe { event.u.CreateProcessInfo };
                    close_handle(info.hFile);
                    close_handle(info.hProcess);
                    self.add_thread(event.dwThreadId, info.hThread);
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
                _ => {
                    trace(format_args!(
                        "event {} thread {:x} process {:x}",
                        event.dwDebugEventCode, event.dwThreadId, event.dwProcessId
                    ));
                    self.continue_event(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)?;
                }
            }
        }
    }

    pub fn take_console(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.console)
    }

    pub fn load_facts(&self) -> LoadFacts {
        let mut facts = LoadFacts::default();
        if self.entry != 0 {
            facts.auxv_entry = Some(self.entry);
        }
        facts
    }

    pub fn close(&mut self, kill: bool) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let mut result = Ok(());
        if !self.exited {
            if let Err(error) = self.restore_software_breakpoints() {
                result = Err(error);
            }
            if kill {
                // SAFETY: the process handle is open and names the program
                // this debugger started.
                let ok = unsafe { TerminateProcess(handle(self.process), 0xFF) };
                if ok == 0 && result.is_ok() {
                    result = Err(anyhow!(
                        "TerminateProcess failed: {}",
                        last_error()
                    ));
                }
                // SAFETY: the process handle is valid; wait briefly so the
                // process is gone before its handle is closed.
                let _ = unsafe { WaitForSingleObject(handle(self.process), 500) };
                if let Some(pending) = self.pending.take() {
                    let _ = self.continue_event(self.pid, pending.tid, DBG_CONTINUE);
                }
            } else {
                if let Some(pending) = self.pending.take() {
                    let _ = self.continue_event(self.pid, pending.tid, DBG_CONTINUE);
                }
                // SAFETY: the process is being debugged by this process.
                let ok = unsafe { DebugActiveProcessStop(self.pid) };
                if ok == 0 && result.is_ok() {
                    let message = last_error();
                    // The program may already have exited (its exit event
                    // was still queued): there is nothing left to detach.
                    // SAFETY: the process handle is valid for the duration
                    // of this call.
                    let exited = unsafe { WaitForSingleObject(handle(self.process), 0) } == 0;
                    if !exited {
                        result = Err(anyhow!("DebugActiveProcessStop failed: {message}"));
                    }
                }
            }
        } else if let Some(pending) = self.pending.take() {
            let _ = self.continue_event(self.pid, pending.tid, DBG_CONTINUE);
        }
        self.pending = None;
        self.cleanup_handles();
        self.closed = true;
        result
    }

    fn cleanup_handles(&mut self) {
        let tids: Vec<u32> = self.handles.keys().copied().collect();
        for tid in tids {
            self.remove_thread(tid);
        }
        self.threads.clear();
        if self.process != 0 {
            close_raw(self.process);
            self.process = 0;
        }
    }

    pub fn diagnostics(&self) -> serde_json::Value {
        serde_json::json!({
            "transport": "win32",
            "pid": self.pid,
            "architecture": self.arch.name(),
            "entry": format!("0x{:x}", self.entry),
        })
    }
}

impl Drop for Win32Debugger {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        if !self.exited && self.process != 0 {
            let _ = self.restore_software_breakpoints();
            // SAFETY: the process handle is open and names the program
            // this debugger started.
            let _ = unsafe { TerminateProcess(handle(self.process), 0xFF) };
            // SAFETY: the process handle is valid.
            let _ = unsafe { WaitForSingleObject(handle(self.process), 200) };
        }
        self.cleanup_handles();
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_arguments_are_quoted() {
        assert_eq!(quote_argument("plain"), "plain");
        assert_eq!(quote_argument(""), "\"\"");
        assert_eq!(quote_argument("a b"), "\"a b\"");
        assert_eq!(quote_argument("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(
            quote_argument("C:\\dir with space\\"),
            "\"C:\\dir with space\\\\\""
        );
    }

    #[test]
    fn launches_a_program_and_stops_at_its_entry() {
        let exe = std::env::current_exe().expect("current test executable");
        let path = exe.to_string_lossy().into_owned();
        let (mut debugger, stop) = Win32Debugger::launch(&path, &["--list".to_owned()], Arch::X86_64)
            .expect("launch the test harness under the Win32 debugger");
        assert_eq!(stop.signal, Some(5), "the initial stop is a breakpoint");
        assert!(!stop.ended());
        let entry = debugger
            .load_facts()
            .auxv_entry
            .expect("the entry point is reported");
        assert_ne!(entry, 0);

        // The stop's pc is the image entry point.
        let registers = debugger.read_registers().expect("registers");
        let layout = debugger.layout();
        let pc_index = layout
            .registers
            .iter()
            .position(|register| register.name == layout.arch.pc())
            .expect("the layout has a pc");
        let pc_bytes = registers
            .iter()
            .find(|(at, _)| *at == pc_index)
            .and_then(|(_, value)| value.as_deref())
            .expect("the pc is readable");
        let pc = pc_bytes
            .iter()
            .enumerate()
            .fold(0u64, |value, (index, byte)| {
                value | (u64::from(*byte) << (8 * index))
            });
        assert_eq!(pc, entry);

        // A software breakpoint replaces the byte and restores it.
        let original = debugger.read_memory(entry, 1).expect("read entry byte");
        debugger
            .breakpoint(true, false, entry)
            .expect("insert breakpoint");
        assert_eq!(debugger.read_memory(entry, 1).expect("read patch"), [0xcc]);
        debugger
            .breakpoint(false, false, entry)
            .expect("remove breakpoint");
        assert_eq!(
            debugger.read_memory(entry, 1).expect("read restored"),
            original
        );

        // Hardware breakpoints and watchpoints take the debug registers.
        debugger
            .breakpoint(true, true, entry)
            .expect("hardware breakpoint");
        debugger
            .breakpoint(false, true, entry)
            .expect("clear hardware breakpoint");
        debugger
            .watchpoint(true, 2, 0x1000, 4)
            .expect("write watchpoint");
        debugger
            .watchpoint(false, 2, 0x1000, 4)
            .expect("clear watchpoint");

        debugger.close(true).expect("kill the stopped process");
    }
}
