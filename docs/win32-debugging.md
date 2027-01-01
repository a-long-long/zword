# Debugging Windows programs

Zword can debug Windows programs in two ways that need no external debug
server:

- **Native Win32 backend** (`zword debug ... --win32`): zword itself starts
  the program with `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` and drives it
  through the Win32 Debug API. Available on 64-bit Windows hosts for 32-bit
  x86 (WOW64) and 64-bit x86-64 targets.
- **[zword-win32-agent](../legacy/zword-win32-agent/README.md)**: a small
  freestanding GDB RSP server for Windows 98 and Windows XP. zword talks to
  it over stdin/stdout like any other debug server.

Neither can debug 16-bit Windows (WIN16/NE) tasks: the Win32 Debug API does
not see them (on XP they run in NTVDM, on Windows 98 the 16-bit scheduler
does not expose them). NE analysis stays static; runtime observations can
arrive as `*.ne-trace.json` feedback (see [ne-trace-feedback.md](ne-trace-feedback.md)).

## Native Win32 backend

```sh
zword debug APP.EXE --win32 --do state --do break:s0x40100D --do continue \
  --do registers --do frames --do continue
```

The target argument is both the binary zword opens for static analysis and
the program zword starts. Anything after `--` is passed to the program on its
command line (when `--win32` is given, unlike the debug-server form where
`--` introduces the server command):

```sh
zword debug C:\Windows\System32\ping.exe --win32 --timeout-ms 800 \
  --do continue --do interrupt --do state --do detach -- -n 30 127.0.0.1
```

`--win32` cannot be combined with `--socket` or an MCP `debug_open` request:
the MCP tools keep their security model (only operator-configured `profile`
commands or `socket` names), so the native backend is CLI-only.

What the backend does:

- **Launch and first stop**: the process is created with
  `DEBUG_ONLY_THIS_PROCESS`; loader and system breakpoints are passed until
  the image's entry point (`base + AddressOfEntryPoint`, read from the mapped
  PE headers) is reached, where the initial stop is reported inside the
  image. For a 32-bit target the initial system breakpoints arrive as
  `STATUS_WX86_BREAKPOINT`; the backend handles these and
  `STATUS_WX86_SINGLE_STEP` alongside the native exception codes.
- **Mapping**: the entry address is reported as `auxv_entry`, so the slide
  (`runtime entry - PE entry`) comes from `auxv_entry` even under ASLR. The
  entry-byte check allows for PE32 `IMAGE_REL_BASED_HIGHLOW` base relocations.
- **Registers**: 32-bit targets use `WOW64_CONTEXT` with
  `Wow64GetThreadContext`/`Wow64SetThreadContext`; 64-bit targets use
  `CONTEXT` with `GetThreadContext`/`SetThreadContext` (both in 16-byte
  aligned storage, which x64 requires). The layout is the built-in x86 or
  x86-64 layout.
- **Software breakpoints** write an `int 3` byte and restore the original one
  to clear. **Hardware execution breakpoints and data watchpoints**
  (`break:`, `hbreak:`, `watch:`, `rwatch:`, `awatch:`) use the four x86
  debug registers `DR0`-`DR3` (`DR7`) on every thread; watchpoint lengths are
  1, 2, 4 or 8 bytes (at most 4 on a 32-bit target) and must be aligned to
  their length.
- **Memory and registers** are read and written with
  `ReadProcessMemory`/`WriteProcessMemory` and the thread context; code
  writes flush the instruction cache.
- **Control**: `continue`, `step` (trap flag on the stop's thread),
  `threads`, `interrupt` (`DebugBreakProcess`), `detach`
  (`DebugActiveProcessStop`, leaving the program running) and `kill`
  (`TerminateProcess`). The default close of a launched program is kill.
- **Console output** from `OutputDebugString` is collected into the reply's
  `console_output`.

Set `ZWORD_WIN32_TRACE=1` to print debug events (exception codes, addresses,
register context) to stderr.

Limits:

- 64-bit zword on Windows only; on other hosts the endpoint answers
  `unsupported` and points to the agent or gdbserver.
- Starts the program itself; attaching to a running process is not supported.
- Only four debug-register slots in total for hardware breakpoints and
  watchpoints.
- The first stop is the image entry point (the loader has already run); it is
  not a stop at a thread-creation event.

## Windows 98 / Windows XP agent

On Windows 98 and XP, run `legacy/zword-win32-agent/build/zword-win32-agent.exe`
next to the 32-bit program and give zword the agent plus the program as the
debug server command (options first, server command after `--`):

```sh
zword debug APP.EXE --do state --do break:s0x40100D --do continue -- \
  zword-win32-agent.exe APP.EXE
```

The agent reports the entry point through `qXfer:auxv:read` as 32-bit
`AT_ENTRY` pairs, which zword parses with a 4-byte word on x86 targets. See
[legacy/zword-win32-agent/README.md](../legacy/zword-win32-agent/README.md)
for the protocol subset, build steps (`build.ps1`) and limitations
(no watchpoints, no `vCont`, steering only the main thread).

## Differences from the GDB RSP server path

- The native backend needs no external executable and reports the PE entry
  point itself, so no `--slide` or `--load-address` is needed for a local PE
  even when ASLR moves it.
- The Win98/XP agent is driven exactly like gdbserver: use it with MCP debug
  profiles if needed.
- Both backends expose the same `zword debug --do` actions and the same JSON
  reply shape (`connection.transport` is `win32` for the native backend).
