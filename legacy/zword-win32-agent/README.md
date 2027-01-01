# zword-win32-agent

A small GDB remote serial protocol (RSP) server for Windows 98 and Windows XP.
It starts a 32-bit x86 program under the Win32 Debug API and speaks RSP on its
standard input and output, so zword's existing `zword debug` command and MCP
`debug_*` tools drive it like any other debug server. A trace collected from
the process can be turned into `*.ne-trace.json` feedback for the static
analyzer (see [the NE trace feedback document](../../docs/ne-trace-feedback.md)).

## Build

The agent is freestanding C: no C runtime is linked, and it imports only
`KERNEL32.dll` functions available on Windows 98 and XP (`PeekNamedPipe` and
`DebugBreakProcess` are resolved at run time when present). The PE subsystem
version is 4.0.

Requirements: LLVM (`clang-cl`, `lld-link`) and a Windows SDK with x86
`kernel32.lib`.

```powershell
pwsh legacy/zword-win32-agent/build.ps1
```

The script finds LLVM on `PATH`, in `%LLVM_HOME%`, or in a default install
directory, picks the newest Windows SDK with x86 libraries, and writes
`build/zword-win32-agent.exe`. It also builds the test programs
`build/target.exe` and `build/spin.exe` unless `-SkipTest` is given; when
the SDK also has x64 libraries it builds `build/target64.exe` and
`build/spin64.exe` for the native Win32 backend's 64-bit path.

## Use with zword

`zword debug` takes its options before `--`, and the debug server command
after it:

```sh
zword debug APP.EXE --do state --do break:s0x40100D --do continue -- \
  zword-win32-agent.exe APP.EXE
```

On modern 64-bit Windows the same program can be debugged without the agent
by zword's built-in Win32 debugger: `zword debug APP.EXE --win32 --do ...`
(see [docs/win32-debugging.md](../../docs/win32-debugging.md)). The agent is
the way to debug on Windows 98 and Windows XP.

The debug server command may use absolute paths; the agent starts the
program with `CreateProcessA` and inherits the agent's working directory. Use
`--do step`, `--do regs`, `--do mem:0xADDR:16`, `--do wmem:0xADDR:HEX`,
`--do wreg:NAME=VALUE`, `--do frames`, `--do clear:0xADDR`, `--do detach` and
`--do kill` as with any other server. Breakpoint locations are run-time
addresses, or static addresses with `s0x` prefix (`s0x40100D`): the agent
reports its entry point through the auxv vector, so zword derives the slide
of the image (including PE base relocations; the entry-byte check accounts
for `IMAGE_REL_BASED_HIGHLOW` slots).

## Protocol subset

- `qSupported`, `QStartNoAckMode`, `qXfer:features:read:target.xml`
  (i386, 16 registers: `eax`..`gs`), `qXfer:auxv:read` (`AT_ENTRY`, 32-bit
  pairs), `qOffsets`, `qAttached`, `qC`
- `?`, `g`, `G`, `p`, `P`, `m`, `M`
- `Z0`/`Z1`/`z0`/`z1` (software breakpoints; `Z1` is also implemented with an
  `int 3` byte), `c`/`C`, `s`/`S`, `D`, `k`
- `qfThreadInfo`/`qsThreadInfo`, `Hg`/`Hc`

Watchpoints (`Z2`/`Z3`/`Z4`) and `vCont` are not implemented; zword falls
back to `Hc` + `s` for stepping.

## Tests

`test/target.c` is a tiny console program whose entry point calls a helper
and exits with code 2. `test/spin.c` loops forever (for interrupt, detach
and kill checks). `test/rsp_probe.py` is a raw RSP smoke test:

```sh
python legacy/zword-win32-agent/test/rsp_probe.py
```

and the zword end-to-end check is:

```sh
zword debug legacy/zword-win32-agent/build/target.exe \
  --do break:s0x40100D --do continue --do regs:eip -- \
  "$PWD/legacy/zword-win32-agent/build/zword-win32-agent.exe" \
  "$PWD/legacy/zword-win32-agent/build/target.exe"
```

## Limitations

- Targets are 32-bit x86 Win32 processes. The agent runs on Windows 98 and
  XP as a 32-bit executable and also works on modern Windows.
- Attaching to a running process is not supported (`--attach` reports an
  error); the agent always starts the program itself.
- The Win32 Debug API does not debug 16-bit Windows (WIN16/NE) tasks: under
  Windows XP they run in NTVDM, and Windows 98's 16-bit scheduler does not
  expose them to it either. NE analysis therefore stays static, with trace
  feedback coming from a trace collected elsewhere (see
  [docs/ne-16bit.md](../../docs/ne-16bit.md)).
- Only the main thread is driven for stepping; other threads are listed and
  reported but not scheduled individually.
