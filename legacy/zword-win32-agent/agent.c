/*
 * zword-win32-agent: a small GDB remote serial protocol server that drives
 * a 32-bit Windows process through the Win32 Debug API.
 *
 * It is written for Windows 98 and Windows XP: it has no C runtime startup,
 * imports only KERNEL32.dll functions available on those systems, and speaks
 * the protocol on standard input and output in binary mode. On modern Windows
 * it runs as a 32-bit process and works the same way.
 *
 *   zword-win32-agent.exe [--] PROGRAM [ARGUMENTS...]
 *
 * zword connects to it exactly like any other debug server:
 *
 *   zword debug APP.EXE --do break:LOC --do continue -- zword-win32-agent.exe APP.EXE
 *
 * Limitations: 32-bit x86 targets only. The Win32 Debug API cannot debug
 * 16-bit Windows applications under NTVDM (Windows XP and later); Windows 98
 * 16-bit tasks are not exposed through it either. Build with build.ps1.
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400

#include <windows.h>

typedef unsigned char u8;
typedef unsigned long u32;
typedef int i32;

/* ------------------------------------------------------------------ */
/* Freestanding helpers (no C runtime)                                 */

void *memset(void *dst, int value, size_t count) {
    u8 *p = (u8 *)dst;
    while (count--) {
        *p++ = (u8)value;
    }
    return dst;
}

void *memcpy(void *dst, const void *src, size_t count) {
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    while (count--) {
        *d++ = *s++;
    }
    return dst;
}

static size_t str_len(const char *s) {
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

static int str_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static int starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (*s++ != *prefix++) {
            return 0;
        }
    }
    return 1;
}

static int hex_value(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static const char HEX_DIGITS[] = "0123456789abcdef";

/* Parse 1..16 hex digits into a 32-bit value; values above 4 GiB fail. */
static int parse_hex_u32(const char *s, int len, DWORD *out) {
    u32 value = 0;
    int i;
    if (len <= 0 || len > 16) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        int d = hex_value((u8)s[i]);
        if (d < 0) {
            return 0;
        }
        if (value > 0x0FFFFFFFu) {
            return 0;
        }
        value = (value << 4) | (u32)d;
    }
    *out = (DWORD)value;
    return 1;
}

/* Parse up to 8 hex digits (a 32-bit address or length). */
static int parse_hex32_digits(const char *s, int len, DWORD *out) {
    u32 value = 0;
    int i;
    if (len <= 0 || len > 8) {
        return 0;
    }
    for (i = 0; i < len; i++) {
        int d = hex_value((u8)s[i]);
        if (d < 0) {
            return 0;
        }
        value = (value << 4) | (u32)d;
    }
    *out = (DWORD)value;
    return 1;
}

static int hex_decode(const char *src, int src_len, u8 *dst, int cap) {
    int i;
    if (src_len % 2 != 0 || src_len / 2 > cap) {
        return -1;
    }
    for (i = 0; i < src_len; i += 2) {
        int hi = hex_value((u8)src[i]);
        int lo = hex_value((u8)src[i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        dst[i / 2] = (u8)((hi << 4) | lo);
    }
    return src_len / 2;
}

static int hex_encode(const u8 *src, int len, char *dst) {
    int i;
    for (i = 0; i < len; i++) {
        dst[i * 2] = HEX_DIGITS[src[i] >> 4];
        dst[i * 2 + 1] = HEX_DIGITS[src[i] & 15];
    }
    return len * 2;
}

static void append_str(char **out, const char *s) {
    while (*s) {
        *(*out)++ = *s++;
    }
}

static void append_hex_u32(char **out, u32 value) {
    char tmp[8];
    int n = 0;
    if (value == 0) {
        *(*out)++ = '0';
        return;
    }
    while (value) {
        tmp[n++] = HEX_DIGITS[value & 15];
        value >>= 4;
    }
    while (n) {
        *(*out)++ = tmp[--n];
    }
}

static void append_hex_byte(char **out, u8 value) {
    *(*out)++ = HEX_DIGITS[value >> 4];
    *(*out)++ = HEX_DIGITS[value & 15];
}

/* ------------------------------------------------------------------ */
/* Standard input/output                                               */

static HANDLE g_in;
static HANDLE g_out;
static HANDLE g_err;

static int write_all(HANDLE h, const void *data, DWORD len) {
    const u8 *p = (const u8 *)data;
    while (len > 0) {
        DWORD wrote = 0;
        if (!WriteFile(h, p, len, &wrote, 0) || wrote == 0) {
            return 0;
        }
        p += wrote;
        len -= wrote;
    }
    return 1;
}

static void err_text(const char *text) {
    write_all(g_err, text, (DWORD)str_len(text));
}

static int read_byte_blocking(u8 *out) {
    DWORD got = 0;
    if (!ReadFile(g_in, out, 1, &got, 0) || got != 1) {
        return 0;
    }
    return 1;
}

/* One byte waiting on a pipe (used to see the 0x03 interrupt while running).
 * PeekNamedPipe is resolved at run time: some Windows 9x builds lack it, and
 * an unresolved static import would stop the agent from loading there. */
typedef BOOL(WINAPI *PeekNamedPipeFn)(
    HANDLE, LPVOID, DWORD, LPDWORD, LPDWORD, LPDWORD);
static PeekNamedPipeFn g_peek_named_pipe;

static int poll_byte(u8 *out) {
    DWORD avail = 0;
    if (!g_peek_named_pipe || !g_peek_named_pipe(g_in, 0, 0, 0, &avail, 0) || avail == 0) {
        return 0;
    }
    return read_byte_blocking(out);
}

/* ------------------------------------------------------------------ */
/* RSP framing                                                         */

#define MAX_PACKET 8192

static u8 g_raw[MAX_PACKET];
static char g_cmd[MAX_PACKET];
static int g_no_ack;

static void send_packet(const u8 *data, int len, int escape) {
    static u8 out[MAX_PACKET * 2 + 16];
    int n = 0;
    u8 sum = 0;
    int i;
    out[n++] = '$';
    for (i = 0; i < len; i++) {
        u8 b = data[i];
        if (escape && (b == '$' || b == '#' || b == '}' || b == '*')) {
            out[n++] = '}';
            sum = (u8)(sum + '}');
            b = (u8)(b ^ 0x20);
        }
        out[n++] = b;
        sum = (u8)(sum + b);
    }
    out[n++] = '#';
    out[n++] = HEX_DIGITS[sum >> 4];
    out[n++] = HEX_DIGITS[sum & 15];
    write_all(g_out, out, (DWORD)n);
}

static void send_text(const char *text) {
    send_packet((const u8 *)text, (int)str_len(text), 0);
}

static void send_empty(void) {
    send_packet((const u8 *)"", 0, 0);
}

static void send_error(void) {
    send_packet((const u8 *)"E01", 3, 0);
}

/* Read one packet, unescape it into g_cmd (NUL terminated). 0 on EOF. */
static int read_packet(void) {
    int state = 0; /* 0 idle, 1 body, 2 checksum high, 3 checksum low */
    int len = 0;
    u8 sum = 0;
    int high = 0;
    for (;;) {
        u8 b;
        if (!read_byte_blocking(&b)) {
            return 0;
        }
        if (state == 0) {
            if (b == '$') {
                state = 1;
                len = 0;
                sum = 0;
            }
            continue;
        }
        if (state == 1) {
            if (b == '#') {
                state = 2;
            } else if (b == '$') {
                len = 0;
                sum = 0;
            } else if (len < MAX_PACKET - 1) {
                g_raw[len++] = b;
                sum = (u8)(sum + b);
            } else {
                state = 0;
            }
            continue;
        }
        {
            int d = hex_value(b);
            if (d < 0) {
                if (!g_no_ack) {
                    write_all(g_out, "-", 1);
                }
                state = 0;
                continue;
            }
            if (state == 2) {
                high = d;
                state = 3;
                continue;
            }
            if (((high << 4) | d) != sum) {
                if (!g_no_ack) {
                    write_all(g_out, "-", 1);
                }
                state = 0;
                continue;
            }
            if (!g_no_ack) {
                write_all(g_out, "+", 1);
            }
            {
                int i = 0;
                int n = 0;
                while (i < len) {
                    u8 c = g_raw[i++];
                    if (c == '}' && i < len) {
                        c = (u8)(g_raw[i++] ^ 0x20);
                    }
                    g_cmd[n++] = (char)c;
                }
                g_cmd[n] = 0;
            }
            return 1;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Debuggee state                                                      */

#define MAX_THREADS 128
#define MAX_BREAKPOINTS 64

struct ThreadSlot {
    DWORD tid;
    HANDLE handle;
    int alive;
};

struct Breakpoint {
    DWORD addr;
    u8 orig;
    int used;
    int active;
    int hardware;
};

static struct ThreadSlot g_threads[MAX_THREADS];
static int g_thread_count;

static HANDLE g_process;
static DWORD g_pid;
static DWORD g_entry;
static int g_exited;
static DWORD g_exit_code;
static int g_attached;

static DWORD g_current_tid;
static DWORD g_last_event_pid;
static DWORD g_last_event_tid;
static DWORD g_pending_status = DBG_CONTINUE;

static DWORD g_step_tid;
static int g_step_active;

static int g_interrupt_requested;
static int g_interrupt_injected;

static struct Breakpoint g_bps[MAX_BREAKPOINTS];

static int g_stop_signal = 5;
static DWORD g_stop_tid;
static int g_stop_swbreak;
static int g_stop_hwbreak;
static int g_have_stop;

static void add_thread(DWORD tid, HANDLE handle) {
    int i;
    for (i = 0; i < g_thread_count; i++) {
        if (g_threads[i].tid == tid) {
            g_threads[i].handle = handle;
            g_threads[i].alive = 1;
            return;
        }
    }
    if (g_thread_count < MAX_THREADS) {
        g_threads[g_thread_count].tid = tid;
        g_threads[g_thread_count].handle = handle;
        g_threads[g_thread_count].alive = 1;
        g_thread_count++;
    }
}

static HANDLE find_thread(DWORD tid) {
    int i;
    for (i = 0; i < g_thread_count; i++) {
        if (g_threads[i].tid == tid && g_threads[i].alive) {
            return g_threads[i].handle;
        }
    }
    return 0;
}

static void mark_thread_dead(DWORD tid) {
    int i;
    for (i = 0; i < g_thread_count; i++) {
        if (g_threads[i].tid == tid) {
            g_threads[i].alive = 0;
            g_threads[i].handle = 0;
        }
    }
}

static struct Breakpoint *find_bp(DWORD addr) {
    int i;
    for (i = 0; i < MAX_BREAKPOINTS; i++) {
        if (g_bps[i].used && g_bps[i].addr == addr) {
            return &g_bps[i];
        }
    }
    return 0;
}

static int get_context(DWORD tid, CONTEXT *ctx) {
    HANDLE thread = find_thread(tid);
    if (!thread) {
        return 0;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->ContextFlags = CONTEXT_FULL;
    return GetThreadContext(thread, ctx) != 0;
}

static int set_context(DWORD tid, CONTEXT *ctx) {
    HANDLE thread = find_thread(tid);
    if (!thread) {
        return 0;
    }
    return SetThreadContext(thread, ctx) != 0;
}

static u8 map_signal(DWORD code) {
    switch (code) {
    case 0xC0000005: /* ACCESS_VIOLATION */
    case 0xC00000FD: /* STACK_OVERFLOW */
    case 0xC0000006: /* IN_PAGE_ERROR */
        return 11; /* SIGSEGV */
    case 0xC000001D: /* ILLEGAL_INSTRUCTION */
    case 0xC0000096: /* PRIVILEGED_INSTRUCTION */
        return 4; /* SIGILL */
    case 0xC0000094: /* INTEGER_DIVIDE_BY_ZERO */
    case 0xC0000095: /* INTEGER_OVERFLOW */
        return 8; /* SIGFPE */
    case 0xC000008C: /* ARRAY_BOUNDS_EXCEEDED */
        return 8;
    case 0x80000003: /* BREAKPOINT */
    case 0x80000004: /* SINGLE_STEP */
        return 5; /* SIGTRAP */
    default:
        return 5;
    }
}

static void report_stop(void) {
    char buf[96];
    char *p = buf;
    if (g_exited) {
        append_str(&p, "W");
        append_hex_byte(&p, (u8)(g_exit_code & 0xFF));
        send_packet((const u8 *)buf, (int)(p - buf), 0);
        return;
    }
    append_str(&p, "T");
    append_hex_byte(&p, (u8)g_stop_signal);
    append_str(&p, "thread:");
    append_hex_u32(&p, g_stop_tid ? g_stop_tid : g_current_tid);
    append_str(&p, ";");
    if (g_stop_swbreak) {
        append_str(&p, "swbreak:;");
    }
    if (g_stop_hwbreak) {
        append_str(&p, "hwbreak:;");
    }
    send_packet((const u8 *)buf, (int)(p - buf), 0);
    (void)g_have_stop;
}

typedef BOOL(WINAPI *DebugBreakProcessFn)(HANDLE);
typedef BOOL(WINAPI *DebugActiveProcessStopFn)(DWORD);

static void inject_interrupt(void) {
    HMODULE kernel = GetModuleHandleA("kernel32.dll");
    if (kernel) {
        DebugBreakProcessFn fn =
            (DebugBreakProcessFn)(void *)GetProcAddress(kernel, "DebugBreakProcess");
        if (fn && g_process) {
            if (fn(g_process)) {
                g_interrupt_injected = 1;
            }
        }
    }
    g_interrupt_requested = 0;
}

static void maybe_poll_interrupt(void) {
    u8 b;
    while (poll_byte(&b)) {
        if (b == 0x03) {
            g_interrupt_requested = 1;
        }
    }
    if (g_interrupt_requested && !g_interrupt_injected) {
        inject_interrupt();
    }
}

static int insert_breakpoint(DWORD addr, int hardware, int *already_hw) {
    struct Breakpoint *bp = find_bp(addr);
    u8 original;
    u8 cc = 0xCC;
    DWORD got = 0;
    int i;
    if (bp) {
        if (bp->active) {
            return 1;
        }
        if (!WriteProcessMemory(g_process, (LPVOID)(DWORD_PTR)addr, &cc, 1, &got) || got != 1) {
            return 0;
        }
        bp->active = 1;
        return 1;
    }
    for (i = 0; i < MAX_BREAKPOINTS; i++) {
        if (!g_bps[i].used) {
            break;
        }
    }
    if (i >= MAX_BREAKPOINTS) {
        return 0;
    }
    if (!ReadProcessMemory(g_process, (LPCVOID)(DWORD_PTR)addr, &original, 1, &got) || got != 1) {
        return 0;
    }
    if (!WriteProcessMemory(g_process, (LPVOID)(DWORD_PTR)addr, &cc, 1, &got) || got != 1) {
        return 0;
    }
    g_bps[i].addr = addr;
    g_bps[i].orig = original;
    g_bps[i].used = 1;
    g_bps[i].active = 1;
    g_bps[i].hardware = hardware;
    if (already_hw) {
        *already_hw = hardware;
    }
    return 1;
}

static int remove_breakpoint(DWORD addr) {
    struct Breakpoint *bp = find_bp(addr);
    DWORD wrote = 0;
    if (!bp) {
        return 1;
    }
    if (bp->active) {
        if (!WriteProcessMemory(
                g_process, (LPVOID)(DWORD_PTR)addr, &bp->orig, 1, &wrote)
            || wrote != 1) {
            return 0;
        }
    }
    bp->used = 0;
    bp->active = 0;
    return 1;
}

static int restore_all_breakpoints(void) {
    int i;
    int ok = 1;
    for (i = 0; i < MAX_BREAKPOINTS; i++) {
        if (g_bps[i].used && g_bps[i].active) {
            DWORD wrote = 0;
            if (!WriteProcessMemory(
                    g_process, (LPVOID)(DWORD_PTR)g_bps[i].addr, &g_bps[i].orig, 1, &wrote)
                || wrote != 1) {
                ok = 0;
            }
            g_bps[i].active = 0;
        }
        g_bps[i].used = 0;
    }
    return ok;
}

static void finish_stop(int signal, DWORD tid, int swbreak, int hwbreak) {
    g_stop_signal = signal;
    g_stop_tid = tid;
    g_stop_swbreak = swbreak;
    g_stop_hwbreak = hwbreak;
    g_have_stop = 1;
}

/* Handle a debug event during startup: returns 1 when the initial stop is
 * reached, 0 on process exit. */
static int wait_initial_stop(void) {
    DEBUG_EVENT ev;
    int entry_bp_set = 0;
    u8 entry_orig = 0;
    for (;;) {
        DWORD status = DBG_CONTINUE;
        if (!WaitForDebugEvent(&ev, INFINITE)) {
            return 0;
        }
        g_last_event_pid = ev.dwProcessId;
        g_last_event_tid = ev.dwThreadId;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            g_process = ev.u.CreateProcessInfo.hProcess;
            g_pid = ev.dwProcessId;
            g_entry = (DWORD)(DWORD_PTR)ev.u.CreateProcessInfo.lpStartAddress;
            add_thread(ev.dwThreadId, ev.u.CreateProcessInfo.hThread);
            if (ev.u.CreateProcessInfo.hFile) {
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            add_thread(ev.dwThreadId, ev.u.CreateThread.hThread);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            break;
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            DWORD at = (DWORD)(DWORD_PTR)ev.u.Exception.ExceptionRecord.ExceptionAddress;
            CONTEXT ctx;
            if (code == EXCEPTION_BREAKPOINT) {
                if (entry_bp_set && at == g_entry) {
                    DWORD wrote = 0;
                    WriteProcessMemory(
                        g_process, (LPVOID)(DWORD_PTR)g_entry, &entry_orig, 1, &wrote);
                    if (get_context(ev.dwThreadId, &ctx)) {
                        ctx.Eip = g_entry;
                        set_context(ev.dwThreadId, &ctx);
                    }
                    g_current_tid = ev.dwThreadId;
                    g_pending_status = DBG_CONTINUE;
                    finish_stop(5, ev.dwThreadId, 0, 0);
                    return 1;
                }
                if (at == g_entry) {
                    /* The system's own initial breakpoint at the entry
                     * point (older Windows); it is not ours to restore. */
                    if (get_context(ev.dwThreadId, &ctx)) {
                        ctx.Eip = g_entry;
                        set_context(ev.dwThreadId, &ctx);
                    }
                    g_current_tid = ev.dwThreadId;
                    g_pending_status = DBG_CONTINUE;
                    finish_stop(5, ev.dwThreadId, 0, 0);
                    return 1;
                }
                if (!entry_bp_set) {
                    DWORD got = 0;
                    u8 cc = 0xCC;
                    if (ReadProcessMemory(
                            g_process, (LPCVOID)(DWORD_PTR)g_entry, &entry_orig, 1, &got)
                        && got == 1) {
                        WriteProcessMemory(
                            g_process, (LPVOID)(DWORD_PTR)g_entry, &cc, 1, &got);
                        entry_bp_set = 1;
                    }
                    break;
                }
            }
            /* Any other exception before the program's entry point. */
            g_current_tid = ev.dwThreadId;
            g_pending_status = DBG_EXCEPTION_NOT_HANDLED;
            finish_stop(map_signal(code), ev.dwThreadId, 0, 0);
            return 1;
        }
        case EXIT_PROCESS_DEBUG_EVENT: {
            int i;
            g_exited = 1;
            g_exit_code = ev.u.ExitProcess.dwExitCode;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            for (i = 0; i < g_thread_count; i++) {
                g_threads[i].handle = 0;
                g_threads[i].alive = 0;
            }
            g_process = 0;
            return 0;
        }
        case EXIT_THREAD_DEBUG_EVENT:
            mark_thread_dead(ev.dwThreadId);
            break;
        default:
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
    }
}

/* Resume the target and wait until it stops (or exits). */
static void resume_target(int step) {
    DEBUG_EVENT ev;
    if (g_exited) {
        return;
    }
    if (step) {
        CONTEXT ctx;
        if (get_context(g_current_tid, &ctx)) {
            ctx.EFlags |= 0x100; /* TF */
            if (set_context(g_current_tid, &ctx)) {
                g_step_tid = g_current_tid;
                g_step_active = 1;
            }
        }
    }
    {
        DWORD status = g_pending_status;
        g_pending_status = DBG_CONTINUE;
        if (!ContinueDebugEvent(g_last_event_pid ? g_last_event_pid : g_pid, g_last_event_tid, status)) {
            g_exited = 1;
            g_exit_code = 0xFF;
            return;
        }
    }
    g_interrupt_requested = 0;
    g_interrupt_injected = 0;
    for (;;) {
        DWORD timeout = (g_in ? 50 : INFINITE);
        maybe_poll_interrupt();
        if (!WaitForDebugEvent(&ev, timeout)) {
            continue;
        }
        g_last_event_pid = ev.dwProcessId;
        g_last_event_tid = ev.dwThreadId;
        switch (ev.dwDebugEventCode) {
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            DWORD at = (DWORD)(DWORD_PTR)ev.u.Exception.ExceptionRecord.ExceptionAddress;
            CONTEXT ctx;
            if (code == EXCEPTION_BREAKPOINT) {
                if (g_interrupt_injected) {
                    g_interrupt_injected = 0;
                    g_current_tid = ev.dwThreadId;
                    g_pending_status = DBG_CONTINUE;
                    g_step_active = 0;
                    finish_stop(2, ev.dwThreadId, 0, 0);
                    return;
                }
                if (get_context(ev.dwThreadId, &ctx)) {
                    struct Breakpoint *bp = find_bp(at);
                    DWORD hit;
                    if (!bp && ctx.Eip > 0) {
                        bp = find_bp(ctx.Eip - 1);
                    }
                    if (bp) {
                        DWORD wrote = 0;
                        hit = bp->addr;
                        WriteProcessMemory(
                            g_process, (LPVOID)(DWORD_PTR)hit, &bp->orig, 1, &wrote);
                        bp->active = 0;
                        ctx.Eip = hit;
                        set_context(ev.dwThreadId, &ctx);
                        g_current_tid = ev.dwThreadId;
                        g_pending_status = DBG_CONTINUE;
                        g_step_active = 0;
                        finish_stop(5, ev.dwThreadId, bp->hardware ? 0 : 1, bp->hardware ? 1 : 0);
                        return;
                    }
                }
                /* A trap the debugger did not plant (a program int3, or a
                 * loader break): stop without touching the program counter. */
                g_current_tid = ev.dwThreadId;
                g_pending_status = DBG_CONTINUE;
                g_step_active = 0;
                finish_stop(5, ev.dwThreadId, 0, 0);
                return;
            }
            if (code == EXCEPTION_SINGLE_STEP) {
                if (g_step_active && ev.dwThreadId == g_step_tid
                    && get_context(ev.dwThreadId, &ctx)) {
                    ctx.EFlags &= ~0x100;
                    set_context(ev.dwThreadId, &ctx);
                    g_step_active = 0;
                    g_current_tid = ev.dwThreadId;
                    g_pending_status = DBG_CONTINUE;
                    finish_stop(5, ev.dwThreadId, 0, 0);
                    return;
                }
                g_step_active = 0;
                g_current_tid = ev.dwThreadId;
                g_pending_status = DBG_CONTINUE;
                finish_stop(5, ev.dwThreadId, 0, 0);
                return;
            }
            g_step_active = 0;
            g_current_tid = ev.dwThreadId;
            g_pending_status = DBG_EXCEPTION_NOT_HANDLED;
            finish_stop(map_signal(code), ev.dwThreadId, 0, 0);
            return;
        }
        case EXIT_PROCESS_DEBUG_EVENT: {
            int i;
            g_exited = 1;
            g_exit_code = ev.u.ExitProcess.dwExitCode;
            g_step_active = 0;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            for (i = 0; i < g_thread_count; i++) {
                g_threads[i].handle = 0;
                g_threads[i].alive = 0;
            }
            g_process = 0;
            g_last_event_tid = 0;
            return;
        }
        case EXIT_THREAD_DEBUG_EVENT: {
            int i;
            for (i = 0; i < g_thread_count; i++) {
                if (g_threads[i].tid == ev.dwThreadId) {
                    g_threads[i].alive = 0;
                    g_threads[i].handle = 0;
                }
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT:
            add_thread(ev.dwThreadId, ev.u.CreateThread.hThread);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        default:
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Registers                                                           */

#define REG_COUNT 16

static const char TARGET_XML[] =
    "<?xml version=\"1.0\"?>\n"
    "<target version=\"1.0\">\n"
    "<architecture>i386</architecture>\n"
    "<feature name=\"org.gnu.gdb.i386.core\">\n"
    "<reg name=\"eax\" bitsize=\"32\" type=\"int32\" regnum=\"0\"/>\n"
    "<reg name=\"ecx\" bitsize=\"32\" type=\"int32\" regnum=\"1\"/>\n"
    "<reg name=\"edx\" bitsize=\"32\" type=\"int32\" regnum=\"2\"/>\n"
    "<reg name=\"ebx\" bitsize=\"32\" type=\"int32\" regnum=\"3\"/>\n"
    "<reg name=\"esp\" bitsize=\"32\" type=\"data_ptr\" regnum=\"4\"/>\n"
    "<reg name=\"ebp\" bitsize=\"32\" type=\"data_ptr\" regnum=\"5\"/>\n"
    "<reg name=\"esi\" bitsize=\"32\" type=\"int32\" regnum=\"6\"/>\n"
    "<reg name=\"edi\" bitsize=\"32\" type=\"int32\" regnum=\"7\"/>\n"
    "<reg name=\"eip\" bitsize=\"32\" type=\"code_ptr\" regnum=\"8\"/>\n"
    "<reg name=\"eflags\" bitsize=\"32\" type=\"i386_eflags\" regnum=\"9\"/>\n"
    "<reg name=\"cs\" bitsize=\"32\" type=\"int32\" regnum=\"10\"/>\n"
    "<reg name=\"ss\" bitsize=\"32\" type=\"int32\" regnum=\"11\"/>\n"
    "<reg name=\"ds\" bitsize=\"32\" type=\"int32\" regnum=\"12\"/>\n"
    "<reg name=\"es\" bitsize=\"32\" type=\"int32\" regnum=\"13\"/>\n"
    "<reg name=\"fs\" bitsize=\"32\" type=\"int32\" regnum=\"14\"/>\n"
    "<reg name=\"gs\" bitsize=\"32\" type=\"int32\" regnum=\"15\"/>\n"
    "</feature>\n"
    "</target>\n";

static const int TARGET_XML_LEN = (int)(sizeof(TARGET_XML) - 1);

static u32 reg_value(const CONTEXT *ctx, int regnum) {
    switch (regnum) {
    case 0: return (u32)ctx->Eax;
    case 1: return (u32)ctx->Ecx;
    case 2: return (u32)ctx->Edx;
    case 3: return (u32)ctx->Ebx;
    case 4: return (u32)ctx->Esp;
    case 5: return (u32)ctx->Ebp;
    case 6: return (u32)ctx->Esi;
    case 7: return (u32)ctx->Edi;
    case 8: return (u32)ctx->Eip;
    case 9: return (u32)ctx->EFlags;
    case 10: return (u32)(ctx->SegCs & 0xFFFF);
    case 11: return (u32)(ctx->SegSs & 0xFFFF);
    case 12: return (u32)(ctx->SegDs & 0xFFFF);
    case 13: return (u32)(ctx->SegEs & 0xFFFF);
    case 14: return (u32)(ctx->SegFs & 0xFFFF);
    case 15: return (u32)(ctx->SegGs & 0xFFFF);
    default: return 0;
    }
}

static void reg_set(CONTEXT *ctx, int regnum, u32 value) {
    switch (regnum) {
    case 0: ctx->Eax = (DWORD)value; break;
    case 1: ctx->Ecx = (DWORD)value; break;
    case 2: ctx->Edx = (DWORD)value; break;
    case 3: ctx->Ebx = (DWORD)value; break;
    case 4: ctx->Esp = (DWORD)value; break;
    case 5: ctx->Ebp = (DWORD)value; break;
    case 6: ctx->Esi = (DWORD)value; break;
    case 7: ctx->Edi = (DWORD)value; break;
    case 8: ctx->Eip = (DWORD)value; break;
    case 9: ctx->EFlags = (DWORD)value; break;
    case 10: ctx->SegCs = (WORD)value; break;
    case 11: ctx->SegSs = (WORD)value; break;
    case 12: ctx->SegDs = (WORD)value; break;
    case 13: ctx->SegEs = (WORD)value; break;
    case 14: ctx->SegFs = (WORD)value; break;
    case 15: ctx->SegGs = (WORD)value; break;
    default: break;
    }
}

static void send_reg_hex(u32 value) {
    u8 bytes[4];
    char text[9];
    bytes[0] = (u8)(value & 0xFF);
    bytes[1] = (u8)((value >> 8) & 0xFF);
    bytes[2] = (u8)((value >> 16) & 0xFF);
    bytes[3] = (u8)((value >> 24) & 0xFF);
    hex_encode(bytes, 4, text);
    send_packet((const u8 *)text, 8, 0);
}

/* ------------------------------------------------------------------ */
/* Auxiliary vector: AT_ENTRY and the terminator, as 32-bit pairs (8 bytes
 * per entry, the layout gdbserver uses for 32-bit targets). */

static u8 g_auxv[16];

static void build_auxv(void) {
    memset(g_auxv, 0, sizeof(g_auxv));
    g_auxv[0] = 9; /* AT_ENTRY */
    g_auxv[4] = (u8)(g_entry & 0xFF);
    g_auxv[5] = (u8)((g_entry >> 8) & 0xFF);
    g_auxv[6] = (u8)((g_entry >> 16) & 0xFF);
    g_auxv[7] = (u8)((g_entry >> 24) & 0xFF);
    /* bytes 8..16: AT_NULL */
}

/* ------------------------------------------------------------------ */
/* Command handlers                                                    */

static int parse_two_hex(const char *s, DWORD *a, DWORD *b) {
    int i = 0;
    int start;
    while (s[i] && s[i] != ',') {
        i++;
    }
    if (s[i] != ',') {
        return 0;
    }
    if (!parse_hex32_digits(s, i, a)) {
        return 0;
    }
    start = i + 1;
    i = start;
    while (s[i] && s[i] != ':') {
        i++;
    }
    return parse_hex32_digits(s + start, i - start, b);
}

static void handle_qxfer_command(const char *cmd) {
    const char *features = "qXfer:features:read:target.xml:";
    const char *auxv = "qXfer:auxv:read::";
    static u8 reply[MAX_PACKET];
    const char *rest;
    const u8 *data;
    int data_len;
    DWORD offset, length;
    int n;
    if (starts_with(cmd, features)) {
        rest = cmd + str_len(features);
        data = (const u8 *)TARGET_XML;
        data_len = TARGET_XML_LEN;
    } else if (starts_with(cmd, auxv)) {
        rest = cmd + str_len(auxv);
        data = g_auxv;
        data_len = (int)sizeof(g_auxv);
    } else {
        send_empty();
        return;
    }
    if (!parse_two_hex(rest, &offset, &length)) {
        send_error();
        return;
    }
    if (offset >= (DWORD)data_len) {
        reply[0] = 'l';
        send_packet(reply, 1, 1);
        return;
    }
    n = data_len - (int)offset;
    if ((DWORD)n > length) {
        n = (int)length;
    }
    if (n > MAX_PACKET / 2) {
        n = MAX_PACKET / 2;
    }
    reply[0] = (offset + (DWORD)n >= (DWORD)data_len) ? 'l' : 'm';
    memcpy(reply + 1, data + offset, (size_t)n);
    send_packet(reply, n + 1, 1);
}

static void handle_thread_info(const char *cmd) {
    char buf[MAX_THREADS * 12 + 4];
    char *p = buf;
    int i;
    int any = 0;
    if (str_eq(cmd, "qsThreadInfo")) {
        send_text("l");
        return;
    }
    *p++ = 'm';
    for (i = 0; i < g_thread_count; i++) {
        if (!g_threads[i].alive) {
            continue;
        }
        if (any) {
            *p++ = ',';
        }
        append_hex_u32(&p, g_threads[i].tid);
        any = 1;
    }
    if (!any) {
        send_text("l");
        return;
    }
    send_packet((const u8 *)buf, (int)(p - buf), 0);
}

static int parse_thread_arg(const char *s, DWORD *tid) {
    int len = 0;
    while (s[len]) {
        len++;
    }
    if (len == 0) {
        return 0;
    }
    if (str_eq(s, "-1") || str_eq(s, "0")) {
        return 0;
    }
    if (s[0] == 'p') {
        /* pPID.TID form: take the part after the dot */
        int i = 0;
        while (s[i] && s[i] != '.') {
            i++;
        }
        if (s[i] != '.') {
            return 0;
        }
        return parse_hex_u32(s + i + 1, len - i - 1, tid);
    }
    return parse_hex_u32(s, len, tid);
}

static void handle_breakpoint(const char *cmd) {
    int insert = cmd[0] == 'Z';
    int type;
    const char *p = cmd + 1;
    DWORD addr, kind;
    if (*p < '0' || *p > '9') {
        send_empty();
        return;
    }
    type = *p - '0';
    if (p[1] != ',') {
        send_error();
        return;
    }
    p += 2;
    if (!parse_two_hex(p, &addr, &kind)) {
        send_error();
        return;
    }
    (void)kind;
    if (type != 0 && type != 1) {
        send_empty(); /* watchpoints are not supported */
        return;
    }
    if (insert) {
        int hw = 0;
        if (!insert_breakpoint(addr, type == 1, &hw)) {
            send_error();
            return;
        }
        send_text("OK");
    } else {
        if (!remove_breakpoint(addr)) {
            send_error();
            return;
        }
        send_text("OK");
    }
}

static void handle_memory_read(const char *cmd) {
    DWORD addr, len;
    static u8 data[4096];
    static char hex[8192];
    DWORD got = 0;
    if (!parse_two_hex(cmd + 1, &addr, &len)) {
        send_error();
        return;
    }
    if (len == 0) {
        send_empty();
        return;
    }
    if (len > sizeof(data)) {
        send_error();
        return;
    }
    if (!ReadProcessMemory(g_process, (LPCVOID)(DWORD_PTR)addr, data, len, &got)) {
        if (got == 0) {
            send_error();
            return;
        }
    }
    hex_encode(data, (int)got, hex);
    send_packet((const u8 *)hex, (int)(got * 2), 0);
}

static void handle_memory_write(const char *cmd) {
    DWORD addr, len;
    const char *colon;
    int hex_len;
    static u8 data[4096];
    DWORD wrote = 0;
    if (!parse_two_hex(cmd + 1, &addr, &len)) {
        send_error();
        return;
    }
    colon = cmd;
    while (*colon && *colon != ':') {
        colon++;
    }
    if (*colon != ':') {
        send_error();
        return;
    }
    hex_len = (int)str_len(colon + 1);
    if (len == 0 || len > sizeof(data) || hex_len != (int)(len * 2)) {
        send_error();
        return;
    }
    if (hex_decode(colon + 1, hex_len, data, (int)len) != (int)len) {
        send_error();
        return;
    }
    if (!WriteProcessMemory(g_process, (LPVOID)(DWORD_PTR)addr, data, len, &wrote)
        || wrote != len) {
        send_error();
        return;
    }
    send_text("OK");
}

static void handle_get_registers(const char *cmd) {
    CONTEXT ctx;
    u8 bytes[REG_COUNT * 4];
    char hex[REG_COUNT * 8 + 1];
    int i;
    if (str_eq(cmd, "g")) {
        if (!get_context(g_current_tid, &ctx)) {
            send_error();
            return;
        }
        for (i = 0; i < REG_COUNT; i++) {
            u32 value = reg_value(&ctx, i);
            bytes[i * 4 + 0] = (u8)(value & 0xFF);
            bytes[i * 4 + 1] = (u8)((value >> 8) & 0xFF);
            bytes[i * 4 + 2] = (u8)((value >> 16) & 0xFF);
            bytes[i * 4 + 3] = (u8)((value >> 24) & 0xFF);
        }
        hex_encode(bytes, (int)sizeof(bytes), hex);
        send_packet((const u8 *)hex, (int)sizeof(bytes) * 2, 0);
        return;
    }
    if (cmd[0] == 'p') {
        DWORD regnum;
        if (!parse_hex32_digits(cmd + 1, (int)str_len(cmd + 1), &regnum)
            || regnum >= REG_COUNT) {
            send_empty();
            return;
        }
        if (!get_context(g_current_tid, &ctx)) {
            send_error();
            return;
        }
        send_reg_hex(reg_value(&ctx, (int)regnum));
        return;
    }
    send_empty();
}

static void handle_set_register(const char *cmd) {
    CONTEXT ctx;
    if (cmd[0] == 'G') {
        u8 bytes[REG_COUNT * 4];
        int len = (int)str_len(cmd + 1);
        int i;
        if (len != REG_COUNT * 8) {
            send_error();
            return;
        }
        if (hex_decode(cmd + 1, len, bytes, (int)sizeof(bytes)) != (int)sizeof(bytes)) {
            send_error();
            return;
        }
        if (!get_context(g_current_tid, &ctx)) {
            send_error();
            return;
        }
        for (i = 0; i < REG_COUNT; i++) {
            u32 value = (u32)bytes[i * 4] | ((u32)bytes[i * 4 + 1] << 8)
                | ((u32)bytes[i * 4 + 2] << 16) | ((u32)bytes[i * 4 + 3] << 24);
            reg_set(&ctx, i, value);
        }
        if (!set_context(g_current_tid, &ctx)) {
            send_error();
            return;
        }
        send_text("OK");
        return;
    }
    if (cmd[0] == 'P') {
        const char *eq = cmd + 1;
        DWORD regnum;
        const char *value;
        int value_len;
        u32 parsed = 0;
        while (*eq && *eq != '=') {
            eq++;
        }
        if (*eq != '=') {
            send_error();
            return;
        }
        if (!parse_hex32_digits(cmd + 1, (int)(eq - (cmd + 1)), &regnum)
            || regnum >= REG_COUNT) {
            send_error();
            return;
        }
        value = eq + 1;
        value_len = (int)str_len(value);
        if (value_len == 8) {
            if (!parse_hex32_digits(value, value_len, &parsed)) {
                send_error();
                return;
            }
        } else if (value_len == 4) {
            DWORD low;
            if (!parse_hex32_digits(value, 4, &low)) {
                send_error();
                return;
            }
            parsed = low & 0xFFFF;
        } else {
            send_error();
            return;
        }
        if (!get_context(g_current_tid, &ctx)) {
            send_error();
            return;
        }
        reg_set(&ctx, (int)regnum, parsed);
        if (!set_context(g_current_tid, &ctx)) {
            send_error();
            return;
        }
        send_text("OK");
        return;
    }
    send_empty();
}

static void handle_detach(void) {
    HMODULE kernel;
    restore_all_breakpoints();
    kernel = GetModuleHandleA("kernel32.dll");
    if (kernel) {
        DebugActiveProcessStopFn fn =
            (DebugActiveProcessStopFn)(void *)GetProcAddress(kernel, "DebugActiveProcessStop");
        if (fn) {
            fn(g_pid);
        }
    }
    send_text("OK");
}

static void cleanup_handles(void) {
    int i;
    for (i = 0; i < g_thread_count; i++) {
        if (g_threads[i].handle) {
            CloseHandle(g_threads[i].handle);
            g_threads[i].handle = 0;
        }
        g_threads[i].alive = 0;
    }
    g_thread_count = 0;
    if (g_process) {
        CloseHandle(g_process);
        g_process = 0;
    }
}

/* ------------------------------------------------------------------ */
/* Command line                                                        */

#define MAX_ARGS 64

static char g_token_buf[MAX_ARGS][512];

static int tokenize(const char *line, char **out, int cap) {
    const char *p = line;
    int count = 0;
    while (*p && count < cap) {
        int n = 0;
        int quoted = 0;
        while (*p == ' ' || *p == '	') {
            p++;
        }
        if (!*p) {
            break;
        }
        if (*p == '"') {
            quoted = 1;
            p++;
        }
        while (*p) {
            if (quoted) {
                if (*p == '"') {
                    p++;
                    break;
                }
            } else if (*p == ' ' || *p == '	') {
                break;
            }
            if (n < 511) {
                g_token_buf[count][n++] = *p;
            }
            p++;
        }
        g_token_buf[count][n] = 0;
        out[count] = g_token_buf[count];
        count++;
    }
    return count;
}

static char g_child_cmdline[4096];

static void append_quoted(char **out, const char *s, int *first) {
    int needs_quote = 0;
    const char *p = s;
    if (!*first) {
        *(*out)++ = ' ';
    }
    *first = 0;
    if (!*p) {
        needs_quote = 1;
    }
    for (p = s; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '"') {
            needs_quote = 1;
            break;
        }
    }
    if (needs_quote) {
        *(*out)++ = '"';
    }
    while (*s) {
        *(*out)++ = *s++;
    }
    if (needs_quote) {
        *(*out)++ = '"';
    }
}

static const char USAGE[] =
    "usage: zword-win32-agent.exe [--] PROGRAM [ARGUMENTS...]\n"
    "Starts PROGRAM under the Win32 Debug API and serves GDB RSP on stdio.\n"
    "Run it through zword: zword debug APP.EXE -- zword-win32-agent.exe APP.EXE\n";

void __stdcall agent_entry(void) {
    const char *cmdline;
    char *argv[MAX_ARGS];
    int argc;
    int i;
    int program_index = -1;
    int first = 1;
    char *out;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;

    g_in = GetStdHandle(STD_INPUT_HANDLE);
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_err = GetStdHandle(STD_ERROR_HANDLE);
    if (g_in == INVALID_HANDLE_VALUE || g_in == 0 || g_out == INVALID_HANDLE_VALUE
        || g_out == 0) {
        ExitProcess(2);
    }

    {
        HMODULE kernel = GetModuleHandleA("kernel32.dll");
        if (kernel) {
            g_peek_named_pipe =
                (PeekNamedPipeFn)(void *)GetProcAddress(kernel, "PeekNamedPipe");
        }
    }
    cmdline = GetCommandLineA();
    argc = tokenize(cmdline, argv, MAX_ARGS);
    for (i = 1; i < argc; i++) {
        if (str_eq(argv[i], "--help") || str_eq(argv[i], "-h")) {
            write_all(g_out, USAGE, (DWORD)(sizeof(USAGE) - 1));
            ExitProcess(0);
        }
        if (str_eq(argv[i], "--version")) {
            write_all(g_out, "zword-win32-agent 0.1\n", 22);
            ExitProcess(0);
        }
        if (str_eq(argv[i], "--attach")) {
            err_text("zword-win32-agent: attaching to a running process is not supported\n");
            ExitProcess(2);
        }
        if (str_eq(argv[i], "--")) {
            i++;
            if (i < argc) {
                program_index = i;
            }
            break;
        }
        if (argv[i][0] != '-' || argv[i][1] == 0) {
            program_index = i;
            break;
        }
        err_text("zword-win32-agent: unknown option; see --help\n");
        ExitProcess(2);
    }
    if (program_index < 0) {
        err_text(USAGE);
        ExitProcess(2);
    }

    out = g_child_cmdline;
    for (i = program_index; i < argc; i++) {
        append_quoted(&out, argv[i], &first);
    }
    *out = 0;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(
            0,
            g_child_cmdline,
            0,
            0,
            FALSE,
            DEBUG_ONLY_THIS_PROCESS,
            0,
            0,
            &si,
            &pi)) {
        err_text("zword-win32-agent: CreateProcess failed\n");
        ExitProcess(3);
    }
    if (pi.hThread) {
        CloseHandle(pi.hThread);
    }
    if (pi.hProcess) {
        CloseHandle(pi.hProcess);
    }

    wait_initial_stop();
    build_auxv();

    for (;;) {
        if (!read_packet()) {
            break;
        }
        if (starts_with(g_cmd, "qSupported")) {
            send_text("PacketSize=1000;QStartNoAckMode+;qXfer:features:read+;qXfer:auxv:read+");
        } else if (str_eq(g_cmd, "QStartNoAckMode")) {
            send_text("OK");
            g_no_ack = 1;
        } else if (str_eq(g_cmd, "?")) {
            report_stop();
        } else if (starts_with(g_cmd, "qXfer:")) {
            handle_qxfer_command(g_cmd);
        } else if (str_eq(g_cmd, "qOffsets")) {
            send_empty();
        } else if (str_eq(g_cmd, "qAttached")) {
            send_text(g_attached ? "1" : "0");
        } else if (str_eq(g_cmd, "qC")) {
            char buf[16];
            char *p = buf;
            append_str(&p, "QC");
            append_hex_u32(&p, g_current_tid);
            send_packet((const u8 *)buf, (int)(p - buf), 0);
        } else if (str_eq(g_cmd, "qfThreadInfo") || str_eq(g_cmd, "qsThreadInfo")) {
            handle_thread_info(g_cmd);
        } else if (g_cmd[0] == 'H' && (g_cmd[1] == 'g' || g_cmd[1] == 'c')) {
            DWORD tid;
            if (parse_thread_arg(g_cmd + 2, &tid) && find_thread(tid)) {
                g_current_tid = tid;
            }
            send_text("OK");
        } else if (str_eq(g_cmd, "g") || g_cmd[0] == 'p') {
            handle_get_registers(g_cmd);
        } else if (g_cmd[0] == 'G' || g_cmd[0] == 'P') {
            handle_set_register(g_cmd);
        } else if (g_cmd[0] == 'm') {
            handle_memory_read(g_cmd);
        } else if (g_cmd[0] == 'M') {
            handle_memory_write(g_cmd);
        } else if (g_cmd[0] == 'Z' || g_cmd[0] == 'z') {
            handle_breakpoint(g_cmd);
        } else if (str_eq(g_cmd, "vCont?")) {
            send_empty();
        } else if (starts_with(g_cmd, "vCont")) {
            send_empty();
        } else if (str_eq(g_cmd, "c") || (g_cmd[0] == 'C' && g_cmd[1] != 0)) {
            resume_target(0);
            report_stop();
        } else if (str_eq(g_cmd, "s") || (g_cmd[0] == 'S' && g_cmd[1] != 0)) {
            resume_target(1);
            report_stop();
        } else if (str_eq(g_cmd, "D")) {
            handle_detach();
            cleanup_handles();
            ExitProcess(0);
        } else if (str_eq(g_cmd, "k")) {
            if (g_process && !g_exited) {
                TerminateProcess(g_process, 0xFF);
            }
            cleanup_handles();
            ExitProcess(0);
        } else {
            send_empty();
        }
    }

    if (!g_exited && g_process) {
        restore_all_breakpoints();
        TerminateProcess(g_process, 0xFF);
    }
    cleanup_handles();
    ExitProcess(0);
}
