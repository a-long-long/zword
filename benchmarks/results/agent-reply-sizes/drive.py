"""Drive zword-mcp over stdio and record the exact bytes of each answer."""
import json
import subprocess
import sys

EXE = sys.argv[1]
STORE = sys.argv[2]
ROOT = sys.argv[3]
TOOLS = sys.argv[4]
CALLS = json.loads(sys.argv[5])  # list of [tool, arguments]
EXTRA = json.loads(sys.argv[6]) if len(sys.argv) > 6 else []  # more server arguments

proc = subprocess.Popen(
    [EXE, "--store", STORE, "--import-root", ROOT, "--tools", TOOLS, "--no-local-session", *EXTRA],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
)
next_id = 0


def send(method, params=None, notify=False):
    global next_id
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if not notify:
        next_id += 1
        msg["id"] = next_id
    proc.stdin.write((json.dumps(msg) + "\n").encode())
    proc.stdin.flush()
    if notify:
        return None
    while True:
        line = proc.stdout.readline()
        if not line:
            raise SystemExit("server closed")
        reply = json.loads(line)
        if reply.get("id") == next_id:
            return line, reply


def text_of(reply):
    """The text an agent's model sees: the tool result's content text."""
    result = reply.get("result", {})
    return "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")


line, init = send("initialize", {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "token-probe", "version": "0"},
})
send("notifications/initialized", notify=True)
instructions = init["result"].get("instructions", "")
line, tools = send("tools/list", {})
tool_defs = json.dumps(tools["result"]["tools"], separators=(",", ":"))
out = {
    "tools": TOOLS,
    "extra_arguments": EXTRA,
    "instructions_bytes": len(instructions.encode()),
    "tool_count": len(tools["result"]["tools"]),
    "tool_defs_bytes": len(tool_defs.encode()),
    "calls": [],
}
for tool, args in CALLS:
    for attempt in range(30):
        line, reply = send("tools/call", {"name": tool, "arguments": args})
        text = text_of(reply)
        try:
            status = json.loads(text).get("status")
        except Exception:
            status = None
        if status != "preparing":
            break
    out["calls"].append({
        "tool": tool, "args": args, "attempts": attempt + 1, "status": status,
        "result_text_bytes": len(text.encode()),
        "request_bytes": len(json.dumps({"name": tool, "arguments": args}).encode()),
        "text": text,
    })
proc.stdin.close()
proc.wait(timeout=30)
print(json.dumps(out))
