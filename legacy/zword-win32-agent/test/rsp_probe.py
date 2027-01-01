"""Raw RSP smoke test for zword-win32-agent (run from this directory)."""

import subprocess
import sys
import os


def frame(payload: bytes) -> bytes:
    body = bytearray()
    for b in payload:
        if b in b"$#}*":
            body += b"}" + bytes([b ^ 0x20])
        else:
            body.append(b)
    checksum = sum(body) & 0xFF
    return b"$" + bytes(body) + b"#" + f"{checksum:02x}".encode()


def read_packet(stream) -> bytes:
    while True:
        c = stream.read(1)
        if not c:
            raise EOFError("agent closed stdout")
        if c == b"$":
            break
    body = bytearray()
    while True:
        c = stream.read(1)
        if not c:
            raise EOFError("agent closed stdout in packet")
        if c == b"#":
            break
        body.append(c[0])
    high = int(stream.read(1), 16)
    low = int(stream.read(1), 16)
    assert (high << 4) | low == sum(body) & 0xFF, "bad checksum from agent"
    out = bytearray()
    i = 0
    while i < len(body):
        if body[i] == ord("}"):
            out.append(body[i + 1] ^ 0x20)
            i += 2
        else:
            out.append(body[i])
            i += 1
    return bytes(out)


def request(proc, payload: bytes) -> bytes:
    proc.stdin.write(frame(payload))
    proc.stdin.flush()
    return read_packet(proc.stdout)


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    agent = os.path.join(here, "..", "build", "zword-win32-agent.exe")
    target = os.path.join(here, "..", "build", "target.exe")
    proc = subprocess.Popen(
        [agent, target], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    proc.stdin.write(b"+")
    proc.stdin.flush()

    supported = request(proc, b"qSupported:multiprocess-")
    print("qSupported:", supported.decode())
    assert b"qXfer:features:read+" in supported
    assert b"qXfer:auxv:read+" in supported
    assert request(proc, b"QStartNoAckMode") == b"OK"
    assert request(proc, b"vCont?") == b""
    stop = request(proc, b"?")
    print("initial stop:", stop.decode())
    assert stop.startswith(b"T05thread:")
    xml = request(proc, b"qXfer:features:read:target.xml:0,ff0")
    print("target.xml bytes:", len(xml))
    assert xml.startswith(b"l") and b"<architecture>i386</architecture>" in xml
    assert request(proc, b"qOffsets") == b""
    auxv = request(proc, b"qXfer:auxv:read::0,ff0")
    assert auxv.startswith(b"l") and len(auxv) == 1 + 16, (len(auxv), auxv)
    assert auxv[1] == 9  # AT_ENTRY
    entry = int.from_bytes(auxv[5:9], "little")
    assert entry != 0, auxv
    regs = request(proc, b"g")
    assert len(regs) == 128, len(regs)
    eip = int.from_bytes(bytes.fromhex(regs[64:72].decode()), "little")
    print("eip:", hex(eip))
    threads = request(proc, b"qfThreadInfo")
    print("threads:", threads.decode())
    assert threads.startswith(b"m")
    assert request(proc, b"qsThreadInfo") == b"l"
    # Step once at the entry point.
    proc.stdin.write(frame(b"s"))
    proc.stdin.flush()
    step = read_packet(proc.stdout)
    print("step stop:", step.decode())
    assert step.startswith(b"T05thread:")
    regs2 = request(proc, b"g")
    eip2 = int.from_bytes(bytes.fromhex(regs2[64:72].decode()), "little")
    print("eip after step:", hex(eip2))
    assert eip2 != eip
    # Continue to exit.
    proc.stdin.write(frame(b"c"))
    proc.stdin.flush()
    final = read_packet(proc.stdout)
    print("final stop:", final.decode())
    assert final.startswith(b"W"), final
    # Closing the pipe ends the agent.
    proc.stdin.close()
    proc.wait(timeout=10)
    print("exit code:", proc.returncode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
