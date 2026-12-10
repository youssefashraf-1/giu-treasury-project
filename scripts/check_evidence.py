#!/usr/bin/env python3
"""Check that a Wireshark capture folder and its program logs come from the same run.

Usage:  python check_evidence.py evidence/2_secure [evidence/3_A1_mitm ...]

Read-only: it never changes the capture or the logs. It needs Wireshark's
`tshark` (installed with Wireshark) and uses only the Python standard library.

For each folder it checks:
  * exactly one .pcapng and the program logs (server.log, M1.log, ...)
  * every handshake X / Y in the capture appears in the logs, and the reverse
  * the capture's time range overlaps the log timestamps
  * GROUP appears in the clear handshake certificates
  * capture-specific points from the Milestone 1 table, chosen by folder name:
      1_plain          login R and z readable in clear
      2_secure         only ciphertext after the handshake, counters 0,1,2,...
      3_A1_mitm        ports 6000 and 5050 both used; the X M1 sends differs from
                       the X the server receives; mallory.log present
      6_replayed_frame a repeated nonce counter and the server closing the connection
      5_A4_replay     direct login replay on port 5050; both accepted and rejected runs in logs
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

GROUP = "16003169-16004383-16006439-16009475"
SERVER_PORT, MALLORY_PORT = 5050, 6000
TSHARK_PATHS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/usr/bin/tshark", "/usr/local/bin/tshark", "/opt/homebrew/bin/tshark",
]
LOG_TIME = re.compile(r"^\S+\s+(\d\d):(\d\d):(\d\d)\s")
LOG_POINT = re.compile(r"\b([XY])=([0-9a-f]{8})")


def find_tshark() -> str:
    found = shutil.which("tshark")
    if found:
        return found
    for path in TSHARK_PATHS:
        if Path(path).is_file():
            return path
    sys.exit("tshark not found: install Wireshark or put tshark on PATH")


def read_packets(tshark: str, pcap: Path):
    fields = ["frame.time_epoch", "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.payload"]
    cmd = [tshark, "-r", str(pcap), "-Y", "tcp.len > 0", "-T", "fields"]
    for field in fields:
        cmd += ["-e", field]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    packets = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 5 or not parts[4]:
            continue
        packets.append((float(parts[0]), int(parts[1]), int(parts[2]), int(parts[3]),
                        bytes.fromhex(parts[4].replace(":", ""))))
    return packets


def split_frames(packets):
    """Rebuild each TCP direction and cut it into 4-byte length-prefixed frames."""
    buffers, order = {}, []
    for _, stream, src, dst, payload in packets:
        key = (stream, src, dst)
        if key not in buffers:
            buffers[key] = b""
            order.append(key)
        buffers[key] += payload
    frames = []
    for key in order:
        data = buffers[key]
        while len(data) >= 4:
            size = int.from_bytes(data[:4], "big")
            if len(data) < 4 + size:
                break
            frames.append((key, data[4:4 + size]))
            data = data[4 + size:]
    return frames


def describe(body: bytes):
    """Return ('json', obj) for a clear frame or ('enc', counter) for an AES-GCM frame."""
    try:
        obj = json.loads(body)
        if isinstance(obj, dict):
            return "json", obj
    except (ValueError, UnicodeDecodeError):
        pass
    return "enc", int.from_bytes(body[:12], "big") if len(body) >= 12 else None


def point_prefix(value) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.lower()
    if value.startswith("04") and len(value) == 130:  # uncompressed P-256 point
        value = value[2:]
    return value[:8]


def log_seconds(logs):
    seconds = []
    for text in logs.values():
        for line in text.splitlines():
            match = LOG_TIME.match(line)
            if match:
                h, m, s = map(int, match.groups())
                seconds.append(h * 3600 + m * 60 + s)
    return seconds


def check_folder(tshark: str, folder: Path) -> bool:
    print(f"\n=== {folder} ===")
    results = []

    def report(ok, text):
        results.append(ok)
        print(f"  [{'OK' if ok else 'FAIL'}] {text}")

    def note(text):
        print(f"  [note] {text}")

    pcaps = sorted(folder.glob("*.pcapng"))
    report(len(pcaps) == 1, f"one capture file: {[p.name for p in pcaps] or 'none'}")
    logs = {p.stem: p.read_text(encoding="utf-8", errors="replace") for p in sorted(folder.glob("*.log"))
            if p.stem != "capture"}
    report("server" in logs and "M1" in logs, f"program logs present: {sorted(logs)}")
    if len(pcaps) != 1 or not logs:
        return False

    name = folder.name.lower()
    packets = read_packets(tshark, pcaps[0])
    report(bool(packets), f"{len(packets)} TCP packets with data")
    if not packets:
        return False
    frames = split_frames(packets)
    ports = {p for _, _, src, dst, _ in packets for p in (src, dst)}

    # Time: compare the capture's wall-clock range with the log timestamps.
    first, last = packets[0][0], packets[-1][0]
    secs = log_seconds(logs)
    matched_zone = None
    for zone, tz in (("local", None), ("UTC", timezone.utc)):
        start = datetime.fromtimestamp(first, tz)
        end = datetime.fromtimestamp(last, tz)
        lo = start.hour * 3600 + start.minute * 60 + start.second - 60
        hi = end.hour * 3600 + end.minute * 60 + end.second + 60
        if any(lo <= s <= hi for s in secs):
            matched_zone = zone
            break
    start_text = datetime.fromtimestamp(first).strftime("%Y-%m-%d %H:%M:%S")
    report(matched_zone is not None,
           f"capture time ({start_text} local, {last - first:.1f}s long) overlaps the log times"
           + (f" [{matched_zone} clock]" if matched_zone else ""))

    # Handshake points and GROUP.
    cap_points = {"X": {}, "Y": {}}
    clear_after_handshake, counters, group_seen = [], {}, False
    for key, body in frames:
        kind, value = describe(body)
        if kind == "json":
            text = json.dumps(value)
            group_seen |= GROUP in text
            for axis in ("X", "Y"):
                prefix = point_prefix(value.get(axis))
                if prefix:
                    cap_points[axis][prefix] = key
            is_handshake = bool({"X", "Y", "cert"} & value.keys()) or set(value) == {"sig"}
            if not is_handshake:
                clear_after_handshake.append((key, value))
        else:
            counters.setdefault(key, []).append(value)
    log_text = "\n".join(logs.values())
    log_points = {axis: set() for axis in ("X", "Y")}
    for axis, prefix in LOG_POINT.findall(log_text):
        log_points[axis].add(prefix)

    report(group_seen, f"GROUP {GROUP} visible in the clear handshake")
    for axis in ("X", "Y"):
        in_cap = set(cap_points[axis])
        missing = sorted(in_cap - log_points[axis])
        report(bool(in_cap) and not missing,
               f"{axis} values in capture {sorted(in_cap)} all found in the logs"
               + (f" (missing: {missing})" if missing else ""))
        extra = sorted(log_points[axis] - in_cap)
        if extra:
            note(f"{axis} values only in the logs (connections outside the capture?): {extra}")

    # Capture-specific checks.
    if name.startswith("1_plain"):
        clear_text = json.dumps([v for _, v in clear_after_handshake])
        report('"R"' in clear_text and '"z"' in clear_text, "login R and z readable in clear")
        report('"op"' in clear_text, "a request readable in clear")
    if name.startswith("2_secure"):
        report(not clear_after_handshake, "nothing but ciphertext after the handshake")
        good = all(seq == list(range(len(seq))) for seq in counters.values())
        report(bool(counters) and good,
               "nonce counters run 0,1,2,... in each direction: "
               + "; ".join(f"{s}->{d}: {seq}" for (_, s, d), seq in counters.items()))
    if name.startswith("3_a1"):
        report({SERVER_PORT, MALLORY_PORT} <= ports, f"ports 5050 and 6000 both used (saw {sorted(ports)})")
        to_mallory = {p for p, (_, _, dst) in cap_points["X"].items() if dst == MALLORY_PORT}
        to_server = {p for p, (_, _, dst) in cap_points["X"].items() if dst == SERVER_PORT}
        report(bool(to_mallory) and bool(to_server) and not (to_mallory & to_server),
               f"X sent by M1 to :6000 {sorted(to_mallory)} differs from X received on :5050 {sorted(to_server)}")
        report("mallory" in logs, "mallory.log present")
    if name.startswith("6_replay"):
        repeats = [f"{s}->{d}" for (_, s, d), seq in counters.items() if len(seq) != len(set(seq))]
        report(bool(repeats), f"a repeated nonce counter on the wire: {repeats or 'none'}")
        report("rejected and closed" in logs.get("server", ""), "server log shows the connection closed")
    if name.startswith("5_a4"):
        report(SERVER_PORT in ports and MALLORY_PORT not in ports,
               f"Mallory connects directly on port 5050, without the proxy (saw {sorted(ports)})")
        report(not clear_after_handshake, "the replayed login exchange is encrypted after the handshake")
        report("A4: replayed M1's recorded (R,z); server accepted login while M1 is offline"
               in logs.get("mallory", ""), "Mallory log confirms the offline replay was accepted")
        report("login proof rejected" in logs.get("server", ""),
               "server log confirms nonce-bound replay rejection")
        report("mallory" in logs, "mallory.log present")

    passed = all(results)
    print(f"  => {'MATCHES' if passed else 'CHECK THE FAIL LINES'}")
    return passed


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    tshark = find_tshark()
    outcomes = [check_folder(tshark, Path(arg)) for arg in sys.argv[1:]]
    sys.exit(0 if all(outcomes) else 1)


if __name__ == "__main__":
    main()
