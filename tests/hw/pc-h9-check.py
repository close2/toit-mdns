#!/usr/bin/env python3
"""Host-side H9 test driver targeting esp32-a over the routed subnet."""

import socket
import struct
import sys
import time

ESP_IP = sys.argv[1] if len(sys.argv) > 1 else "10.1.254.198"
MDNS_PORT = 5353
CTRL_PORT = 55355


def build_query(name: str, qtype: int = 1, qid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0000, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, 0x0001)


def wait_ctrl_ready(ctrl: socket.socket, expected_reply: str, timeout: float = 25.0) -> None:
    deadline = time.monotonic() + timeout
    ctrl.settimeout(0.25)
    while time.monotonic() < deadline:
        ctrl.sendto(b"PING", (ESP_IP, CTRL_PORT))
        try:
            data, _ = ctrl.recvfrom(256)
            if data.decode("ascii", errors="replace") == expected_reply:
                return
        except TimeoutError:
            pass
    raise RuntimeError(f"Timeout waiting for {expected_reply} on {ESP_IP}:{CTRL_PORT}")


def send_ctrl(ctrl: socket.socket, cmd: str, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    expected = f"OK-{cmd}"
    while time.monotonic() < deadline:
        ctrl.sendto(cmd.encode("ascii"), (ESP_IP, CTRL_PORT))
        step_end = time.monotonic() + 0.3
        while time.monotonic() < step_end:
            ctrl.settimeout(max(0.05, step_end - time.monotonic()))
            try:
                data, _ = ctrl.recvfrom(256)
                if data.decode("ascii", errors="replace") == expected:
                    return
            except TimeoutError:
                break
    raise RuntimeError(f"No ACK for {cmd}")


def collect_replies(sock: socket.socket, wait_s: float) -> list[bytes]:
    replies: list[bytes] = []
    deadline = time.monotonic() + wait_s
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        sock.settimeout(rem)
        try:
            data, addr = sock.recvfrom(2048)
            if addr[0] == ESP_IP:
                replies.append(data)
        except TimeoutError:
            break
    return replies


def main() -> int:
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mdns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mdns.bind(("0.0.0.0", 0))
    passed = 0
    failed = 0

    def check(cond: bool, label: str, detail: str = "") -> None:
        nonlocal passed, failed
        suffix = f" ({detail})" if detail else ""
        if cond:
            passed += 1
            print(f"PASS: {label}{suffix}")
        else:
            failed += 1
            print(f"FAIL: {label}{suffix}")

    try:
        wait_ctrl_ready(ctrl, "READY1")
        # Stage 1: Tier B (--local-prefix-length=24) must ignore cross-subnet queries.
        q1 = build_query("hw9-filtered.local")
        for i in range(6):
            mdns.sendto(build_query("hw9-filtered.local", qid=0x2000 + i), (ESP_IP, MDNS_PORT))
        replies1 = collect_replies(mdns, 1.0)
        check(len(replies1) == 0, "H9 off-link /24 cross-subnet query dropped", f"replies={len(replies1)}")

        send_ctrl(ctrl, "STAGE2")
        wait_ctrl_ready(ctrl, "READY2")

        # Stage 2: Tier A responds to routed RFC1918 unicast queries, capped <= 4/sec.
        for i in range(12):
            mdns.sendto(build_query("hw9-unfiltered.local", qid=0x3000 + i), (ESP_IP, MDNS_PORT))
        replies2 = collect_replies(mdns, 0.9)
        check(1 <= len(replies2) <= 4, "H9 legacy unicast rate limit <= 4/sec", f"replies={len(replies2)}")

        # Wait past 1s rate window and verify replies resume.
        time.sleep(1.15)
        mdns.sendto(build_query("hw9-unfiltered.local", qid=0x4001), (ESP_IP, MDNS_PORT))
        replies3 = collect_replies(mdns, 0.9)
        check(len(replies3) >= 1, "H9 legacy unicast resumes after 1s window", f"replies={len(replies3)}")

        send_ctrl(ctrl, "QUIT")
    finally:
        ctrl.close()
        mdns.close()

    status = "PASS" if failed == 0 else "FAIL"
    print(f"{status}: SUITE H9-PC finished (passed={passed} failed={failed})")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
