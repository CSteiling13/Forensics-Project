"""Build the two demonstration captures in this folder.

Both are synthetic: ten minutes of invented office traffic, generated from a fixed seed so
the files are the same every time. Addresses are private (10.20.0.0/24) or reserved for
documentation (198.51.100.0/24, 203.0.113.0/24). Packets are cut to 96 bytes, as a capture
taken with `tcpdump -s 96` would be. What payload remains is zeros, apart from the few
header bytes that let Wireshark recognise a DNS or NTP message.

    demo-baseline.pcap  normal traffic only
    demo-suspect.pcap   the same kind of traffic, with three things planted in it:
                        a port scan, repeated connections to SSH, and a large upload

Rebuild them with:  python data/make_demo_captures.py
"""

from __future__ import annotations

import random
import struct
from pathlib import Path

SNAPLEN = 96
DURATION_S = 600
MSS = 1460
# Segment size of the large upload. A capture taken on the sending machine shows segments
# this big when its network card does the splitting, and it keeps the file small.
OFFLOAD_SEGMENT = 16384

GATEWAY = "10.20.0.1"
DNS = "10.20.0.2"
SERVER = "10.20.0.10"  # file and web server
WORKSTATIONS = [f"10.20.0.{n}" for n in range(21, 41)]
INTERNET = [f"198.51.100.{n}" for n in range(10, 40)] + [f"203.0.113.{n}" for n in range(10, 30)]
TIME_SERVER = "203.0.113.123"

INTRUDER = "10.20.0.66"
UPLOADER = "10.20.0.27"
DROP_SITE = "203.0.113.200"
OPEN_PORTS = {22, 80, 443, 445}

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

# Time in microseconds, the frame as captured, and its length on the wire.
Packet = tuple[int, bytes, int]


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _address(ip: str) -> bytes:
    return bytes(int(part) for part in ip.split("."))


class Capture:
    """Collects packets, then writes them in time order as a pcap file."""

    def __init__(self, seed: int, start_s: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311  repeatable traffic, not secrets
        self.start_us = start_s * 1_000_000
        self.packets: list[Packet] = []
        self._ip_id = 0

    def add(
        self, at_us: int, src: str, dst: str, proto: int, header: bytes, payload: int,
        start: bytes = b"",
    ) -> None:  # fmt: skip
        """One packet with `payload` bytes of payload: `start`, then zeros."""
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        total = 20 + len(header) + payload
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, total, self._ip_id, 0x4000, 64, proto, 0,
            _address(src), _address(dst),
        )  # fmt: skip
        ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
        ethernet = b"\x02\x00" + _address(dst) + b"\x02\x00" + _address(src) + b"\x08\x00"
        frame = ethernet + ip + header + start + bytes(payload - len(start))
        self.packets.append((self.start_us + at_us, frame[:SNAPLEN], len(frame)))

    def tcp(
        self, at_us: int, src: str, sport: int, dst: str, dport: int,
        seq: int, ack: int, flags: int, payload: int = 0,
    ) -> None:  # fmt: skip
        header = struct.pack(
            "!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 64240, 0, 0
        )
        # Zero payload adds nothing to the sum, so only its length enters the checksum.
        pseudo = _address(src) + _address(dst) + struct.pack("!BBH", 0, 6, 20 + payload)
        header = header[:16] + struct.pack("!H", _checksum(pseudo + header)) + header[18:]
        self.add(at_us, src, dst, 6, header, payload)

    def udp(
        self, at_us: int, src: str, sport: int, dst: str, dport: int, payload: int,
        start: bytes = b"",
    ) -> None:  # fmt: skip
        header = struct.pack("!HHHH", sport, dport, 8 + payload, 0)
        pseudo = _address(src) + _address(dst) + struct.pack("!BBH", 0, 17, 8 + payload)
        check = _checksum(pseudo + header + start) or 0xFFFF
        self.add(at_us, src, dst, 17, header[:6] + struct.pack("!H", check), payload, start)

    def ping(self, at_us: int, src: str, dst: str, number: int) -> None:
        for delay, source, target, kind in ((0, src, dst, 8), (400, dst, src, 0)):
            body = struct.pack("!BBHHH", kind, 0, 0, 1, number)
            body = body[:2] + struct.pack("!H", _checksum(body)) + body[4:]
            self.add(at_us + delay, source, target, 1, body, 56)

    def session(
        self, at_us: int, client: str, server: str, port: int,
        exchanges: list[tuple[int, int]], rtt_us: int = 800, segment: int = MSS,
    ) -> int:  # fmt: skip
        """A whole TCP connection: handshake, request and reply pairs, close. Returns its end."""
        rng = self.rng
        sport = rng.randrange(32768, 61000)
        c_seq, s_seq = rng.randrange(2**32), rng.randrange(2**32)
        t = at_us
        self.tcp(t, client, sport, server, port, c_seq, 0, SYN)
        self.tcp(t + rtt_us, server, port, client, sport, s_seq, c_seq + 1, SYN | ACK)
        c_seq, s_seq, t = c_seq + 1, s_seq + 1, t + rtt_us + 100
        self.tcp(t, client, sport, server, port, c_seq, s_seq, ACK)
        for request, reply in exchanges:
            for size, forward in ((request, True), (reply, False)):
                src, s_port, dst, d_port = (
                    (client, sport, server, port) if forward else (server, port, client, sport)
                )
                sent = 0
                while sent < size:
                    chunk = min(segment, size - sent)
                    sent += chunk
                    t += rng.randrange(50, 400)
                    flags = ACK | (PSH if sent == size else 0)
                    if forward:
                        self.tcp(t, src, s_port, dst, d_port, c_seq, s_seq, flags, chunk)
                        c_seq += chunk
                    else:
                        self.tcp(t, src, s_port, dst, d_port, s_seq, c_seq, flags, chunk)
                        s_seq += chunk
                    # The receiver acknowledges every second segment and the last one.
                    if sent == size or (sent // segment) % 2 == 0:
                        t += rtt_us
                        if forward:
                            self.tcp(t, dst, d_port, src, s_port, s_seq, c_seq, ACK)
                        else:
                            self.tcp(t, dst, d_port, src, s_port, c_seq, s_seq, ACK)
            t += rng.randrange(2_000, 60_000)  # the user, or the program, thinking
        self.tcp(t, client, sport, server, port, c_seq, s_seq, FIN | ACK)
        self.tcp(t + rtt_us, server, port, client, sport, s_seq, c_seq + 1, FIN | ACK)
        self.tcp(t + rtt_us + 100, client, sport, server, port, c_seq + 1, s_seq + 1, ACK)
        return t + rtt_us + 100

    def probe(self, at_us: int, src: str, dst: str, port: int) -> None:
        """One step of a SYN scan: closed ports reset, open ones answer and are reset."""
        sport, seq = self.rng.randrange(32768, 61000), self.rng.randrange(2**32)
        self.tcp(at_us, src, sport, dst, port, seq, 0, SYN)
        if port in OPEN_PORTS:
            self.tcp(
                at_us + 300, dst, port, src, sport, self.rng.randrange(2**32), seq + 1, SYN | ACK
            )
            self.tcp(at_us + 500, src, sport, dst, port, seq + 1, 0, RST)
        else:
            self.tcp(at_us + 300, dst, port, src, sport, 0, seq + 1, RST | ACK)

    def write(self, path: Path) -> None:
        self.packets.sort(key=lambda packet: packet[0])
        with path.open("wb") as out:
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 1))
            for at_us, frame, wire_length in self.packets:
                seconds, micros = divmod(at_us, 1_000_000)
                out.write(struct.pack("<IIII", seconds, micros, len(frame), wire_length))
                out.write(frame)


def office_traffic(capture: Capture) -> None:
    """What the network does on an ordinary day."""
    rng = capture.rng

    def moment() -> int:
        return rng.randrange(DURATION_S * 1_000_000 - 5_000_000)

    for _ in range(1500):  # name lookups
        at, host, sport = moment(), rng.choice(WORKSTATIONS), rng.randrange(32768, 61000)
        # Transaction ID, flags (query, then response) and one question.
        lookup = rng.randrange(65536)
        query, answer = (struct.pack("!HHH", lookup, flags, 1) for flags in (0x0100, 0x8180))
        capture.udp(at, host, sport, DNS, 53, rng.randrange(28, 60), query)
        later = at + rng.randrange(300, 20_000)
        capture.udp(later, DNS, 53, host, sport, rng.randrange(44, 300), answer)
    for _ in range(700):  # web browsing
        pages = [
            (rng.randrange(300, 1200), rng.randrange(800, 12_000))
            for _ in range(rng.randrange(1, 4))
        ]
        capture.session(
            moment(), rng.choice(WORKSTATIONS), rng.choice(INTERNET), 443, pages,
            rtt_us=rng.randrange(8_000, 60_000),
        )  # fmt: skip
    for _ in range(150):  # the intranet and file shares
        port = rng.choice((80, 443, 445))
        files = [
            (rng.randrange(200, 900), rng.randrange(500, 20_000))
            for _ in range(rng.randrange(1, 3))
        ]
        capture.session(moment(), rng.choice(WORKSTATIONS), SERVER, port, files)
    for _ in range(25):  # administrators logging in to the server
        typing = [
            (rng.randrange(36, 200), rng.randrange(36, 2000)) for _ in range(rng.randrange(4, 15))
        ]
        capture.session(moment(), rng.choice(WORKSTATIONS[:3]), SERVER, 22, typing)
    for _ in range(80):  # clocks
        at, host = moment(), rng.choice(WORKSTATIONS)
        # First byte: NTP version 4, client request, then server reply.
        capture.udp(at, host, 123, TIME_SERVER, 123, 48, b"\x23")
        capture.udp(at + rng.randrange(10_000, 50_000), TIME_SERVER, 123, host, 123, 48, b"\x24")
    for number in range(60):
        capture.ping(moment(), rng.choice(WORKSTATIONS), GATEWAY, number)


def planted_activity(capture: Capture) -> None:
    rng = capture.rng
    # 1. From minute 3: a scan of the server's first 1024 ports, 40 seconds.
    for port in rng.sample(range(1, 1025), 1024):
        capture.probe(180_000_000 + rng.randrange(40_000_000), INTRUDER, SERVER, port)
    # 2. From minute 4:20: 250 short connections to the SSH port, one after another, shaped
    # like logins that fail. Only the sizes are modelled; there is no SSH in the payload.
    at = 260_000_000
    for _ in range(250):
        attempt = [(21, 21), (1400, 1100), (80, 60), (140, 80)]  # banner, keys, two tries
        at = capture.session(at, INTRUDER, SERVER, 22, attempt) + rng.randrange(300_000, 900_000)
    # 3. From minute 6:40: one workstation sends 120 MB to an outside address.
    capture.session(
        400_000_000, UPLOADER, DROP_SITE, 443, [(120 * 1024 * 1024, 400)],
        rtt_us=9_000, segment=OFFLOAD_SEGMENT,
    )  # fmt: skip


def main(folder: Path | None = None) -> None:
    folder = folder or Path(__file__).resolve().parent
    baseline = Capture(seed=360, start_s=1_793_714_400)  # 2026-11-03 14:00:00 UTC
    office_traffic(baseline)
    baseline.write(folder / "demo-baseline.pcap")
    suspect = Capture(seed=361, start_s=1_793_800_800)  # the next day, same hour
    office_traffic(suspect)
    planted_activity(suspect)
    suspect.write(folder / "demo-suspect.pcap")


if __name__ == "__main__":
    main()
