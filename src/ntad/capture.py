"""Reads pcap and pcapng files and reduces each packet to the fields a flow needs.

Headers are unpacked directly from the captured bytes. Nothing beyond the transport
header is read, and no packet objects are built, which is what keeps this fast.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Callable, Iterator
from typing import BinaryIO

TCP = 6
UDP = 17
SCTP = 132

# ts_ns, src, sport, dst, dport, proto, ip_len, payload_len, tcp_flags
Packet = tuple[int, bytes, int, bytes, int, int, int, int, int]

NON_IP = "non_ip"
FRAGMENT = "fragment"
MALFORMED = "malformed"

_ETHERTYPE_IP4 = 0x0800
_ETHERTYPE_IP6 = 0x86DD
_VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)
_IP6_FRAGMENT = 44
_IP6_AUTH = 51
_IP6_EXTENSIONS = (0, 43, 60, _IP6_FRAGMENT, _IP6_AUTH)  # hop-by-hop, routing, destination
_MAX_RECORD_BYTES = 1 << 28

_U16 = struct.Struct(">H")
_PORTS = struct.Struct(">HH")
_IP4_LEN_FRAG = struct.Struct(">H2xH")


class CaptureError(ValueError):
    pass


def _decode_ip(ts_ns: int, buf: bytes, off: int, version: int) -> Packet | str:
    captured = len(buf) - off
    if captured < 20 or buf[off] >> 4 != version:
        return MALFORMED
    if version == 4:
        header_len = (buf[off] & 0x0F) * 4
        ip_len, frag = _IP4_LEN_FRAG.unpack_from(buf, off + 2)
        if header_len < 20 or captured < header_len:
            return MALFORMED
        if frag & 0x1FFF:  # not the first fragment, so no transport header
            return FRAGMENT
        if ip_len == 0:  # written by a host that offloads TCP segmentation to the NIC
            ip_len = captured
        proto = buf[off + 9]
        src, dst = buf[off + 12 : off + 16], buf[off + 16 : off + 20]
        transport = off + header_len
    else:
        if captured < 40:
            return MALFORMED
        payload_len = _U16.unpack_from(buf, off + 4)[0]
        ip_len = 40 + payload_len if payload_len else captured
        proto = buf[off + 6]
        src, dst = buf[off + 8 : off + 24], buf[off + 24 : off + 40]
        transport = off + 40
        while proto in _IP6_EXTENSIONS:
            if transport + 8 > len(buf):
                return MALFORMED
            if proto == _IP6_FRAGMENT:
                if _U16.unpack_from(buf, transport + 2)[0] >> 3:
                    return FRAGMENT
                size = 8
            elif proto == _IP6_AUTH:
                size = (buf[transport + 1] + 2) * 4
            else:
                size = (buf[transport + 1] + 1) * 8
            proto = buf[transport]
            transport += size

    transport_len = ip_len - (transport - off)
    available = len(buf) - transport
    sport = dport = flags = 0
    if proto == TCP:
        if available < 14:
            return MALFORMED
        sport, dport = _PORTS.unpack_from(buf, transport)
        header_len = (buf[transport + 12] >> 4) * 4
        if header_len < 20:
            return MALFORMED
        flags = buf[transport + 13]
        payload = transport_len - header_len
    elif proto == UDP:
        if available < 8:
            return MALFORMED
        sport, dport = _PORTS.unpack_from(buf, transport)
        payload = transport_len - 8
    elif proto == SCTP:
        if available < 12:
            return MALFORMED
        sport, dport = _PORTS.unpack_from(buf, transport)
        payload = transport_len - 12
    else:
        payload = transport_len
    if payload < 0:
        return MALFORMED
    return (ts_ns, src, sport, dst, dport, proto, ip_len, payload, flags)


def _decode_by_ethertype(ts_ns: int, buf: bytes, ethertype: int, off: int) -> Packet | str:
    if ethertype == _ETHERTYPE_IP4:
        return _decode_ip(ts_ns, buf, off, 4)
    if ethertype == _ETHERTYPE_IP6:
        return _decode_ip(ts_ns, buf, off, 6)
    return NON_IP


def _decode_ethernet(ts_ns: int, buf: bytes) -> Packet | str:
    if len(buf) < 14:
        return MALFORMED
    off = 12
    ethertype = _U16.unpack_from(buf, off)[0]
    while ethertype in _VLAN_ETHERTYPES:
        off += 4
        if len(buf) < off + 2:
            return MALFORMED
        ethertype = _U16.unpack_from(buf, off)[0]
    return _decode_by_ethertype(ts_ns, buf, ethertype, off + 2)


def _decode_cooked(ts_ns: int, buf: bytes) -> Packet | str:
    if len(buf) < 16:
        return MALFORMED
    return _decode_by_ethertype(ts_ns, buf, _U16.unpack_from(buf, 14)[0], 16)


def _decode_cooked_v2(ts_ns: int, buf: bytes) -> Packet | str:
    if len(buf) < 20:
        return MALFORMED
    return _decode_by_ethertype(ts_ns, buf, _U16.unpack_from(buf, 0)[0], 20)


def _decode_raw(ts_ns: int, buf: bytes, off: int = 0) -> Packet | str:
    version = buf[off] >> 4 if len(buf) > off else 0
    if version not in (4, 6):
        return NON_IP
    return _decode_ip(ts_ns, buf, off, version)


def _decode_loopback(ts_ns: int, buf: bytes) -> Packet | str:
    return _decode_raw(ts_ns, buf, 4)  # after the 4-byte address family


_Decoder = Callable[[int, bytes], "Packet | str"]

# Keyed by pcap LINKTYPE value.
_DECODERS: dict[int, _Decoder] = {
    1: _decode_ethernet,
    0: _decode_loopback,
    108: _decode_loopback,
    113: _decode_cooked,
    276: _decode_cooked_v2,
    12: _decode_raw,
    14: _decode_raw,
    101: _decode_raw,
    228: _decode_raw,
    229: _decode_raw,
}

# First four bytes of a pcap file -> (byte order, timestamp fraction units per second).
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 10**6),
    b"\xa1\xb2\xc3\xd4": (">", 10**6),
    b"\x4d\x3c\xb2\xa1": ("<", 10**9),
    b"\xa1\xb2\x3c\x4d": (">", 10**9),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BYTE_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
_BLOCK_INTERFACE = 1
_BLOCK_PACKET = 2  # obsolete, still written by some tools
_BLOCK_SIMPLE_PACKET = 3
_BLOCK_ENHANCED_PACKET = 6
_OPT_TSRESOL = 9
_OPT_TSOFFSET = 14


class CaptureReader:
    """Iterates the decodable packets of one capture, counting everything it skips."""

    def __init__(self, handle: BinaryIO) -> None:
        self._handle = handle
        self.packets = 0  # packet records in the file, decodable or not
        self.skipped: Counter[str] = Counter()
        self.link_types: list[int] = []
        magic = handle.read(4)
        handle.seek(0)
        if magic == _PCAPNG_MAGIC:
            self._records = self._pcapng()
        elif magic in _PCAP_MAGIC:
            self._records = self._pcap(*_PCAP_MAGIC[magic])
        else:
            raise CaptureError("not a pcap or pcapng capture")

    def __iter__(self) -> Iterator[Packet]:
        return self._records

    def _pcap(self, order: str, units: int) -> Iterator[Packet]:
        read = self._handle.read
        header = read(24)
        if len(header) < 24:
            raise CaptureError("pcap file header is incomplete")
        link_type = struct.unpack_from(order + "I", header, 20)[0] & 0xFFFF
        self.link_types.append(link_type)
        decode = _DECODERS.get(link_type)
        if decode is None:
            raise CaptureError(f"unsupported link type {link_type}")
        record = struct.Struct(order + "III")
        to_ns = 10**9 // units
        skipped = self.skipped
        while True:
            head = read(16)
            if not head:
                return
            if len(head) < 16:
                break
            seconds, fraction, size = record.unpack_from(head)
            if size > _MAX_RECORD_BYTES:
                skipped["corrupt_record"] += 1
                return
            frame = read(size)
            if len(frame) < size:
                break
            self.packets += 1
            packet = decode(seconds * 10**9 + fraction * to_ns, frame)
            if isinstance(packet, str):
                skipped[packet] += 1
            else:
                yield packet
        skipped["truncated_file"] += 1

    def _pcapng(self) -> Iterator[Packet]:
        read = self._handle.read
        skipped = self.skipped
        order = "<"
        # Per interface of the current section: decoder, timestamp units per second, offset in ns.
        interfaces: list[tuple[_Decoder | None, int, int]] = []
        while True:
            head = read(8)
            if not head:
                return
            if len(head) < 8:
                break
            if head[:4] == _PCAPNG_MAGIC:  # a new section may change the byte order
                byte_order = read(4)
                if byte_order not in _PCAPNG_BYTE_ORDER:
                    skipped["corrupt_record"] += 1
                    return
                order = _PCAPNG_BYTE_ORDER[byte_order]
                interfaces = []
                consumed = 12
                block_type = 0
            else:
                block_type = struct.unpack_from(order + "I", head)[0]
                consumed = 8
            length = struct.unpack_from(order + "I", head, 4)[0]
            if length < 12 or length % 4 or length > _MAX_RECORD_BYTES:
                skipped["corrupt_record"] += 1
                return
            body = read(length - consumed)
            if len(body) < length - consumed:
                break

            if block_type == _BLOCK_INTERFACE:
                link_type = struct.unpack_from(order + "H", body)[0]
                units, offset_ns = _interface_clock(order, body[8:-4])
                interfaces.append((_DECODERS.get(link_type), units, offset_ns))
                if link_type not in self.link_types:
                    self.link_types.append(link_type)
                continue
            if block_type == _BLOCK_ENHANCED_PACKET:
                index, high, low, size = struct.unpack_from(order + "IIII", body)
                start = 20
            elif block_type == _BLOCK_PACKET:
                index, high, low, size = struct.unpack_from(order + "H2xIII", body)
                start = 20
            elif block_type == _BLOCK_SIMPLE_PACKET:
                self.packets += 1
                skipped["no_timestamp"] += 1
                continue
            else:
                continue

            self.packets += 1
            if index >= len(interfaces) or start + size > len(body) - 4:
                skipped["corrupt_record"] += 1
                continue
            decode, units, offset_ns = interfaces[index]
            if decode is None:
                skipped["unsupported_link_type"] += 1
                continue
            ts_ns = ((high << 32) | low) * 10**9 // units + offset_ns
            packet = decode(ts_ns, body[start : start + size])
            if isinstance(packet, str):
                skipped[packet] += 1
            else:
                yield packet
        skipped["truncated_file"] += 1


def _interface_clock(order: str, options: bytes) -> tuple[int, int]:
    """Timestamp units per second and offset in ns, from an interface block's options."""
    units, offset_ns = 10**6, 0
    at = 0
    while at + 4 <= len(options):
        code, size = struct.unpack_from(order + "HH", options, at)
        value = options[at + 4 : at + 4 + size]
        if code == 0:
            break
        if code == _OPT_TSRESOL and size == 1:
            exponent = value[0] & 0x7F
            units = 2**exponent if value[0] & 0x80 else 10**exponent
        elif code == _OPT_TSOFFSET and size == 8:
            offset_ns = struct.unpack(order + "q", value)[0] * 10**9
        at += 4 + size + (-size % 4)
    return units, offset_ns
