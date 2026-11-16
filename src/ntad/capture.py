"""Reads pcap and pcapng files and reduces each packet to the fields a flow needs.

Headers are unpacked directly from the captured bytes. Nothing beyond the transport
header is read, and no packet objects are built, which is what keeps this fast.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Callable, Iterator
from typing import BinaryIO

ICMP = 1
TCP = 6
UDP = 17
ICMPV6 = 58
SCTP = 132

# ts_ns, src, sport, dst, dport, proto, ip_len, payload_len, tcp_flags
Packet = tuple[int, bytes, int, bytes, int, int, int, int, int]

NON_IP = "non_ip"
FRAGMENT = "fragment"
MALFORMED = "malformed"

_ETHERTYPE_IP4 = 0x0800
_ETHERTYPE_IP6 = 0x86DD
_ETHERTYPE_PPPOE = 0x8864
_VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)
_MPLS_ETHERTYPES = (0x8847, 0x8848)
_PPP_IP4 = 0x0021
_PPP_IP6 = 0x0057
_IP6_FRAGMENT = 44
_IP6_AUTH = 51
_IP6_EXTENSIONS = (0, 43, 60, _IP6_FRAGMENT, _IP6_AUTH)  # hop-by-hop, routing, destination
_MAX_RECORD_BYTES = 1 << 28
_MAX_FRAGMENT_TRAINS = 4096

_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
_PORTS = struct.Struct(">HH")
_IP4_LEN_ID_FRAG = struct.Struct(">HHH")

# First fragments seen: (src, dst, datagram id) -> (sport, dport, proto). Later fragments
# carry no transport header, so this is how they find their flow. An entry is kept after
# the last fragment, so late and duplicated fragments still join; it goes when a new
# first fragment reuses the id or the table is full.
_Fragments = dict[tuple[bytes, bytes, int], tuple[int, int, int]]


class CaptureError(ValueError):
    pass


def _later_fragment(
    ts_ns: int,
    fragments: _Fragments,
    key: tuple[bytes, bytes, int],
    ip_len: int,
    payload_len: int,
) -> Packet | str:
    first = fragments.get(key)
    if first is None:  # its first fragment was not captured, or came later
        return FRAGMENT
    if payload_len < 0:
        return MALFORMED
    sport, dport, proto = first
    return (ts_ns, key[0], sport, key[1], dport, proto, ip_len, payload_len, 0)


def _decode_ip(
    ts_ns: int, buf: bytes, off: int, version: int, fragments: _Fragments
) -> Packet | str:
    captured = len(buf) - off
    if captured < 20 or buf[off] >> 4 != version:
        return MALFORMED
    fragment_key = None
    if version == 4:
        header_len = (buf[off] & 0x0F) * 4
        ip_len, ident, frag = _IP4_LEN_ID_FRAG.unpack_from(buf, off + 2)
        if header_len < 20 or captured < header_len:
            return MALFORMED
        if ip_len == 0:  # written by a host that offloads TCP segmentation to the NIC
            ip_len = captured
        proto = buf[off + 9]
        src, dst = buf[off + 12 : off + 16], buf[off + 16 : off + 20]
        transport = off + header_len
        more = frag & 0x2000
        # An IPv4 identification is unique only per source, destination and protocol,
        # so the protocol is part of the key that ties fragments together.
        if frag & 0x1FFF:
            key = (src, dst, proto << 16 | ident)
            return _later_fragment(ts_ns, fragments, key, ip_len, ip_len - header_len)
        if more:
            fragment_key = (src, dst, proto << 16 | ident)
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
                field = _U16.unpack_from(buf, transport + 2)[0]
                key = (src, dst, _U32.unpack_from(buf, transport + 4)[0])
                transport += 8
                if field >> 3:
                    rest = ip_len - (transport - off)
                    return _later_fragment(ts_ns, fragments, key, ip_len, rest)
                if field & 1:
                    fragment_key = key
                proto = buf[transport - 8]
                continue
            # The authentication header gives its length in 4-byte words minus 2 (RFC 4302),
            # the other extension headers in 8-byte units minus 1 (RFC 8200).
            if proto == _IP6_AUTH:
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
    if fragment_key is not None:
        fragments.pop(fragment_key, None)  # a reused id moves to the newest end
        if len(fragments) >= _MAX_FRAGMENT_TRAINS:  # forget the oldest half
            for stale in list(fragments)[: _MAX_FRAGMENT_TRAINS // 2]:
                del fragments[stale]
        fragments[fragment_key] = (sport, dport, proto)
    return (ts_ns, src, sport, dst, dport, proto, ip_len, payload, flags)


def _decode_raw(ts_ns: int, buf: bytes, fragments: _Fragments, off: int = 0) -> Packet | str:
    version = buf[off] >> 4 if len(buf) > off else 0
    if version not in (4, 6):
        return NON_IP
    return _decode_ip(ts_ns, buf, off, version, fragments)


def _decode_network(
    ts_ns: int, buf: bytes, ethertype: int, off: int, fragments: _Fragments
) -> Packet | str:
    """Decode what follows a link header. `off` is the first byte after the ethertype."""
    while ethertype in _VLAN_ETHERTYPES:
        if len(buf) < off + 4:
            return MALFORMED
        ethertype = _U16.unpack_from(buf, off + 2)[0]
        off += 4
    if ethertype == _ETHERTYPE_IP4:
        return _decode_ip(ts_ns, buf, off, 4, fragments)
    if ethertype == _ETHERTYPE_IP6:
        return _decode_ip(ts_ns, buf, off, 6, fragments)
    if ethertype in _MPLS_ETHERTYPES:
        while True:
            if len(buf) < off + 4:
                return MALFORMED
            off += 4
            if buf[off - 2] & 1:  # bottom of the label stack
                return _decode_raw(ts_ns, buf, fragments, off)
    if ethertype == _ETHERTYPE_PPPOE:
        if len(buf) < off + 8:
            return MALFORMED
        ppp = _U16.unpack_from(buf, off + 6)[0]
        if ppp == _PPP_IP4:
            return _decode_ip(ts_ns, buf, off + 8, 4, fragments)
        if ppp == _PPP_IP6:
            return _decode_ip(ts_ns, buf, off + 8, 6, fragments)
    return NON_IP


def _decode_ethernet(ts_ns: int, buf: bytes, fragments: _Fragments) -> Packet | str:
    if len(buf) < 14:
        return MALFORMED
    return _decode_network(ts_ns, buf, _U16.unpack_from(buf, 12)[0], 14, fragments)


def _decode_cooked(ts_ns: int, buf: bytes, fragments: _Fragments) -> Packet | str:
    if len(buf) < 16:
        return MALFORMED
    return _decode_network(ts_ns, buf, _U16.unpack_from(buf, 14)[0], 16, fragments)


def _decode_cooked_v2(ts_ns: int, buf: bytes, fragments: _Fragments) -> Packet | str:
    if len(buf) < 20:
        return MALFORMED
    return _decode_network(ts_ns, buf, _U16.unpack_from(buf, 0)[0], 20, fragments)


def _decode_loopback(ts_ns: int, buf: bytes, fragments: _Fragments) -> Packet | str:
    return _decode_raw(ts_ns, buf, fragments, 4)  # after the 4-byte address family


_Decoder = Callable[[int, bytes, _Fragments], "Packet | str"]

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
        self._fragments: _Fragments = {}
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
        fragments = self._fragments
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
            packet = decode(seconds * 10**9 + fraction * to_ns, frame, fragments)
            if isinstance(packet, str):
                skipped[packet] += 1
            else:
                yield packet
        skipped["truncated_file"] += 1

    def _pcapng(self) -> Iterator[Packet]:
        yield from self._pcapng_packets()
        unsupported = self.skipped["unsupported_link_type"]
        if unsupported and unsupported == self.packets:
            raise CaptureError(f"unsupported link types {self.link_types}")

    def _pcapng_packets(self) -> Iterator[Packet]:
        read = self._handle.read
        skipped = self.skipped
        fragments = self._fragments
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
                if len(body) < 12:  # without it, later packets cannot be matched to an interface
                    skipped["corrupt_record"] += 1
                    return
                link_type = struct.unpack_from(order + "H", body)[0]
                units, offset_ns = _interface_clock(order, body[8:-4])
                interfaces.append((_DECODERS.get(link_type), units, offset_ns))
                if link_type not in self.link_types:
                    self.link_types.append(link_type)
                continue
            if block_type == _BLOCK_SIMPLE_PACKET:
                self.packets += 1
                skipped["no_timestamp"] += 1
                continue
            if block_type not in (_BLOCK_ENHANCED_PACKET, _BLOCK_PACKET):
                continue

            self.packets += 1
            if len(body) < 24:
                skipped["corrupt_record"] += 1
                continue
            if block_type == _BLOCK_ENHANCED_PACKET:
                index, high, low, size = struct.unpack_from(order + "IIII", body)
            else:
                index, high, low, size = struct.unpack_from(order + "H2xIII", body)
            if index >= len(interfaces) or 20 + size > len(body) - 4:
                skipped["corrupt_record"] += 1
                continue
            decode, units, offset_ns = interfaces[index]
            if decode is None:
                skipped["unsupported_link_type"] += 1
                continue
            ts_ns = ((high << 32) | low) * 10**9 // units + offset_ns
            if ts_ns < 0:
                skipped["corrupt_record"] += 1
                continue
            packet = decode(ts_ns, body[20 : 20 + size], fragments)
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
        if code == 0 or len(value) < size:
            break
        if code == _OPT_TSRESOL and size == 1:
            exponent = value[0] & 0x7F
            units = 2**exponent if value[0] & 0x80 else 10**exponent
        elif code == _OPT_TSOFFSET and size == 8:
            offset_ns = struct.unpack(order + "q", value)[0] * 10**9
        at += 4 + size + (-size % 4)
    return units, offset_ns
