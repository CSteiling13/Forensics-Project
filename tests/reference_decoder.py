"""A second packet decoder, built on dpkt, used only to check ntad.capture against."""

from __future__ import annotations

import dpkt

from ntad.capture import FRAGMENT, MALFORMED, NON_IP, SCTP, TCP, UDP, Packet


def _ip_layer(link_type: int, frame: bytes) -> object:
    if link_type == 1:
        eth = dpkt.ethernet.Ethernet(frame)
        if eth.type in (0x0800, 0x86DD) and isinstance(eth.data, bytes):
            raise dpkt.UnpackError("bad IP header")
        return eth.data
    if link_type == 113:
        return dpkt.sll.SLL(frame).data
    if link_type == 276:
        return dpkt.sll2.SLL2(frame).data
    if link_type in (0, 108):
        return dpkt.loopback.Loopback(frame).data
    version = frame[0] >> 4 if frame else 0
    if version == 4:
        return dpkt.ip.IP(frame)
    if version == 6:
        return dpkt.ip6.IP6(frame)
    return None


def decode(link_type: int, ts_ns: int, frame: bytes) -> Packet | str:
    try:
        ip = _ip_layer(link_type, frame)
    except (dpkt.UnpackError, IndexError, ValueError):
        return MALFORMED

    if isinstance(ip, dpkt.ip.IP):
        if ip.offset:
            return FRAGMENT
        proto = ip.p
        ip_len = ip.len or len(ip)
        transport_len = ip_len - ip.hl * 4
    elif isinstance(ip, dpkt.ip6.IP6):
        fragment = ip.extension_hdrs.get(44)
        if fragment is not None and fragment.frag_off:
            return FRAGMENT
        proto = ip.p
        ip_len = 40 + ip.plen if ip.plen else len(ip)
        transport_len = ip_len - 40 - sum(h.length for h in ip.all_extension_headers)
    else:
        return NON_IP

    transport = ip.data
    sport = dport = flags = 0
    if proto == TCP:
        if not isinstance(transport, dpkt.tcp.TCP):
            return MALFORMED
        sport, dport, flags = transport.sport, transport.dport, transport.flags
        payload_len = transport_len - transport.off * 4
    elif proto == UDP:
        if not isinstance(transport, dpkt.udp.UDP):
            return MALFORMED
        sport, dport = transport.sport, transport.dport
        payload_len = transport_len - 8
    elif proto == SCTP:
        if not isinstance(transport, dpkt.sctp.SCTP):
            return MALFORMED
        sport, dport = transport.sport, transport.dport
        payload_len = transport_len - 12
    else:
        payload_len = transport_len
    if payload_len < 0:
        return MALFORMED
    return (ts_ns, ip.src, sport, ip.dst, dport, proto, ip_len, payload_len, flags & 0xFF)
