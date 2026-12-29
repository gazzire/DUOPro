"""Reads network captures. Own reader: nothing is sent or captured, only a saved file is read."""
import ipaddress
import os
import struct

CAP = 256 * 1024 * 1024
MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def _read(path):
    with open(path, "rb") as handle:
        return handle.read(min(CAP, os.fstat(handle.fileno()).st_size))


def _classic(data):
    order = MAGIC[data[:4]]
    link = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF
    at = 24
    while at + 16 <= len(data):
        size = struct.unpack_from(order + "I", data, at + 8)[0]
        yield link, data[at + 16:at + 16 + size]
        at += 16 + size


def _next_generation(data):
    order, links, at = "<", [], 0
    while at + 12 <= len(data):
        if data[at:at + 4] == b"\x0a\x0d\x0d\x0a":  # section header: sets the byte order
            order, links = "<" if data[at + 8:at + 12] == b"\x4d\x3c\x2b\x1a" else ">", []
        kind, size = struct.unpack_from(order + "II", data, at)
        if size < 12 or size % 4 or at + size > len(data):
            break
        body = data[at + 8:at + size - 4]
        if kind == 1:
            links.append(struct.unpack_from(order + "H", body)[0])
        elif kind == 6 and len(body) >= 20:  # enhanced packet
            which, _, _, length, _ = struct.unpack_from(order + "5I", body)
            if which < len(links):
                yield links[which], body[20:20 + length]
        elif kind == 3 and links:  # simple packet
            yield links[0], body[4:4 + struct.unpack_from(order + "I", body)[0]]
        at += size


def packets(path):
    """(link type, bytes) of every packet in a capture file."""
    data = _read(path)
    if data[:4] in MAGIC and len(data) >= 24:
        return _classic(data)
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _next_generation(data)
    raise ValueError("not a network capture")


def segment(link, packet):
    """(protocol, source, source port, destination, destination port, payload) or None."""
    try:
        if link == 1:  # Ethernet, with optional VLAN tags
            at, kind = 14, packet[12:14]
            while kind in (b"\x81\x00", b"\x88\xa8"):
                kind, at = packet[at + 2:at + 4], at + 4
            if kind not in (b"\x08\x00", b"\x86\xdd"):
                return None
        elif link == 113:
            at = 16
        elif link == 0:
            at = 4
        elif link in (101, 228, 229):
            at = 0
        else:
            return None
        ip = packet[at:]
        if ip[0] >> 4 == 4:
            head, total = (ip[0] & 15) * 4, struct.unpack_from(">H", ip, 2)[0]
            if struct.unpack_from(">H", ip, 6)[0] & 0x1FFF:  # a later fragment has no ports
                return None
            proto, source, target, rest = ip[9], ip[12:16], ip[16:20], ip[head:total or None]
        elif ip[0] >> 4 == 6:
            proto, source, target, rest = ip[6], ip[8:24], ip[24:40], ip[40:40 + struct.unpack_from(">H", ip, 4)[0]]
        else:
            return None
        if proto not in (6, 17):
            return None
        sport, dport = struct.unpack_from(">HH", rest)
        payload = rest[(rest[12] >> 4) * 4:] if proto == 6 else rest[8:]
        return ("TCP" if proto == 6 else "UDP", str(ipaddress.ip_address(source)), sport,
                str(ipaddress.ip_address(target)), dport, payload)
    except (IndexError, struct.error, ValueError):
        return None


def segments(path):
    for link, packet in packets(path):
        found = segment(link, packet)
        if found:
            yield found


def conversations(path):
    """[(protocol, client, server, server port, packets, bytes of data)], busiest first."""
    talks = {}
    for proto, source, sport, target, dport, payload in segments(path):
        if (sport, source) < (dport, target):  # the lower port is taken as the service
            key = (proto, target, source, sport)
        else:
            key = (proto, source, target, dport)
        count = talks.setdefault(key, [0, 0])
        count[0] += 1
        count[1] += len(payload)
    return sorted((key + tuple(value) for key, value in talks.items()), key=lambda t: (-t[5], t[:4]))


def summary(path):
    total = size = 0
    for _, packet in packets(path):
        total, size = total + 1, size + len(packet)
    return f"{total} packets, {size} bytes"


def report(path, limit=40):
    lines = [summary(path), "", "Conversations (client -> server):"]
    for proto, client, server, port, count, size in conversations(path)[:limit]:
        lines.append(f"  {proto:3} {client} -> {server}:{port}   {count} packets, {size} bytes")
    return "\n".join(lines)
