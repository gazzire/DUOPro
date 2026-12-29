"""Reads network captures. Own reader: nothing is sent or captured, only a saved file is read."""
import ipaddress
import os
import re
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


def clean(text, limit=200):
    """Text from the capture, safe to print."""
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


def dns_names(payload):
    """Names asked in a DNS message."""
    if len(payload) < 17:
        return []
    count, at, names = struct.unpack_from(">H", payload, 4)[0], 12, []
    for _ in range(min(count, 16)):
        labels = []
        while at < len(payload) and 0 < payload[at] < 64:
            labels.append(payload[at + 1:at + 1 + payload[at]].decode("ascii", "replace"))
            at += 1 + payload[at]
        if at >= len(payload) or payload[at]:
            break
        at += 5
        if labels:
            names.append(".".join(labels))
    return names


def tls_name(payload):
    """Site name sent in the clear at the start of an HTTPS connection (SNI)."""
    try:
        if payload[0] != 22 or payload[5] != 1:
            return None
        at = 43
        at += 1 + payload[at]
        at += 2 + struct.unpack_from(">H", payload, at)[0]
        at += 1 + payload[at]
        end = at + 2 + struct.unpack_from(">H", payload, at)[0]
        at += 2
        while at + 4 <= min(end, len(payload)):
            kind, size = struct.unpack_from(">HH", payload, at)
            if kind == 0:
                length = struct.unpack_from(">H", payload, at + 7)[0]
                return payload[at + 9:at + 9 + length].decode("ascii", "replace") or None
            at += 4 + size
    except (IndexError, struct.error):
        return None
    return None


def sites(path):
    """{name: how it was seen} from DNS questions and HTTPS greetings."""
    found = {}
    for proto, _, sport, _, dport, payload in segments(path):
        if proto == "UDP" and (dport in (53, 5353)):
            for name in dns_names(payload):
                found.setdefault(clean(name.lower()), set()).add("DNS")
        elif proto == "TCP":
            name = tls_name(payload)
            if name:
                found.setdefault(clean(name.lower()), set()).add("HTTPS")
    return {name: sorted(how) for name, how in sorted(found.items())}


METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")


def web_requests(path):
    """[(method, host, path)] of unprotected web requests. What follows "?" is left out: it may hold secrets."""
    found = []
    for proto, _, _, target, _, payload in segments(path):
        if proto != "TCP" or not payload.startswith(METHODS):
            continue
        head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        parts = head[0].split(" ")
        if len(parts) < 3 or not parts[2].startswith("HTTP/"):
            continue
        host = next((line[5:].strip() for line in head[1:] if line.lower().startswith("host:")), target)
        request = (parts[0], clean(host), clean(parts[1].split("?")[0]))
        if request not in found:
            found.append(request)
    return found


FIELD = re.compile(rb"(?:^|[?&\s])(?:password|passwd|senha|pwd|pass)=[^&\s]", re.I)


def exposed(path):
    """Where a password travelled unprotected. The value itself is never returned."""
    found = []
    for proto, _, _, target, port, payload in segments(path):
        if proto != "TCP":
            continue
        kind = None
        if payload.startswith(METHODS):
            if re.search(rb"\r\nauthorization:\s*basic\s", payload, re.I):
                kind = "web login (Basic)"
            elif FIELD.search(payload):
                kind = "password field in a web request"
        elif port == 21 and payload[:5].upper() == b"PASS ":
            kind = "FTP password"
        elif port == 110 and payload[:5].upper() == b"PASS ":
            kind = "e-mail password (POP3)"
        elif port == 143 and re.match(rb"\S+ LOGIN ", payload, re.I):
            kind = "e-mail password (IMAP)"
        if kind and (kind, target, port) not in found:
            found.append((kind, target, port))
    return found


def report(path, limit=40):
    lines = [summary(path), "", "Conversations (client -> server):"]
    for proto, client, server, port, count, size in conversations(path)[:limit]:
        lines.append(f"  {proto:3} {client} -> {server}:{port}   {count} packets, {size} bytes")
    names = sites(path)
    if names:
        lines += ["", "Sites looked up or visited:"] + [f"  {name}  ({', '.join(how)})" for name, how in list(names.items())[:limit]]
    pages = web_requests(path)
    if pages:
        lines += ["", "Requests without protection (HTTP):"] + [f"  {m} {h}{p}" for m, h, p in pages[:limit]]
    open_passwords = exposed(path)
    if open_passwords:
        lines += ["", "WARNING - passwords sent without protection (values not shown):"]
        lines += [f"  {kind} to {server}:{port}" for kind, server, port in open_passwords[:limit]]
    return "\n".join(lines)
