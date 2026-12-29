"""Reads network captures. Own reader: nothing is sent or captured, only a saved file is read."""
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


def summary(path):
    total = size = 0
    for _, packet in packets(path):
        total, size = total + 1, size + len(packet)
    return f"{total} packets, {size} bytes"


def report(path):
    return summary(path)
