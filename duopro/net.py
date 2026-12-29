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


def packets(path):
    """(link type, bytes) of every packet in a capture file."""
    data = _read(path)
    if data[:4] in MAGIC and len(data) >= 24:
        return _classic(data)
    raise ValueError("not a network capture")


def summary(path):
    total = size = 0
    for _, packet in packets(path):
        total, size = total + 1, size + len(packet)
    return f"{total} packets, {size} bytes"


def report(path):
    return summary(path)
