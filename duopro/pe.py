"""Minimal Windows PE reader: headers, sections, imports, exports, .NET flag."""
import struct

from .core import entropy

MACHINES = {0x14C: "32-bit (x86)", 0x8664: "64-bit (x64)", 0xAA64: "64-bit (ARM)", 0x1C4: "32-bit (ARM)"}


class PE:
    def __init__(self, data):
        if data[:2] != b"MZ":
            raise ValueError("not a PE file")
        self.data = data
        base = self.u32(0x3C)
        if data[base:base + 4] != b"PE\0\0":
            raise ValueError("not a PE file")
        machine, count = struct.unpack_from("<HH", data, base + 4)
        opt_size, flags = struct.unpack_from("<HH", data, base + 20)
        self.machine = MACHINES.get(machine, hex(machine))
        self.is_dll = bool(flags & 0x2000)
        opt = base + 24
        self.is64 = self.u16(opt) == 0x20B
        self.gui = self.u16(opt + 68) == 2
        dirs = opt + (112 if self.is64 else 96)
        ndirs = min(self.u32(dirs - 4), 16)
        self.dirs = [struct.unpack_from("<II", data, dirs + 8 * i) for i in range(ndirs)]
        self.sections = []
        table = opt + opt_size
        for i in range(min(count, 96)):
            name, vsize, va, rsize, raw = struct.unpack_from("<8sIIII", data, table + 40 * i)
            self.sections.append({"name": name.rstrip(b"\0").decode("latin1"), "va": va,
                                  "size": max(vsize, rsize), "raw": raw, "rsize": rsize,
                                  "entropy": entropy(data[raw:raw + min(rsize, 4 << 20)])})

    def u16(self, off):
        return struct.unpack_from("<H", self.data, off)[0]

    def u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    def offset(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + s["size"]:
                return s["raw"] + rva - s["va"]
        raise ValueError("address outside sections")

    def text(self, rva):
        off = self.offset(rva)
        end = self.data.find(b"\0", off, off + 512)
        return self.data[off:end if end >= 0 else off + 512].decode("latin1")

    def has_dir(self, index):
        return index < len(self.dirs) and self.dirs[index][0] != 0

    @property
    def dotnet(self):
        return self.has_dir(14)

    @property
    def signed(self):
        return self.has_dir(4)

    def imports(self):
        """{dll: [function names]}"""
        result = {}
        if not self.has_dir(1):
            return result
        desc = self.offset(self.dirs[1][0])
        width = 8 if self.is64 else 4
        for i in range(1024):
            original, _, _, name_rva, first = struct.unpack_from("<IIIII", self.data, desc + 20 * i)
            if not name_rva:
                break
            names = result.setdefault(self.text(name_rva), [])
            thunk = self.offset(original or first)
            for j in range(4096):
                value = int.from_bytes(self.data[thunk + j * width:thunk + (j + 1) * width], "little")
                if not value:
                    break
                if not value >> (width * 8 - 1):  # skip imports by ordinal
                    names.append(self.text((value & 0x7FFFFFFF) + 2))
        return result

    def exports(self):
        if not self.has_dir(0):
            return []
        base = self.offset(self.dirs[0][0])
        count, names = self.u32(base + 24), self.u32(base + 32)
        table = self.offset(names) if count else 0
        return [self.text(self.u32(table + 4 * i)) for i in range(min(count, 5000))]
