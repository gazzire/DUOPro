"""What each type of a .NET program calls, read from its metadata and IL (ECMA-335, parts II and III).

Own reader. The program is never loaded or run.
"""
import struct

from . import pe
from .formats import _cstr

# column kinds: 2/4 = fixed bytes, "s" string, "g" guid, "b" blob, int in a list = table index, tuple = coded index
TYPE_DEF_OR_REF = (2, (2, 1, 27))
RESOLUTION = (2, (0, 26, 35, 1))
PARENT = (3, (2, 1, 26, 6, 27))
METHOD_DEF_OR_REF = (1, (6, 10))
IMPL = (2, (38, 35, 39))
ATTRIBUTE_OWNER = (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43))
SCHEMA = [
    [2, "s", "g", "g", "g"], [RESOLUTION, "s", "s"], [4, "s", "s", TYPE_DEF_OR_REF, [4], [6]], [[4]], [2, "s", "b"], [[6]],
    [4, 2, 2, "s", "b", [8]], [[8]], [2, 2, "s"], [[2], TYPE_DEF_OR_REF], [PARENT, "s", "b"],
    [2, (2, (4, 8, 23)), "b"], [ATTRIBUTE_OWNER, (3, (6, 10)), "b"], [(1, (4, 8)), "b"], [2, (2, (2, 6, 32)), "b"],
    [2, 4, [2]], [4, [4]], ["b"], [[2], [20]], [[20]], [2, "s", TYPE_DEF_OR_REF], [[2], [23]], [[23]], [2, "s", "b"],
    [2, [6], (1, (20, 23))], [[2], METHOD_DEF_OR_REF, METHOD_DEF_OR_REF], ["s"], ["b"], [2, (1, (4, 6)), "s", [26]],
    [4, [4]], [4, 4], [4], [4, 2, 2, 2, 2, 4, "b", "s", "s"], [4], [4, 4, 4], [2, 2, 2, 2, 4, "b", "s", "s", "b"],
    [4, [35]], [4, 4, 4, [35]], [4, "s", "b"], [4, 4, "s", "s", IMPL], [4, 4, "s", IMPL], [[2], [2]],
    [2, 2, (1, (2, 6)), "s"], [METHOD_DEF_OR_REF, "b"], [[42], TYPE_DEF_OR_REF],
]
# IL operand sizes: everything not listed has none
OPERAND = {}
for size, codes in ((1, "0e-13 1f 2b-37 de fe12 fe19"), (2, "fe09-fe0e"), (8, "21 23"),
                    (4, "20 22 27-29 38-44 6f-75 79 7b-81 8c 8d 8f a3-a5 c2 c6 d0 dd fe06 fe07 fe15 fe16 fe1c")):
    for part in codes.split():
        low, _, high = part.partition("-")
        for opcode in range(int(low, 16), int(high or low, 16) + 1):
            OPERAND[opcode] = size
CALLS = {0x27, 0x28, 0x6F, 0x73, 0xFE06, 0xFE07}


def walk(code):
    """Yield (kind, token) for calls and string loads. Raises if an instruction is cut short."""
    i, end = 0, len(code)
    while i < end:
        opcode = code[i]
        i += 1
        if opcode == 0xFE:
            opcode = 0xFE00 | code[i]
            i += 1
        if opcode == 0x45:  # switch: count, then that many targets
            size = 4 + 4 * struct.unpack_from("<I", code, i)[0]
        else:
            size = OPERAND.get(opcode, 0)
        if i + size > end:
            raise ValueError("instruction cut short")
        if opcode in CALLS:
            yield "call", struct.unpack_from("<I", code, i)[0]
        elif opcode == 0x72:
            yield "text", struct.unpack_from("<I", code, i)[0]
        i += size


def _number(data, at):
    """Compressed unsigned integer -> (value, next position)."""
    first = data[at]
    if first < 0x80:
        return first, at + 1
    if first < 0xC0:
        return ((first & 0x3F) << 8) | data[at + 1], at + 2
    return ((first & 0x1F) << 24) | int.from_bytes(data[at + 1:at + 4], "big"), at + 4


class Metadata:
    def __init__(self, data):
        self.data, self.image = data, pe.PE(data)
        if not self.image.dotnet:
            raise ValueError("not a .NET program")
        cli = self.image.offset(self.image.dirs[14][0])
        root = self.image.offset(struct.unpack_from("<I", data, cli + 8)[0])
        if data[root:root + 4] != b"BSJB":
            raise ValueError("no .NET metadata")
        at = root + 16 + struct.unpack_from("<I", data, root + 12)[0]
        count = struct.unpack_from("<H", data, at + 2)[0]
        at += 4
        self.streams = {}
        for _ in range(min(count, 16)):
            offset, _size = struct.unpack_from("<II", data, at)
            name = _cstr(data, at + 8, 32)
            self.streams[name] = root + offset
            at += 8 + (len(name) // 4 + 1) * 4
        base = self.streams.get("#~") or self.streams["#-"]
        heaps = data[base + 6]
        valid = struct.unpack_from("<Q", data, base + 8)[0]
        self.rows, at = [0] * 64, base + 24
        for table in range(64):
            if valid >> table & 1:
                self.rows[table] = struct.unpack_from("<I", data, at)[0]
                at += 4
        if heaps & 0x40:
            at += 4
        wide = {kind: 4 if heaps & bit else 2 for kind, bit in (("s", 1), ("g", 2), ("b", 4))}

        def width(column):
            if isinstance(column, int):
                return column
            if isinstance(column, str):
                return wide[column]
            if isinstance(column, list):
                return 4 if self.rows[column[0]] > 0xFFFF else 2
            bits, targets = column
            return 4 if max(self.rows[t] for t in targets) >= 1 << (16 - bits) else 2

        self.start, self.widths = [], []
        for table, columns in enumerate(SCHEMA):
            sizes = [width(c) for c in columns]
            self.start.append(at)
            self.widths.append(sizes)
            at += self.rows[table] * sum(sizes)

    def row(self, table, index):
        """Values of row `index` (first row is 1)."""
        if not 1 <= index <= self.rows[table]:
            raise ValueError("row outside table")
        at = self.start[table] + (index - 1) * sum(self.widths[table])
        values = []
        for size in self.widths[table]:
            values.append(int.from_bytes(self.data[at:at + size], "little"))
            at += size
        return values

    def string(self, offset):
        return _cstr(self.data, self.streams["#Strings"] + offset)

    def user_string(self, offset):
        size, at = _number(self.data, self.streams["#US"] + offset)
        return self.data[at:at + max(size - 1, 0)].decode("utf-16-le", "replace")

    def type_name(self, table, index, depth=0):
        if depth > 8:
            return "?"
        if table == 2:
            row = self.row(2, index)
            name, space = self.string(row[1]), self.string(row[2])
        elif table == 1:
            scope, name_at, space_at = self.row(1, index)
            name, space = self.string(name_at), self.string(space_at)
            if scope & 3 == 3:  # nested inside another referenced type
                return self.type_name(1, scope >> 2, depth + 1) + "+" + name
        elif table == 27:  # TypeSpec: follow a generic instance to its open type
            size, at = _number(self.data, self.streams["#Blob"] + self.row(27, index)[0])
            if size < 3 or self.data[at] != 0x15:
                return "?"
            coded, _ = _number(self.data, at + 2)
            return self.type_name((2, 1, 27)[coded & 3], coded >> 2, depth + 1)
        else:
            return "?"
        return f"{space}.{name}" if space else name


def own_roots(data):
    """Namespaces that belong to the program itself: its assembly name and where its entry point lives."""
    meta = Metadata(data)
    roots = set()
    if meta.rows[32]:
        roots.add(meta.string(meta.row(32, 1)[7]) + ".")
    cli = meta.image.offset(meta.image.dirs[14][0])
    flags, token = struct.unpack_from("<II", data, cli + 16)
    if not flags & 0x10 and token >> 24 == 6:
        method = token & 0xFFFFFF
        for index in range(meta.rows[2], 0, -1):
            row = meta.row(2, index)
            if row[5] <= method:
                namespace = meta.string(row[2])
                if namespace:
                    roots.add(".".join(namespace.split(".")[:2]) + ".")
                break
    return tuple(r for r in roots if len(r) > 1)


def types(data, limit=60000, resolved=None):
    """[{name, parent, methods, calls, texts}] like the Java reader, plus the problems found."""
    meta = Metadata(data)
    method_count = meta.rows[6]
    starts = [meta.row(2, i)[5] for i in range(1, meta.rows[2] + 1)]
    owners, owner = [], 0
    for m in range(1, method_count + 1):
        while owner + 1 < len(starts) and starts[owner + 1] <= m:
            owner += 1
        owners.append(owner)
    names = [meta.type_name(2, i) for i in range(1, meta.rows[2] + 1)]
    native = {}  # method index -> function imported from a Windows library (P/Invoke)
    for i in range(1, meta.rows[28] + 1):
        _, member, name, _ = meta.row(28, i)
        if member & 1:
            native[member >> 1] = meta.string(name)

    def target(token, depth=0):
        table, index = token >> 24, token & 0xFFFFFF
        if table == 6 and 1 <= index <= method_count:
            if index in native:
                return "native:" + native[index]
            return f"{names[owners[index - 1]]}.{meta.string(meta.row(6, index)[3])}"
        if table == 10:
            parent, name, _ = meta.row(10, index)
            kind = (2, 1, None, None, 27)[parent & 7] if parent & 7 < 5 else None
            return f"{meta.type_name(kind, parent >> 3) if kind else '?'}.{meta.string(name)}"
        if table == 43 and depth == 0:  # generic method instance
            coded = meta.row(43, index)[0]
            return target((10 if coded & 1 else 6) << 24 | coded >> 1, 1)
        return ""

    found = [{"name": n, "parent": "", "methods": [], "calls": set(), "texts": {}} for n in names]
    problems, memo = 0, {} if resolved is None else resolved
    for m in range(1, min(method_count, limit) + 1):
        rva, _, _, name, _, _ = meta.row(6, m)
        item = found[owners[m - 1]]
        item["methods"].append(meta.string(name))
        if not rva:
            continue
        try:
            at = meta.image.offset(rva)
            head = data[at]
            if head & 3 == 2:
                code = data[at + 1:at + 1 + (head >> 2)]
            else:
                flags, size = struct.unpack_from("<H", data, at)[0], struct.unpack_from("<I", data, at + 4)[0]
                at += (flags >> 12) * 4
                code = data[at:at + size]
            for kind, token in walk(code):
                if kind == "text":
                    item["texts"][meta.user_string(token & 0xFFFFFF)] = None
                else:
                    if token not in memo:
                        memo[token] = target(token)
                    if memo[token]:
                        item["calls"].add(memo[token])
        except (ValueError, struct.error, IndexError, KeyError):
            problems += 1
    for item in found:
        item["calls"], item["texts"] = sorted(item["calls"]), list(item["texts"])
    return [t for t in found if t["name"] != "<Module>"], problems
