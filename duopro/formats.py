"""Readers for container and code formats. Original code, standard library only."""
import json
import re
import struct
import zipfile
import lzma
import zlib


def read_entry(archive, entry):
    """Bytes of one file inside a zip. Damaged entries raise ValueError."""
    try:
        return archive.read(entry)
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError, EOFError, NotImplementedError, RuntimeError) as error:
        raise ValueError(f"damaged entry ({type(error).__name__})")


def _cstr(data, off, limit=512):
    end = data.find(b"\0", off, off + limit)
    return data[off:end if end >= 0 else off + limit].decode("utf-8", "replace")


def elf(data):
    """Linux/Android program: needed libraries and imported/exported symbols."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    is64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    machine = struct.unpack_from(e + "H", data, 18)[0]
    shoff = struct.unpack_from(e + ("Q" if is64 else "I"), data, 0x28 if is64 else 0x20)[0]
    shentsize, shnum = struct.unpack_from(e + "HH", data, 0x3A if is64 else 0x2E)
    sections = []
    for i in range(min(shnum, 2000)):
        base = shoff + i * shentsize
        kind = struct.unpack_from(e + "I", data, base + 4)[0]
        if is64:
            off, size, link = struct.unpack_from(e + "QQI", data, base + 24)
        else:
            off, size, link = struct.unpack_from(e + "III", data, base + 16)
        sections.append((kind, off, size, link))
    info = {"machine": {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 243: "RISC-V", 8: "MIPS"}.get(machine, str(machine)),
            "bits": 64 if is64 else 32, "needed": [], "imports": [], "exports": []}
    for kind, off, size, link in sections:
        if link >= len(sections):
            continue
        names = sections[link][1]
        if kind == 6:  # dynamic section
            width = 16 if is64 else 8
            for p in range(off, off + min(size, 1 << 16), width):
                tag, value = struct.unpack_from(e + ("qQ" if is64 else "iI"), data, p)
                if tag == 0:
                    break
                if tag == 1:
                    info["needed"].append(_cstr(data, names + value))
        elif kind == 11:  # dynamic symbols
            width = 24 if is64 else 16
            for p in range(off + width, off + min(size, width * 20000), width):
                name = struct.unpack_from(e + "I", data, p)[0]
                section = struct.unpack_from(e + "H", data, p + (6 if is64 else 14))[0]
                if name:
                    info["exports" if section else "imports"].append(_cstr(data, names + name))
    return info


def _uleb(data, off):
    value = shift = 0
    while True:
        byte = data[off]
        off += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80 or shift > 35:
            return value, off


def dex(data, limit=60000):
    """Android code: names of the classes defined and of the methods referenced."""
    if data[:4] != b"dex\n":
        raise ValueError("not DEX")
    header = struct.unpack_from("<14I", data, 56)
    string_count, string_ids, type_count, type_ids = header[0:4]
    method_count, method_ids, class_count, class_defs = header[8:12]

    def string(i):
        off = struct.unpack_from("<I", data, string_ids + 4 * i)[0]
        _, off = _uleb(data, off)
        return _cstr(data, off)

    def type_name(i):
        name = string(struct.unpack_from("<I", data, type_ids + 4 * i)[0])
        return name[1:-1].replace("/", ".") if name.startswith("L") else name

    classes = [type_name(struct.unpack_from("<I", data, class_defs + 32 * i)[0]) for i in range(min(class_count, limit))]
    methods = []
    for i in range(min(method_count, limit)):
        owner, _, name = struct.unpack_from("<HHI", data, method_ids + 8 * i)
        methods.append(f"{type_name(owner)}.{string(name)}")
    return classes, methods


def android_manifest(data):
    """Decode Android binary XML into [(tag, {attribute: value})]."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise ValueError("not binary XML")
    strings, elements, off = [], [], 8
    while off + 8 <= len(data) and len(elements) < 5000:
        kind, head, size = struct.unpack_from("<HHI", data, off)
        if size < 8 or off + size > len(data):
            break
        if kind == 0x0001:  # string pool
            count, _, flags, start = struct.unpack_from("<IIII", data, off + 8)
            for i in range(min(count, 100000)):
                p = off + start + struct.unpack_from("<I", data, off + head + 4 * i)[0]
                if flags & 0x100:  # UTF-8: utf16 length, byte length, bytes
                    p += 2 if data[p] & 0x80 else 1
                    n = data[p]
                    if n & 0x80:
                        n, p = ((n & 0x7F) << 8) | data[p + 1], p + 1
                    strings.append(data[p + 1:p + 1 + n].decode("utf-8", "replace"))
                else:
                    n = struct.unpack_from("<H", data, p)[0]
                    if n & 0x8000:
                        n, p = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p + 2)[0], p + 2
                    strings.append(data[p + 2:p + 2 + 2 * n].decode("utf-16-le", "replace"))
        elif kind == 0x0102:  # start element
            name, start, width, count = struct.unpack_from("<IHHH", data, off + 20)
            attributes = {}
            for i in range(count):
                p = off + 16 + start + i * width
                _, key, raw, _, _, value_type, value = struct.unpack_from("<IIIHBBI", data, p)
                if key < len(strings):
                    text = strings[raw] if raw < len(strings) else strings[value] if value_type == 3 and value < len(strings) else (
                        "true" if value_type == 0x12 and value else "false" if value_type == 0x12 else str(value))
                    attributes[strings[key]] = text
            if name < len(strings):
                elements.append((strings[name], attributes))
        off += size
    return elements


def asar(data):
    """Electron archive: {path: bytes} for the files present in `data`."""
    header_size, json_size = struct.unpack_from("<I", data, 4)[0], struct.unpack_from("<I", data, 12)[0]
    tree = json.loads(data[16:16 + json_size].decode("utf-8"))
    base, files, stack = 8 + header_size, {}, [("", tree)]
    while stack:
        prefix, node = stack.pop()
        for name, child in node.get("files", {}).items():
            path = prefix + name
            if "files" in child:
                stack.append((path + "/", child))
            elif "offset" in child:
                start = base + int(child["offset"])
                files[path] = data[start:start + int(child.get("size", 0))]
    return files


def pyinstaller(data):
    """Names of the files packed inside a PyInstaller program."""
    cookie = data.rfind(b"MEI\014\013\012\013\016")
    if cookie < 0:
        raise ValueError("no PyInstaller cookie")
    _, length, toc, toc_size, python = struct.unpack_from(">8sIIiI", data, cookie)
    start = cookie + 88 - length
    off, end, names = start + toc, start + toc + toc_size, []
    while off < end and len(names) < 20000:
        size = struct.unpack_from(">I", data, off)[0]
        if size < 18:
            break
        names.append(data[off + 18:off + size].rstrip(b"\0").decode("utf-8", "replace"))
        off += size
    return python, names


def dotnet(data, image, limit=60000):
    """Names of the types and methods of a .NET program, read from its metadata (ECMA-335, part II).

    Only the first seven tables are needed: Module, TypeRef, TypeDef, FieldPtr, Field, MethodPtr, MethodDef."""
    cli = image.offset(image.dirs[14][0])
    root = image.offset(struct.unpack_from("<I", data, cli + 8)[0])
    if data[root:root + 4] != b"BSJB":
        raise ValueError("no .NET metadata")
    at = root + 16 + struct.unpack_from("<I", data, root + 12)[0]
    count = struct.unpack_from("<H", data, at + 2)[0]
    at += 4
    streams = {}
    for _ in range(min(count, 16)):
        offset, size = struct.unpack_from("<II", data, at)
        name = _cstr(data, at + 8, 32)
        streams[name] = (root + offset, size)
        at += 8 + (len(name) // 4 + 1) * 4
    tables = streams.get("#~") or streams["#-"]
    heaps = data[tables[0] + 6]
    valid = struct.unpack_from("<Q", data, tables[0] + 8)[0]
    rows, at = {}, tables[0] + 24
    for table in range(64):
        if valid >> table & 1:
            rows[table] = struct.unpack_from("<I", data, at)[0]
            at += 4
    if heaps & 0x40:
        at += 4
    string, guid, blob = (4 if heaps & bit else 2 for bit in (1, 2, 4))

    def index(table):
        return 4 if rows.get(table, 0) > 0xFFFF else 2

    def coded(tag_bits, *targets):
        return 4 if max(rows.get(t, 0) for t in targets) >= 1 << (16 - tag_bits) else 2

    width = {0: 2 + string + 3 * guid,
             1: coded(2, 0, 26, 35, 1) + 2 * string,
             2: 4 + 2 * string + coded(2, 2, 1, 27) + index(4) + index(6),
             3: index(4), 4: 2 + string + blob, 5: index(6),
             6: 8 + string + blob + index(8)}
    start = {}
    for table in range(7):
        start[table] = at
        at += rows.get(table, 0) * width[table]
    names = streams["#Strings"][0]

    def name_at(off):
        return _cstr(data, names + int.from_bytes(data[off:off + string], "little"))

    types, first_methods = [], []
    for i in range(min(rows.get(2, 0), limit)):
        row = start[2] + i * width[2]
        name, namespace = name_at(row + 4), name_at(row + 4 + string)
        types.append(f"{namespace}.{name}" if namespace else name)
        end = row + width[2]
        first_methods.append(int.from_bytes(data[end - index(6):end], "little"))
    methods, owner = [], 0
    for i in range(min(rows.get(6, 0), limit)):
        # each type owns the methods from its first one up to the next type's first one
        while owner + 1 < len(first_methods) and first_methods[owner + 1] <= i + 1:
            owner += 1
        row = start[6] + i * width[6]
        methods.append(f"{types[owner] if types else '?'}.{name_at(row + 8)}")
    return [t for t in types if t != "<Module>"], methods


PARSE_ERRORS = (ValueError, KeyError, IndexError, TypeError, OverflowError, struct.error, zlib.error, RecursionError)
