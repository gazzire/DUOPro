"""Lists the classes and methods inside Java (.class, JAR) and Android (DEX, APK) code.

Own readers, written from the published class file and Dalvik executable formats. Nothing is run.
"""
import struct
import zipfile

from .formats import _cstr, _uleb, read_entry

BASE = {"B": "byte", "C": "char", "D": "double", "F": "float", "I": "int", "J": "long", "S": "short", "Z": "boolean", "V": "void"}
FILE_CAP, TOTAL_CAP = 16 * 1024 * 1024, 200 * 1024 * 1024


def type_name(descriptor):
    """'[Ljava/lang/String;' -> 'java.lang.String[]'"""
    dims = len(descriptor) - len(descriptor.lstrip("["))
    name = descriptor[dims:]
    name = name[1:-1].replace("/", ".") if name.startswith("L") else BASE.get(name, name)
    return name + "[]" * dims


def signature(name, descriptor):
    """('run', '(I[B)V') -> 'void run(int, byte[])'"""
    inside, _, result = descriptor[1:].partition(")")
    arguments, i = [], 0
    while i < len(inside):
        start = i
        while i < len(inside) - 1 and inside[i] == "[":
            i += 1
        if inside[i] == "L":
            end = inside.find(";", i)
            i = end if end >= 0 else len(inside) - 1
        i += 1
        arguments.append(type_name(inside[start:i]))
    return f"{type_name(result)} {name}({', '.join(arguments)})"


def classfile(data):
    """One .class file -> {name, parent, methods, texts}."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        raise ValueError("not a class file")
    count = struct.unpack_from(">H", data, 8)[0]
    pool, at, index = {}, 10, 1
    while index < count:
        tag = data[at]
        at += 1
        if tag == 1:  # UTF-8
            size = struct.unpack_from(">H", data, at)[0]
            pool[index] = data[at + 2:at + 2 + size].decode("utf-8", "replace")
            at += 2 + size
        elif tag in (7, 8, 16, 19, 20):  # one reference
            pool[index] = (tag, struct.unpack_from(">H", data, at)[0])
            at += 2
        elif tag == 15:
            at += 3
        elif tag in (10, 11, 12):  # method, interface method, name-and-type: two references
            pool[index] = (tag, *struct.unpack_from(">HH", data, at))
            at += 4
        elif tag in (3, 4, 9, 17, 18):
            at += 4
        elif tag in (5, 6):  # long and double take two slots
            at += 8
            index += 1
        else:
            raise ValueError(f"unknown constant {tag}")
        index += 1

    def class_name(i):
        entry = pool.get(i)
        return str(pool.get(entry[1], "?")).replace("/", ".") if entry else ""

    this, parent, interfaces = struct.unpack_from(">HHH", data, at + 2)
    at += 8 + 2 * interfaces

    def members(at):
        found = []
        total = struct.unpack_from(">H", data, at)[0]
        at += 2
        for _ in range(total):
            _, name, descriptor, attributes = struct.unpack_from(">HHHH", data, at)
            at += 8
            for _ in range(attributes):
                at += 6 + struct.unpack_from(">I", data, at + 2)[0]
            found.append((pool.get(name, "?"), pool.get(descriptor, "()V")))
        return found, at

    _, at = members(at)  # fields
    methods, _ = members(at)
    texts = [str(pool.get(v[1], "")) for v in pool.values() if isinstance(v, tuple) and v[0] == 8]
    calls = set()
    for entry in pool.values():
        if isinstance(entry, tuple) and entry[0] in (10, 11):
            pair = pool.get(entry[2])
            if pair:
                calls.add(f"{class_name(entry[1])}.{pool.get(pair[1], '?')}")
    return {"name": class_name(this), "parent": class_name(parent), "calls": sorted(calls),
            "methods": [signature(n, d) for n, d in methods], "texts": texts}


# size of each Dalvik instruction in 16-bit units (opcodes not listed take 1)
SIZE = [1] * 256
for units, ranges in ((2, "02 05 08 13 15 16 19 1a 1c 1f 20 22 23 29 2d-3d 44-6d 90-af d0-e2 fe ff"),
                      (3, "03 06 09 14 17 1b 24-26 2a-2c 6e-72 74-78 fc fd"), (4, "fa fb"), (5, "18")):
    for part in ranges.split():
        low, _, high = part.partition("-")
        for opcode in range(int(low, 16), int(high or low, 16) + 1):
            SIZE[opcode] = units


def walk(data, start, units):
    """Yield (opcode, operand) for invoke and const-string in one method. Raises if the walk overruns."""
    i = 0
    while i < units:
        word = struct.unpack_from("<H", data, start + 2 * i)[0]
        opcode = word & 0xFF
        if word in (0x0100, 0x0200, 0x0300):  # switch and array tables stored inside the code
            size = struct.unpack_from("<H", data, start + 2 * i + 2)[0]
            if word == 0x0300:
                count = struct.unpack_from("<I", data, start + 2 * i + 4)[0]
                i += (count * size + 1) // 2 + 4
            else:
                i += size * (2 if word == 0x0100 else 4) + (4 if word == 0x0100 else 2)
            continue
        if i + SIZE[opcode] > units:
            raise ValueError("instruction cut short")
        if opcode in (0x1A, 0x1B):
            yield "text", struct.unpack_from("<I" if opcode == 0x1B else "<H", data, start + 2 * i + 2)[0]
        elif 0x6E <= opcode <= 0x72 or 0x74 <= opcode <= 0x78:
            yield "call", struct.unpack_from("<H", data, start + 2 * i + 2)[0]
        i += SIZE[opcode]
    if i != units:
        raise ValueError("instructions overrun the method")


def dex_classes(data, limit=60000):
    """Every class defined in a DEX file, with the methods it declares."""
    if data[:4] != b"dex\n":
        raise ValueError("not DEX")
    (string_count, string_ids, _, type_ids, _, proto_ids, _, _, method_count, method_ids,
     class_count, class_defs) = struct.unpack_from("<12I", data, 56)

    def u32(at):
        return struct.unpack_from("<I", data, at)[0]

    def string(i):
        _, at = _uleb(data, u32(string_ids + 4 * i))
        return _cstr(data, at, 4096)

    def descriptor(i):
        return string(u32(type_ids + 4 * i))

    def method(i):
        _, proto, name = struct.unpack_from("<HHI", data, method_ids + 8 * i)
        result, parameters = u32(proto_ids + 12 * proto + 4), u32(proto_ids + 12 * proto + 8)
        inside = ""
        if parameters:
            inside = "".join(descriptor(struct.unpack_from("<H", data, parameters + 4 + 2 * k)[0])
                             for k in range(min(u32(parameters), 255)))
        return signature(string(name), f"({inside}){descriptor(result)}")

    def target(i):
        owner, _, name = struct.unpack_from("<HHI", data, method_ids + 8 * i)
        return f"{type_name(descriptor(owner))}.{string(name)}"

    classes = []
    for c in range(min(class_count, limit)):
        this, _, parent, _, _, _, class_data, _ = struct.unpack_from("<8I", data, class_defs + 32 * c)
        methods, calls, texts = [], set(), {}
        if class_data:
            sizes, at = [], class_data
            for _ in range(4):
                value, at = _uleb(data, at)
                sizes.append(value)
            for _ in range(min(sizes[0] + sizes[1], 65536) * 2):  # fields: two numbers each
                _, at = _uleb(data, at)
            for count in sizes[2:]:
                index = 0
                for _ in range(min(count, 65536)):
                    step, at = _uleb(data, at)
                    _, at = _uleb(data, at)
                    code, at = _uleb(data, at)
                    index += step
                    if index < method_count:
                        methods.append(method(index))
                    if code:
                        for kind, value in walk(data, code + 16, u32(code + 12)):
                            if kind == "call" and value < method_count:
                                calls.add(target(value))
                            elif kind == "text" and value < string_count:
                                texts[string(value)] = None
        classes.append({"name": type_name(descriptor(this)),
                        "parent": type_name(descriptor(parent)) if parent != 0xFFFFFFFF else "",
                        "methods": methods, "texts": list(texts), "calls": sorted(calls)})
    return classes


def read(path):
    """Classes of a .class, .dex, JAR or APK file. Returns (classes, problems)."""
    with open(path, "rb") as handle:
        head = handle.read(4)
    classes, problems = [], 0
    if head == b"PK\x03\x04":
        spent = 0
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if not entry.filename.endswith((".class", ".dex")):
                    continue
                if entry.flag_bits & 1 or entry.file_size > FILE_CAP or spent + entry.file_size > TOTAL_CAP:
                    problems += 1
                    continue
                spent += entry.file_size
                try:
                    data = read_entry(archive, entry)
                    classes += dex_classes(data) if data[:4] == b"dex\n" else [classfile(data)]
                except (ValueError, struct.error, IndexError, KeyError, zipfile.BadZipFile):
                    problems += 1
        return classes, problems
    with open(path, "rb") as handle:
        data = handle.read(FILE_CAP * 4)
    try:
        return (dex_classes(data) if head == b"dex\n" else [classfile(data)]), 0
    except (struct.error, IndexError, KeyError) as error:
        raise ValueError(f"damaged file ({type(error).__name__})")


def to_text(classes, word="", limit=60):
    """Readable listing. With a word, only classes or methods (or texts) that contain it."""
    word = word.lower()
    shown, matched = [], 0
    for c in sorted(classes, key=lambda c: c["name"]):
        methods, texts = c["methods"], []
        if word and word not in c["name"].lower():
            methods = [m for m in methods if word in m.lower()]
            texts = [t for t in c["texts"] if word in t.lower()]
            if not methods and not texts:
                continue
        matched += 1
        if len(shown) < limit:
            lines = [f"class {c['name']}" + (f" extends {c['parent']}" if c["parent"] not in ("", "java.lang.Object") else "")]
            lines += [f"    {m}" for m in methods[:40]]
            if len(methods) > 40:
                lines.append(f"    ... {len(methods) - 40} more methods")
            lines += [f'    text: "{t[:160]}"' for t in texts[:10]]
            shown.append("\n".join(lines))
    head = f"{len(classes)} classes; {matched} match" + (f", showing {len(shown)}" if matched > len(shown) else "")
    return "\n".join([head, *shown])
