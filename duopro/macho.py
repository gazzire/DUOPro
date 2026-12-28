"""Reads iPhone and Mac programs (Mach-O, universal binaries, IPA packages). Own reader, nothing is run."""
import plistlib
import re
import struct
import zipfile

from .formats import read_entry

CPUS = {7: "x86 (32-bit Intel)", 0x01000007: "x86-64 (Intel)", 12: "ARM (32-bit)", 0x0100000C: "ARM64"}
PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 6: "Mac Catalyst", 7: "iOS simulator"}
VERSION_COMMANDS = {0x24: "macOS", 0x25: "iOS", 0x2F: "tvOS", 0x30: "watchOS"}
LOAD_DYLIB = {0x0C, 0x80000018, 0x8000001F, 0x20, 0x80000023}
MAGIC = {b"\xfe\xed\xfa\xce": (">", False), b"\xfe\xed\xfa\xcf": (">", True),
         b"\xce\xfa\xed\xfe": ("<", False), b"\xcf\xfa\xed\xfe": ("<", True)}
CAP = 200 * 1024 * 1024

# rules over imported symbol names (without the leading underscore)
ABILITIES = {
    "Uses the network": r"^(OBJC_CLASS_\$_(NSURLSession|NSURLConnection|NSURLRequest)|socket$|connect$|getaddrinfo$|nw_connection|CFStreamCreatePairWithSocket)",
    "Reads and writes files": r"^(fopen$|open$|unlink$|rename$|OBJC_CLASS_\$_NSFileManager|OBJC_CLASS_\$_NSFileHandle)",
    "Stores data in a database": r"^(sqlite3_|OBJC_CLASS_\$_NS(PersistentContainer|ManagedObjectContext))",
    "Saves settings on the device": r"^OBJC_CLASS_\$_NSUserDefaults",
    "Handles passwords or keys": r"^(SecItem|SecKeychain|OBJC_CLASS_\$_LAContext)",
    "Uses cryptography": r"^(CCCrypt|CC_(MD5|SHA)|SecKey(CreateSignature|Encrypt|Decrypt)|SecRandomCopyBytes)",
    "Uses the camera": r"^OBJC_CLASS_\$_(AVCaptureSession|UIImagePickerController|AVCaptureDevice)",
    "Records audio": r"^OBJC_CLASS_\$_AVAudioRecorder",
    "Plays audio or video": r"^OBJC_CLASS_\$_(AVPlayer|AVAudioPlayer)",
    "Reads the location": r"^OBJC_CLASS_\$_CLLocationManager",
    "Uses Bluetooth": r"^OBJC_CLASS_\$_CB(Central|Peripheral)Manager",
    "Shows notifications": r"^OBJC_CLASS_\$_UNUserNotificationCenter",
    "Reads contacts": r"^OBJC_CLASS_\$_CNContactStore",
    "Uses the clipboard": r"^OBJC_CLASS_\$_(UIPasteboard|NSPasteboard)",
    "Starts other programs": r"^(posix_spawnp?$|execv[ep]*$|system$|fork$|OBJC_CLASS_\$_NSTask)",
    "Loads more code while running": r"^dlopen$",
    "Checks for a debugger": r"^ptrace$",
}


def _cstr(data, at, limit=1024):
    end = data.find(b"\0", at, at + limit)
    return data[at:end if end >= 0 else at + limit].decode("utf-8", "replace")


def _version(number):
    return f"{number >> 16}.{number >> 8 & 0xFF}"


def is_macho(head):
    """First 8 bytes. A universal binary shares its magic with Java classes: there the next number is the version (45+)."""
    return head[:4] in MAGIC or head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8 and 0 < struct.unpack(">I", head[4:8])[0] < 30


def thin(data):
    """One architecture."""
    if data[:4] not in MAGIC:
        raise ValueError("not a Mach-O program")
    e, is64 = MAGIC[data[:4]]
    cpu, _, kind, count, _, _ = struct.unpack_from(e + "6I", data, 4)
    info = {"cpu": CPUS.get(cpu, hex(cpu)), "kind": {2: "program", 6: "library", 8: "plug-in"}.get(kind, "other"),
            "libraries": [], "imports": [], "exports": [], "objc_classes": [], "objc_methods": [],
            "platform": "", "signed": False, "encrypted": False}
    at, symbols = 32 if is64 else 28, None
    for _ in range(min(count, 2000)):
        command, size = struct.unpack_from(e + "II", data, at)
        if size < 8 or at + size > len(data):
            break
        if command in LOAD_DYLIB:
            info["libraries"].append(_cstr(data, at + struct.unpack_from(e + "I", data, at + 8)[0]))
        elif command == 2:
            symbols = struct.unpack_from(e + "4I", data, at + 8)
        elif command in (0x21, 0x2C):
            info["encrypted"] = struct.unpack_from(e + "I", data, at + 16)[0] != 0
        elif command == 0x1D:
            info["signed"] = True
        elif command == 0x32:
            platform, minimum = struct.unpack_from(e + "II", data, at + 8)
            info["platform"] = f"{PLATFORMS.get(platform, 'platform ' + str(platform))} {_version(minimum)} or newer"
        elif command in VERSION_COMMANDS:
            info["platform"] = f"{VERSION_COMMANDS[command]} {_version(struct.unpack_from(e + 'I', data, at + 8)[0])} or newer"
        elif command in (1, 0x19):  # segment: look for the Objective-C name sections
            wide = command == 0x19
            sections = struct.unpack_from(e + "I", data, at + (64 if wide else 48))[0]
            for i in range(min(sections, 200)):
                base = at + (72 if wide else 56) + i * (80 if wide else 68)
                name = data[base:base + 16].rstrip(b"\0")
                if name not in (b"__objc_classname", b"__objc_methname"):
                    continue
                length = struct.unpack_from(e + ("Q" if wide else "I"), data, base + (40 if wide else 36))[0]
                start = struct.unpack_from(e + "I", data, base + (48 if wide else 40))[0]
                words = [w.decode("utf-8", "replace") for w in data[start:start + min(length, 4 << 20)].split(b"\0") if w]
                info["objc_classes" if name == b"__objc_classname" else "objc_methods"] += words
        at += size
    if symbols:
        offset, total, strings, _ = symbols
        width = 16 if is64 else 12
        for i in range(min(total, 300000)):
            name, kind_, _, desc = struct.unpack_from(e + "IBBH", data, offset + i * width)
            if kind_ & 0xE0 or not kind_ & 1 or not name:  # debugger entries and private names
                continue
            symbol = _cstr(data, strings + name)
            symbol = symbol[1:] if symbol.startswith("_") else symbol
            if kind_ & 0x0E == 0:
                ordinal = desc >> 8
                library = info["libraries"][ordinal - 1] if 0 < ordinal <= len(info["libraries"]) else ""
                info["imports"].append((library.rsplit("/", 1)[-1], symbol))
            elif kind_ & 0x0E == 0x0E:
                info["exports"].append(symbol)
    return info


def slices(data):
    """Every architecture inside: [info]."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return [thin(data)]
    found = []
    for i in range(min(struct.unpack_from(">I", data, 4)[0], 16)):
        _, _, offset, size, _ = struct.unpack_from(">5I", data, 8 + 20 * i)
        found.append(thin(data[offset:offset + size]))
    if not found:
        raise ValueError("empty universal binary")
    return found


def ipa(path):
    """(info.plist, main program bytes) of an iPhone app package."""
    with zipfile.ZipFile(path) as archive:
        plist = next((n for n in archive.namelist() if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)), None)
        if not plist:
            raise ValueError("not an iPhone app package")
        if archive.getinfo(plist).file_size > 4 << 20:
            raise ValueError("Info.plist is too large")
        try:
            info = plistlib.loads(read_entry(archive, plist))
            main = plist.rsplit("/", 1)[0] + "/" + str(info["CFBundleExecutable"])
            if archive.getinfo(main).file_size > CAP:
                raise ValueError("program is too large")
        except (KeyError, TypeError, plistlib.InvalidFileException) as error:
            raise ValueError(f"package could not be read ({type(error).__name__})")
        return info, read_entry(archive, main)


def load(path):
    """Info of every architecture of a Mach-O file or IPA, plus the plist for an IPA."""
    with open(path, "rb") as handle:
        head = handle.read(8)
        if head[:4] == b"PK\x03\x04":
            plist, data = ipa(path)
        else:
            plist, data = None, head + handle.read(CAP)
    try:
        return slices(data), plist
    except (struct.error, IndexError) as error:
        raise ValueError(f"damaged program ({type(error).__name__})")


def abilities(found):
    result = {}
    for info in found:
        for library, symbol in info["imports"]:
            for label, pattern in ABILITIES.items():
                if re.search(pattern, symbol):
                    places = result.setdefault(label, {"own": [], "library": []})["own"]
                    if (library, symbol) not in places:
                        places.append((library, symbol))
    return result
