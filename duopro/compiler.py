"""Says which language, compiler, packer or installer made a Windows program.

Own rules, from how each tool leaves its trace in the file. Nothing is run.
Every label ends with the clue it rests on, in brackets.
"""
import re
import struct

# section name prefix -> packer or protector (a name in the section table, not a loose string)
PACKER_SECTIONS = {
    "UPX": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".MPRESS": "MPRESS", ".petite": "Petite",
    ".vmp": "VMProtect", ".themida": "Themida", ".winlice": "WinLicense", ".enigma": "Enigma Protector",
    ".nsp": "NsPack", "PEC2": "PECompact", ".perplex": "Perplex", ".yP": "Yoda's Protector", "MEW": "MEW",
}
RUNTIMES = {"vcruntime140": "2015 or newer", "msvcr120": "2013", "msvcr110": "2012", "msvcr100": "2010",
            "msvcr90": "2008", "msvcr80": "2005", "msvcr71": "2003", "msvbvm60": None}


def linker(data):
    """(major, minor) written by the linker."""
    try:
        base = struct.unpack_from("<I", data, 0x3C)[0]
        return data[base + 26], data[base + 27]
    except (struct.error, IndexError):
        return 0, 0


def overlay(data, image):
    """Bytes appended after the last section: where installers keep their payload."""
    end = max((s["raw"] + s["rsize"] for s in image.sections), default=len(data))
    return data[end:end + (1 << 20)]


def _version(pattern, data):
    found = re.search(pattern, data)
    return found.group(1).decode("latin1") if found else ""


def identify(data, image, imports):
    """List of labels, most specific first."""
    found = []
    dlls = [d.lower() for d in imports]
    names = [s["name"] for s in image.sections]
    head = struct.unpack_from("<I", data, 0x3C)[0] if len(data) > 0x40 else 0
    rich = b"Rich" in data[0x80:min(head, 0x1000)]
    major, minor = linker(data)

    language = False
    go = _version(rb"\xff Go buildinf:[\x00-\xff]{2,48}?(go1\.\d+(?:\.\d+)?)", data)
    # the real build-info block is 16-byte aligned; the same bytes inside a scanner's database usually are not
    buildinfo = any(m.start() % 16 == 0 for m in re.finditer(rb"\xff Go buildinf:", data))
    stripped_go = (major, minor) == (3, 0) and ".symtab" in names
    if go or stripped_go or b"\xff Go build ID: \"" in data or buildinfo:
        found.append(f"Built with {('Go ' + go[2:]) if go else 'Go'} [Go build info]")
        language = True
    if re.search(rb"/rustc/[0-9a-f]{40}|\\rustc\\[0-9a-f]{40}", data):
        found.append("Built with Rust [rustc source paths]")
        language = True
    if "CODE" in names and "BSS" in names or "DVCLAL".encode("utf-16le") in data:
        found.append("Built with Delphi or C++Builder [section layout]")
        language = True
    if "msvbvm60.dll" in dlls:
        found.append("Built with Visual Basic 6 [MSVBVM60]")
        language = True
    if image.dotnet:
        found.append("Built with .NET [CLR header]")
        language = True
    for marker, label in ((rb"NUITKA_ONEFILE", "Built with Nuitka (Python inside) [Nuitka text]"),
                          (rb"_MEIPASS", "Built with PyInstaller (Python inside) [_MEIPASS]"),
                          (rb"NODE_SEA_FUSE", "Built with Node.js [SEA fuse]")):
        if re.search(marker, data):
            found.append(label)

    if not language:
        gcc = _version(rb"GCC: \([^)\0]{0,60}\) (\d+\.\d+\.\d+)", data)
        clang = _version(rb"clang version (\d+\.\d+\.\d+)", data)
        runtime = next((r for r in RUNTIMES if any(d.startswith(r) for d in dlls)), None)
        if clang:
            found.append(f"Compiler: Clang {clang} [version text]")
        elif gcc:
            found.append(f"Compiler: GCC {gcc}, MinGW [version text]")
        elif any(d.startswith(("libgcc", "libstdc++")) for d in dlls) or major == 2 and ".bss" in names:
            found.append(f"Compiler: GCC, MinGW [linker {major}.{minor}]")
        elif runtime and RUNTIMES[runtime]:
            found.append(f"Compiler: Microsoft Visual C++ {RUNTIMES[runtime]} [{runtime}, linker {major}.{minor}]")
        elif rich:
            found.append(f"Compiler: Microsoft Visual C++ [Rich header, linker {major}.{minor}]")
        elif (major, minor) == (14, 0):
            # LLVM's lld-link writes 14.0 and, unlike Microsoft's linker, no Rich header
            found.append("Compiler: Clang/LLVM, Microsoft-compatible [linker 14.0, no Rich header]")
        else:
            found.append(f"Compiler not recognised [linker {major}.{minor}]")

    tail = overlay(data, image)
    resources = next((data[s["raw"]:s["raw"] + s["rsize"]] for s in image.sections if s["name"] == ".rsrc"), b"")
    script = rb"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA0[56]"  # AutoIt's script magic
    if re.search(script, tail) or re.search(script, resources):
        found.append("Built with AutoIt [AU3 script header]")

    packers = {}
    for name in names:
        for prefix, packer in PACKER_SECTIONS.items():
            if name.startswith(prefix):
                packers.setdefault(packer, name)
    found += [f"Packed with {p} [section {n}]" for p, n in packers.items()]

    for marker, label in ((rb"\xef\xbe\xad\xdeNullsoftInst", "Installer: NSIS"),
                          (rb"Inno Setup Setup Data|zlb\x1a", "Installer: Inno Setup"),
                          (rb";!@Install@!UTF-8!", "Installer: 7-Zip self-extractor"),
                          (rb"\ARar!\x1a\x07", "Installer: WinRAR self-extractor")):
        if re.search(marker, tail):
            found.append(f"{label} [data after the program]")
    return found
