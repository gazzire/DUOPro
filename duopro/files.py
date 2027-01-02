"""Analysis of local files and installed-program folders."""
import io
import json
import os
import re
import struct
import zipfile
from pathlib import Path

from . import compiler, formats, java, macho, pe, signatures as sig
from .core import Report, entropy, extract_strings, read_capped, sha256

MEMBER_CAP = 16 * 1024 * 1024
TOTAL_CAP = 200 * 1024 * 1024


def analyze_file(path, report=None, deep=True):
    path = Path(path)
    report = report or Report(str(path))
    data = read_capped(path, report)
    if deep:
        report.add("identity", f"Size: {path.stat().st_size:,} bytes")
        report.add("identity", f"SHA-256: {sha256(path)}")
    if data[:2] == b"MZ":
        _program(report, data, path.name, deep)
    elif macho.is_macho(data[:8]):
        _apple(report, path)
    elif data[:4] == b"PK\x03\x04":
        if path.suffix.lower() == ".ipa":
            _apple(report, path)
        else:
            _package(report, path)
    elif path.suffix.lower() == ".asar":
        report.kind = "Electron archive (asar)"
        _asar(report, data, path.name)
    elif data[:4] == b"\x7fELF":
        report.kind = "Linux/Android program (ELF)"
        _elf(report, data, path.name)
    elif data[:4] == b"dex\n":
        report.kind = "Android code (DEX)"
        _dex(report, data, path.name)
    else:
        kinds = {b"%PDF": "PDF document",
                 b"AC10": "AutoCAD drawing (DWG)"}
        report.kind = kinds.get(data[:4], "data or text file")
        if data[:4] == b"AC10":
            report.add("identity", f"DWG version code: {data[:6].decode('latin1')}")
        sig.scan_strings(report, extract_strings(data), path.name)
    return report


def _apple(report, path):
    """Mach-O programs and IPA packages."""
    try:
        found, plist = macho.load(path)
    except (ValueError, zipfile.BadZipFile) as error:
        report.kind = "Apple program (Mach-O)"
        report.cannot(f"{path.name}: {error}")
        return
    first = found[0]
    report.kind = "iPhone app (IPA)" if plist is not None else f"Apple {first['kind']} (Mach-O)"
    if plist is not None:
        for key, label in (("CFBundleIdentifier", "Package"), ("CFBundleShortVersionString", "Version")):
            if plist.get(key):
                report.add("identity", f"{label}: {plist[key]}")
        for key in plist:
            if key.startswith("NS") and key.endswith("UsageDescription"):
                report.add("capabilities", "iPhone permission: " + key[2:-len("UsageDescription")])
    report.add("identity", "Runs on: " + ", ".join(sorted({i["cpu"] for i in found})))
    if first["platform"]:
        report.add("identity", f"Made for {first['platform']}")
    report.add("identity", "Carries a code signature (not validated)" if first["signed"] else "Not code signed")
    if any(i["encrypted"] for i in found):
        report.add("warnings", "The program is encrypted by the app store: only its outer structure can be read")
    for library in first["libraries"]:
        report.add("parts", library.rsplit("/", 1)[-1])
    for label in macho.abilities(found):
        report.add("capabilities", label, sure=False)
    for name in first["objc_classes"][:60]:
        report.add("names", name)
    symbols = [s for _, s in first["imports"]] + first["exports"]
    report.keep(f"{path.name} symbol", symbols)
    report.keep(f"{path.name} class", first["objc_classes"])
    report.keep(f"{path.name} method", first["objc_methods"])
    sig.scan_strings(report, symbols + first["objc_classes"] + first["libraries"], path.name)
    report.cannot("Internal logic was not decompiled")
    report.cannot("The program was never run: behaviour at run time is unknown")


def _program(report, data, name, deep):
    try:
        image = pe.PE(data)
        imports = image.imports()
        exports = image.exports()
    except (ValueError, struct.error, IndexError) as error:
        report.kind = report.kind if report.kind != "unknown" else "damaged or unusual program"
        report.cannot(f"{name}: program structure could not be read ({error})")
        sig.scan_strings(report, extract_strings(data), name)
        return
    if deep:
        report.kind = "Windows library (DLL)" if image.is_dll else "Windows program (EXE)"
        report.add("identity", image.machine)
        report.add("identity", "Has a window interface" if image.gui else "Runs in a console / no window")
        report.add("identity", "Carries a digital signature (not validated)" if image.signed else "Not digitally signed")
        if image.dotnet:
            report.add("identity", "Written for .NET: ILSpy or dnSpy can recover most of the source code")
        for s in image.sections:
            report.add("structure", f"Section {s['name']}: {s['rsize']:,} bytes, entropy {s['entropy']:.2f}")
        if any(s["entropy"] > 7.2 and s["name"] in (".text", "CODE", "UPX1") for s in image.sections):
            report.add("warnings", "Code looks compressed or encrypted: static reading will be partial", sure=False)
            report.cannot("Packed code was not unpacked")
        for label in compiler.identify(data, image, imports):
            report.add("identity", label, sure=False)
        for pattern, label in sig.EMBEDDED:
            hits = sum(1 for _ in re.finditer(pattern, data[1024:]))
            if hits:
                report.add("structure", f"Embedded {label}: {hits}x", sure=False)
        try:
            python, packed = formats.pyinstaller(data)
            report.add("identity", f"PyInstaller package, Python {python // 100}.{python % 100}, {len(packed)} items")
            report.keep(f"{name} packed", packed)
            for item in [n for n in packed if n.endswith((".py", ".pyc")) or "." not in n][:60]:
                report.add("names", item)
        except formats.PARSE_ERRORS:
            pass
        if image.dotnet:
            _dotnet(report, data, image, name)
        report.cannot("Internal logic was not decompiled (use Ghidra or ILSpy for that)")
        report.cannot("The program was never run: behaviour at run time is unknown")
    if image.dotnet and not deep:
        _dotnet(report, data, image, name)
    for dll, functions in imports.items():
        if deep:
            report.add("parts", f"{dll} ({len(functions)} functions)")
        report.keep(f"{name} imports {dll}", functions)
        for function in functions:
            for capability, pattern in sig.CAPABILITIES.items():
                if re.search(pattern, function):
                    report.add("capabilities", capability, sure=False, where=f"{name}: {dll} {function}")
    if exports:
        if deep:
            report.add("structure", f"Offers {len(exports)} functions to other programs")
        report.keep(f"{name} exports", exports)
    sig.scan_strings(report, extract_strings(data) + list(imports), name)


def _package(report, path):
    """APK, JAR, Office, plain ZIP... (the job Apktool/JADX start with)."""
    with zipfile.ZipFile(path) as archive:
        entries = [e for e in archive.infolist() if not e.is_dir()]
        names = [e.filename for e in entries]
        apk = "AndroidManifest.xml" in names
        report.kind = "Android app (APK)" if apk else "Java archive (JAR)" if path.suffix.lower() == ".jar" else "ZIP package"
        report.add("identity", f"{len(entries)} files inside")
        sig.scan_strings(report, names, "file list")
        spent = 0
        java_classes = []
        wanted = re.compile(r"(AndroidManifest\.xml|\.(class|dex|so|json|js|xml|properties|txt|dll|exe))$", re.I)
        others = sum(1 for e in entries if not wanted.search(e.filename))
        if others:
            report.cannot(f"{others} files of other types (images, media and the like) were not opened")
        for entry in entries:
            if not wanted.search(entry.filename):
                continue
            if entry.flag_bits & 1:
                report.cannot("Password-protected entries were not opened")
                continue
            if entry.file_size > MEMBER_CAP or spent + entry.file_size > TOTAL_CAP:
                report.cannot("Some large entries inside the package were skipped")
                continue
            try:
                data = formats.read_entry(archive, entry)
            except ValueError as error:
                report.cannot(f"A damaged entry inside the package was skipped: {entry.filename[:80]}")
                continue
            spent += len(data)
            if entry.filename == "AndroidManifest.xml":
                _manifest(report, data)
            if data[:4] == b"dex\n":
                _dex(report, data, entry.filename)
            if entry.filename.endswith(".class"):
                try:
                    found = java.classfile(data)
                except formats.PARSE_ERRORS:
                    report.cannot("Some Java classes could not be read")
                    continue
                java_classes.append(found["name"])
                report.keep("Java method", [f"{found['name']}.{m}" for m in found["methods"]])
                sig.scan_strings(report, found["texts"], entry.filename)
                continue
            if entry.filename == "AndroidManifest.xml":
                for item in sorted(set(extract_strings(data, 4))):
                    if item.startswith("android.permission."):
                        report.add("capabilities", "Android permission: " + item.split(".")[-1], where=entry.filename)
            sig.scan_strings(report, extract_strings(data, 6), entry.filename)
        if java_classes:
            report.add("identity", f"{len(java_classes)} Java classes")
            report.keep("Java class", java_classes)
            _packages(report, {c.rsplit(".", 1)[0] for c in java_classes if "." in c})
            sig.scan_strings(report, java_classes, "Java classes")
        for abi in sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") > 1}):
            report.add("identity", f"Native code for {abi}")
        if apk:
            report.cannot("DEX code was not decompiled back to Java (use JADX for that)")


def _dotnet(report, data, image, where):
    try:
        types, methods = formats.dotnet(data, image)
    except formats.PARSE_ERRORS as error:
        report.cannot(f"{where}: .NET names could not be read ({error})")
        return
    report.add("identity", f"{where}: {len(types)} .NET types, {len(methods)} methods")
    report.keep(f"{where} type", types)
    report.keep(f"{where} method", methods)
    _packages(report, {t.rsplit(".", 1)[0] for t in types if "." in t})
    sig.scan_strings(report, types, where)


def _packages(report, found, shown=40):
    found = sorted(found)
    for package in found[:shown]:
        report.add("names", f"code package: {package}")
    if len(found) > shown:
        report.cannot(f"{len(found) - shown} more code packages were left out of the list")


def _manifest(report, data):
    try:
        elements = formats.android_manifest(data)
    except formats.PARSE_ERRORS:
        return
    for tag, attributes in elements:
        name = attributes.get("name", "")
        if tag == "manifest":
            report.add("identity", f"Package: {attributes.get('package', '?')}")
            if attributes.get("versionName"):
                report.add("identity", f"Version: {attributes['versionName']}")
        elif tag == "uses-sdk" and attributes.get("targetSdkVersion"):
            report.add("identity", f"Targets Android API {attributes['targetSdkVersion']}")
        elif tag == "uses-permission" and name:
            report.add("capabilities", "Android permission: " + name.split(".")[-1])
        elif tag in ("activity", "service", "receiver", "provider") and name:
            report.add("names", f"{tag}: {name}")
        elif tag == "application" and attributes.get("debuggable") == "true":
            report.add("warnings", "The app is marked as debuggable")


def _dex(report, data, where):
    try:
        classes, methods = formats.dex(data)
    except formats.PARSE_ERRORS as error:
        report.cannot(f"{where}: program structure could not be read ({error})")
        return
    report.add("identity", f"{where}: {len(classes)} classes")
    report.keep(f"{where} class", classes)
    report.keep(f"{where} method", methods)
    packages = sorted({c.rsplit(".", 2)[0] if c.count(".") > 2 else c.rsplit(".", 1)[0] for c in classes if "." in c})
    _packages(report, packages)
    sig.scan_strings(report, classes, where)


def _elf(report, data, name):
    try:
        info = formats.elf(data)
    except formats.PARSE_ERRORS as error:
        report.cannot(f"{name}: program structure could not be read ({error})")
    else:
        report.add("identity", f"{info['bits']}-bit ({info['machine']})")
        for library in info["needed"]:
            report.add("parts", library)
        report.keep(f"{name} imports", info["imports"])
        report.keep(f"{name} exports", info["exports"])
        for function in info["imports"]:
            for capability, pattern in sig.CAPABILITIES_UNIX.items():
                if re.search(pattern, function):
                    report.add("capabilities", capability, sure=False, where=f"{name}: {function}")
        report.cannot("Internal logic was not decompiled (use Ghidra or ILSpy for that)")
    sig.scan_strings(report, extract_strings(data), name)


def _asar(report, data, name):
    try:
        files = formats.asar(data)
    except formats.PARSE_ERRORS as error:
        report.cannot(f"{name}: program structure could not be read ({error})")
        return
    report.add("identity", f"{len(files)} files inside")
    sig.scan_strings(report, list(files), "file list")
    spent = 0
    for inner, content in files.items():
        if inner.endswith("package.json") and inner.count("/") == 0:
            for dependency in _dependencies(content):
                report.add("parts", dependency)
        if inner.endswith((".js", ".json", ".html")) and "node_modules/" not in inner and spent < TOTAL_CAP // 4:
            spent += len(content)
            sig.scan_strings(report, extract_strings(content), inner)
    report.cannot("Libraries inside node_modules were listed but not read")


def _dependencies(content):
    try:
        return sorted(json.loads(content).get("dependencies", {}))
    except (ValueError, AttributeError):
        return []


def analyze_folder(path, limit=400):
    path = Path(path)
    report = Report(str(path), "program folder")
    binaries = []
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            total += 1
            full = Path(root) / name
            if full.suffix.lower() in (".exe", ".dll", ".asar", ".jar", ".js", ".json", ".apk"):
                binaries.append(full)
    report.add("identity", f"{total} files in the folder")
    if total > len(binaries):
        report.cannot(f"{total - len(binaries)} files of other types (images, media and the like) were not opened")
    sig.scan_strings(report, [f.name for f in binaries], "file names")
    binaries.sort(key=lambda f: (f.suffix.lower() != ".exe", str(f).lower()))
    if len(binaries) > limit:
        report.cannot(f"Only {limit} of {len(binaries)} program files were opened")
    spent = 0
    for item in binaries[:limit]:
        try:
            size = item.stat().st_size
            if spent + min(size, MEMBER_CAP) > TOTAL_CAP * 3:
                report.cannot("Folder is very large: reading stopped early")
                break
            with item.open("rb") as handle:
                data = handle.read(MEMBER_CAP)
            spent += len(data)
            relative = str(item.relative_to(path))
            if size > len(data):
                report.cannot(f"{relative}: only the first 16 MB were read")
            if data[:2] == b"MZ":
                report.add("parts", relative)
                _program(report, data, relative, deep=False)
            else:
                sig.scan_strings(report, extract_strings(data), relative)
        except OSError as error:
            report.cannot(f"{item.name}: could not be opened ({error.strerror})")
    report.cannot("The program was never run: behaviour at run time is unknown")
    return report
