"""Knowledge base. Every entry is matched against names found inside the target."""
import json
import re

# label -> regex (case-insensitive) searched in strings, imports and file names
COMPONENTS = {
    "DWG/DXF: Open Design Alliance (ODA/Teigha)": r"\bTD_Db|TD_Root|TeighaDb|OdaMfc|Open Design Alliance|ODAFileConverter|\bTD_Ge_",
    "DWG/DXF: Autodesk RealDWG / ObjectARX": r"RealDWG|AcDbDatabase|acdb\d{2}\.dll|ObjectDBX",
    "DWG/DXF: LibreDWG": r"libredwg|dwg_read_file",
    "DWG/DXF: libdxfrw": r"libdxfrw|dxfRW|dwgR\b",
    "DWG/DXF: ACadSharp": r"ACadSharp",
    "DWG/DXF: netDxf": r"netDxf",
    "DWG/DXF: ezdxf": r"\bezdxf",
    "DWG/DXF: Aspose.CAD": r"Aspose\.CAD",
    "CAD kernel: Open CASCADE": r"TKernel\.dll|Open ?CASCADE|BRepBuilderAPI",
    "PDF: PDFium": r"pdfium|FPDF_LoadDocument",
    "PDF: MuPDF": r"mupdf|fz_open_document",
    "PDF: Poppler": r"poppler",
    "PDF: PDF.js": r"pdfjs|pdf\.worker",
    "UI: Qt": r"\bQt[56](Core|Gui|Widgets)",
    "UI: Electron": r"app\.asar|electron\.exe|Electron/\d",
    "UI: Flutter": r"flutter_windows|libflutter\.so|flutter_assets",
    "UI: React": r"react-dom|__REACT_DEVTOOLS|\breact\.production",
    "UI: React Native": r"libreactnative|index\.android\.bundle",
    "UI: Vue": r"__VUE__|vue\.runtime|data-v-app",
    "UI: Angular": r"ng-version|@angular/core",
    "UI: WPF": r"PresentationFramework",
    "UI: Windows Forms": r"System\.Windows\.Forms",
    "Engine: Unity": r"UnityPlayer|libunity\.so",
    "Graphics: Three.js": r"three\.module|THREE\.WebGLRenderer",
    "Graphics: OpenGL": r"opengl32\.dll|libGLESv",
    "Graphics: Direct3D": r"d3d(9|11|12)\.dll",
    "Data: SQLite": r"sqlite3?\.dll|SQLite format 3|sqlite3_open",
    "Network: libcurl": r"libcurl|curl_easy_",
    "Security: OpenSSL": r"OpenSSL|libcrypto|libssl",
    "Cloud: Firebase": r"firebaseio\.com|firebaseapp|com\.google\.firebase",
    "Cloud: Supabase": r"supabase\.co",
    "Cloud: AWS": r"amazonaws\.com",
    "AI: ONNX Runtime": r"onnxruntime",
    "AI: TensorFlow Lite": r"tensorflowlite|\.tflite",
    "OCR: Tesseract": r"tesseract",
}

# capability -> imported function / API names (idea popularised by capa)
CAPABILITIES = {
    "Reads and writes files": r"^(CreateFile|ReadFile|WriteFile|fopen|DeleteFile)",
    "Uses the network": r"^(WSAStartup|connect|InternetOpen|WinHttpOpen|HttpSendRequest|getaddrinfo|URLDownloadToFile)",
    "Reads or writes the Windows registry": r"^Reg(OpenKey|SetValue|QueryValue|CreateKey)",
    "Starts other programs": r"^(CreateProcess|ShellExecute|WinExec)",
    "Uses cryptography": r"^(Crypt[A-Z]|BCrypt[A-Z]|NCrypt[A-Z])",
    "Watches keyboard or mouse": r"^(SetWindowsHookEx|GetAsyncKeyState|RegisterRawInputDevices)",
    "Touches other processes' memory": r"^(WriteProcessMemory|ReadProcessMemory|CreateRemoteThread|VirtualAllocEx)",
    "Checks for a debugger": r"^(IsDebuggerPresent|CheckRemoteDebuggerPresent)",
    "Uses the clipboard": r"^(OpenClipboard|GetClipboardData|SetClipboardData)",
    "Prints": r"^(StartDoc|OpenPrinter)",
}

# same idea for Linux/Android symbol names
CAPABILITIES_UNIX = {
    "Reads and writes files": r"^(fopen|open(at)?(64)?$|unlink|rename)",
    "Uses the network": r"^(socket|connect$|getaddrinfo|curl_|SSL_connect)",
    "Starts other programs": r"^(execv|execl|fork$|posix_spawn|system$|popen)",
    "Uses cryptography": r"^(EVP_|AES_|RSA_|SHA\d)",
    "Touches other processes' memory": r"^(process_vm_|ptrace)",
}

# (label, byte marker): packers, installers and compilers (Detect It Easy style)
MARKERS = [
    ("Packed with UPX", rb"UPX!"),
    ("Installer: NSIS", rb"Nullsoft.NSIS"),
    ("Installer: Inno Setup", rb"Inno Setup"),
    ("Installer: InstallShield", rb"InstallShield"),
    ("Built with Go", rb"Go build ID:"),
    ("Built with Rust", rb"/rustc/"),
    ("Built with Delphi", rb"Borland\\Delphi|Embarcadero Delphi"),
    ("Built with PyInstaller (Python inside)", rb"_MEIPASS|PyInstaller"),
    ("Built with AutoIt", rb"AU3!EA06"),
]

# signature -> label, for files hidden inside other files (binwalk style)
EMBEDDED = [
    (rb"PK\x03\x04", "ZIP archive"), (rb"%PDF-1\.", "PDF document"),
    (rb"\x89PNG\r\n\x1a\n", "PNG image"), (rb"SQLite format 3\x00", "SQLite database"),
    (rb"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (rb"MSCF\x00\x00\x00\x00", "Cabinet archive"),
]

SECRET = re.compile(r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|\bsk-(?:ant|proj)-[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\[rn]|\s)+[A-Za-z0-9+/]{40,}|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})")
URL = re.compile(r"\bhttps?://(?:localhost|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)(?::\d+)?(?:/[^\s\"'<>\\)]*)?")
NOISE_HOSTS = ("schemas.", "www.w3.org", "ocsp.", "crl.", "digicert", "sectigo", "verisign", "globalsign", "purl.org", "ns.adobe.com", "microsoft.com/pki")


def mask(secret):
    """Never copy a credential into a report."""
    return secret[:4] + "…" + f"({len(secret)} chars, hidden)"


def load_rules(path):
    """{"label": "regular expression"} from a JSON file written by the user."""
    with open(path, encoding="utf-8") as handle:
        rules = json.load(handle)
    if not isinstance(rules, dict):
        raise ValueError("rules file must be a JSON object: {label: pattern}")
    try:
        for pattern in rules.values():
            re.compile(pattern)
    except (re.error, TypeError) as error:
        raise ValueError(f"bad pattern in rules file: {error}")
    COMPONENTS.update({f"Your rule: {label}": pattern for label, pattern in rules.items()})


def scan_strings(report, strings, where):
    text = "\n".join(strings)
    for label, pattern in COMPONENTS.items():
        if re.search(pattern, text, re.I):
            report.add("components", f"{label}  [{where}]", sure=False)
    for url in sorted({u.rstrip(".,;:") for u in URL.findall(text)}):
        if not any(noise in url for noise in NOISE_HOSTS):
            if len(report.values("addresses")) >= 80:
                report.cannot("More than 80 web addresses: the rest were left out")
                break
            report.add("addresses", url)
    for secret in sorted(set(SECRET.findall(text))):
        report.add("warnings", f"Possible exposed key in {where}: {mask(secret)}", sure=False)
    report.keep(where, strings, lambda s: SECRET.sub(lambda m: mask(m.group()), s))
