"""What a program is able to do, and where in it that shows.

Evidence is a call to a known system function. A call proves the code is there,
not that it ever runs.
"""
import re
import struct
import zipfile

from . import dotnet, formats, java, macho, pe, signatures

# rules over "owner.method" for Java and Android
JAVA = {
    "Uses the network": r"^(java\.net\.(Socket|ServerSocket|URL|URI|HttpURLConnection|DatagramSocket)\.(<init>|openConnection|openStream|connect)|javax\.net\.ssl\.|okhttp3\.(OkHttpClient|Request\$Builder)\.|retrofit2\.|android\.webkit\.WebView\.loadUrl|org\.apache\.http\.)",
    "Reads and writes files": r"^(java\.io\.(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\.<init>|java\.nio\.file\.Files\.|android\.content\.Context\.(openFileInput|openFileOutput))",
    "Stores data in a database": r"^(android\.database\.sqlite\.|androidx\.room\.Room\.|java\.sql\.DriverManager\.)",
    "Saves settings on the device": r"^android\.content\.SharedPreferences",
    "Handles passwords or keys": r"^(android\.security\.keystore\.|java\.security\.KeyStore\.|android\.accounts\.AccountManager\.|android\.hardware\.biometrics\.|androidx\.biometric\.)",
    "Uses cryptography": r"^(javax\.crypto\.|java\.security\.(MessageDigest|Signature|KeyPairGenerator)\.)",
    "Uses the camera": r"^(android\.hardware\.Camera\.open|android\.hardware\.camera2\.CameraManager\.openCamera|androidx\.camera\.)",
    "Records audio": r"^(android\.media\.(AudioRecord\.<init>|MediaRecorder\.setAudioSource))",
    "Plays audio or video": r"^(android\.media\.(MediaPlayer|AudioTrack|ExoPlayer)\.|androidx\.media3\.|com\.google\.android\.exoplayer2\.)",
    "Reads the location": r"^(android\.location\.LocationManager\.(getLastKnownLocation|requestLocationUpdates)|com\.google\.android\.gms\.location\.)",
    "Uses Bluetooth": r"^android\.bluetooth\.",
    "Sends text messages": r"^android\.telephony\.SmsManager\.send",
    "Reads phone identity": r"^android\.telephony\.TelephonyManager\.get(DeviceId|Imei|SubscriberId|Line1Number)",
    "Reads contacts": r"^android\.provider\.ContactsContract",
    "Shows notifications": r"^(android\.app\.NotificationManager\.notify|androidx\.core\.app\.NotificationManagerCompat\.notify)",
    "Uses the clipboard": r"^android\.content\.ClipboardManager\.",
    "Starts other programs": r"^(java\.lang\.Runtime\.exec|java\.lang\.ProcessBuilder\.)",
    "Loads more code while running": r"^(dalvik\.system\.(DexClassLoader|InMemoryDexClassLoader|PathClassLoader)\.<init>|java\.lang\.System\.load)",
}
LIBRARY = ("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.", "com.google.", "okhttp3.", "okio.", "retrofit2.", "org.apache.", "org.intellij.", "org.jetbrains.",
           "android.support.", "com.squareup.", "com.bumptech.", "com.facebook.", "com.airbnb.", "com.fasterxml.", "dagger.",
           "io.reactivex.", "io.ktor.", "io.netty.", "org.greenrobot.", "org.slf4j.", "org.bouncycastle.", "coil.")


# rules over "Namespace.Type.method" for .NET
DOTNET = {
    "Uses the network": r"^System\.Net\.(Http\.HttpClient|WebClient|WebRequest|HttpWebRequest|FtpWebRequest|Mail\.SmtpClient|Sockets\.(Socket|TcpClient|TcpListener|UdpClient))\.",
    "Reads and writes files": r"^System\.IO\.(File|FileStream|StreamReader|StreamWriter|Directory|FileInfo|DirectoryInfo)\.",
    "Stores data in a database": r"^(System\.Data\.(SqlClient|SQLite|OleDb|Odbc)\.|Microsoft\.Data\.)",
    "Reads or writes the Windows registry": r"^Microsoft\.Win32\.Registry",
    "Handles passwords or keys": r"^(System\.Security\.Cryptography\.ProtectedData\.|System\.Security\.SecureString\.|Windows\.Security\.Credentials\.|System\.Net\.NetworkCredential\.)",
    "Uses cryptography": r"^System\.Security\.Cryptography\.",
    "Starts other programs": r"^System\.Diagnostics\.Process\.Start$",
    "Uses the camera": r"^Windows\.Media\.Capture\.",
    "Plays audio or video": r"^(System\.Media\.SoundPlayer\.|System\.Windows\.Media\.MediaPlayer\.)",
    "Uses the clipboard": r"^System\.Windows(\.Forms)?\.Clipboard\.",
    "Loads more code while running": r"^System\.Reflection\.Assembly\.(Load|LoadFrom|LoadFile)$",
    "Checks for a debugger": r"^System\.Diagnostics\.Debugger\.get_IsAttached$",
}
DOTNET_LIBRARY = ("System.", "Microsoft.", "Newtonsoft.", "Windows.", "Mono.", "NLog.", "log4net.", "Serilog.")


def from_classes(classes, table=JAVA, libraries=LIBRARY, own=()):
    """{ability: {"own": [(class, call)], "library": [...]}} - the app's own code is kept apart."""
    rules = {label: re.compile(pattern) for label, pattern in table.items()}
    found, memo = {}, {}
    for c in classes:
        side = "own" if c["name"].startswith(own) or not c["name"].startswith(libraries) else "library"
        for call in c.get("calls", ()):
            if call not in memo:
                memo[call] = [label for label, rule in rules.items() if rule.search(call)]
            if call.startswith("native:"):  # .NET calling a Windows library directly
                memo[call] = [label for label, pattern in signatures.CAPABILITIES.items() if re.search(pattern, call[7:])]
            for label in memo[call]:
                found.setdefault(label, {"own": [], "library": []})[side].append((c["name"], call))
    return found


def from_imports(imports):
    """The same for a Windows program: {ability: {"own": [(dll, function)]}}."""
    found = {}
    for dll, functions in imports.items():
        for function in functions:
            for label, pattern in signatures.CAPABILITIES.items():
                if re.search(pattern, function):
                    found.setdefault(label, {"own": [], "library": []})["own"].append((dll, function))
    return found


def _bytes(path):
    with open(path, "rb") as handle:
        return handle.read(256 << 20)


def _head(path):
    with open(path, "rb") as handle:
        return handle.read(8)


def classes_of(path):
    """(classes, unreadable files) of a .NET, Java or Android program."""
    try:
        return dotnet.types(_bytes(path)) if _head(path)[:2] == b"MZ" else java.read(path)
    except (ValueError, KeyError, struct.error, IndexError, zipfile.BadZipFile) as error:
        raise ValueError(str(error) or type(error).__name__)


def own_packages(path):
    """Where a Java or Android program says its own code starts: the app package or the main class."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if "AndroidManifest.xml" in names:
                for tag, attributes in formats.android_manifest(formats.read_entry(archive, "AndroidManifest.xml")):
                    if tag == "manifest" and "." in attributes.get("package", ""):
                        return (attributes["package"] + ".",)
            elif "META-INF/MANIFEST.MF" in names:
                text = formats.read_entry(archive, "META-INF/MANIFEST.MF").decode("utf-8", "replace")
                main = re.search(r"^Main-Class: *(\S+)", text, re.M)
                if main and "." in main.group(1):
                    return (main.group(1).rsplit(".", 1)[0] + ".",)
    except (OSError, zipfile.BadZipFile) + formats.PARSE_ERRORS:
        pass
    return ()


def of(path):
    """What any supported program is able to do."""
    try:
        head = _head(path)
        if macho.is_macho(head) or str(path).lower().endswith(".ipa"):
            return macho.abilities(macho.load(path)[0])
        if head[:2] == b"MZ":
            image = pe.PE(_bytes(path))
            if not image.dotnet:
                return from_imports(image.imports())
            return from_classes(classes_of(path)[0], DOTNET, DOTNET_LIBRARY, dotnet.own_roots(_bytes(path)))
        return from_classes(classes_of(path)[0], own=own_packages(path))
    except (struct.error, IndexError, KeyError, zipfile.BadZipFile) as error:
        raise ValueError(str(error) or type(error).__name__)


def to_text(found, limit=6):
    if not found:
        return "no ability recognised (this does not show the program has none)"
    lines = []
    for label in sorted(found, key=lambda k: (not found[k]["own"], k)):
        own, library = found[label]["own"], found[label]["library"]
        places = own or library
        lines.append(f"{label}  [{'own code' if own else 'only in bundled libraries'}: {len(places)} places]")
        lines += [f"    {where} -> {call}" for where, call in sorted(places)[:limit]]
    return "\n".join(lines)
