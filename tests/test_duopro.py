import io
import json
import struct
import sys
import tempfile
from unittest import mock
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

from duopro import alexandria, catalog, cli, formats, hunt, judge, mcp, render, server, signatures, web
from duopro.core import Report, analyze, entropy, extract_strings


class Basics(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_entropy(self):
        self.assertEqual(entropy(b"aaaa"), 0)
        self.assertAlmostEqual(entropy(bytes(range(256))), 8)

    def test_strings_ascii_and_utf16(self):
        data = b"\x00hello world\x00" + "wide text".encode("utf-16-le")
        found = extract_strings(data)
        self.assertIn("hello world", found)
        self.assertTrue(any("wide text" in s for s in found))

    def test_secrets_are_never_copied(self):
        key = "AKIA" + "A" * 16
        report = Report("x")
        report.wanted = "key"
        signatures.scan_strings(report, [f"key={key}"], "a.txt")
        self.assertTrue(report.find("key"))
        self.assertNotIn(key, json.dumps(report.to_dict()) + str(report.find("key")))
        self.assertTrue(report.values("warnings"))

    def test_css_class_is_not_a_key(self):
        report = Report("x")
        signatures.scan_strings(report, ["class=sk-loading-placeholder-animated-row"], "a.js")
        self.assertFalse(report.values("warnings"))

    def test_first_page_title_only(self):
        page = web.Page()
        page.feed("<title>Home</title><svg><title>Logo</title></svg>")
        self.assertEqual(page.title, "Home")

    def test_apk(self):
        path = self.dir / "app.apk"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("AndroidManifest.xml", "x\0android.permission.CAMERA\0")
            z.writestr("classes.dex", "libredwg https://api.example.com/v1")
        report = analyze(str(path))
        self.assertEqual(report.kind, "Android app (APK)")
        self.assertIn("Android permission: CAMERA", report.values("capabilities"))
        self.assertTrue(any("LibreDWG" in c for c in report.values("components")))
        self.assertIn("https://api.example.com/v1", report.values("addresses"))

    def test_folder_and_compare(self):
        for name, text in (("a", "pdfium"), ("b", "mupdf")):
            (self.dir / name).mkdir()
            (self.dir / name / "main.js").write_text(text)
        out = render.compare(analyze(str(self.dir / "a")), analyze(str(self.dir / "b")))
        self.assertIn("PDFium", out)
        self.assertIn("MuPDF", out)

    def test_broken_program_does_not_crash(self):
        path = self.dir / "bad.exe"
        path.write_bytes(b"MZ" + b"\xff" * 100)
        self.assertTrue(analyze(str(path)).blind)

    def test_html_escapes_target_content(self):
        report = Report("<script>")
        report.add("identity", "<img src=x>")
        self.assertNotIn("<img", render.to_html(report))
        self.assertNotIn("\x1b", render.to_text(Report("\x1b[2J")))

    def test_portuguese_report(self):
        report = Report("x", "website")
        report.add("capabilities", "Uses the network")
        out = render.to_text(report, "pt")
        self.assertIn("Usa a internet ou a rede", out)
        self.assertIn("Tipo: site", out)

    def test_missing_target(self):
        self.assertEqual(cli.main([str(self.dir / "nothing")]), 1)

    @unittest.skipUnless(sys.platform == "win32", "needs a Windows program")
    def test_real_windows_program(self):
        report = analyze(sys.executable)
        self.assertIn("Windows program", report.kind)
        self.assertTrue(report.values("parts"))


def tiny_elf():
    """64-bit ELF with one needed library and one imported function."""
    names = b"\0libc.so.6\0socket\0"
    dynamic = struct.pack("<qQqQ", 1, 1, 0, 0)
    symbols = bytes(24) + struct.pack("<IBBHQQ", 11, 0x12, 0, 0, 0, 0)
    body = names + dynamic + symbols
    start = 64
    sections = [(0, 0, 0, 0), (3, start, len(names), 0), (6, start + len(names), len(dynamic), 1),
                (11, start + len(names) + len(dynamic), len(symbols), 1)]
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", header, 18, 62)
    struct.pack_into("<Q", header, 0x28, start + len(body))
    struct.pack_into("<HH", header, 0x3A, 64, len(sections))
    table = b"".join(struct.pack("<IIQQQQIIQQ", 0, kind, 0, 0, off, size, link, 0, 0, 0) for kind, off, size, link in sections)
    return bytes(header) + body + table


class Formats(unittest.TestCase):
    def test_elf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "lib.so"
            path.write_bytes(tiny_elf())
            report = analyze(str(path))
        self.assertIn("libc.so.6", report.values("parts"))
        self.assertIn("Uses the network", report.values("capabilities"))

    def test_asar(self):
        header = json.dumps({"files": {"package.json": {"offset": "0", "size": 28}}}).encode()
        body = b'{"dependencies":{"pdfium":1}}'[:28]
        data = struct.pack("<IIII", 4, len(header) + 8, len(header) + 4, len(header)) + header + body
        self.assertEqual(formats.asar(data)["package.json"], body)

    def test_pyinstaller(self):
        entry = struct.pack(">IIIIBc", 24, 0, 0, 0, 0, b"s") + b"main\0\0"
        cookie = struct.pack(">8sIIiI", b"MEI\014\013\012\013\016", len(entry) + 88, 0, len(entry), 312) + bytes(64)
        self.assertEqual(formats.pyinstaller(b"MZ" + entry + cookie), (312, ["main"]))

    def test_damaged_files_do_not_crash(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, head in (("a.so", b"\x7fELF"), ("a.dex", b"dex\n"), ("a.asar", b"\x04\0\0\0")):
                path = Path(folder) / name
                path.write_bytes(head + b"\xff" * 200)
                self.assertTrue(analyze(str(path)).blind, name)

    def test_pem_header_alone_is_not_a_key(self):
        report = Report("x")
        signatures.scan_strings(report, ["-----BEGIN RSA PRIVATE KEY-----", "parser"], "a.js")
        self.assertFalse(report.values("warnings"))
        signatures.scan_strings(report, ["-----BEGIN RSA PRIVATE KEY-----", "A" * 64], "b.pem")
        self.assertTrue(report.values("warnings"))

    def test_user_rules(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.json"
            path.write_text('{"mine": "zebra[0-9]+"}')
            signatures.load_rules(path)
        report = Report("x")
        signatures.scan_strings(report, ["zebra42"], "a")
        signatures.COMPONENTS.pop("Your rule: mine")
        self.assertIn("Your rule: mine  [a]", report.values("components"))

    def test_function_map(self):
        from duopro import roadmap
        rows = roadmap.build()
        self.assertEqual(len(rows), len(roadmap.FUNCTIONS))
        self.assertTrue(all(count > 0 for _, count, _, _, _ in rows))

    def test_map_matches_what_exists(self):
        from duopro import roadmap
        level = {name: state for name, _, state, _ in roadmap.FUNCTIONS}
        for name in ("iOS e macOS", "Java", "Rede e protocolos"):
            self.assertEqual(level[name], "parte")

    def test_catalog(self):
        total, rows = catalog.search("ghidra")
        self.assertGreater(total, 1)
        self.assertEqual(rows[0][0], "NationalSecurityAgency/ghidra")


class Assistant(unittest.TestCase):
    def test_mcp_conversation(self):
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                 {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "find_tool", "arguments": {"word": "ghidra"}}},
                 {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                  "params": {"name": "inspect", "arguments": {"target": "does-not-exist"}}}]
        sink = io.BytesIO()
        mcp.serve([json.dumps(x).encode() for x in lines] + [b"not json"], sink)
        replies = [json.loads(x) for x in sink.getvalue().splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2, 3, 4, None])
        self.assertEqual([t["name"] for t in replies[1]["result"]["tools"]], ["inspect", "compare", "decompile", "abilities", "classes", "review", "find_tool"])
        self.assertIn("ghidra", replies[2]["result"]["content"][0]["text"])
        self.assertTrue(replies[3]["result"]["isError"])


@unittest.skipUnless(sys.platform == "win32", "needs a .NET program shipped with Windows")
class DotNet(unittest.TestCase):
    PATH = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Xml.dll")

    def test_reads_types_and_methods(self):
        if not self.PATH.exists():
            self.skipTest("no .NET Framework")
        report = analyze(str(self.PATH), "XmlDocument.Load")
        self.assertTrue(any("System.Xml.XmlDocument.Load" in value for _, value in report.find("XmlDocument.Load")))
        self.assertTrue(any(".NET types" in text for text in report.values("identity")))


class Decompiler(unittest.TestCase):
    def test_explains_when_ghidra_is_missing(self):
        from duopro import ghidra
        with mock.patch.object(ghidra, "locate", return_value=None):
            with self.assertRaisesRegex(ValueError, "Ghidra not found"):
                ghidra.decompile(__file__)


class Rea(unittest.TestCase):
    def test_detects_registration(self):
        from duopro import tools
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tools.shutil, "which", return_value=None):
            config = Path(folder, "claude.json")
            self.assertFalse(tools.rea_ready(config))
            config.write_text('{"mcpServers": {"rea": {}}}', encoding="utf-8")
            self.assertTrue(tools.rea_ready(config))


class Compiler(unittest.TestCase):
    """Each clue on its own, with a stand-in for the parsed program."""

    def ask(self, data=b"", sections=(".text",), dlls=(), dotnet=False):
        from types import SimpleNamespace
        from duopro import compiler
        head = bytearray(b"MZ" + bytes(510))
        head[0x3C] = 0x80
        image = SimpleNamespace(dotnet=dotnet, sections=[{"name": n, "raw": 0, "rsize": 512} for n in sections])
        return " | ".join(compiler.identify(bytes(head) + data, image, {d: [] for d in dlls}))

    def test_languages(self):
        self.assertIn("Go 1.22.3", self.ask(b"\xff Go buildinf:\x08\x02" + bytes(16) + b"go1.22.3"))
        self.assertIn("Rust", self.ask(b"/rustc/" + b"a" * 40))
        self.assertIn("GCC 13.2.0", self.ask(b"GCC: (GNU) 13.2.0"))
        self.assertIn("2015 or newer", self.ask(dlls=["VCRUNTIME140.dll"]))

    def test_packer_needs_a_section_not_a_word(self):
        self.assertIn("Packed with UPX", self.ask(sections=["UPX0", "UPX1"]))
        self.assertNotIn("Packed", self.ask(b"this tool detects UPX! and .vmp0"))

    def test_installer_is_read_after_the_program(self):
        self.assertIn("Installer: NSIS", self.ask(b"\xef\xbe\xad\xdeNullsoftInst"))


class JavaCode(unittest.TestCase):
    def test_signature(self):
        from duopro import java
        self.assertEqual(java.signature("run", "(I[BLjava/lang/String;)V"), "void run(int, byte[], java.lang.String)")

    def test_reads_a_class_file(self):
        from duopro import java
        utf = lambda s: b"\x01" + struct.pack(">H", len(s)) + s.encode()
        ref = lambda tag, i: bytes([tag]) + struct.pack(">H", i)
        pool = [utf("a/Hello"), ref(7, 1), utf("java/lang/Object"), ref(7, 3), utf("greet"), utf("()V"), utf("oi"), ref(8, 7)]
        data = (b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 52, len(pool) + 1) + b"".join(pool)
                + struct.pack(">HHHH", 1, 2, 4, 0) + struct.pack(">H", 0) + struct.pack(">HHHHH", 1, 1, 5, 6, 0))
        found = java.classfile(data)
        self.assertEqual((found["name"], found["methods"], found["texts"]), ("a.Hello", ["void greet()"], ["oi"]))
        self.assertIn("class a.Hello", java.to_text([found], "greet"))


class Abilities(unittest.TestCase):
    def test_own_code_is_kept_apart_from_libraries(self):
        from duopro import abilities
        found = abilities.from_classes([
            {"name": "br.app.Main", "calls": ["java.net.URL.openConnection", "java.lang.String.length"]},
            {"name": "androidx.core.Helper", "calls": ["android.bluetooth.BluetoothAdapter.enable"]}])
        self.assertEqual(found["Uses the network"]["own"], [("br.app.Main", "java.net.URL.openConnection")])
        self.assertEqual(found["Uses Bluetooth"]["own"], [])
        self.assertIn("only in bundled libraries", abilities.to_text(found))

    def test_dalvik_walk_finds_calls_and_refuses_overrun(self):
        from duopro import java
        code = struct.pack("<8H", 0x001A, 5, 0x0071, 7, 0, 0x000E, 0x0000, 0x0000)  # const-string, invoke-static, return, nop, nop
        self.assertEqual(list(java.walk(code, 0, 8)), [("text", 5), ("call", 7)])
        with self.assertRaises(ValueError):
            list(java.walk(struct.pack("<H", 0x0071), 0, 1))


class DotNetCode(unittest.TestCase):
    def test_il_walk_and_rules(self):
        from duopro import abilities, dotnet
        code = bytes([0x72]) + struct.pack("<I", 0x70000001) + bytes([0x28]) + struct.pack("<I", 0x0A000002) + bytes([0x2A])
        self.assertEqual(list(dotnet.walk(code)), [("text", 0x70000001), ("call", 0x0A000002)])
        with self.assertRaises(ValueError):
            list(dotnet.walk(bytes([0x28, 1])))
        found = abilities.from_classes([{"name": "App.Main", "calls": ["System.Net.WebClient.DownloadString", "native:CreateProcessW"]}],
                                       abilities.DOTNET, abilities.DOTNET_LIBRARY)
        self.assertEqual(sorted(found), ["Starts other programs", "Uses the network"])


def tiny_macho():
    """One ARM64 program that imports _ptrace from one library."""
    name = b"/usr/lib/libSystem.B.dylib\0".ljust(32, b"\0")
    dylib = struct.pack("<6I", 0x0C, 24 + len(name), 24, 0, 0, 0) + name
    build = struct.pack("<6I", 0x32, 24, 2, 15 << 16, 0, 0)
    start = 32 + len(dylib) + len(build) + 24
    strings = b"\0_ptrace\0"
    symtab = struct.pack("<6I", 2, 24, start, 1, start + 16, len(strings))
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(dylib) + len(build) + 24, 0, 0)
    return header + dylib + build + symtab + struct.pack("<IBBHQ", 1, 1, 0, 1 << 8, 0) + strings


class Apple(unittest.TestCase):
    def test_reads_program_and_package(self):
        import plistlib
        from duopro import macho
        info = macho.thin(tiny_macho())
        self.assertEqual((info["cpu"], info["platform"], info["imports"]),
                         ("ARM64", "iOS 15.0 or newer", [("libSystem.B.dylib", "ptrace")]))
        self.assertIn("Checks for a debugger", macho.abilities([info]))
        self.assertFalse(macho.is_macho(bytes.fromhex("cafebabe00000034")))  # a Java class
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a.ipa")
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("Payload/A.app/Info.plist", plistlib.dumps(
                    {"CFBundleExecutable": "A", "CFBundleIdentifier": "br.teste.a", "NSCameraUsageDescription": "foto"}))
                z.writestr("Payload/A.app/A", tiny_macho())
            report = analyze(str(path))
        self.assertEqual(report.kind, "iPhone app (IPA)")
        self.assertIn("iPhone permission: Camera", report.values("capabilities"))


class DamagedPackage(unittest.TestCase):
    def test_broken_entry_is_skipped_not_fatal(self):
        from duopro import java
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a.jar")
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("A.class", b"\xca\xfe\xba\xbe" + bytes(range(256)) * 20)
                z.writestr("note.txt", "ok")
            data = bytearray(path.read_bytes())
            data[40:60] = b"\xff" * 20  # inside the first compressed entry
            path.write_bytes(data)
            analyze(str(path))  # must not raise
            self.assertEqual(java.read(str(path)), ([], 1))


class OwnCode(unittest.TestCase):
    def test_own_package_wins_over_library_prefix(self):
        from duopro import abilities
        classes = [{"name": "com.google.meu.Tela", "calls": ["java.net.URL.openConnection"]},
                   {"name": "okhttp3.Call", "calls": ["java.net.URL.openConnection"]}]
        found = abilities.from_classes(classes, own=("com.google.meu.",))["Uses the network"]
        self.assertEqual(([c for c, _ in found["own"]], [c for c, _ in found["library"]]), (["com.google.meu.Tela"], ["okhttp3.Call"]))


class CloneSheet(unittest.TestCase):
    def test_rules_have_their_own_group(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, rules=["so apaga depois de confirmar"])
            self.assertIn("## Regras", clone.to_text(sheet))

    def test_stored_data_has_its_own_group(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, data=["preco de cada produto"])
            self.assertIn("## Dados que guarda", clone.to_text(sheet))

    def test_items_say_where_they_were_seen(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, functions=["busca por nome"], wishes=["tela escura"], where="tela inicial")
            text = clone.to_text(sheet)
            self.assertIn("busca por nome (visto em: tela inicial)", text)
            self.assertNotIn("tela escura (visto", text)

    def test_report_is_one_safe_page(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, functions=["<script>alert(1)</script>"])
            page = clone.report(folder).read_text(encoding="utf-8")
            self.assertIn("&lt;script&gt;", page)
            self.assertNotIn("<script>", page)

    def test_personal_data_stays_out(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, functions=["cliente ana@exemplo.com (31) 99999-1234 CPF 123.456.789-09",
                                                       "frete gratis acima de R$ 100"], where="https://loja.exemplo/p?token=abc")
            text = clone.to_text(sheet)
            for secret in ("ana@", "99999", "123.456", "token=abc"):
                self.assertNotIn(secret, text)
            self.assertIn("R$ 100", text)

    def test_barriers_do_not_count_in_the_score(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, functions=["busca"], barriers=["pagamento precisa de contrato"])
            clone.mark(sheet, "1=feito")
            self.assertEqual(clone.percent(sheet), 100)
            self.assertIn("## O que pode barrar o seu app", clone.to_text(sheet))

    def test_each_screen_state_is_an_item(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, new = clone.create(folder, screens=["Lista=vazia, com itens, erro", "Entrada"])
            self.assertEqual(new, 4)
            self.assertIn("Lista (erro)", clone.to_text(sheet))

    def test_flow_keeps_the_order_of_steps(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, flows=["Comprar: abrir > escolher > pagar"])
            self.assertIn("Comprar: 1) abrir 2) escolher 3) pagar", clone.to_text(sheet))
            with self.assertRaises(ValueError):
                clone.create(folder, flows=["sem passos"])

    def test_style_is_reference_with_color_squares(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, functions=["busca"], styles=["fundo #1a2b3c"])
            clone.mark(sheet, "1=feito")
            self.assertEqual(clone.percent(sheet), 100)
            self.assertIn("background:#1a2b3c", clone.to_html(sheet))

    def test_checklist_has_one_test_per_item(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, rules=["apaga so depois de confirmar"], barriers=["contrato"])
            text = clone.checklist(folder).read_text(encoding="utf-8")
            self.assertIn("Testar: apaga so depois de confirmar", text)
            self.assertNotIn("contrato", text)

    def test_guide_puts_barriers_first_and_skips_done(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, functions=["busca", "exporta"], barriers=["precisa contrato"])
            clone.score(folder, ["1=feito"])
            text = clone.guide(folder).read_text(encoding="utf-8")
            self.assertLess(text.index("precisa contrato"), text.index("exporta"))
            self.assertNotIn("busca", text)

    def test_appstore_sends_only_number_and_country(self):
        from duopro import appstore
        asked = []

        def get(url):
            asked.append(url)
            return json.dumps({"results": [{"trackName": "Lista\x1b", "formattedPrice": "Grátis",
                                            "description": "fale com a@b.com"}]}).encode()

        text = appstore.report("https://apps.apple.com/br/app/x/id123456789?uo=4", get=get)
        self.assertEqual(asked, ["https://itunes.apple.com/lookup?id=123456789&country=br"])
        self.assertIn("Preço: Grátis", text)
        self.assertNotIn("a@b.com", text)
        self.assertNotIn("\x1b", text)
        for bad in ("abc", "123456&x=1"):
            with self.assertRaises(ValueError):
                appstore.app_id(bad)
        with self.assertRaises(ValueError):
            appstore.report("123456789", get=lambda url: b'{"results": []}')

    def test_playstore_reads_the_published_data(self):
        from duopro import appstore
        asked = []
        data = {"@type": "SoftwareApplication", "name": "Lista", "offers": [{"price": "0"}],
                "aggregateRating": {"ratingValue": "4.25", "ratingCount": "10"}, "description": "a &amp; b"}

        def get(url):
            asked.append(url)
            return f'<script type="application/ld+json" nonce="x">{json.dumps(data)}</script>'.encode()

        text = appstore.play_report("https://play.google.com/store/apps/details?id=com.exemplo.lista&utm=1", get=get)
        self.assertEqual(asked, ["https://play.google.com/store/apps/details?id=com.exemplo.lista&hl=pt-BR&gl=BR"])
        for part in ("# Lista", "Preço: Grátis", "(10 avaliações)", "a & b", "details?id=com.exemplo.lista"):
            self.assertIn(part, text)
        with self.assertRaises(ValueError):
            appstore.play_id("x; rm")
        with self.assertRaises(ValueError):
            appstore.play_report("com.exemplo.lista", get=lambda url: b"<html></html>")

    def test_app_search_encodes_the_words(self):
        from duopro import appstore
        asked = []

        def get(url):
            asked.append(url)
            return json.dumps({"results": [{"trackId": 1, "trackName": "A", "formattedPrice": "Grátis"}]}).encode()

        self.assertIn("- 1: A | Grátis | sem nota", appstore.search("lista de compras&x=1", get=get))
        self.assertIn("term=lista+de+compras%26x%3D1&country=br", asked[0])

    def test_complaints_keep_low_ratings_without_names(self):
        from duopro import appstore
        entry = lambda rating, text: {"im:rating": {"label": rating}, "content": {"label": text},
                                      "title": {"label": "t"}, "author": {"name": {"label": "Fulano"}}}
        feed = {"feed": {"entry": [entry("1", "trava\nsempre"), entry("5", "ótimo")]}}
        text = appstore.complaints("123456789", get=lambda url: json.dumps(feed).encode())
        self.assertIn("1 de 2", text)
        self.assertIn("trava sempre", text)
        self.assertNotIn("Fulano", text)
        self.assertNotIn("ótimo", text)
        self.assertIn("não devolveu", appstore.complaints("123456789", get=lambda url: b'{"feed": {}}'))

    def test_wishes_have_their_own_group(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, wishes=["tela escura"])
            self.assertIn("## Do meu jeito", clone.to_text(sheet))

    def test_score_rounds(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, functions=["a", "b", "c"])
            self.assertIn("Placar: 1 de 3 feitos (33%)", clone.score(folder, ["1=feito"]))
            sheet, _ = clone.create(folder, functions=["a"])
            self.assertEqual(sheet["items"][0]["state"], "feito")
            with self.assertRaises(ValueError):
                clone.score(folder, ["9=feito"])

    def test_sheet_only_grows(self):
        from duopro import clone
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, functions=["abrir arquivo"])
            sheet, new = clone.create(folder, functions=["Abrir  Arquivo", "salvar"])
            self.assertEqual((new, [i["text"] for i in sheet["items"]]), (1, ["abrir arquivo", "salvar"]))
            self.assertIn("] 2. salvar", Path(folder, "FICHA.md").read_text(encoding="utf-8"))


def pcap(*packets):
    body = b"".join(struct.pack("<4I", 0, 0, len(p), len(p)) + p for p in packets)
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + body


class Network(unittest.TestCase):
    def read(self, data, function):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "c.pcap")
            path.write_bytes(data)
            return function(str(path))

    def test_pcapng_capture(self):
        from duopro import net

        def block(kind, body):
            body += b"\0" * (-len(body) % 4)
            return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
        data = (block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0))
                + block(6, struct.pack("<5I", 0, 0, 0, 5, 5) + b"hello"))
        self.assertEqual(self.read(data, net.summary), "1 packets, 5 bytes")

    def test_conversations_both_directions(self):
        from duopro import net
        back = dict(source=b"\x5d\xb8\xd8\x22", target=b"\x0a\x00\x00\x02")
        talks = self.read(pcap(frame(50000, 443, b"ab"), frame(443, 50000, b"cde", **back)), net.conversations)
        self.assertEqual(talks, [("TCP", "10.0.0.2", "93.184.216.34", 443, 2, 5)])

    def test_sites_from_dns_and_https(self):
        from duopro import net
        question = struct.pack(">6H", 1, 0x100, 1, 0, 0, 0) + b"\x07example\x03com\0" + struct.pack(">HH", 1, 1)
        name = b"loja.example.org"
        sni = struct.pack(">HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
        hello = b"\x03\x03" + b"\0" * 32 + b"\0" + struct.pack(">HH", 2, 0x1301) + b"\x01\0" + struct.pack(">H", len(sni)) + sni
        hello = b"\x01" + len(hello).to_bytes(3, "big") + hello
        record = b"\x16\x03\x01" + struct.pack(">H", len(hello)) + hello
        found = self.read(pcap(frame(50000, 53, question, proto=17), frame(50001, 443, record)), net.sites)
        self.assertEqual(found, {"example.com": ["DNS"], "loja.example.org": ["HTTPS"]})

    def test_web_requests_leave_query_out(self):
        from duopro import net
        ask = b"GET /busca?token=segredo123 HTTP/1.1\r\nHost: example.com\r\n\r\n"
        data = pcap(frame(50000, 80, ask))
        self.assertEqual(self.read(data, net.web_requests), [("GET", "example.com", "/busca")])
        self.assertNotIn("segredo123", self.read(data, net.report))

    def test_exposed_password_is_never_shown(self):
        from duopro import net
        form = b"POST /entrar HTTP/1.1\r\nHost: example.com\r\n\r\nuser=ana&senha=abre123"
        data = pcap(frame(50000, 80, form), frame(50001, 21, b"PASS abre123\r\n"))
        self.assertEqual([k for k, _, _ in self.read(data, net.exposed)], ["password field in a web request", "FTP password"])
        self.assertNotIn("abre123", self.read(data, net.report))

    def test_classic_capture(self):
        from duopro import net
        self.assertEqual(self.read(pcap(b"x" * 60, b"y" * 40), net.summary), "2 packets, 100 bytes")
        with self.assertRaises(ValueError):
            self.read(b"not a capture at all, only text", net.summary)


def frame(sport, dport, payload=b"", proto=6, source=b"\x0a\x00\x00\x02", target=b"\x5d\xb8\xd8\x22"):
    head = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 0x50, 0x18, 0, 0, 0) if proto == 6 else struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(head) + len(payload), 0, 0, 64, proto, 0) + source + target
    return b"\0" * 12 + b"\x08\x00" + ip + head + payload


class SelfBuilding(unittest.TestCase):
    GOOD = {"label": "BIM: Vectorworks", "pattern": r"VectorworksSDK|\.vwx\b",
            "positive": ["VectorworksSDK.dll", "plan.vwx"], "negative": ["vector graphics", "works fine"]}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.inbox = Path(self.tmp.name) / "inbox"
        self.inbox.mkdir()
        patch = mock.patch.object(judge, "KNOWLEDGE", self.home)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(signatures.COMPONENTS.pop, "BIM: Vectorworks", None)

    def test_approves_then_undoes(self):
        (self.inbox / "a.json").write_text(json.dumps(self.GOOD))
        self.assertEqual(judge.evolve(self.inbox), [("a.json", "approved")])
        self.assertEqual(judge.evolve(self.inbox)[0][1], "refused: this label already exists")
        self.assertEqual(judge.undo(), "BIM: Vectorworks")
        self.assertEqual(judge.learned(), [])
        self.assertEqual(len(judge.history()), 2)

    def test_refuses_bad_candidates(self):
        cases = {"too broad": dict(self.GOOD, pattern=r"\w{4,}", negative=["!!", "??"]),
                 "misses": dict(self.GOOD, positive=["nothing", "here"]),
                 "should not": dict(self.GOOD, negative=["plan.vwx", "x"]),
                 "too slow": dict(self.GOOD, pattern=r"(a+)+$", positive=["a" * 60 + "!", "a"]),
                 "already recognised": dict(self.GOOD, label="Again", pattern="pdfium", positive=["pdfium", "PDFium"]),
                 "examples": dict(self.GOOD, positive=[])}
        for reason, candidate in cases.items():
            self.assertIn(reason, judge.judge(candidate) or "approved", reason)

    def test_alexandria_category(self):
        index = self.inbox / "indice.csv"
        index.write_text("codigo,titulo,categoria,status,etiquetas,licenca,link\n"
                         "REV-0001,a/good,Engenharia Reversa,SÓ CATÁLOGO,x,MIT,https://github.com/a/goodtool\n"
                         "REV-0002,a/red,Engenharia Reversa,VERMELHO,x,MIT,https://github.com/a/redtool\n"
                         "SKL-0001,a/other,Skill,SÓ CATÁLOGO,skill,,https://github.com/a/othertool\n", encoding="utf-8")
        self.assertEqual(alexandria.sync(str(index)), (1, 1))
        self.assertEqual(catalog.search("goodtool")[0], 1)
        self.assertEqual(catalog.search("redtool")[0], 0)
        self.assertEqual(catalog.search("othertool")[0], 0)

    def test_robot_filters_what_it_finds(self):
        def repo(name, text, stars=500):
            return {"full_name": name, "description": text, "topics": [], "stargazers_count": stars}
        found = [repo("a/newdis", "A new disassembler"), repo("b/x", "Game cheat and crack"),
                 repo("c/y", "Awesome list of tools"), repo("d/z", "disassembler", 5)]
        self.assertEqual(hunt.hunt(pages=1, fetch=lambda n: found), ["a/newdis"])
        self.assertEqual(catalog.search("newdis")[0], 1)


class Screen(unittest.TestCase):
    def test_refuses_post_without_token(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{httpd.server_port}/"
        try:
            self.assertEqual(urllib.request.urlopen(url).status, 200)
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(url, data=b"target=.&token=wrong")
            self.assertEqual(caught.exception.code, 403)
            caught.exception.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
