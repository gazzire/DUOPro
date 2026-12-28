import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

from duopro import cli, render, server, signatures, web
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
