import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from duopro import who
from duopro.cli import main

FILES = {
    "a.py": "def total(x):\n    return x\n",
    "b.py": "from a import total\n\ndef soma():\n    return total(1)\n\n# total(9) no comentario\nlista = map(total, [])\n",
    "c.js": "// total() aqui nao conta\nconst url = 'http://x/total';\nexport function total(a) { return a }\nbtn.onclick = () => total(2);\n",
    "d.html": '<button onclick="total(3)">ok</button>\n',
}


class WhoTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        for name, text in FILES.items():
            Path(self.folder.name, name).write_text(text, encoding="utf-8")

    def test_definitions_and_uses(self):
        defined, used = who.of(self.folder.name, "total")
        self.assertEqual([d[:2] for d in defined], [("a.py", 1), ("c.js", 3)])
        self.assertEqual(used, [("b.py", 1, "importada", ""), ("b.py", 4, "chamada", "soma"), ("b.py", 7, "citada", ""),
                                ("c.js", 4, "chamada", ""), ("d.html", 1, "chamada", "")])

    def test_command(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main([self.folder.name, "--who", "soma"]), 0)
        self.assertIn("nenhum uso", out.getvalue())


if __name__ == "__main__":
    unittest.main()
