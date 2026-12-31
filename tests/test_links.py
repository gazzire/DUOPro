import tempfile
import unittest
from pathlib import Path

from duopro import links


class LinksTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_python_uses_cycles_and_unused(self):
        self.write("app/__init__.py", "")
        self.write("app/main.py", "from app import a\nimport os\n")
        self.write("app/a.py", "from . import b\n")
        self.write("app/b.py", "from .a import x\n")
        self.write("app/old.py", "x = 1\n")
        self.write("libs/x-1.0.dist-info/METADATA", "x")
        self.write("libs/x/y.py", "x = 1\n")
        uses, used, loops, alone = links.of(self.root)
        self.assertEqual(loops, [["app/a.py", "app/b.py"]])
        self.assertEqual(alone, ["app/old.py"])
        self.assertIn("app/main.py", used["app/a.py"])

    def test_javascript_and_page(self):
        self.write("index.html", '<script type="module" src="js/start.js"></script>')
        self.write("js/start.js", "import {x} from './util'\nconst y = require('./lib/index.js')\n")
        self.write("js/util.ts", "export const x = 1\n")
        self.write("js/lib/index.js", "module.exports = 1\n")
        self.write("js/dead.js", "1\n")
        uses, _, loops, alone = links.of(self.root)
        self.assertEqual(uses["js/start.js"], {"js/util.ts", "js/lib/index.js"})
        self.assertEqual((loops, alone), ([], ["js/dead.js"]))
        self.assertIn("Ninguém importa", links.to_text(*links.of(self.root)))


if __name__ == "__main__":
    unittest.main()
