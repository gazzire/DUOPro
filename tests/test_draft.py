import tempfile
import unittest
from pathlib import Path

from duopro import draft


class Draft(unittest.TestCase):
    def test_skill_from_a_project(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder, "My App")
            (root / "app").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "README.md").write_text("# My App\n\nCounts things.\n", encoding="utf-8")
            (root / "app" / "__main__.py").write_text(
                "import argparse\np = argparse.ArgumentParser()\np.add_argument('--fast', help='go fast')\n", encoding="utf-8")
            (root / "tool.py").write_text("if __name__ == '__main__':\n    pass\n", encoding="utf-8")
            (root / "tests" / "test_app.py").write_text("from app import thing\n", encoding="utf-8")
            draft.write(root, Path(folder, "skill"))
            text = Path(folder, "skill", "SKILL.md").read_text(encoding="utf-8")
            self.assertIn('name: my-app\ndescription: "Counts things."', text)
            self.assertIn("## `python -m app`\n\nDeclarado em `app/__main__.py`. Há teste", text)
            self.assertIn("- `--fast`: go fast", text)
            self.assertIn("## `python tool.py`\n\nDeclarado em `tool.py`. Nenhum teste", text)
            with self.assertRaises(OSError):
                draft.write(root, Path(folder, "skill"))

    def test_nothing_to_draft(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
            draft.write(folder, folder)


if __name__ == "__main__":
    unittest.main()
