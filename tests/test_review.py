import contextlib
import io
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from duopro import cli, mcp, review


class Python(unittest.TestCase):
    def problems(self, code):
        return " | ".join(f[2] for f in review.check(code, ".py"))

    def test_sql_built_from_text(self):
        self.assertIn("SQL", self.problems('c.execute(f"select * from t where id={x}")'))
        self.assertIn("SQL", self.problems('c.execute("select " + x)'))
        self.assertFalse(self.problems('c.execute("select * from t where id=?", (x,))'))

    def test_dangerous_calls(self):
        for code in ("eval(x)", "subprocess.run(x, shell=True)", "os.system(x)", "pickle.loads(x)",
                     "yaml.load(x)", "requests.get(u, verify=False)", "def f(a=[]): pass",
                     "try:\n    f()\nexcept:\n    pass"):
            self.assertTrue(self.problems(code), code)

    def test_accepted_line_and_broken_file(self):
        self.assertFalse(self.problems("eval(x)  # duopro: ok"))
        self.assertIn("não conseguiu ler", self.problems("def ("))

    def test_placeholder_is_not_a_secret(self):
        self.assertFalse(self.problems("h = {'X-Token': '__TOKEN__'}"))

    def test_secret_is_never_shown(self):
        key = "AKIA" + "B" * 16
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.py").write_text(f'k = "{key}"\nsenha = "abc12345"\n', encoding="utf-8")  # duopro: ok
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main([folder, "--review"]), 0)
        self.assertIn("a.py:1", out.getvalue())
        self.assertIn("a.py:2", out.getvalue())
        self.assertNotIn(key, out.getvalue())
        self.assertNotIn("abc12345", out.getvalue())


class Web(unittest.TestCase):
    def problems(self, code):
        return [f[2] for f in review.check(code, ".js")]

    def test_dangerous_lines(self):
        for code in ("el.innerHTML = name;", 'el.innerHTML = "<b>" + name;', "document.write(x)", "eval(x)",
                     "db.query(`select * from t where id=${id}`)", 'q = "delete from t where id=" + id',
                     "{ rejectUnauthorized: false }", "debugger;", "<div dangerouslySetInnerHTML={x}/>"):
            self.assertTrue(self.problems(code), code)

    def test_safe_lines(self):
        for code in ('el.innerHTML = "";', "el.innerHTML = '<br>';", "if (el.innerHTML == x) {}",
                     "model.eval()", "// eval(x)", 'db.query("select * from t where id=?", [id])'):
            self.assertFalse(self.problems(code), code)


class Assistant(unittest.TestCase):
    def test_review_tool(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.py").write_text("eval(x)\n", encoding="utf-8")
            reply = mcp.handle({"id": 1, "method": "tools/call",
                                "params": {"name": "review", "arguments": {"target": folder}}})
        self.assertFalse(reply["result"]["isError"])
        self.assertIn("a.py:1", reply["result"]["content"][0]["text"])


@unittest.skipUnless(shutil.which("git"), "git not installed")
class Changes(unittest.TestCase):
    def test_only_changed_and_new_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            def git(*args):
                subprocess.run(["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@t.test", *args],
                               check=True, capture_output=True)

            git("init", "-q")
            Path(folder, "old.py").write_text("eval(a)\n", encoding="utf-8")
            Path(folder, "same.py").write_text("eval(b)\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "first")
            Path(folder, "old.py").write_text("eval(a)\neval(c)\n", encoding="utf-8")
            Path(folder, "new file.py").write_text("eval(d)\n", encoding="utf-8")
            findings = review.review(folder, "HEAD")[0]
            self.assertEqual({(f[1], f[2]) for f in findings}, {("old.py", 2), ("new file.py", 1)})
            with self.assertRaises(ValueError):
                review.review(folder, "--output=x")


if __name__ == "__main__":
    unittest.main()
