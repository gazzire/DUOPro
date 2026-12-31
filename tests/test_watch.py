import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from duopro import watch
from duopro.cli import main

OLD = """<body><h1>Loja do bairro</h1><p>Entregamos em toda a cidade, de segunda a sábado, sem taxa.</p>
<p>Plano mensal: R$ 49,90</p><p>Atualizado em 01/12/2026 · 1.204 visualizações</p><ul><li>Pix</li><li>Cartão</li></ul></body>"""
NEW = OLD.replace("49,90", "59,90").replace("01/12/2026 · 1.204", "08/12/2026 · 1.380").replace("Entregamos", "ENTREGAMOS").replace("<li>Cartão</li>", "<li>Cartão</li><li>Boleto</li>")


class WatchTest(unittest.TestCase):
    def test_only_real_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            page, store = Path(folder, "p.html"), Path(folder, "copias")
            page.write_text(OLD, encoding="utf-8")
            self.assertEqual(watch.watch(str(page), store, "2026-12-01"), (None, []))
            page.write_text(NEW, encoding="utf-8")
            since, result = watch.watch(str(page), store, "2026-12-08")
            self.assertEqual(since, "2026-12-01")
            self.assertEqual(result, [("mudou", "preço", "Plano mensal: R$ 49,90", "Plano mensal: R$ 59,90"), ("entrou", "texto", "", "Boleto")])
            self.assertEqual(watch.watch(str(page), store), ("2026-12-08", []))

    def test_forum_counters(self):
        a, b = [["td", "82 points by ana 34 minutes ago | 1 comment"]], [["td", "100 points by ana 38 minutes ago | 19 comments"]]
        self.assertEqual(watch.changes(a, b), [])

    def test_moved_line_is_not_a_change(self):
        a = [["p", "um"], ["p", "dois"], ["p", "três"]]
        self.assertEqual(watch.changes(a, [a[2], a[0], a[1]]), [])

    def test_blocked_or_empty_page_keeps_the_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            page, store = Path(folder, "p.html"), Path(folder, "copias")
            page.write_text(OLD, encoding="utf-8")
            watch.watch(str(page), store)
            kept = next(store.iterdir()).read_bytes()
            for bad in ("<body>Just a moment... captcha</body>", "<body><div></div></body>"):
                page.write_text(bad, encoding="utf-8")
                with self.assertRaises(ValueError):
                    watch.watch(str(page), store)
            self.assertEqual(next(store.iterdir()).read_bytes(), kept)

    def test_command(self):
        with tempfile.TemporaryDirectory() as folder:
            page = Path(folder, "p.html")
            page.write_text(OLD, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main([str(page), "--watch", str(Path(folder, "c"))]), 0)
            self.assertIn("Primeira cópia", out.getvalue())


if __name__ == "__main__":
    unittest.main()
