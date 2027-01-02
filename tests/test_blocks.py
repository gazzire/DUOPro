import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from duopro import blocks
from duopro.cli import main

PAGE = """<html><head><title>Segredo</title><script>var x = "<div>nada</div>"</script></head><body>
<header><img src="/logo-da-marca.png"><nav><a href="/a">Alfa</a></nav></header>
<main><div class="wrap">
<div class="hero-xyz"><h1>Frase da marca</h1><p>Texto da marca<p>Mais texto</p><button>Comprar</button></div>
<div class="grid"><div class="card"><h3>Um</h3><p>a</p></div><div class="card"><h3>Dois</h3><p>b</p></div><div class="card"><h3>Três</h3><p>c</p></div></div>
<section><h2>Contato</h2><form><input type="hidden" name="t"><input name="email"><input type="submit"></form></section>
<div style="display: none"><h2>Invisível</h2></div>
</div></main>
<footer><a href="#">x</a><a href="#">y</a></footer></body></html>"""


class BlocksTest(unittest.TestCase):
    def test_order_and_counts(self):
        found = blocks.of_html(PAGE)
        self.assertEqual([b["kind"] for b in found], ["topo", "destaque", "cartões", "formulário", "rodapé"])
        self.assertEqual((found[2]["itens"], found[2]["cada"]["títulos"]), (3, 1))
        self.assertEqual((found[1]["parágrafos"], found[1]["botões"]), (2, 1))
        self.assertEqual((found[3]["campos"], found[3]["botões"]), (1, 1))

    def test_skeleton_takes_nothing_from_the_original(self):
        page = blocks.skeleton(blocks.of_html(PAGE))
        for original in ("marca", "Alfa", "hero-xyz", "Comprar", "Três", "Invisível"):
            self.assertNotIn(original, page)
        self.assertEqual(page.count("<h3>Seu título</h3>"), 3)

    def test_page_cut_only_by_subtitles(self):
        found = blocks.of_html("<body><main><h1>a</h1><p>b</p><h2>c</h2><p>d</p><h2>e</h2><input></main></body>")
        self.assertEqual([b["kind"] for b in found], ["destaque", "seção", "seção"])

    def test_empty_page(self):
        self.assertIn("JavaScript", blocks.to_text(blocks.of_html('<body><div id="root"></div></body>')))

    def test_command_writes_skeleton_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as folder:
            page, out = Path(folder, "a.html"), Path(folder, "novo.html")
            page.write_text(PAGE, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(page), "--blocks", "--html", str(out)]), 0)
                self.assertEqual(main([str(page), "--blocks", "--html", str(out)]), 1)
            self.assertIn("<header>", out.read_text(encoding="utf-8"))

    def test_layout_in_plain_words(self):
        sheet = "header{position:sticky} .l{display:grid;grid-template-columns:repeat(3,1fr);gap:1rem} section{max-width:60rem;margin:0 auto}"
        page = '<body><header><a>x</a></header><section><div class="l">' + '<div class="c"><h3>t</h3></div>' * 3 + "</div></section></body>"
        text = blocks.to_text(blocks.of_html(page, sheet))
        for words in ("preso na tela", "largura máx. 60rem", "centralizado", "grade de 3 colunas", "entre itens 1rem"):
            self.assertIn(words, text)

    def test_columns(self):
        self.assertIn("mínima 14rem", blocks.describe({"display": "grid", "grid-template-columns": "repeat(auto-fit,minmax(14rem,1fr))"}))
        self.assertEqual(blocks.describe({"display": "grid", "grid-template-columns": "200px minmax(0, 1fr)"}), "grade de 2 colunas")

    def test_page_frame_is_said_once(self):
        page = "<body><main><h1>a</h1><p>b</p><h2>c</h2><p>d</p><h2>e</h2><p>f</p></main></body>"
        text = blocks.to_text(blocks.of_html(page, "main{max-width:720px;margin:0 auto}"))
        self.assertIn("Página inteira: largura máx. 720px, centralizado", text)
        self.assertEqual(text.count("720px"), 1)


if __name__ == "__main__":
    unittest.main()
