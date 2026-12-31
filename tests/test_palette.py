import tempfile
import unittest
from pathlib import Path
from unittest import mock

from duopro import palette

CSS = ":root{--main:#0a7}\nbody{color:#00AA77;background:rgb(255, 255, 255);font-family:'Inter', sans-serif}\n#add {color:#00aa77}"


class PaletteTest(unittest.TestCase):
    def test_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "a.css").write_text(CSS, encoding="utf-8")
            colors, fonts, variables = palette.of(folder)
        self.assertEqual(colors.most_common(1), [("#00aa77", 3)])
        self.assertEqual(colors["#ffffff"], 1)
        self.assertNotIn("#aadddd", colors)  # "#add {" is a selector
        self.assertEqual((list(fonts), variables), (["Inter"], {"--main": "#0a7"}))
        self.assertIn('--style "cor #00aa77"', palette.to_text(colors, fonts, variables))

    def test_site_follows_style_sheets(self):
        pages = {"https://s.test/": '<link rel="stylesheet" href="/a.css"><link href="https://fonts.googleapis.com/css2?family=Open+Sans&x=1" rel="preconnect">',
                 "https://s.test/a.css": "p{color:#123456}"}
        with mock.patch.object(palette.web, "fetch", lambda url: (url, {}, pages[url])):
            colors, fonts, _ = palette.of("https://s.test/")
        self.assertEqual((list(colors), list(fonts)), (["#123456"], ["Open Sans"]))


if __name__ == "__main__":
    unittest.main()
