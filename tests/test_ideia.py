import tempfile
import unittest

from duopro import clone


class Idea(unittest.TestCase):
    def test_scope_without_an_original(self):
        with tempfile.TemporaryDirectory() as folder:
            sheet, new = clone.create(folder, idea="lista de compras", functions=["somar o total"], out=["login"])
            self.assertEqual(new, 2)
            self.assertEqual([i["text"] for i in clone.goals(sheet)], ["somar o total"])
            self.assertIn("Ideia: lista de compras", clone.to_text(clone.load(folder)))
            self.assertIn("Fica de fora", clone.to_text(sheet))


if __name__ == "__main__":
    unittest.main()
