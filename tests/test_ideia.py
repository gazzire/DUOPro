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

    def test_acceptance_tests(self):
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, functions=["somar"], tests=["1: dado 2 e 3, mostra 5"])
            self.assertIn("aceite: dado 2 e 3", clone.to_text(clone.load(folder)))
            self.assertIn("  - dado 2 e 3", clone.checklist(folder).read_text(encoding="utf-8"))
            for bad in ("9: nada", "1:", "somar"):
                with self.assertRaises(ValueError):
                    clone.create(folder, tests=[bad])

    def test_choice_needs_a_reason(self):
        with tempfile.TemporaryDirectory() as folder:
            sheet, _ = clone.create(folder, choices=["SQLite | um usuário só"])
            self.assertIn("SQLite, porque um usuário só", clone.to_text(sheet))
            self.assertEqual(clone.goals(sheet), [])
            with self.assertRaises(ValueError):
                clone.create(folder, choices=["SQLite"])

    def test_ready_only_when_everything_is_decided(self):
        with tempfile.TemporaryDirectory() as folder:
            clone.create(folder, functions=["somar"])
            self.assertEqual(len(clone.missing(folder)), 3)
            clone.create(folder, tests=["1: mostra 5"], out=["login"], choices=["SQLite | um usuário só"])
            self.assertEqual(clone.missing(folder), [])


if __name__ == "__main__":
    unittest.main()
