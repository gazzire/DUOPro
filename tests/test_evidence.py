import tempfile
import unittest
import zipfile
from pathlib import Path

from duopro import files
from duopro.portuguese import translate


class NotExamined(unittest.TestCase):
    def test_says_what_was_left_out(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("a.png", b"x")
                archive.writestr("b.mp3", b"x")
                archive.writestr("c.js", b"x")
            report = files.analyze_file(path)
            self.assertIn("2 files of other types (images, media and the like) were not opened", report.blind)
            self.assertIn("2 arquivos de outros tipos", translate(report.blind[0], "pt"))

    def test_folder_too(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.png").write_bytes(b"x")
            report = files.analyze_folder(folder)
            self.assertTrue(any(line.startswith("1 files of other types") for line in report.blind))


if __name__ == "__main__":
    unittest.main()
