"""Reads the reverse engineering category of the Alexandria library (names and risk status only)."""
import csv
import io
import re
import shutil
import subprocess
from pathlib import Path

from . import judge

SOURCE = "https://raw.githubusercontent.com/gazzire/Alexandria-Biblioteca/main/indice.csv"


def read(text):
    """Rows of the index that belong to reverse engineering."""
    rows = {}
    for row in csv.DictReader(io.StringIO(text)):
        tagged = row.get("categoria") == "Engenharia Reversa" or "engenharia-reversa" in (row.get("etiquetas") or "")
        link = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+?)/?", row.get("link") or "")
        if tagged and link:
            rows[link[1]] = {"status": (row.get("status") or "")[:30], "licence": (row.get("licenca") or "")[:30]}
    return rows


def sync(source=SOURCE):
    """Bring the category into DUOPro. Returns (kept, refused as red)."""
    if re.match(r"https://", source):
        done = subprocess.run([shutil.which("curl") or "curl", "-sS", "--fail", "-L", "--max-time", "90",
                               "--max-filesize", "20000000", source], capture_output=True)
        if done.returncode:
            raise ValueError(done.stderr.decode("utf-8", "replace").strip() or "download failed")
        text = done.stdout.decode("utf-8")
    else:
        text = Path(source).read_text(encoding="utf-8")
    rows = read(text)
    red = sum("VERMELHO" in r["status"].upper() for r in rows.values())
    judge._write("alexandria.json", rows)
    judge._log("sync", items=len(rows) - red, red=red)
    return len(rows) - red, red
