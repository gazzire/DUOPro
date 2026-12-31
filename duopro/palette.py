"""Colors and fonts a page or a folder uses, read from its text. Nothing is run or rendered."""
import os
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urljoin

from . import web

SKIP = {".git", "node_modules", "dist", "build", "vendor", "venv", ".venv", "__pycache__", "target", "out"}
FILES = {".css", ".scss", ".less", ".html", ".htm", ".vue", ".svelte", ".jsx", ".tsx"}
LIMIT = 1_000_000
HEX = re.compile(r"(?<![\w&])#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})(?![\w-]|\s*\{)")
RGB = re.compile(r"\brgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})")
VARIABLE = re.compile(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{3,6}|rgba?\([^)]*\))")
FONT = re.compile(r"font-family\s*:\s*([^;{}<>]+)", re.IGNORECASE)
GOOGLE = re.compile(r"fonts\.googleapis\.com/css2?\?[^\"')\s]*?family=([^&:\"')\s]+)")
SHEET = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
GENERIC = {"inherit", "initial", "unset", "serif", "sans-serif", "monospace", "system-ui", "cursive", "-apple-system", "blinkmacsystemfont"}


def _full(color):
    return "#" + ("".join(c * 2 for c in color) if len(color) == 3 else color).lower()


def read_text(texts):
    """(colors, fonts, variables) counted over the texts."""
    colors, fonts, variables = Counter(), Counter(), {}
    for text in texts:
        colors.update(_full(c) for c in HEX.findall(text))
        colors.update("#%02x%02x%02x" % tuple(min(int(v), 255) for v in found) for found in RGB.findall(text))
        for name, value in VARIABLE.findall(text):
            variables.setdefault(name, value)
        for value in FONT.findall(text):
            first = value.split(",")[0].strip().strip("\"'").strip()
            if first and len(first) < 40 and not first.startswith(("var(", "$", "{", "-")) and first.lower() not in GENERIC:
                fonts[first] += 1
        fonts.update(name.replace("+", " ") for name in GOOGLE.findall(text))
    return colors, fonts, variables


def site_texts(url):
    final, _, html = web.fetch(url)
    texts = [html]
    for tag in SHEET.findall(html)[:40]:
        href = re.search(r"""href\s*=\s*["']([^"']+)["']""", tag)
        if href and "stylesheet" in tag.lower() and len(texts) <= 10:
            try:
                texts.append(web.fetch(urljoin(final, href.group(1).replace("&amp;", "&")))[2])
            except (OSError, ValueError):
                pass
    return texts


def folder_texts(target):
    root = Path(target)
    if root.is_file():
        paths = [root]
    elif root.is_dir():
        paths = []
        for folder, names, filenames in os.walk(root):
            names[:] = sorted(n for n in names if n not in SKIP and not n.startswith("."))
            paths += [Path(folder) / f for f in sorted(filenames) if Path(f).suffix.lower() in FILES and ".min." not in f]
    else:
        raise ValueError(f"not found: {target}")
    return [p.read_text(encoding="utf-8-sig", errors="replace") for p in paths if p.stat().st_size <= LIMIT]


def of(target):
    if target.startswith(("http://", "https://")):
        return read_text(site_texts(target))
    return read_text(folder_texts(target))


def to_text(colors, fonts, variables, shown=10):
    out = [f"Cores: {len(colors)} diferentes"]
    out += [f"  {color}  {count}x" for color, count in colors.most_common(shown)]
    if variables:
        out.append("\nVariáveis de cor:")
        out += [f"  {name}: {value}" for name, value in list(variables.items())[:shown * 2]]
    out.append("\nFontes: " + (", ".join(name for name, _ in fonts.most_common(5)) or "nenhuma nomeada"))
    picks = [f'--style "cor {color}"' for color, _ in colors.most_common(5)] + [f'--style "fonte {name}"' for name, _ in fonts.most_common(2)]
    if picks:
        out.append("\nPara a ficha do clone: --clone PASTA " + " ".join(picks))
    out.append("\nSirva de referência: não copie marca, logotipo nem texto de outra empresa.")
    return "\n".join(out)
