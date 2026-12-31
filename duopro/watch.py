"""Keeps the visible text of a page and, next time, says only what really changed."""
import datetime
import difflib
import hashlib
import json
import os
import re
import unicodedata
from pathlib import Path

from . import blocks

BLOCK = {"address", "article", "aside", "blockquote", "br", "button", "caption", "dd", "details", "div", "dl", "dt",
         "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main",
         "nav", "ol", "p", "pre", "section", "summary", "table", "td", "th", "tr", "ul"}
TITLE = {"h1", "h2", "h3"}
MONTHS = r"(?:janeiro|fevereiro|março|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro|january|february|march|april|may|june|july|august|september|october|november|december|jan|fev|feb|mar|abr|apr|mai|jun|jul|ago|aug|set|sep|out|oct|nov|dez|dec)"
# things that move by themselves: dates, hours, "3 days ago" and counters. Prices are not here on purpose.
MOVING = [re.compile(p, re.IGNORECASE) for p in (
    r"\b\d{1,4}[/-]\d{1,2}[/-]\d{1,4}\b",
    rf"\b\d{{1,2}}(?:º)?\s+(?:de\s+)?{MONTHS}\b\.?(?:\s+(?:de\s+)?\d{{4}})?",
    rf"\b{MONTHS}\b\.?\s+\d{{1,2}},?\s+\d{{4}}",
    r"\b\d{1,2}:\d{2}(?::\d{2})?\b",
    r"\bhá\s+\d+\s+\w+",
    r"\b\d+\s+\w+\s+(?:ago|atrás)\b",
    r"\b\d[\d.,]*\s*(?:mil|k|m)?\s+(?:visualizações|views|curtidas|likes|comentários?|comments?|points?|seguidores|followers|downloads|usos|acessos|compartilhamentos|shares|stars|estrelas)\b",
    r"(?:©|copyright)\s*\d{4}(?:\s*-\s*\d{4})?",
)]
PRICE = re.compile(r"(?:R\$|US\$|\$|€|£)\s?\d")
BLOCKED = re.compile(r"captcha|just a moment|access denied|acesso negado|are you a robot|não é um robô|enable javascript|ative o javascript", re.IGNORECASE)


def lines(html):
    """[[tag, text]] of what a visitor reads, one per block of the page."""
    found, buffer = [], []

    def flush(tag):
        text = " ".join("".join(buffer).split())
        buffer.clear()
        if text:
            found.append([tag, text])

    def visit(node, tag):
        for child in node.children:
            if isinstance(child, str):
                buffer.append(child)
            elif not blocks._hidden(child):
                if child.tag in BLOCK:
                    flush(tag)
                    visit(child, child.tag)
                    flush(child.tag)
                else:
                    visit(child, tag)

    visit(blocks.tree(html), "body")
    flush("body")
    return found


def key(text):
    """The text without what moves by itself, capitals, accents, punctuation and spacing."""
    for pattern in MOVING:
        text = pattern.sub(" ", text)
    plain = unicodedata.normalize("NFKD", text.lower()).encode("ascii", "ignore").decode()
    # prices keep their separators: 1.50 and 150 are not the same
    return " ".join(re.findall(r"\d+(?:[.,]\d+)*|[a-z]+|[$%]", plain))


def check_readable(found):
    text = " ".join(t for _, t in found)
    if len(text) < 2000 and BLOCKED.search(text):
        raise ValueError("a página parece bloqueada (pede verificação); nada foi comparado nem gravado")
    if len(text) < 100:
        raise ValueError("a página veio quase vazia; nada foi comparado nem gravado")


def _kind(tag, text):
    return "preço" if PRICE.search(text) else "título" if tag in TITLE else "texto"


def changes(old, new):
    """[(what, kind, before, after)]; what is mudou, entrou or saiu."""
    a, b = [key(t) for _, t in old], [key(t) for _, t in new]
    found = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        before = [old[i] for i in range(i1, i2) if a[i]]
        after = [new[j] for j in range(j1, j2) if b[j]]
        for n in range(max(len(before), len(after))):
            x = before[n] if n < len(before) else None
            y = after[n] if n < len(after) else None
            what = "mudou" if x and y else "entrou" if y else "saiu"
            found.append((what, _kind(*(y or x)), x[1] if x else "", y[1] if y else ""))
    # a line that only moved to another place did not change
    gone, came = [key(c[2]) for c in found if c[0] != "entrou"], [key(c[3]) for c in found if c[0] != "saiu"]
    return [c for c in found if not (c[0] == "entrou" and key(c[3]) in gone) and not (c[0] == "saiu" and key(c[2]) in came)]


def watch(target, folder, today=None):
    """Compare the page with the copy kept in folder. Returns (date of the copy or None, changes)."""
    found = lines(blocks.read(target))
    check_readable(found)
    address = target if target.startswith(("http://", "https://")) else str(Path(target).resolve())
    store = Path(folder)
    store.mkdir(parents=True, exist_ok=True)
    name = store / (hashlib.sha256(address.encode()).hexdigest()[:16] + ".json")
    today = today or datetime.date.today().isoformat()
    saved = json.loads(name.read_text(encoding="utf-8")) if name.exists() else None
    result = changes(saved["lines"], found) if saved else []
    if not saved or result:  # without a real change the older copy stays as the reference
        if saved:
            os.replace(name, name.with_suffix(".anterior.json"))
        name.write_text(json.dumps({"address": address, "date": today, "lines": found}, ensure_ascii=False), encoding="utf-8")
    return (saved["date"] if saved else None), result


def _short(text):
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= 200 else text[:197] + "..."


def to_text(since, result):
    if since is None:
        return "Primeira cópia guardada. Rode de novo depois para ver o que mudou."
    if not result:
        return f"Nada mudou de verdade desde {since}."
    out = [f"Mudanças desde {since}: {len(result)}"]
    for what, kind, before, after in sorted(result, key=lambda c: ["preço", "título", "texto"].index(c[1]))[:40]:
        out.append(f"  {what} ({kind})")
        out += [f"    antes: {_short(before)}"] if before else []
        out += [f"    agora: {_short(after)}"] if after else []
    if len(result) > 40:
        out.append(f"  ... e mais {len(result) - 40}")
    return "\n".join(out)
