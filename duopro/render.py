"""Turns a Report into text or HTML, in English or Portuguese."""
import html

from .portuguese import translate

LABELS = {
    "en": {"title": "DUOPro report", "type": "Type", "identity": "What it is", "components": "Building blocks",
           "capabilities": "What it can do", "parts": "Parts", "traffic": "What it sends and calls",
           "addresses": "Web addresses found", "structure": "Structure", "next": "Next step, if you need to go deeper", "names": "Names found inside", "external": "What installed tools said", "warnings": "Attention",
           "blind": "What could NOT be examined", "hits": "Where “{}” appears", "nohits": "nothing found",
           "added": "Only in the second", "removed": "Only in the first",
           "seen": "seen", "inferred": "inferred", "in": "in"},
    "pt": {"title": "Relatório DUOPro", "type": "Tipo", "identity": "O que é", "components": "Peças usadas",
           "capabilities": "O que consegue fazer", "parts": "Partes", "traffic": "O que envia e chama",
           "addresses": "Endereços de internet achados", "structure": "Estrutura", "next": "Próximo passo, para ir mais fundo", "names": "Nomes encontrados por dentro", "external": "O que as ferramentas instaladas disseram", "warnings": "Atenção",
           "blind": "O que NÃO deu para examinar", "hits": "Onde aparece “{}”", "nohits": "nada encontrado",
           "added": "Só no segundo", "removed": "Só no primeiro",
           "seen": "visto", "inferred": "deduzido", "in": "em"},
}
ORDER = ["warnings", "identity", "components", "capabilities", "traffic", "addresses", "parts", "names", "structure", "external", "next"]


def blocks(report, lang="en", term=None):
    t = LABELS[lang]
    for section in ORDER:
        rows = []
        for s, text, c in report.findings:
            if s == section:
                places = report.places.get((s, text))
                mark = f"{t[c]} {t['in']} {'; '.join(places)}" if places else t[c]
                rows.append((translate(text, lang), mark))
        if rows:
            yield t[section], rows
    if term:
        rows = [(f"{where}: {value}", t["seen"]) for where, value in report.find(term)]
        yield t["hits"].format(term), rows or [(t["nohits"], "")]
    if report.blind:
        yield t["blind"], [(translate(b, lang), "") for b in report.blind]


def clean(value):
    """Strip control characters so a target cannot inject terminal escapes."""
    return "".join(c if c.isprintable() else "?" for c in value)


def to_text(report, lang="en", term=None):
    t = LABELS[lang]
    out = [f"{t['title']}: {clean(report.target)}", f"{t['type']}: {translate(report.kind, lang)}"]
    for title, rows in blocks(report, lang, term):
        out.append(f"\n## {title}")
        out += [f"  - {clean(text)}" + (f"  ({clean(mark)})" if mark else "") for text, mark in rows]
    return "\n".join(out)


def compare(first, second, lang="en"):
    t = LABELS[lang]
    out = [f"{clean(first.target)}  ↔  {clean(second.target)}"]
    for section in ("components", "capabilities", "traffic"):
        strip = lambda r: {v.split("  [")[0] for v in r.values(section)}
        a, b = strip(first), strip(second)
        if a ^ b:
            out.append(f"\n## {t[section]}")
            out += [f"  - {t['removed']}: {clean(translate(v, lang))}" for v in sorted(a - b)]
            out += [f"  - {t['added']}: {clean(translate(v, lang))}" for v in sorted(b - a)]
    return "\n".join(out)


STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;background:#0f1419;color:#e6e6e6}
h1{color:#5ad1c9}h2{border-bottom:1px solid #2b3640;font-size:17px;margin-top:28px}
li{margin:3px 0;overflow-wrap:anywhere}small{color:#8a9aa8}a{color:#5ad1c9}
input,select,button{font:inherit;padding:8px;border-radius:6px;border:1px solid #2b3640;background:#1a222b;color:#e6e6e6}
input[type=text]{width:100%;box-sizing:border-box}button{background:#5ad1c9;color:#0f1419;cursor:pointer}"""


def page(title, body):
    return (f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>{html.escape(title)}</title><style>{STYLE}</style>{body}")


def report_body(report, lang="en", term=None):
    t = LABELS[lang]
    out = [f"<h1>{t['title']}</h1><p>{html.escape(report.target)}<br><small>{t['type']}: {html.escape(translate(report.kind, lang))}</small></p>"]
    for title, rows in blocks(report, lang, term):
        items = "".join(f"<li>{html.escape(text)} <small>{html.escape(mark)}</small></li>" for text, mark in rows)
        out.append(f"<h2>{html.escape(title)}</h2><ul>{items}</ul>")
    return "".join(out)


def to_html(report, lang="en", term=None):
    return page(LABELS[lang]["title"], report_body(report, lang, term))
