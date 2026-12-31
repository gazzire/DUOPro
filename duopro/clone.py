"""Sheet of an original program, to build a new app from it.
The sheet records what the original does, never its code, texts or images."""
import html
import json
import re
from pathlib import Path

from . import abilities, portuguese
from .core import analyze

STATES = {"falta": 0.0, "parcial": 0.5, "feito": 1.0}
GROUPS = {"faz": "O que o original faz", "regra": "Regras", "dado": "Dados que guarda", "tela": "Telas do original", "fluxo": "Passo a passo", "pedido": "Do meu jeito",
          "fora": "Fica de fora desta versão",
          "escolha": "Escolhas técnicas e o motivo",
          "barreira": "O que pode barrar o seu app",
          "estilo": "Cores e letras do original (referência, não copiar)"}
NOTES = ("barreira", "estilo", "fora", "escolha")  # warnings to decide on, not things to build


PERSONAL = (
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), "[e-mail]"),
    (re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/\d{4}-?\d{2}\b"), "[CNPJ]"),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[CPF]"),
    (re.compile(r"(?:\+55\s?)?(?:\(\d{2}\)\s?|\b\d{2}\s)9?\d{4}[-\s]?\d{4}\b"), "[telefone]"),
    (re.compile(r"(https?://[^\s?#]+)[?#]\S*"), r"\1"),  # what follows ? in an address may hold keys
)


def private(text):
    """Takes personal data out before it is written to a sheet."""
    for pattern, label in PERSONAL:
        text = pattern.sub(label, text)
    return text


def load(folder):
    path = Path(folder) / "ficha.json"
    if not path.is_file():
        raise ValueError(f"no sheet in {folder}: create it with --clone")
    return json.loads(path.read_text(encoding="utf-8"))


def save(folder, sheet):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ficha.json").write_text(json.dumps(sheet, indent=1, ensure_ascii=False), encoding="utf-8")
    (folder / "FICHA.md").write_text(to_text(sheet) + "\n", encoding="utf-8")


def add(sheet, group, text, where=None):
    """Adds once. Existing items keep their state: nothing is ever removed."""
    text = private(" ".join(text.split()))
    if not text or any(i["group"] == group and i["text"].lower() == text.lower() for i in sheet["items"]):
        return 0
    sheet["items"].append({"id": len(sheet["items"]) + 1, "group": group, "text": text, "state": "falta"})
    if where:
        sheet["items"][-1]["seen"] = private(" ".join(where.split()))
    return 1


def seen(target):
    """(group, text) of what the original itself does. Bundled libraries do not count."""
    report = analyze(target)
    labels = None
    if Path(target).is_file():
        try:
            found = abilities.of(target)
            labels = {label for label, places in found.items() if places["own"]} if found else None
        except ValueError:
            pass  # not a program with readable code
    if labels is None:
        labels = {t for t in report.values("capabilities") if not t.startswith(("Android permission", "iPhone permission"))}
    screens = sorted(n.split(":", 1)[1].strip() for n in report.values("names") if n.startswith("activity:"))
    return ([("faz", portuguese.translate(label, "pt")) for label in sorted(labels)]
            + [("tela", name.rsplit(".", 1)[-1]) for name in screens])


def create(folder, target=None, functions=(), wishes=(), rules=(), data=(), where=None, barriers=(), styles=(), flows=(), screens=(), idea=None, out=(), tests=(), choices=()):
    """New sheet, or more items in the one that exists. Returns (sheet, how many were added)."""
    try:
        sheet = load(folder)
    except ValueError:
        sheet = {"originals": [], "items": [], "rounds": []}
    new = 0
    if idea:
        sheet["idea"] = private(" ".join(idea.split()))
    new += sum(add(sheet, "fora", text) for text in out)
    for choice in choices:
        what, _, why = choice.partition("|")
        if not what.strip() or not why.strip():
            raise ValueError(f"use CHOICE | why, not {choice!r}")
        new += add(sheet, "escolha", f"{what.strip()}, porque {why.strip()}")
    if target:
        name = Path(target).name or target
        if name not in sheet["originals"]:
            sheet["originals"].append(name)
        new += sum(add(sheet, *item, where=name) for item in seen(target))
    new += sum(add(sheet, "faz", text, where) for text in functions)
    new += sum(add(sheet, "pedido", text) for text in wishes)
    new += sum(add(sheet, "regra", text, where) for text in rules)
    new += sum(add(sheet, "dado", text, where) for text in data)
    new += sum(add(sheet, "barreira", text, where) for text in barriers)
    for screen in screens:
        name, _, states = screen.partition("=")
        for state in [s.strip() for s in states.split(",") if s.strip()] or [""]:
            new += add(sheet, "tela", f"{name.strip()} ({state})" if state else name.strip(), where)
    for flow in flows:
        name, _, steps = flow.partition(":")
        parts = [s.strip() for s in steps.split(">") if s.strip()]
        if not parts:
            raise ValueError(f"use NAME: step > step, not {flow!r}")
        new += add(sheet, "fluxo", f"{name.strip()}: " + " ".join(f"{i}) {s}" for i, s in enumerate(parts, 1)), where)
    new += sum(add(sheet, "estilo", text, where) for text in styles)
    for test in tests:  # after the items, so the same call may create and test them
        accept(sheet, test)
    save(folder, sheet)
    return sheet, new


def mark(sheet, change):
    """change is "3=feito" or "3,4,5=parcial"."""
    ids, _, state = change.partition("=")
    if state not in STATES:
        raise ValueError(f"use ID=falta, parcial or feito, not {change!r}")
    wanted = {int(n) for n in ids.split(",")}
    unknown = wanted - {i["id"] for i in sheet["items"]}
    if unknown:
        raise ValueError(f"no item {sorted(unknown)}")
    for item in sheet["items"]:
        if item["id"] in wanted:
            item["state"] = state


def accept(sheet, text):
    """text is "3: given X, when Y, then Z": how to know item 3 is done."""
    number, _, test = text.partition(":")
    test = private(" ".join(test.split()))
    item = next((i for i in sheet["items"] if str(i["id"]) == number.strip() and i["group"] not in NOTES), None)
    if not item or not test:
        raise ValueError(f"use ID: how to test it, with the number of an item to build, not {text!r}")
    tests = item.setdefault("tests", [])
    if test not in tests:
        tests.append(test)


def goals(sheet):
    return [i for i in sheet["items"] if i["group"] not in NOTES]


def percent(sheet):
    items = goals(sheet)
    return round(100 * sum(STATES[i["state"]] for i in items) / len(items)) if items else 0


def score(folder, changes=()):
    """Applies the marks, records the round and returns the sheet as text."""
    sheet = load(folder)
    for change in changes:
        mark(sheet, change)
    if changes:
        sheet["rounds"].append(percent(sheet))
        save(folder, sheet)
    return to_text(sheet)


def swatches(item):
    """A small square for each color written as #rrggbb or #rgb."""
    colors = re.findall(r"#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b", item["text"])
    return "".join(f'<span style="display:inline-block;width:1em;height:1em;border:1px solid #999;background:{c}"></span> ' for c in colors)


def to_html(sheet):
    """The sheet as one page to read and decide on. Nothing is loaded from outside."""
    mark_of = {"feito": "&#10003;", "parcial": "&#8776;", "falta": "&#9675;"}
    esc = html.escape
    parts = ['<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Ficha do clone</title>',
             "<style>body{font:17px/1.5 system-ui;max-width:760px;margin:2em auto;padding:0 1em}"
             "li{list-style:none;margin:.3em 0}small{color:#666}progress{width:100%}</style>",
             f"<h1>Ficha do clone</h1><p>Original: {esc(', '.join(sheet['originals']) or 'nenhum')}</p>",
             f'<progress max="100" value="{percent(sheet)}"></progress><p>{percent(sheet)}% feito</p>']
    for group, title in GROUPS.items():
        items = [i for i in sheet["items"] if i["group"] == group]
        if items:
            parts.append(f"<h2>{esc(title)}</h2><ul>")
            for i in items:
                where = f" <small>visto em: {esc(i['seen'])}</small>" if i.get("seen") else ""
                parts.append(f"<li>{mark_of[i['state']]} {i['id']}. {swatches(i) if group == 'estilo' else ''}{esc(i['text'])}{where}</li>")
            parts.append("</ul>")
    return "\n".join(parts)


def missing(folder):
    """What is still undecided before writing code."""
    sheet = load(folder)
    groups = {i["group"] for i in sheet["items"]}
    lacks = []
    if not goals(sheet):
        lacks.append("Nenhum item para construir (--function ou --want).")
    untested = [str(i["id"]) for i in goals(sheet) if not i.get("tests")]
    if untested:
        lacks.append(f"Sem teste de aceite (--accept): itens {', '.join(untested)}.")
    if "fora" not in groups:
        lacks.append("Nada dito sobre o que fica de fora (--out).")
    if "escolha" not in groups:
        lacks.append("Nenhuma escolha técnica registrada (--choice).")
    return lacks


CHECKED = ("faz", "regra", "fluxo", "tela", "pedido")


def checklist(folder):
    """One thing to try in the new app for each item of the sheet."""
    sheet = load(folder)
    lines = ["# Conferência do clone", "", "Só marque depois de testar no app novo."]
    for group_, title in GROUPS.items():
        items = [i for i in sheet["items"] if i["group"] == group_ and group_ in CHECKED]
        if items:
            lines += ["", f"## {title}"] + [f"- [{'x' if i['state'] == 'feito' else ' '}] {i['id']}. Testar: {i['text']}" + "".join(f"\n  - {t}" for t in i.get("tests", [])) for i in items]
    path = Path(folder) / "CONFERENCIA.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


ORDER = (("barreira", "Resolver primeiro"), ("dado", "Guardar os dados"), ("tela", "Montar as telas"),
         ("fluxo", "Fazer cada tarefa funcionar"), ("faz", "Completar as funções"), ("regra", "Aplicar as regras"),
         ("pedido", "Deixar do seu jeito"))


def guide(folder):
    """The order to build the new app, from the sheet."""
    sheet = load(folder)
    lines = ["# Guia para construir", "", "Código, nome, textos, imagens e visual próprios. Nada copiado do original."]
    step = 0
    for group_, title in ORDER:
        items = [i for i in sheet["items"] if i["group"] == group_ and i["state"] != "feito"]
        if items:
            step += 1
            lines += ["", f"## {step}. {title}"] + [f"- {i['id']}. {i['text']}" for i in items]
    if not step:
        lines += ["", "Nada pendente."]
    lines += ["", "Depois de cada passo: `--check` e `--score`."]
    path = Path(folder) / "GUIA.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def report(folder):
    path = Path(folder) / "RELATORIO.html"
    path.write_text(to_html(load(folder)), encoding="utf-8")
    return path


def to_text(sheet):
    lines = ["# Ficha do clone", "", "Original: " + (", ".join(sheet["originals"]) or "nenhum")]
    if sheet.get("idea"):
        lines.append("Ideia: " + sheet["idea"])
    done = sum(i["state"] == "feito" for i in goals(sheet))
    lines.append(f"Placar: {done} de {len(goals(sheet))} feitos ({percent(sheet)}%)")
    if sheet["rounds"]:
        lines.append("Rodadas: " + " -> ".join(f"{p}%" for p in sheet["rounds"]))
    for group, title in GROUPS.items():
        items = [i for i in sheet["items"] if i["group"] == group]
        if items:
            lines += ["", f"## {title}"] + [f"- [{'x' if i['state'] == 'feito' else '~' if i['state'] == 'parcial' else ' '}] {i['id']}. {i['text']}" + (f" (visto em: {i['seen']})" if i.get("seen") else "") + "".join(f"\n  - aceite: {t}" for t in i.get("tests", [])) for i in items]
    return "\n".join(lines)
