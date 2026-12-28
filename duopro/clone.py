"""Sheet of an original program, to build a new app from it.
The sheet records what the original does, never its code, texts or images."""
import json
from pathlib import Path

from . import abilities, portuguese
from .core import analyze

GROUPS = {"faz": "O que o original faz", "tela": "Telas do original", "pedido": "Do meu jeito"}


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


def add(sheet, group, text):
    """Adds once. Nothing is ever removed."""
    text = " ".join(text.split())
    if not text or any(i["group"] == group and i["text"].lower() == text.lower() for i in sheet["items"]):
        return 0
    sheet["items"].append({"id": len(sheet["items"]) + 1, "group": group, "text": text})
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


def create(folder, target=None, functions=(), wishes=()):
    """New sheet, or more items in the one that exists. Returns (sheet, how many were added)."""
    try:
        sheet = load(folder)
    except ValueError:
        sheet = {"originals": [], "items": []}
    new = 0
    if target:
        name = Path(target).name or target
        if name not in sheet["originals"]:
            sheet["originals"].append(name)
        new += sum(add(sheet, *item) for item in seen(target))
    new += sum(add(sheet, "faz", text) for text in functions)
    new += sum(add(sheet, "pedido", text) for text in wishes)
    save(folder, sheet)
    return sheet, new


def to_text(sheet):
    lines = ["# Ficha do clone", "", "Original: " + (", ".join(sheet["originals"]) or "nenhum")]
    for group, title in GROUPS.items():
        items = [i for i in sheet["items"] if i["group"] == group]
        if items:
            lines += ["", f"## {title}"] + [f"- {i['id']}. {i['text']}" for i in items]
    return "\n".join(lines)
