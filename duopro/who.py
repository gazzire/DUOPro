"""Where a function or class is defined and who uses it, matched by name. Nothing is run."""
import ast
import re
from pathlib import Path

from . import links

NAME = re.compile(r"[A-Za-z_$][\w$]*")
# strings are matched too, so that "//" inside an address is not taken for a comment
NOISE = re.compile(r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*.*?\*/""", re.DOTALL)


def _python(text, wanted):
    """(definitions, uses) as (line, what)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return [], []
    defined, used = [], []
    stack = [(tree, "")]
    while stack:
        node, inside = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == wanted:
                defined.append((node.lineno, f"{'classe' if isinstance(node, ast.ClassDef) else 'função'}{' dentro de ' + inside if inside else ''}"))
            inside = f"{inside}.{node.name}" if inside else node.name
        called = node.func if isinstance(node, ast.Call) else None
        if called is not None and wanted in (getattr(called, "id", None), getattr(called, "attr", None)):
            used.append((called.end_lineno, "chamada", inside))
        elif wanted in (getattr(node, "id", None), getattr(node, "attr", None)) and isinstance(getattr(node, "ctx", None), ast.Load):
            used.append((node.end_lineno, "citada", inside))
        elif isinstance(node, (ast.Import, ast.ImportFrom)) and any(a.name.split(".")[-1] == wanted for a in node.names):
            used.append((node.lineno, "importada", inside))
        stack += [(child, inside) for child in ast.iter_child_nodes(node)]
    calls = {(line, inside) for line, how, inside in used if how == "chamada"}
    used = [u for u in used if u[1] != "citada" or (u[0], u[2]) not in calls]
    return defined, sorted(set(used))


def _web(name, text, wanted):
    if not name.endswith((".html", ".vue")):  # in pages the call may sit inside quotes: onclick="f()"
        text = NOISE.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)
    word = re.escape(wanted)
    definition = re.compile(
        rf"\b(?:function\s*\*?|class|interface)\s+{word}(?![\w$])"
        rf"|\b(?:const|let|var)\s+{word}\s*="
        rf"|(?<![\w$.]){word}\s*[:=]\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)"
        rf"|^\s*(?:(?:public|private|protected|static|async|get|set)\s+)*{word}\s*\([^()]*\)\s*(?::[^{{=;]+)?\{{")
    mention = re.compile(rf"(?<![\w$]){word}(?![\w$])")
    defined, used = [], []
    for number, line in enumerate(text.split("\n"), 1):
        found = definition.search(line)
        if found:
            defined.append((number, "definição"))
            line = line[:found.start()] + line[found.end():]
        if mention.search(line):
            how = "importada" if re.match(r"\s*(?:import|export)\b.*(?:\bfrom\b|\{)", line) else \
                "chamada" if re.search(rf"(?<![\w$]){word}\s*\(", line) else "citada"
            used.append((number, how, ""))
    return defined, used


def of(target, wanted):
    """([(file, line, what)], [(file, line, how, inside)])."""
    wanted = wanted.rsplit(".", 1)[-1]
    if not NAME.fullmatch(wanted):
        raise ValueError("give the name of a function or class")
    root = Path(target)
    if not root.is_dir():
        raise ValueError("give the project folder")
    defined, used = [], []
    for name, text in links.read(root).items():
        if wanted not in text:
            continue
        here, there = _python(text, wanted) if name.endswith(".py") else _web(name, text, wanted)
        defined += [(name, *d) for d in here]
        used += [(name, *u) for u in there]
    return sorted(defined), sorted(used)


def to_text(wanted, defined, used, shown=40):
    if not defined and not used:
        return f"{wanted}: não encontrei em Python, JavaScript nem páginas desta pasta."
    out = [f"{wanted}\n\nDefinida em: {len(defined)}"]
    out += [f"  {name}:{line}  {what}" for name, line, what in defined] or ["  nenhum lugar aqui (vem de fora)"]
    out.append(f"\nUsada em: {len(used)}")
    out += [f"  {name}:{line}  {how}{' em ' + inside if inside else ''}" for name, line, how, inside in used[:shown]]
    if len(used) > shown:
        out.append(f"  ... e mais {len(used) - shown}")
    if not used:
        out.append("  nenhum uso encontrado (confira antes de apagar)")
    out.append("\nCasa pelo nome: funções de mesmo nome se misturam, e chamada montada em texto não aparece.")
    return "\n".join(out)
