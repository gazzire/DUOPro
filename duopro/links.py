"""Who uses whom: the files of a project, linked by their imports. Nothing is run."""
import ast
import os
import posixpath
import re
from pathlib import Path

SKIP = {".git", "node_modules", "dist", "build", "venv", ".venv", "vendor", "__pycache__", "target", "out"}
COPIES = re.compile(r"(?i)backup|copia|copias|site-packages|\.min\.")
JS = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".vue")
IMPORTED = re.compile(r"""(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'](\.{1,2}/[^"'?#]*)""")
SOURCE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"'?#:]+)""", re.IGNORECASE)
STARTS = re.compile(r"(^|/)(__init__|__main__|setup|conftest|main|index|app|run|server|cli|manage|install)\.\w+$|(^|/)(tests?|scripts?)/|(^|/)test_|[._](test|spec|config)\.")
MAIN = re.compile(r"""^if __name__ == ["']__main__["']""", re.MULTILINE)
LIMIT = 1_000_000


def read(root):
    """{relative name: text} of the code and pages of the folder."""
    found = {}
    for folder, names, filenames in os.walk(root):
        if any(n.endswith(".dist-info") for n in names):  # libraries of others, copied in
            names[:] = []
            continue
        names[:] = sorted(n for n in names if n not in SKIP and not COPIES.search(n))
        for filename in sorted(filenames):
            path = Path(folder) / filename
            if path.suffix.lower() not in (".py", ".html", *JS) or path.is_symlink() or COPIES.search(filename):
                continue
            if path.stat().st_size <= LIMIT:
                found[path.relative_to(root).as_posix()] = path.read_text(encoding="utf-8-sig", errors="replace")
    return found


def _python(name, text, files):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    here = posixpath.dirname(name)
    wanted = []  # (folders to try, dotted module)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            wanted += [(None, alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = here
            for _ in range(node.level - 1):
                base = posixpath.dirname(base)
            folders = [base] if node.level else None
            module = node.module or ""
            wanted.append((folders, module))
            wanted += [(folders, f"{module}.{alias.name}".strip(".")) for alias in node.names]
    # the folder of the file, those above it, and src
    around = [here]
    while around[-1]:
        around.append(posixpath.dirname(around[-1]))
    found = set()
    for folders, module in wanted:
        path = module.replace(".", "/")
        for folder in folders if folders is not None else [*around, "src"]:
            base = posixpath.join(folder, path) if path else folder
            hit = next((c for c in (base + ".py", posixpath.join(base, "__init__.py")) if c in files), None)
            if hit:
                found.add(hit)
                break
    return found


def _web(name, text, files):
    here = posixpath.dirname(name)
    found = set()
    wanted = IMPORTED.findall(text)
    if name.endswith((".html", ".vue")):
        wanted += SOURCE.findall(text)
    for spec in wanted:
        base = posixpath.normpath(spec.lstrip("/") if spec.startswith("/") else posixpath.join(here, spec))
        stem = re.sub(r"\.[cm]?jsx?$", "", base)  # TypeScript imports ./a.js for a.ts
        tries = [base, *(base + e for e in JS), *(stem + e for e in JS), *(posixpath.join(base, "index" + e) for e in JS)]
        hit = next((c for c in tries if c in files), None)
        if hit:
            found.add(hit)
    return found


def graph(files):
    """{file: files it imports}."""
    return {name: (_python if name.endswith(".py") else _web)(name, text, files) - {name}
            for name, text in files.items()}


def cycles(uses):
    """Groups of files that import each other (Tarjan, without recursion)."""
    order, low, stack, waiting, found = {}, {}, [], set(), []
    for start in sorted(uses):
        if start in order:
            continue
        work = [(start, iter(sorted(uses[start])))]
        order[start] = low[start] = len(order)
        stack.append(start)
        waiting.add(start)
        while work:
            node, rest = work[-1]
            child = next(rest, None)
            if child is not None:
                if child not in order:
                    order[child] = low[child] = len(order)
                    stack.append(child)
                    waiting.add(child)
                    work.append((child, iter(sorted(uses[child]))))
                elif child in waiting:
                    low[node] = min(low[node], order[child])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == order[node]:
                group = []
                while not group or group[-1] != node:
                    group.append(stack.pop())
                    waiting.discard(group[-1])
                if len(group) > 1:
                    found.append(sorted(group))
    return found


def of(target):
    root = Path(target)
    if not root.is_dir():
        raise ValueError("give the project folder")
    files = read(root)
    uses = graph(files)
    used = {}
    for name, targets in uses.items():
        for other in targets:
            used.setdefault(other, set()).add(name)
    alone = [n for n, text in files.items()
             if n not in used and not n.endswith(".html") and not STARTS.search(n) and not MAIN.search(text)]
    return uses, used, cycles(uses), sorted(alone)


def to_text(uses, used, loops, alone, shown=10):
    out = [f"Ligações: {len(uses)} arquivos, {sum(len(v) for v in uses.values())} ligações"]
    if used:
        out.append("\nMais usados (mexer com cuidado):")
        out += [f"  {name}: usado por {len(by)}" for name, by in sorted(used.items(), key=lambda i: (-len(i[1]), i[0]))[:shown]]
    out.append(f"\nUsam uns aos outros em círculo: {len(loops)}")
    out += ["  " + " <-> ".join(group) for group in loops]
    out.append(f"\nNinguém importa (confira antes de apagar): {len(alone)}")
    out += [f"  {name}" for name in alone]
    out.append("\nLê import de Python e de JavaScript. Arquivo chamado por comando ou carregado por nome não aparece.")
    return "\n".join(out)
