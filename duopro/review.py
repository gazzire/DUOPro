"""Review of source code by fixed rules. Nothing is run and no source text is copied into the result."""
import ast
import os
import re
import subprocess
from pathlib import Path

from .signatures import SECRET, mask

SKIP = {".git", "node_modules", "dist", "build", "venv", ".venv", "vendor", "__pycache__", "target", "bin", "obj"}
CODE = {".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".html", ".vue", ".json", ".env", ".yml", ".yaml", ".toml", ".ini"}
LIMIT = 1_000_000
ORDER = ("alta", "média", "baixa")
PASSWORD = re.compile(r"""(?i)\b\w*(?:password|passwd|senha|secret|api_?key|token)\w*["']?\s*[:=]\s*["'](?!__\w+__["'])([^"'\s{}$<>]{6,})["']""")

WEB = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".html", ".vue"}
WEB_RULES = [
    (re.compile(r"""\.(?:inner|outer)HTML\s*\+?=(?!=)(?!\s*(?:""|''|``|"[^"+]*"|'[^'+]*')\s*;?\s*$)"""), "alta",
     "Texto colocado na página como HTML (XSS)", "Use textContent, ou limpe o texto antes"),
    (re.compile(r"\bdangerouslySetInnerHTML\b|\bv-html\s*="), "alta",
     "HTML inserido direto na tela (XSS)", "Mostre como texto, ou limpe o HTML antes"),
    (re.compile(r"\bdocument\.write\s*\("), "média", "document.write na página", "Crie o elemento e use textContent"),
    (re.compile(r"(?<![.\w])eval\s*\(|\bnew Function\s*\("), "alta", "Texto rodado como código", "Use JSON.parse ou uma lista de opções permitidas"),
    (re.compile(r"""(?i)["'`]\s*(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^"'`]*(?:\$\{|["'`]\s*\+)"""), "alta",
     "Consulta ao banco montada juntando texto (injeção de SQL)", "Use parâmetros: query(sql, [valor])"),
    (re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED"), "alta",
     "Conferência do certificado desligada", "Tire essa opção"),
    (re.compile(r"^\s*debugger\s*;?\s*$"), "baixa", "Ponto de parada esquecido (debugger)", "Apague a linha"),
]


def web_rules(text):
    for number, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000 or line.lstrip().startswith(("//", "*", "/*")):
            continue
        for pattern, severity, problem, fix in WEB_RULES:
            if pattern.search(line):
                yield number, severity, problem, fix


def _name(node):
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


def _built(node):
    """True when a text is assembled from pieces at run time."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp):
        return not all(isinstance(side, ast.Constant) for side in (node.left, node.right))
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def _call(node):
    name = _name(node.func)
    last = name.rsplit(".", 1)[-1]
    first = node.args[0] if node.args else None
    keys = {k.arg: k.value for k in node.keywords}
    value = lambda key: getattr(keys.get(key), "value", None)
    if last in ("execute", "executemany", "executescript") and first is not None and _built(first):
        yield "alta", "Consulta ao banco montada juntando texto (injeção de SQL)", "Passe os valores como parâmetros: execute(sql, (valor,))"
    if name in ("eval", "exec") and first is not None and not isinstance(first, ast.Constant):
        yield "alta", f"{name} roda texto como código", "Troque por ast.literal_eval ou por uma lista de opções permitidas"
    if name.startswith("subprocess.") and value("shell") is True:
        yield "alta", "Comando rodado pelo terminal (shell=True)", "Passe o comando como lista e tire o shell=True"
    if name == "os.system" and first is not None and not isinstance(first, ast.Constant):
        yield "alta", "Comando do sistema montado em tempo de execução", "Use subprocess.run com uma lista"
    if name in ("pickle.load", "pickle.loads"):
        yield "média", "pickle pode executar código escondido no arquivo", "Para dados de fora, use json"
    if name == "yaml.load" and "Loader" not in keys and len(node.args) < 2:
        yield "média", "yaml.load sem Loader", "Use yaml.safe_load"
    if "verify" in keys and value("verify") is False:
        yield "alta", "Conferência do certificado desligada (verify=False)", "Tire o verify=False"


def python_rules(text):
    """(line, severity, problem, fix) of a Python file."""
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        yield error.lineno or 1, "média", "O Python não conseguiu ler o arquivo (erro de escrita ou versão mais nova)", "Rode o arquivo e corrija a linha"
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for found in _call(node):
                yield (node.lineno, *found)
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            yield node.lineno, "baixa", "except sem tipo esconde qualquer erro", "Diga qual erro esperar: except OSError"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults + node.args.kw_defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    yield default.lineno, "média", "Lista ou dicionário como valor padrão é dividido entre as chamadas", "Use None e crie dentro da função"


def secret_rules(text):
    for number, line in enumerate(text.splitlines(), 1):
        key = SECRET.search(line)
        if key:
            yield number, "alta", f"Chave exposta no código: {mask(key.group())}", "Tire do código, troque a chave e guarde em variável de ambiente"
        elif PASSWORD.search(line):
            yield number, "média", "Senha ou chave escrita no código", "Guarde em variável de ambiente ou arquivo fora do git"


def check(text, suffix):
    """Findings of one file. A line with 'duopro: ok' was accepted by the author."""
    found = list(secret_rules(text))
    if suffix == ".py":
        found += python_rules(text)
    elif suffix in WEB:
        found += web_rules(text)
    lines = text.splitlines()
    return [f for f in found if "duopro: ok" not in "".join(lines[f[0] - 1:f[0]])]


def files(root):
    if root.is_file():
        yield root
        return
    for folder, names, filenames in os.walk(root):
        names[:] = sorted(n for n in names if n not in SKIP)
        for filename in sorted(filenames):
            path = Path(folder) / filename
            if (path.suffix.lower() in CODE or filename == ".env") and not path.is_symlink():
                yield path


def _git(root, *args):
    # settings of the repository must not make git run other programs
    command = ["git", "-C", str(root), "-c", "core.fsmonitor=false", "-c", "core.quotepath=false", *args]
    try:
        done = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(f"git did not answer: {error}")
    if done.returncode:
        raise ValueError(done.stderr.strip() or "git failed")
    return done.stdout


def changed(root, base="HEAD"):
    """{file: changed lines} since `base`; None means the whole file is new."""
    if base.startswith("-"):
        raise ValueError(f"not a git version: {base}")
    diff = _git(root, "diff", "--no-ext-diff", "--no-textconv", "--relative", "--unified=0",
                "--src-prefix=a/", "--dst-prefix=b/", base, "--")
    lines, name = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[6:].rstrip("\t") if line.startswith("+++ b/") else None
        elif name and line.startswith("@@"):
            start, count = re.match(r"@@ \S+ \+(\d+)(?:,(\d+))?", line).groups()
            lines.setdefault(name, set()).update(range(int(start), int(start) + int(count or 1)))
    for name in _git(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0"):
        if name:
            lines[name] = None
    return lines


def review(target, base=None):
    """(findings, files read, files left out). A finding is (severity, file, line, problem, fix)."""
    root = Path(target)
    if not root.exists():
        raise ValueError(f"not found: {target}")
    if base is not None and not root.is_dir():
        raise ValueError("to review only the changes, give the project folder")
    only = None if base is None else changed(root, base)
    findings, read, left = [], 0, []
    for path in files(root):
        name = path.name if root.is_file() else path.relative_to(root).as_posix()
        if only is not None and name not in only:
            continue
        try:
            if path.stat().st_size > LIMIT:
                left.append(f"{name} (grande demais)")
                continue
            text = path.read_text(encoding="utf-8-sig")
            found = check(text, path.suffix.lower())
        except (OSError, UnicodeDecodeError, ValueError, RecursionError):
            left.append(f"{name} (não deu para ler)")
            continue
        read += 1
        findings += [(severity, name, line, problem, fix) for line, severity, problem, fix in found
                     if only is None or only[name] is None or line in only[name]]
    findings.sort(key=lambda f: (ORDER.index(f[0]), f[1], f[2]))
    return findings, read, left


def to_text(findings, read, left):
    out = [f"Revisão: {read} arquivos lidos, {len(findings)} apontamentos"]
    for severity, name, line, problem, fix in findings:
        out.append(f"\n[{severity}] {name}:{line}\n  {problem}\n  Como corrigir: {fix}")
    if left:
        out.append("\nNão examinados:" + "".join(f"\n  {item}" for item in left))
    out.append("\nSão regras fixas: erro de lógica só aparece lendo o código.")
    return "\n".join(out)
