"""The structure of a page (top, menu, highlight, cards, footer). No text, image or class of the original is kept."""
from html.parser import HTMLParser
from pathlib import Path

from . import web

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
HIDDEN = {"script", "style", "noscript", "template", "svg", "head", "iframe"}
LANDMARK = {"header": "topo", "nav": "menu", "footer": "rodapé", "aside": "lateral", "form": "formulário"}
WRAPPER = {"#root", "html", "body", "main", "div", "center"}
SELF_CLOSING = {"li", "p", "option", "tr", "td", "th", "dt", "dd"}
DEPTH = 200
LIMIT = 5_000_000


class Node:
    def __init__(self, tag, attrs=None):
        self.tag, self.attrs, self.children = tag, attrs or {}, []  # children: nodes and texts

    def nodes(self):
        return [c for c in self.children if isinstance(c, Node)]

    def walk(self):
        stack = [self]
        while stack:
            node = stack.pop()
            yield node
            stack += reversed(node.nodes())


class _Tree(HTMLParser):
    def __init__(self):
        super().__init__()
        self.root = Node("#root")
        self.stack = [self.root]

    def handle_starttag(self, tag, attrs):
        if tag in SELF_CLOSING and self.stack[-1].tag == tag:
            self.stack.pop()
        node = Node(tag, {k: v or "" for k, v in attrs})
        self.stack[-1].children.append(node)
        if tag not in VOID and len(self.stack) < DEPTH:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1].children.append(Node(tag, {k: v or "" for k, v in attrs}))

    def handle_endtag(self, tag):
        for at in range(len(self.stack) - 1, 0, -1):
            if self.stack[at].tag == tag:
                del self.stack[at:]
                return

    def handle_data(self, data):
        if data.strip() or data:
            self.stack[-1].children.append(data)


def tree(html):
    parser = _Tree()
    parser.feed(html)
    parser.close()
    return parser.root


def read(target):
    """The text of a page: a web address or a saved .html file."""
    if target.startswith(("http://", "https://")):
        return web.fetch(target)[2]
    path = Path(target)
    if not path.is_file():
        raise ValueError(f"not found: {target}")
    if path.stat().st_size > LIMIT:
        raise ValueError(f"page too large: {target}")
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _hidden(node):
    return node.tag in HIDDEN or "hidden" in node.attrs or "display:none" in node.attrs.get("style", "").replace(" ", "")


def _useful(node):
    """Elements a visitor sees something of."""
    return [c for c in node.nodes() if not _hidden(c) and any(
        n.tag in {"img", "input", "button", "video", "textarea", "select"} or any(isinstance(t, str) and t.strip() for t in n.children)
        for n in c.walk())]


def _repeated(children):
    """The largest group of look-alike siblings (same tag and class), when there are at least 3."""
    groups = {}
    for child in children:
        name = child.attrs.get("class", "").split()
        if child.tag in {"div", "article", "li", "a", "section"} and (name or child.tag in {"article", "li"}):
            groups.setdefault((child.tag, name[0] if name else ""), []).append(child)
    best = max(groups.values(), key=len, default=[])
    return best if len(best) >= 3 else []


def _count(node):
    found = {"títulos": 0, "parágrafos": 0, "imagens": 0, "links": 0, "botões": 0, "campos": 0}
    stack = [node]
    while stack:
        n = stack.pop()
        if _hidden(n):
            continue
        stack += n.nodes()
        if n.tag in {"h1", "h2", "h3", "h4"}:
            found["títulos"] += 1
        elif n.tag == "p":
            found["parágrafos"] += 1
        elif n.tag in {"img", "video", "picture"}:
            found["imagens"] += n.tag != "picture"
        elif n.tag == "a":
            found["links"] += 1
        elif n.tag == "button" or (n.tag == "input" and n.attrs.get("type") in {"submit", "button"}):
            found["botões"] += 1
        elif n.tag in {"input", "textarea", "select"} and n.attrs.get("type") != "hidden":
            found["campos"] += 1
    return found


def _block(node, kind=None):
    group = _repeated(_useful(node))
    if not group:
        lists = [c for c in node.walk() if c is not node and _repeated(_useful(c))]
        group = _repeated(_useful(lists[0])) if lists else []
    if kind is None:
        kind = LANDMARK.get(node.tag)
    if kind is None:
        tags = {n.tag for n in node.walk()}
        kind = "destaque" if "h1" in tags else "formulário" if "form" in tags else "cartões" if group else "seção"
    block = {"kind": kind, **_count(node)}
    if group and kind == "cartões":
        block["itens"] = len(group)
        block["cada"] = _count(group[0])
    return block


def _by_heading(node):
    """A flat page cut only by subtitles: one part for each h2."""
    parts = [Node(node.tag)]
    for child in node.nodes():
        if child.tag == "h2" and parts[-1].children:
            parts.append(Node("section"))
        if not _hidden(child):
            parts[-1].children.append(child)
    return parts


def of_html(html):
    """[{kind, counts...}] in page order."""
    root = tree(html)
    found = []
    stack = [(root, True)]
    while stack:
        node, first = stack.pop()
        children = _useful(node)
        flat = node.tag in WRAPPER and sum(c.tag == "h2" for c in children) >= 2
        if flat:
            found += [_block(part) for part in _by_heading(node) if _useful(part)]
        elif node.tag in LANDMARK or node.tag == "article":
            found.append(_block(node))
        elif _repeated(children) and len(_repeated(children)) * 2 >= len(children):
            found.append(_block(node, "cartões"))
        elif node.tag == "section" and not any(c.tag == "section" for c in children):
            found.append(_block(node))
        elif first or node.tag == "section" or (node.tag in WRAPPER and (len(children) == 1 or any(c.tag in WRAPPER | {"section", "article", *LANDMARK} for c in children))):
            stack += [(c, False) for c in reversed(children)]
        else:
            found.append(_block(node))
    return found


def of(target):
    return of_html(read(target))


def to_text(blocks):
    if not blocks:
        return "Nenhum bloco visível. A página pode ser montada por JavaScript."
    out = [f"Blocos da página: {len(blocks)}"]
    for number, block in enumerate(blocks, 1):
        parts = [f"{block[k]} {k}" for k in ("títulos", "parágrafos", "imagens", "links", "botões", "campos") if block[k]]
        name = block["kind"] + (f" ({block['itens']} itens)" if "itens" in block else "")
        out.append(f"  {number}. {name}: {', '.join(parts) or 'só texto solto'}")
    out.append("\nSó a estrutura foi lida. O app novo tem texto, imagens e visual próprios.")
    return "\n".join(out)


def _inside(counts, title="h2"):
    out = []
    if counts["imagens"]:
        out.append('<div class="imagem">Imagem sua</div>')
    if counts["títulos"]:
        out.append(f"<{title}>Seu título</{title}>")
    if counts["parágrafos"]:
        out.append("<p>Seu texto aqui.</p>")
    out += ['<label>Campo <input type="text"></label>'] * min(counts["campos"], 8)
    if counts["botões"]:
        out.append('<button type="button">Ação</button>')
    elif counts["links"]:
        out.append('<a href="#">Seu link</a>')
    return out


def skeleton(blocks):
    """A new page with the same order of blocks and nothing from the original."""
    tags = {"topo": "header", "menu": "nav", "rodapé": "footer", "lateral": "aside"}
    out = ['<!doctype html>', '<html lang="pt-BR">', '<head>', '<meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">', '<title>Minha página</title>', '<style>',
           "body{margin:0;font-family:system-ui,sans-serif;line-height:1.5}",
           "body>*{display:block;padding:2rem max(1rem,calc(50% - 32rem));border-bottom:1px solid #ddd}",
           ".cartoes{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr))}",
           ".cartoes>div{border:1px solid #ddd;border-radius:8px;padding:1rem}",
           ".imagem{background:#eee;padding:3rem 1rem;text-align:center}", "label{display:block}",
           '</style>', '</head>', '<body>']
    for block in blocks:
        kind = block["kind"]
        tag = tags.get(kind, "section")
        out.append(f"<{tag}> <!-- {kind} -->")
        if kind == "menu" or (kind in {"topo", "rodapé"} and block["links"]):
            out += [f'<a href="#">Link {n}</a>' for n in range(1, min(block["links"], 8) + 1)]
        elif "itens" in block:
            out.append('<div class="cartoes">')
            out += ["<div>" + "".join(_inside(block["cada"], "h3")) + "</div>"] * min(block["itens"], 12)
            out.append("</div>")
        else:
            out += _inside(block, "h1" if kind == "destaque" else "h2")
        out.append(f"</{tag}>")
    return "\n".join(out + ["</body>", "</html>", ""])
