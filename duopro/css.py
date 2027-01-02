"""Reads the layout rules of a stylesheet and says which ones reach an element. Nothing is rendered."""
import re

PROPERTIES = ("display", "position", "flex-direction", "flex-wrap", "grid-template-columns", "justify-content",
              "align-items", "text-align", "width", "max-width", "height", "min-height", "margin", "padding", "gap")
COMMENT = re.compile(r"/\*.*?\*/", re.S)
COMPOUND = re.compile(r"^(\*|[a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)$")
VAR = re.compile(r"var\(\s*(--[\w-]+)\s*(?:,\s*([^()]*))?\)")


def _blocks(text):
    """(prelude, body) for each top level rule."""
    depth, start, prelude = 0, 0, ""
    for at, char in enumerate(text):
        if char == "{":
            if depth == 0:
                prelude, start = text[start:at].split(";")[-1].strip(), at + 1
            depth += 1
        elif char == "}" and depth:
            depth -= 1
            if depth == 0:
                yield prelude, text[start:at]
                start = at + 1


def declarations(body):
    found = {}
    for part in body.split(";"):
        name, colon, value = part.partition(":")
        name, value = name.strip().lower(), value.replace("!important", "").strip()
        if colon and value and (name in PROPERTIES or name.startswith("--")):
            found[name] = " ".join(value.split())
    return found


def _selector(text):
    """[(tag, ids, classes, child)] from left to right, or None when it is more than we read."""
    steps, child = [], False
    for token in text.replace(">", " > ").split():
        if token == ">":
            child = True
            continue
        match = COMPOUND.match(token)
        if not match or not token:
            return None
        names = re.findall(r"[.#][\w-]+", match.group(2))
        tag = (match.group(1) or "*").lower()
        steps.append((tag, {n[1:] for n in names if n[0] == "#"}, {n[1:] for n in names if n[0] == "."}, child))
        child = False
    return steps or None


def parse(text):
    """(rules, variables). Rules for special screens (@media and the like) are left out."""
    rules, variables = [], {}
    for prelude, body in _blocks(COMMENT.sub("", text)):
        if prelude.startswith("@"):
            continue
        found = declarations(body)
        if not found:
            continue
        for part in prelude.split(","):
            part = part.strip()
            if part in (":root", "html"):
                variables.update({k: v for k, v in found.items() if k.startswith("--")})
            steps = _selector(part)
            if steps:
                weight = tuple(sum(values) for values in zip(*((len(i), len(c), t != "*") for t, i, c, _ in steps)))
                rules.append((weight, len(rules), steps, {k: v for k, v in found.items() if not k.startswith("--")}))
    return rules, variables


def _fits(step, node):
    tag, ids, classes, _ = step
    return ((tag == "*" or node.tag == tag) and all(node.attrs.get("id") == i for i in ids)
            and classes <= set(node.attrs.get("class", "").split()))


def _reaches(steps, path):
    """path is the element with its parents, root first."""
    if not _fits(steps[-1], path[-1]):
        return False
    at = len(path) - 2
    for index in range(len(steps) - 2, -1, -1):
        child = steps[index + 1][3]
        while at >= 0 and not _fits(steps[index], path[at]):
            if child:
                return False
            at -= 1
        if at < 0:
            return False
        at -= 1
    return True


def style_of(path, rules, variables):
    """The layout declarations that apply to path[-1], strongest last."""
    found = {}
    for _, _, _, values in sorted((r for r in rules if _reaches(r[2], path)), key=lambda r: r[:2]):
        found.update(values)
    found.update({k: v for k, v in declarations(path[-1].attrs.get("style", "")).items() if not k.startswith("--")})
    return {k: VAR.sub(lambda m: variables.get(m.group(1), m.group(2) or m.group(0)), v) for k, v in found.items()}
