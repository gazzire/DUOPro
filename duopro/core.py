"""Report model, byte-level helpers and the target dispatcher."""
import hashlib
import math
import re
from contextvars import ContextVar
from collections import Counter
from pathlib import Path

MAX_READ = 64 * 1024 * 1024  # bytes examined per file
WANTED = ContextVar("wanted", default=None)  # word searched with --find


class Report:
    def __init__(self, target, kind="unknown"):
        self.target = target
        self.kind = kind
        self.findings = []  # (section, text_key_or_text, certainty)
        self.blind = []     # what could NOT be examined
        self.places = {}    # (section, text) -> up to 3 places where it was seen
        self.strings = []   # (where, string) matching the searched word
        self.wanted = (WANTED.get() or "").lower()

    def keep(self, where, values, clean=str):
        if self.wanted:
            self.strings.extend((where, clean(v)) for v in values if self.wanted in v.lower())

    def add(self, section, text, sure=True, where=None):
        if where:
            places = self.places.setdefault((section, str(text)), [])
            if where not in places and len(places) < 3:
                places.append(where)
        item = (section, str(text), "seen" if sure else "inferred")
        if item not in self.findings:
            self.findings.append(item)

    def cannot(self, text):
        if text not in self.blind:
            self.blind.append(text)

    def find(self, term, limit=50):
        term = term.lower()
        hits = []
        for where, value in self.strings:
            if term in value.lower() and (where, value) not in hits:
                hits.append((where, value[:200]))
                if len(hits) >= limit:
                    break
        return hits

    def values(self, section):
        return {t for s, t, _ in self.findings if s == section}

    def to_dict(self):
        return {"target": self.target, "kind": self.kind,
                "findings": [{"section": s, "text": t, "certainty": c, "where": self.places.get((s, t), [])}
                             for s, t, c in self.findings],
                "not_examined": self.blind}


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def extract_strings(data, minimum=5, limit=200_000):
    """Printable ASCII and UTF-16LE strings, like the classic `strings` tool."""
    out = []
    for pattern, codec in ((rb"[\x20-\x7e]{%d,}" % minimum, "ascii"),
                           (rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, "utf-16-le")):
        for match in re.finditer(pattern, data):
            out.append(match.group()[:2000].decode(codec))
            if len(out) >= limit:
                return out
    return out


def read_capped(path, report):
    path = Path(path)
    with path.open("rb") as handle:
        data = handle.read(MAX_READ)
    if path.stat().st_size > len(data):
        report.cannot(f"{path.name}: only the first {MAX_READ >> 20} MB were read")
    return data


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def analyze(target, term=None):
    WANTED.set(term)
    from . import files, judge, tools, web
    judge.load_learned()
    path = Path(target)
    if re.match(r"https?://", target, re.I):
        report = web.analyze_site(target)
    elif path.is_dir():
        report = files.analyze_folder(path)
    elif path.is_file():
        report = files.analyze_file(path)
    else:
        raise FileNotFoundError(target)
    tools.suggest(report)
    return report
