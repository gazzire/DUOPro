"""Self-approval: new knowledge enters only if it proves itself. Every change can be undone.

It only ever writes DATA (patterns and their examples). It never downloads or runs code."""
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import signatures

KNOWLEDGE = Path(os.environ.get("DUOPRO_HOME", Path.home() / ".duopro"))
MAX_FILE, MAX_PATTERN, MAX_EXAMPLE = 64_000, 200, 200

# ordinary text that a good signature must not match
CONTROL = """Copyright (c) All rights reserved. The quick brown fox jumps over the lazy dog.
Error: file not found. Please try again later. Loading configuration settings
import os, sys, json, re  def main(argv=None): return 0  class Report: pass
function render(data) { return data.map(item => item.name).join(', '); }
https://example.com/index.html  C:\\Program Files\\Example\\app.exe  KERNEL32.dll CreateFileW ReadFile
version 1.2.3 build release debug window button click open save close print network user data value"""


def _read(name, default):
    path = KNOWLEDGE / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def _write(name, value):
    KNOWLEDGE.mkdir(parents=True, exist_ok=True)
    temporary = KNOWLEDGE / (name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=1), encoding="utf-8")
    temporary.replace(KNOWLEDGE / name)


def learned():
    return _read("knowledge.json", [])


def load_learned():
    """Add what was approved to the signatures used by every analysis."""
    for item in learned():
        signatures.COMPONENTS[item["label"]] = item["pattern"]


def _hits(pattern, texts):
    """Match in a separate process, so a pathological pattern cannot hang DUOPro."""
    code = ("import json,re,sys;d=json.load(sys.stdin);"
            "print(json.dumps([bool(re.search(d[0],t,re.I)) for t in d[1]]))")
    done = subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps([pattern, texts]),
                          capture_output=True, text=True, timeout=5, check=True)
    return json.loads(done.stdout)


def judge(candidate):
    """Return the reason for refusal, or None when the candidate passes every proof."""
    if not isinstance(candidate, dict):
        return "not an object"
    label, pattern = candidate.get("label"), candidate.get("pattern")
    positive, negative = candidate.get("positive"), candidate.get("negative")
    if not isinstance(label, str) or not 3 <= len(label) <= 80 or not label.isprintable():
        return "bad label"
    if not isinstance(pattern, str) or not 4 <= len(pattern) <= MAX_PATTERN:
        return "bad pattern length"
    for examples in (positive, negative):
        if (not isinstance(examples, list) or not 2 <= len(examples) <= 20
                or not all(isinstance(e, str) and 0 < len(e) <= MAX_EXAMPLE for e in examples)):
            return "needs 2 to 20 positive and 2 to 20 negative examples"
    try:
        re.compile(pattern)
    except re.error:
        return "pattern does not compile"
    if label in signatures.COMPONENTS:
        return "this label already exists"
    past = [e for item in learned() for e in item["positive"]]
    controls = CONTROL.splitlines()
    try:
        results = _hits(pattern, positive + negative + controls + past)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        return "pattern is too slow"
    good, bad = results[:len(positive)], results[len(positive):len(positive) + len(negative)]
    if not all(good):
        return "misses some of its own examples"
    if any(bad):
        return "matches what it says it should not"
    if any(results[len(positive) + len(negative):len(positive) + len(negative) + len(controls)]):
        return "too broad: matches ordinary text"
    if any(results[-len(past):] if past else []):
        return "collides with something already learned"
    known = [p for p in signatures.COMPONENTS.values()]
    if all(any(re.search(p, e, re.I) for p in known) for e in positive):
        return "no improvement: already recognised"
    return None


def _log(action, **fields):
    KNOWLEDGE.mkdir(parents=True, exist_ok=True)
    entry = {"when": datetime.datetime.now().isoformat(timespec="seconds"), "action": action, **fields}
    with (KNOWLEDGE / "history.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def evolve(inbox):
    """Judge every *.json file that the search robots left in `inbox`. Returns [(file, verdict)]."""
    load_learned()
    verdicts = []
    for path in sorted(Path(inbox).glob("*.json"))[:500]:
        try:
            if path.stat().st_size > MAX_FILE:
                raise ValueError("file too large")
            candidate = json.loads(path.read_text(encoding="utf-8"))
            reason = judge(candidate)
        except (OSError, ValueError) as error:
            candidate, reason = None, f"unreadable ({type(error).__name__})"
        if reason is None:
            item = {k: candidate[k] for k in ("label", "pattern", "positive", "negative")}
            _write("knowledge.json", learned() + [item])
            signatures.COMPONENTS[item["label"]] = item["pattern"]
            _log("approved", file=path.name, label=item["label"])
        verdicts.append((path.name, "approved" if reason is None else f"refused: {reason}"))
    return verdicts


def undo():
    """Remove the last approved item. Returns its label, or None."""
    items = learned()
    if not items:
        return None
    item = items.pop()
    _write("knowledge.json", items)
    signatures.COMPONENTS.pop(item["label"], None)
    _log("undone", label=item["label"])
    return item["label"]


def history():
    path = KNOWLEDGE / "history.jsonl"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []
