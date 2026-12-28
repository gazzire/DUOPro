"""Catalog of open reverse engineering projects on GitHub (names, stars, licence)."""
import json
from pathlib import Path


def load():
    """Shipped catalog, updated with what the search robot found on this computer."""
    from . import judge
    data = json.loads(Path(__file__).with_name("catalog.json").read_text(encoding="utf-8"))
    rows = {row[0]: row for row in data["tools"]}
    rows.update({row[0]: row for row in judge._read("catalog.json", [])})
    # what Alexandria knows: its risk status is shown, and anything it marks red is dropped
    for name, item in judge._read("alexandria.json", {}).items():
        if "VERMELHO" in item["status"].upper():
            rows.pop(name, None)
            continue
        row = rows.get(name, [name, 0, item["licence"], "Alexandria", ""])
        rows[name] = [row[0], row[1], row[2], f"{row[3]} | Alexandria: {item['status']}", row[4]]
    data["tools"] = sorted(rows.values(), key=lambda row: -row[1])
    return data


def search(word="", limit=40):
    """Return (total matches, first `limit` rows) ordered by stars."""
    word = word.lower().strip()
    rows = [r for r in load()["tools"] if word in " ".join(map(str, r)).lower()]
    return len(rows), rows[:limit]


def to_text(word="", limit=40):
    data = load()
    total, rows = search(word, limit)
    out = [f"{len(data['tools'])} tools kept from {data['examined']} repositories ({data['date']}). "
           f"{total} match, showing {len(rows)}."]
    out += [f"  {stars:>7,}  https://github.com/{name}  [{category}; {licence or 'no licence declared'}]"
            for name, stars, licence, category, _ in rows]
    return "\n".join(out)
