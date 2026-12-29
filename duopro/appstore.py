"""Public page data of an App Store app, from Apple's own free lookup. Only the app number and country are sent."""
import json
import re
from urllib.request import Request, urlopen

from .clone import private


def app_id(text):
    """Takes a number, id123... or an apps.apple.com address."""
    text = str(text).strip()
    match = re.fullmatch(r"(?:id)?(\d{5,15})", text) or re.search(r"apps\.apple\.com/.*?/id(\d{5,15})", text)
    if not match:
        raise ValueError(f"use the app number or its apps.apple.com address, not {text!r}")
    return match.group(1)


def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": "duopro"}), timeout=20) as reply:
        return reply.read(2_000_000)


def lookup(text, country="br", get=fetch):
    if not re.fullmatch(r"[a-z]{2}", country):
        raise ValueError("country is two letters, e.g. br")
    data = json.loads(get(f"https://itunes.apple.com/lookup?id={app_id(text)}&country={country}"))
    if not data.get("results"):
        raise ValueError(f"no app with this number in the '{country}' store")
    return data["results"][0]


def clean(value, limit=1500):
    """Store text is written by others: one line per line, no control characters, no personal data."""
    text = "".join(c for c in str(value) if c == "\n" or c.isprintable())
    return private(text[:limit].strip())


def report(text, country="br", get=fetch):
    app = lookup(text, country, get)
    score = app.get("averageUserRating")
    lines = [f"# {clean(app.get('trackName', '?'), 200)}", ""]
    for label, value in (("Feito por", app.get("sellerName")), ("Categoria", app.get("primaryGenreName")),
                         ("Preço", app.get("formattedPrice")),
                         ("Nota", f"{score:.1f} ({app.get('userRatingCount', 0)} avaliações)" if score else None),
                         ("Versão", app.get("version")), ("Atualizado", str(app.get("currentVersionReleaseDate", ""))[:10]),
                         ("Página", str(app.get("trackViewUrl", "")).split("?")[0]),
                         ("Telas publicadas", len(app.get("screenshotUrls") or []) or None)):
        if value:
            lines.append(f"- {label}: {clean(value, 300)}")
    for title, key in (("Descrição (texto do dono, só para estudar)", "description"), ("Novidades", "releaseNotes")):
        if app.get(key):
            lines += ["", f"## {title}", clean(app[key])]
    lines += ["", "Não copiar nome, textos, imagens nem marca."]
    return "\n".join(lines)
