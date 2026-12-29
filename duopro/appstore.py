"""Public store data of an app (App Store and Google Play). Only the app number or name and the country are sent."""
import html
import json
import re
from urllib.parse import quote_plus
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


def play_id(text):
    """A package name (com.example.app) or a play.google.com address."""
    text = str(text).strip()
    name = r"[A-Za-z]\w*(?:\.[A-Za-z]\w*)+"
    match = re.fullmatch(name, text) or re.search(rf"play\.google\.com/store/apps/details\?(?:[^#]*&)?id=({name})", text)
    if not match:
        raise ValueError(f"use the package name or its play.google.com address, not {text!r}")
    return match.group(match.lastindex or 0)


def play_report(text, country="br", get=fetch):
    """Reads the structured data Google Play publishes on the app page."""
    if not re.fullmatch(r"[a-z]{2}", country):
        raise ValueError("country is two letters, e.g. br")
    package = play_id(text)
    address = f"https://play.google.com/store/apps/details?id={package}"
    language = "pt-BR" if country == "br" else "en"
    page = get(f"{address}&hl={language}&gl={country.upper()}").decode("utf-8", "replace")
    app = None
    for block in re.findall(r'<script type="application/ld\+json"[^>]*>(.*?)</script>', page, re.S):
        data = json.loads(block)
        if isinstance(data, dict) and data.get("@type") == "SoftwareApplication":
            app = data
    if not app:
        raise ValueError("Google Play page without app data (not found or page changed)")
    rating = app.get("aggregateRating") or {}
    offer = (app.get("offers") or [{}])[0]
    price = None
    if offer.get("price") is not None:
        price = "Grátis" if str(offer["price"]) == "0" else f"{offer.get('priceCurrency', '')} {offer['price']}".strip()
    score = rating.get("ratingValue")
    lines = [f"# {clean(app.get('name', '?'), 200)}", ""]
    for label, value in (("Feito por", (app.get("author") or {}).get("name")), ("Categoria", app.get("applicationCategory")),
                         ("Preço", price),
                         ("Nota", f"{float(score):.1f} ({rating.get('ratingCount', 0)} avaliações)" if score else None),
                         ("Classificação", app.get("contentRating"))):
        if value:
            lines.append(f"- {label}: {clean(value, 300)}")
    lines.append(f"- Página: {address}")
    if app.get("description"):
        lines += ["", "## Descrição (texto do dono, só para estudar)", clean(html.unescape(str(app["description"])))]
    lines += ["", "Não copiar nome, textos, imagens nem marca."]
    return "\n".join(lines)


def search(words, country="br", get=fetch):
    """Similar apps in the App Store, to compare before cloning."""
    if not re.fullmatch(r"[a-z]{2}", country) or not str(words).strip():
        raise ValueError("give words to search and a two-letter country")
    url = f"https://itunes.apple.com/search?term={quote_plus(str(words).strip())}&country={country}&entity=software&limit=10"
    found = json.loads(get(url)).get("results") or []
    lines = [f"# Apps parecidos na App Store: {clean(words, 100)}", ""]
    for app in found:
        score = app.get("averageUserRating")
        lines.append(f"- {app.get('trackId')}: {clean(app.get('trackName', '?'), 100)} | {app.get('formattedPrice') or '?'} | "
                     + (f"nota {score:.1f} ({app.get('userRatingCount', 0)})" if score else "sem nota"))
    if not found:
        lines.append("Nenhum encontrado.")
    return "\n".join(lines)


def complaints(text, country="br", get=fetch):
    """Recent low-rated App Store reviews: what the new app can do better. Reviewer names are left out."""
    if not re.fullmatch(r"[a-z]{2}", country):
        raise ValueError("country is two letters, e.g. br")
    url = f"https://itunes.apple.com/{country}/rss/customerreviews/page=1/id={app_id(text)}/sortby=mostrecent/json"
    entries = json.loads(get(url)).get("feed", {}).get("entry") or []
    if isinstance(entries, dict):
        entries = [entries]
    field = lambda entry, key: str((entry.get(key) or {}).get("label", ""))
    rated = [e for e in entries if field(e, "im:rating")]
    bad = [e for e in rated if field(e, "im:rating") in ("1", "2", "3")]
    lines = [f"# Reclamações recentes ({len(bad)} de {len(rated)} comentários com nota até 3)", "",
             "Texto de outras pessoas, só para estudar.", ""]
    for entry in bad[:15]:
        said = " ".join(clean(field(entry, "title") + ". " + field(entry, "content"), 300).split())
        lines.append(f"- nota {field(entry, 'im:rating')}: {said}")
    if not rated:
        lines.append("A Apple não devolveu comentários para este app.")
    return "\n".join(lines)
