"""Local web screen. Listens on 127.0.0.1 only."""
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import catalog, render
from .core import analyze

TOKEN = secrets.token_urlsafe(24)
FORM = {
    "en": ("What do you want to examine?", "File, folder or website address", "Look for (optional)", "Examine"),
    "pt": ("O que você quer examinar?", "Arquivo, pasta ou endereço do site", "Procurar (opcional)", "Examinar"),
}


CATALOG = {"en": "Tool catalog", "pt": "Catálogo de ferramentas"}


def form(lang):
    title, target, term, button = FORM[lang]
    return (f"<h1>DUOPro</h1><p>{title} · <a href='/?lang=en'>English</a> · <a href='/?lang=pt'>Português</a> · <a href='/catalog?lang={lang}'>{CATALOG[lang]}</a></p>"
            f"<form method=post><input type=hidden name=token value='{TOKEN}'><input type=hidden name=lang value={lang}>"
            f"<p><input type=text name=target placeholder='{target}' required></p>"
            f"<p><input type=text name=term placeholder='{term}'></p><button>{button}</button></form>")


def catalog_page(lang, word):
    title, search_label = ("Tool catalog", "Search") if lang == "en" else ("Catálogo de ferramentas", "Procurar")
    total, rows = catalog.search(word, 100)
    esc = render.html.escape
    items = "".join(f"<li><a href='https://github.com/{esc(n)}' rel=noreferrer>{esc(n)}</a> <small>{s:,} ★ · {esc(c)} · {esc(l or '-')}</small></li>"
                    for n, s, l, c, _ in rows)
    return (f"<h1>{title}</h1><p><a href='/?lang={lang}'>DUOPro</a> · {total}</p><form method=get action=/catalog>"
            f"<input type=hidden name=lang value={lang}><p><input type=text name=q value='{esc(word, quote=True)}'></p>"
            f"<button>{search_label}</button></form><ul>{items}</ul>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        data = render.page("DUOPro", body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
        self.end_headers()
        self.wfile.write(data)

    def local(self):
        # blocks DNS rebinding: a remote site cannot reach us under its own name
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        return host in ("127.0.0.1", "localhost")

    def do_GET(self):
        if not self.local():
            return self.reply("forbidden", 403)
        url = urlparse(self.path)
        query = parse_qs(url.query)
        lang = "pt" if query.get("lang") == ["pt"] else "en"
        if url.path == "/catalog":
            return self.reply(catalog_page(lang, query.get("q", [""])[0][:80]))
        self.reply(form(lang))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not self.local() or length > 10_000:
            return self.reply("forbidden", 403)
        fields = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if not secrets.compare_digest(fields.get("token", "").encode(), TOKEN.encode()):
            return self.reply("forbidden", 403)
        lang = "pt" if fields.get("lang") == "pt" else "en"
        try:
            report = analyze(fields.get("target", "").strip().strip('"'), fields.get("term") or None)
            result = render.report_body(report, lang, fields.get("term") or None)
        except Exception as error:  # show any failure to the person at the screen
            result = f"<p><b>{render.html.escape(type(error).__name__ + ': ' + str(error))}</b></p>"
        self.reply(form(lang) + result)


def serve(port=8765, lang="en", open_browser=True):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{server.server_port}/?lang={lang}"
    print(f"DUOPro: {url}  (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
