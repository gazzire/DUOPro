"""Passive look at a website: only downloads what a browser would download."""
import email.parser
import re
import shutil
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from . import signatures as sig
from .core import Report

CAP = 8 * 1024 * 1024
AGENT = {"User-Agent": "DUOPro/0.1 (static inspector)"}
ENDPOINT = re.compile(r"""["'`](/(?:api|graphql|rest|v\d|auth|rpc)[A-Za-z0-9_\-./{}$:]*)["'`?]""")
CALL = re.compile(r"""(?:fetch|axios(?:\.\w+)?)\(\s*["'`]([^"'`\s]{2,200})["'`]""")


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.forms, self.inline = [], [], []
        self.title, self._tag, self._titled = "", None, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self._tag = tag
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag == "form":
            self.forms.append(f"{(a.get('method') or 'get').upper()} {a.get('action') or '(same page)'}")

    def handle_endtag(self, tag):
        self._titled = self._titled or tag == "title"
        self._tag = None

    def handle_data(self, data):
        if self._tag == "script":
            self.inline.append(data)
        elif self._tag == "title" and not self._titled:
            self.title += data


def fetch(url):
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError("only http and https addresses")
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=20) as response:
            body = response.read(CAP)
            return response.geturl(), response.headers, body.decode("utf-8", "replace")
    except urllib.error.URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError) and shutil.which("curl"):
            return fetch_with_curl(url)  # curl still verifies, using the system trust store
        raise


def fetch_with_curl(url):
    with tempfile.TemporaryDirectory() as folder:
        body, head = f"{folder}/body", f"{folder}/head"
        done = subprocess.run(
            ["curl", "-sS", "--fail", "-L", "--max-time", "30", "--max-filesize", str(CAP),
             "--proto", "=http,https", "-A", AGENT["User-Agent"], "-o", body, "-D", head,
             "-w", "%{url_effective}", "--", url], capture_output=True, text=True)
        if done.returncode:
            raise ValueError(done.stderr.strip() or "download failed")
        with open(head, encoding="latin1") as handle:
            last = handle.read().strip().split("\n\n")[-1]
        with open(body, "rb") as handle:
            text = handle.read(CAP).decode("utf-8", "replace")
    return done.stdout, email.parser.Parser().parsestr(last.partition("\n")[2]), text


def analyze_site(url):
    report = Report(url, "website")
    final, headers, html = fetch(url)
    page = Page()
    page.feed(html)
    report.add("identity", f"Title: {page.title.strip()[:120] or '(none)'}")
    if final != url:
        report.add("identity", f"Redirects to {final}")
    for header in ("server", "x-powered-by"):
        if headers.get(header):
            report.add("identity", f"{header}: {headers[header]}")
    for header, label in (("content-security-policy", "Content-Security-Policy"),
                          ("strict-transport-security", "Strict-Transport-Security")):
        if not headers.get(header):
            report.add("warnings", f"Missing security header: {label}")
    for form in page.forms:
        report.add("traffic", f"Form sends: {form}")
    sources = [("page", html)]
    scripts = [urljoin(final, s) for s in page.scripts]
    if len(scripts) > 25:
        report.cannot(f"Only 25 of {len(scripts)} scripts were downloaded")
    for script in scripts[:25]:
        name = urlparse(script).path.rsplit("/", 1)[-1] or script
        try:
            sources.append((name, fetch(script)[2]))
            report.add("parts", script)
        except (urllib.error.URLError, ValueError, TimeoutError, OSError) as error:
            report.cannot(f"Script not downloaded: {name} ({error})")
    for where, text in sources:
        for found in ENDPOINT.findall(text) + CALL.findall(text):
            report.add("traffic", f"Calls {found}  [{where}]", sure=False)
        # split minified code into searchable pieces
        sig.scan_strings(report, [p.strip() for p in re.split(r"[\n;{}]", text) if len(p.strip()) > 4], where)
    report.cannot("Server code cannot be seen from outside")
    report.cannot("Pages behind login and code loaded on demand were not visited")
    return report
