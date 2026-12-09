#!/usr/bin/env python3
"""
Server for the hosted consent widget example. The public pages need no API key: they talk to the CMS only through the
widget script. The pages also work as plain static files (paste the embed code, no server needed; see the README). This
server is the stricter variant: it fills the CMS address and App ID into the pages' embed code and sends a strict
Content Security Policy, the way a careful website would.

Env:
    CMS_URL   public address of the CMS, e.g. http://localhost:8080   (optional)
    APP_ID    the website App's ID                                    (optional)
    Both default to the embed code pasted into index.html.
    PORT      default 3555
    HOST      default 127.0.0.1 (localhost only)

Open it as http://localhost:3555 - the address you give the App. http://127.0.0.1:3555 is a different origin and the
CMS refuses it.
"""
import os, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

CMS = os.environ.get("CMS_URL", "").rstrip("/")
APP_ID = os.environ.get("APP_ID", "")
PORT = int(os.environ.get("PORT", "3555"))
HOST = os.environ.get("HOST", "127.0.0.1")
ROOT = Path(__file__).resolve().parent
FILES = {"/": "index.html", "/index.html": "index.html", "/privacy.html": "privacy.html", "/page.js": "page.js",
         "/site.css": "site.css", "/gated/essential.js": "gated/essential.js",
         "/gated/analytics.js": "gated/analytics.js", "/gated/marketing.js": "gated/marketing.js"}
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}


def policy():
    parts = urlsplit(CMS)
    cms = f"{parts.scheme}://{parts.netloc}"
    # img-src https: is for a logo set in the widget settings.
    return ("default-src 'none'; "
            f"script-src 'self' {cms}; connect-src 'self' {cms}; "
            "style-src 'self'; img-src 'self' https:; base-uri 'none'; form-action 'none'")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = FILES.get(self.path.split("?")[0])
        if not name:
            self.send_error(404)
            return
        f = ROOT / name
        body = f.read_bytes()
        if f.suffix == ".html":
            # The pages carry the embed code with placeholders; this server fills in the real address and App ID.
            body = body.replace(b"https://cms.example.com", CMS.encode()).replace(b"YOUR-APP-ID", APP_ID.encode())
        self.send_response(200)
        self.send_header("Content-Type", TYPES[f.suffix])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", policy())
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def embed_from_index():
    """The CMS address and App ID in the embed code pasted into index.html, or ("", "") while it is still the placeholder."""
    for tag in re.findall(r"<script\b[^>]*>", (ROOT / "index.html").read_text()):
        src = re.search(r"""\ssrc\s*=\s*["']?(https?://[^"'\s>]+?)/widget/v1/consent\.js""", tag)
        app = re.search(r"""\sdata-app-id\s*=\s*["']?([0-9a-fA-F-]{36})""", tag)
        if src and app:
            return src.group(1), app.group(1)
    return "", ""


if __name__ == "__main__":
    if not CMS and not APP_ID:
        CMS, APP_ID = embed_from_index()       # no env needed: use the embed code pasted into index.html
    if not re.fullmatch(r"https?://[^\s\"'<>;]+", CMS) or not re.fullmatch(r"[0-9a-fA-F-]{36}", APP_ID):
        sys.exit("No embed code found. Paste the embed code from the console (DPO -> Apps -> Manage -> Set up widget -> Activate -> Embed code)\n"
                 "over the <script> line in index.html and privacy.html, then run this again. Or set CMS_URL and APP_ID.")
    print(f"Example website on http://localhost:{PORT}  (CMS: {CMS}, App: {APP_ID})")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
