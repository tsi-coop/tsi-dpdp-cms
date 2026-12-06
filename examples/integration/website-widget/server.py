#!/usr/bin/env python3
"""
Server for the hosted consent widget example. The public pages need no API key: they talk to the CMS only through the
widget script. The pages also work as plain static files (paste the embed code, no server needed; see the README). This
server is the stricter variant: it fills the CMS address and App ID into the pages' embed code and sends a strict
Content Security Policy, the way a careful website would.

Given the App's API key, and only when listening on this machine alone, it also has a mock sign-in: anyone may sign in
under any name, and the server then asks the CMS for that user's widget token. A real website asks only for the user it
has authenticated.

Env:
    CMS_URL   public address of the CMS, e.g. http://localhost:8080   (optional)
    APP_ID    the website App's ID                                    (optional)
    Both default to the embed code pasted into index.html.
    PORT      default 3555
    HOST      default 127.0.0.1 (localhost only)
    API_KEY, API_SECRET   optional; the App's key, for the mock sign-in. It stays on the server.

Open it as http://localhost:3555 - the address you give the App. http://127.0.0.1:3555 is a different origin and the
CMS refuses it.
"""
import html, json, os, re, sys
import urllib.error, urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

CMS = os.environ.get("CMS_URL", "").rstrip("/")
APP_ID = os.environ.get("APP_ID", "")
PORT = int(os.environ.get("PORT", "3555"))
HOST = os.environ.get("HOST", "127.0.0.1")
API_KEY = os.environ.get("API_KEY", "")
API_SECRET = os.environ.get("API_SECRET", "")
SIGN_IN = bool(API_KEY and API_SECRET) and HOST in ("127.0.0.1", "localhost", "::1")
USER = re.compile(r"[A-Za-z0-9._-]{1,64}")
COOKIE = "demo_session"
ROOT = Path(__file__).resolve().parent
FILES = {"/": "index.html", "/index.html": "index.html", "/privacy.html": "privacy.html", "/page.js": "page.js",
         "/site.css": "site.css", "/gated/essential.js": "gated/essential.js",
         "/gated/analytics.js": "gated/analytics.js", "/gated/marketing.js": "gated/marketing.js",
         "/signin.html": "signin.html", "/account.html": "account.html", "/account.js": "account.js"}
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}


def policy():
    parts = urlsplit(CMS)
    cms = f"{parts.scheme}://{parts.netloc}"
    # img-src https: is for a logo set in the widget settings.
    return ("default-src 'none'; "
            f"script-src 'self' {cms}; connect-src 'self' {cms}; "
            f"style-src 'self'; img-src 'self' https:; base-uri 'none'; form-action {"'self'" if SIGN_IN else "'none'"}")


def user_token(user_id):
    """Asks the CMS, with the App's key, for the token this signed-in user's page gives to the widget."""
    request = urllib.request.Request(
        CMS + "/api/v1/client/consent", data=json.dumps({"_func": "issue_widget_token", "user_id": user_id}).encode(),
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY, "X-API-Secret": API_SECRET})
    with urllib.request.urlopen(request, timeout=5) as answer:
        return json.load(answer)["widget_token"]


class Handler(BaseHTTPRequestHandler):
    def signed_in(self):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        return cookie.value if SIGN_IN and cookie and USER.fullmatch(cookie.value) else None

    def redirect(self, to, cookie=None):
        self.send_response(303)
        self.send_header("Location", to)
        if cookie is not None:
            life = "" if cookie else "; Max-Age=0"
            self.send_header("Set-Cookie", f"{COOKIE}={cookie}; Path=/; HttpOnly; SameSite=Strict{life}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if not SIGN_IN or self.headers.get("Origin") not in (f"http://localhost:{PORT}", f"http://127.0.0.1:{PORT}"):
            self.send_error(404)
            return
        length = min(int(self.headers.get("Content-Length") or 0), 1024)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path == "/signin":
            user = form.get("user", [""])[0].strip()
            if USER.fullmatch(user):
                self.redirect("/account.html", user)
            else:
                self.redirect("/signin.html")
        elif self.path == "/signout":
            self.redirect("/?signed_out=1", "")      # the page it lands on calls DPDPConsent.reset()
        else:
            self.send_error(404)

    def do_GET(self):
        name = FILES.get(self.path.split("?")[0])
        if not name or (not SIGN_IN and name in ("signin.html", "account.html", "account.js")):
            self.send_error(404)
            return
        values = {}
        if name == "account.html":
            user = self.signed_in()
            if not user:
                self.redirect("/signin.html")
                return
            try:
                # "demo-" keeps the mock's users apart from anything real.
                values["USER_TOKEN"] = user_token("demo-" + user)
            except (urllib.error.URLError, KeyError, ValueError) as e:
                print("No user token:", e, file=sys.stderr)
                values["USER_TOKEN"] = ""         # the page stays signed in; optional scripts stay blocked
            values["USER"] = html.escape(user)
        f = ROOT / name
        body = f.read_bytes()
        if f.suffix == ".html":
            # The pages carry the embed code with placeholders; this server fills in the real address and App ID.
            body = body.replace(b"https://cms.example.com", CMS.encode()).replace(b"YOUR-APP-ID", APP_ID.encode())
            for key, value in values.items():
                body = body.replace(("{{" + key + "}}").encode(), value.encode())
        self.send_response(200)
        self.send_header("Content-Type", TYPES[f.suffix])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", policy())
        self.send_header("X-Content-Type-Options", "nosniff")
        if SIGN_IN:
            self.send_header("X-Demo-Signin", "1")     # lets index.html show the mock sign-in link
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
        sys.exit("No embed code found. Paste the embed code from the console (DPO -> Apps -> Widget setup -> Embed code)\n"
                 "over the <script> line in index.html and privacy.html, then run this again. Or set CMS_URL and APP_ID.")
    print(f"Example website on http://localhost:{PORT}  (CMS: {CMS}, App: {APP_ID})")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
