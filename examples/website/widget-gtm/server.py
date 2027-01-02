#!/usr/bin/env python3
"""
A pretend website whose analytics and advertising tags are loaded by Google Tag Manager, with the CMS's hosted consent
widget and Google adapter in front of them. It shows what Google Consent Mode has been told and what the tags did.

Env:
    CMS_URL   public address of the CMS, e.g. http://localhost:8080        (required)
    APP_ID    the website App's ID                                          (required)
    GTM_ID    a Google Tag Manager container id, GTM-XXXXXXX                (optional: without it only Consent Mode is shown)
    PORT      default 3555        HOST   default 127.0.0.1

Open http://localhost:3555 (the address you gave the App; 127.0.0.1 is a different origin and the CMS refuses it).
This is the "edit the page" route. A site that uses the Tag Manager template instead needs none of this page's script
lines: the template loads the adapter and the widget from inside the container (it needs an https CMS address).
"""
import os, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CMS = os.environ.get("CMS_URL", "").rstrip("/")
APP = os.environ.get("APP_ID", "")
GTM = os.environ.get("GTM_ID", "")
PORT = int(os.environ.get("PORT", "3555"))
HOST = os.environ.get("HOST", "127.0.0.1")
if not CMS or not re.fullmatch(r"[0-9a-fA-F-]{36}", APP) or (GTM and not re.fullmatch(r"GTM-[A-Z0-9]+", GTM)):
    sys.exit("Set CMS_URL, APP_ID (a UUID) and, optionally, GTM_ID (GTM-XXXXXXX).")

HEAD = ("<script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime(),event:'gtm.js'});"
        "var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;"
        "j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer','%s');</script>")
BODY = '<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=%s" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>'
PAGE = (Path(__file__).resolve().parent / "index.html").read_text(encoding="utf-8")
PAGE = (PAGE.replace("{{CMS_URL}}", CMS).replace("{{APP_ID}}", APP)
        .replace("{{GTM_HEAD}}", HEAD % GTM if GTM else "<!-- no GTM_ID set: no container is loaded -->")
        .replace("{{GTM_BODY}}", BODY % GTM if GTM else "")).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0] not in ("/", "/index.html"):
            self.send_error(404); return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("Example site on http://%s:%d  (CMS %s, container %s)" % (HOST, PORT, CMS, GTM or "none"))
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
