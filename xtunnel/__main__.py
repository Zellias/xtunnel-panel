"""HTTP server. It listens on loopback only and is reached through an SSH tunnel."""
import argparse
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import UserError
from .manager import Manager

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
SESSION_SECONDS = 12 * 3600
MAX_BODY = 64 * 1024


def hash_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2 ** 14, r=8, p=1).hex()


class Auth:
    def __init__(self, path):
        self.path, self.sessions, self.lock = path, {}, threading.Lock()

    def set_password(self, password):
        if len(password) < 10:
            raise UserError("رمز پنل باید دست‌کم ۱۰ نویسه باشد.")
        salt = secrets.token_hex(16)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump({"salt": salt, "hash": hash_password(password, salt)}, handle)

    def login(self, password):
        with self.lock:  # one guess at a time, with a delay on failure
            with open(self.path) as handle:
                saved = json.load(handle)
            if not hmac.compare_digest(hash_password(password, saved["salt"]), saved["hash"]):
                time.sleep(1)
                raise UserError("رمز پنل درست نیست.")
            now = time.time()
            self.sessions = {k: v for k, v in self.sessions.items() if v > now}
            token = secrets.token_urlsafe(32)
            self.sessions[token] = now + SESSION_SECONDS
            return token

    def valid(self, token):
        return self.sessions.get(token, 0) > time.time()


class Handler(BaseHTTPRequestHandler):
    manager = auth = None
    server_version, sys_version = "xtunnel", ""
    timeout = 60

    def log_message(self, *_):
        pass

    def reply(self, status, body, kind="application/json; charset=utf-8", cookie=None):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def local_host(self):
        # Blocks DNS rebinding: only loopback names may address the panel.
        name = self.headers.get("Host", "").rsplit(":", 1)[0]
        return name in ("127.0.0.1", "localhost")

    def token(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("xtunnel")
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def do_GET(self):
        if not self.local_host():
            return self.reply(403, {"error": "forbidden"})
        path = self.path.split("?")[0]
        if path in FILES:
            name, kind = FILES[path]
            with open(os.path.join(STATIC, name), "rb") as handle:
                return self.reply(200, handle.read(), kind)
        if path == "/api/state":
            if not self.auth.valid(self.token()):
                return self.reply(401, {"error": "login"})
            return self.reply(200, self.manager.view())
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        # The custom header forces a CORS preflight, which this server never allows.
        if not self.local_host() or self.headers.get("X-XTunnel") != "1":
            return self.reply(403, {"error": "forbidden"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= MAX_BODY:
                return self.reply(413, {"error": "too large"})
            form = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(form, dict):
                raise ValueError
        except ValueError:
            return self.reply(400, {"error": "bad request"})
        try:
            if self.path == "/api/login":
                token = self.auth.login(str(form.get("password", "")))
                return self.reply(200, {"ok": True}, cookie=(
                    "xtunnel=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d"
                    % (token, SESSION_SECONDS)))
            if not self.auth.valid(self.token()):
                return self.reply(401, {"error": "login"})
            manager, result = self.manager, {"ok": True}
            if self.path == "/api/logout":
                self.auth.sessions.pop(self.token(), None)
            elif self.path == "/api/scan":
                result["prints"] = manager.scan(form)
            elif self.path == "/api/deploy":
                manager.start_deploy(form)
            elif self.path == "/api/remove":
                manager.start_remove(form)
            elif self.path == "/api/probe":
                result["ms"] = manager.probe("game" if form.get("game") else "main")
            elif self.path == "/api/clients/add":
                manager.add_client(
                    form.get("name"), form.get("days"), form.get("quota_gb"))
            elif self.path == "/api/clients/update":
                manager.update_client(form)
            elif self.path == "/api/clients/remove":
                manager.remove_client(str(form.get("name", "")))
            else:
                return self.reply(404, {"error": "not found"})
            self.reply(200, result)
        except UserError as error:
            self.reply(400, {"error": str(error)})
        except Exception as error:
            print("request failed:", repr(error), flush=True)
            self.reply(500, {"error": "خطای داخلی پنل"})


def main():
    parser = argparse.ArgumentParser(prog="xtunnel")
    parser.add_argument("command", choices=["serve", "set-password"])
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--data", default="/var/lib/xtunnel")
    options = parser.parse_args()
    os.makedirs(options.data, mode=0o700, exist_ok=True)
    auth = Auth(os.path.join(options.data, "auth.json"))
    if options.command == "set-password":
        password = (getpass.getpass("New panel password: ") if sys.stdin.isatty()
                    else sys.stdin.readline().rstrip("\n"))
        try:
            auth.set_password(password)
        except UserError as error:
            sys.exit(str(error))
        return
    if not os.path.exists(auth.path):
        sys.exit("Set a password first: python3 -m xtunnel set-password")
    Handler.manager, Handler.auth = Manager(options.data), auth
    Handler.manager.watch()
    print("xtunnel panel on http://127.0.0.1:%d" % options.port, flush=True)
    ThreadingHTTPServer(("127.0.0.1", options.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
