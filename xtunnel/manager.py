"""State, the local (Iran) Xray service, and the deploy/remove jobs."""
import base64
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.request
import zipfile

from . import core, remote
from .core import UserError

UNIT = "xtunnel-xray.service"


class Manager:
    def __init__(self, data_dir="/var/lib/xtunnel", app_dir="/opt/xtunnel/core",
                 unit_dir="/etc/systemd/system"):
        self.data, self.app, self.unit_dir = data_dir, app_dir, unit_dir
        self.state_file = os.path.join(data_dir, "state.json")
        self.lock = threading.RLock()
        self.job = {"running": False, "log": [], "error": "", "done": False}
        self.pending = None
        self.state = {"tunnel": None, "clients": [], "exit": None}
        if os.path.exists(self.state_file):
            with open(self.state_file, encoding="utf-8") as handle:
                self.state = json.load(handle)

    # ---- state -------------------------------------------------------------
    def save(self):
        temp = self.state_file + ".tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(self.state, handle, ensure_ascii=False, indent=1)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self.state_file)

    def view(self):
        """What the browser may see: no private key, no tunnel UUIDs."""
        with self.lock:
            tunnel = self.state["tunnel"]
            return {
                "default_xray": core.DEFAULT_XRAY,
                "job": dict(self.job, log=list(self.job["log"])),
                "exit": self.state["exit"],
                "tunnel": tunnel and {k: tunnel[k] for k in ("iran_host", "port", "sni")},
                "service": self.service_active() if tunnel else False,
                "clients": [
                    {"name": c["name"], "link": core.client_link(tunnel, c) if tunnel else ""}
                    for c in self.state["clients"]],
            }

    # ---- local service -----------------------------------------------------
    @staticmethod
    def run(*args, timeout=60):
        return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=timeout)

    def service_active(self):
        try:
            return self.run("systemctl", "is-active", "--quiet", UNIT).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def check_unit_is_ours(self):
        path = os.path.join(self.unit_dir, UNIT)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                if not handle.readline().startswith("# managed-by-xtunnel"):
                    raise UserError("سرویس %s مال این پنل نیست؛ دست نزدم." % UNIT)
        return path

    def check_port_free(self, port):
        current = self.state["tunnel"]
        if current and current["port"] == port and self.service_active():
            return
        for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                probe = socket.socket(family, socket.SOCK_STREAM)
            except OSError:
                continue
            with probe:
                if os.name == "posix":
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    probe.bind((address, port))
                    probe.listen(1)
                except OSError as error:
                    if family == socket.AF_INET6 and error.errno in (97, 99):
                        continue  # IPv6 is disabled on this host
                    raise UserError(
                        "پورت %d در حال استفاده است. به آن برنامه دست نزدم؛ پورت دیگری بده." % port)

    @staticmethod
    def check_sni(sni):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2", "http/1.1"])
        try:
            with socket.create_connection((sni, 443), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname=sni) as tls:
                    return tls.selected_alpn_protocol() == "h2"
        except (OSError, ValueError):
            raise UserError(
                "دامنهٔ Reality از سرور ایران با TLS 1.3 و گواهی معتبر باز نشد؛ دامنهٔ دیگری بده.")

    def apply_local(self, tunnel, clients):
        """Validate first, then swap the config; restore the old one on failure."""
        binary = os.path.join(self.app, "xray")
        target = os.path.join(self.app, "config.json")
        fresh, previous = target + ".new.json", target + ".prev"
        unit_path = self.check_unit_is_ours()
        fd = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(core.iran_config(tunnel, clients), handle, indent=1)
        test = self.run(binary, "run", "-test", "-config", fresh)
        if test.returncode != 0:
            os.unlink(fresh)
            tail = test.stdout.decode("utf-8", "replace").strip().splitlines()[-4:]
            raise UserError("Xray کانفیگ سرور ایران را نپذیرفت.\n" + "\n".join(tail))
        shutil.chown(fresh, "root", "xtunnel")
        os.chmod(fresh, 0o640)
        had_old = os.path.exists(target)
        if had_old:
            shutil.copy2(target, previous)
            shutil.chown(previous, "root", "xtunnel")
        os.replace(fresh, target)
        with open(unit_path, "w", encoding="utf-8") as handle:
            handle.write(core.unit_file("XTunnel entry (Iran side)", self.app))
        self.run("systemctl", "daemon-reload")
        self.run("systemctl", "enable", UNIT)
        self.run("systemctl", "restart", UNIT)
        time.sleep(2)
        if not self.service_active():
            log = self.run("journalctl", "-u", UNIT, "-n", "6", "--no-pager", "-o", "cat")
            if had_old:
                os.replace(previous, target)
                self.run("systemctl", "restart", UNIT)
            else:
                self.run("systemctl", "disable", "--now", UNIT)
            raise UserError("سرویس ایران اجرا نشد.\n" + log.stdout.decode("utf-8", "replace"))

    def probe(self):
        """Request a tiny page through the whole tunnel; returns milliseconds."""
        with self.lock:
            tunnel = self.state["tunnel"]
        if not tunnel:
            raise UserError("هنوز تونلی ساخته نشده.")
        p = tunnel["probe"]
        proxy = "http://%s:%s@127.0.0.1:%d" % (p["user"], p["pass"], p["port"])
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy}))
        start = time.monotonic()
        try:
            with opener.open("https://www.gstatic.com/generate_204", timeout=12) as response:
                if response.status != 204:
                    raise OSError("unexpected status")
        except (OSError, ValueError):
            raise UserError("ترافیک هنوز از تونل رد نمی‌شود.")
        return int((time.monotonic() - start) * 1000)

    # ---- clients -----------------------------------------------------------
    def _idle(self):
        if self.job["running"]:
            raise UserError("یک عملیات در حال اجراست؛ کمی صبر کن.")

    def _set_clients(self, clients):
        if self.state["tunnel"]:
            self.apply_local(self.state["tunnel"], clients)
        self.state["clients"] = clients
        self.save()

    def add_client(self, name):
        with self.lock:
            self._idle()
            client = core.new_client(name)
            if any(c["name"] == client["name"] for c in self.state["clients"]):
                raise UserError("این نام قبلاً ثبت شده.")
            self._set_clients(self.state["clients"] + [client])

    def remove_client(self, name):
        with self.lock:
            self._idle()
            self._set_clients([c for c in self.state["clients"] if c["name"] != name])

    # ---- jobs --------------------------------------------------------------
    def log(self, text):
        self.job["log"].append(text)

    def start(self, work, *args):
        with self.lock:
            self._idle()
            self.job = {"running": True, "log": [], "error": "", "done": False}

        def body():
            try:
                work(*args)
                self.job["done"] = True
            except UserError as error:
                self.job["error"] = str(error)
            except Exception as error:  # keep the panel alive, keep details short
                self.job["error"] = "خطای پیش‌بینی‌نشده: %s" % type(error).__name__
                print("job failed:", repr(error), flush=True)
            finally:
                self.job["running"] = False

        threading.Thread(target=body, daemon=True).start()

    def scan(self, form):
        host, port = core.check_host(form.get("host")), core.check_port(form.get("ssh_port", 22))
        known, prints = remote.scan_host_key(host, port)
        with self.lock:
            self.pending = {"host": host, "port": port, "known": known, "prints": prints}
        return prints

    def connect(self, form):
        host, port = core.check_host(form.get("host")), core.check_port(form.get("ssh_port", 22))
        with self.lock:
            pending = self.pending
        if (not pending or (pending["host"], pending["port"]) != (host, port)
                or form.get("prints") != pending["prints"]):
            raise UserError("اول اثر انگشت سرور را بررسی و تأیید کن.")
        return remote.SSH(host, port, core.check_ssh_user(form.get("ssh_user", "root")),
                          pending["known"], str(form.get("password") or ""),
                          str(form.get("key") or ""))

    def start_deploy(self, form):
        options = {
            "iran_host": core.check_host(form.get("iran_host")),
            "port": core.check_port(form.get("port")),
            "sni": core.check_domain(form.get("sni")),
            "tag": core.check_tag(form.get("xray")),
        }
        if ":" in options["iran_host"]:
            raise UserError("برای سرور ایران IPv4 یا دامنه بده؛ ورودی فقط روی IPv4 است.")
        self.start(self.deploy, self.connect(form), options)

    def start_remove(self, form):
        self.start(self.remove, self.connect(form))

    def install_binary(self, archive):
        for name in ("xray", "geoip.dat"):
            temp = os.path.join(self.app, name + ".new")
            with zipfile.ZipFile(archive) as bundle, bundle.open(name) as source, \
                    open(temp, "wb") as handle:
                shutil.copyfileobj(source, handle)
            os.chmod(temp, 0o755 if name == "xray" else 0o644)
            os.replace(temp, os.path.join(self.app, name))

    def deploy(self, connection, options):
        self.log("بررسی پورت و دامنه روی سرور ایران")
        self.check_unit_is_ours()
        self.check_port_free(options["port"])
        if not self.check_sni(options["sni"]):
            self.log("هشدار: این دامنه HTTP/2 ندارد؛ دامنهٔ دیگری بهتر است.")
        local_asset = core.asset_for(os.uname().machine)
        with connection as ssh:
            self.log("اتصال به سرور خارج")
            exit_asset = core.asset_for(ssh.script(remote.PREFLIGHT).get("ARCH", ""))
            self.log("دانلود Xray %s روی سرور خارج و بررسی هش" % options["tag"])
            assets = sorted({local_asset, exit_asset})
            info = ssh.script(remote.DOWNLOAD.replace("@TAG@", options["tag"])
                              .replace("@ASSETS@", " ".join(assets)), timeout=600)
            self.log("انتقال Xray به سرور ایران")
            archive = os.path.join(self.data, "xray.zip")
            try:
                ssh.fetch("%s/dl/%s" % (remote.EXIT_DIR, local_asset), archive)
                digest = hashlib.sha256()
                with open(archive, "rb") as handle:
                    for block in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(block)
                if digest.hexdigest() != info.get("SHA_" + local_asset):
                    raise UserError("فایل Xray ناقص منتقل شد؛ دوباره امتحان کن.")
                self.install_binary(archive)
            finally:
                if os.path.exists(archive):
                    os.unlink(archive)

            self.log("ساخت کلید و کانفیگ سرور ایران")
            keys = self.run(os.path.join(self.app, "xray"), "x25519")
            private, public = core.parse_x25519(keys.stdout.decode("utf-8", "replace"))
            with socket.socket() as free:
                free.bind(("127.0.0.1", 0))
                probe_port = free.getsockname()[1]
            with self.lock:
                old = self.state["tunnel"]
                clients = self.state["clients"] or [core.new_client("user1")]
            tunnel = core.new_tunnel(options["iran_host"], options["port"], options["sni"],
                                     private, public, probe_port)
            if old:  # keep existing user links working after a redeploy
                for field in ("private_key", "public_key", "short_id"):
                    tunnel[field] = old[field]
            self.apply_local(tunnel, clients)
            with self.lock:
                self.state.update(tunnel=tunnel, clients=clients, exit=None)
                self.save()

            self.log("نصب سرویس روی سرور خارج")
            encode = lambda text: base64.b64encode(text.encode()).decode()
            ssh.script(
                remote.INSTALL.replace("@ASSET@", exit_asset)
                .replace("@CONFIG@", encode(json.dumps(core.exit_config(tunnel))))
                .replace("@UNIT@", encode(
                    core.unit_file("XTunnel exit (foreign side)", remote.EXIT_DIR))),
                timeout=180)
            with self.lock:
                self.state["exit"] = {"host": connection.host, "xray": options["tag"]}
                self.save()

        self.log("تست عبور ترافیک از تونل")
        for attempt in range(6):
            try:
                self.log("تونل وصل است؛ زمان پاسخ %d میلی‌ثانیه" % self.probe())
                return
            except UserError:
                time.sleep(4)
        raise UserError(
            "هر دو سرویس نصب شدند ولی ترافیک رد نشد. باز بودن پورت %d/TCP را در فایروال سرور "
            "ایران و پنل دیتاسنتر بررسی کن؛ پنل به فایروال دست نمی‌زند." % options["port"])

    def remove(self, connection):
        with self.lock:
            known_exit = self.state["exit"]
        if known_exit and known_exit["host"] != connection.host:
            raise UserError("این سرور با سرور خارجِ ثبت‌شده یکی نیست.")
        with connection as ssh:
            self.log("حذف سرویس از سرور خارج")
            ssh.script(remote.REMOVE)
        self.log("حذف سرویس تونل از سرور ایران")
        unit = self.check_unit_is_ours()
        if os.path.exists(unit):
            self.run("systemctl", "disable", "--now", UNIT)
            os.unlink(unit)
            self.run("systemctl", "daemon-reload")
        for name in ("config.json", "config.json.prev"):
            path = os.path.join(self.app, name)
            if os.path.exists(path):
                os.unlink(path)
        with self.lock:
            self.state.update(tunnel=None, exit=None)
            self.save()
        self.log("تونل حذف شد؛ فهرست کاربران نگه داشته شد.")
