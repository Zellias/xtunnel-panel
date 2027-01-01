"""State, the local (Iran) Xray service, and the deploy/remove jobs."""
import base64
import hashlib
import json
import os
import re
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
API = "--server=unix://" + core.API_SOCKET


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
        self.state["clients"] = [core.upgrade_client(c) for c in self.state["clients"]]
        # Names present in the running Xray; None means unknown.
        self.state.setdefault("applied", None)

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
                "game": tunnel and tunnel.get("game") and {
                    k: tunnel["game"][k] for k in ("port", "exit_port")},
                "service": self.service_active() if tunnel else False,
                "clients": [
                    {"name": c["name"], "enabled": c["enabled"], "used": c["used"],
                     "quota": c["quota"], "expires": c["expires"],
                     "status": core.client_status(c),
                     "link": core.client_link(tunnel, c) if tunnel else "",
                     "game_link": core.game_link(tunnel, c) if tunnel else ""}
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

    @staticmethod
    def memory_bytes():
        try:
            return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        except (AttributeError, OSError, ValueError):
            return 0

    def has_bbr(self):
        """Offer BBR to our own sockets; the system default is not changed."""
        try:
            self.run("/sbin/modprobe", "-q", "tcp_bbr")
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            with open("/proc/sys/net/ipv4/tcp_available_congestion_control") as handle:
                return "bbr" in handle.read().split()
        except OSError:
            return False

    def check_unit_is_ours(self):
        path = os.path.join(self.unit_dir, UNIT)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                if not handle.readline().startswith("# managed-by-xtunnel"):
                    raise UserError("سرویس %s مال این پنل نیست؛ دست نزدم." % UNIT)
        return path

    def check_port_free(self, port, kind=socket.SOCK_STREAM):
        tunnel = self.state["tunnel"] or {}
        current = tunnel if kind == socket.SOCK_STREAM else tunnel.get("game") or {}
        if current.get("port") == port and self.service_active():
            return
        for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            try:
                probe = socket.socket(family, kind)
            except OSError:
                continue
            with probe:
                if os.name == "posix" and kind == socket.SOCK_STREAM:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    probe.bind((address, port))
                    if kind == socket.SOCK_STREAM:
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

    def write_config(self, tunnel, clients):
        """Validate with Xray, then swap the file. Returns True if an old one existed."""
        binary = os.path.join(self.app, "xray")
        target = os.path.join(self.app, "config.json")
        fresh, previous = target + ".new.json", target + ".prev"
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
        return had_old

    def apply_local(self, tunnel, clients):
        """Install the config and restart; restore the old config on failure."""
        target = os.path.join(self.app, "config.json")
        previous = target + ".prev"
        unit_path = self.check_unit_is_ours()
        self.collect_usage()  # a restart zeroes Xray's counters
        had_old = self.write_config(tunnel, clients)
        with open(unit_path, "w", encoding="utf-8") as handle:
            handle.write(core.unit_file(
                "XTunnel entry (Iran side)", self.app, "xtunnel", self.memory_bytes()))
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

    # ---- running Xray ------------------------------------------------------
    def api(self, command, *args):
        """Call the running Xray; returns its output, or "" if it did not answer."""
        try:
            result = subprocess.run(
                [os.path.join(self.app, "xray"), "api", command, API, "-timeout=15", *args],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=40)
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return result.stdout.decode("utf-8", "replace") if result.returncode == 0 else ""

    def collect_usage(self):
        """Move Xray's traffic counters into the saved per-client totals."""
        if not self.state["tunnel"]:
            return
        output = self.api("statsquery", "-pattern=user>>>user-", "-reset=true")
        try:
            usage = core.parse_usage(json.loads(output or "{}"))
        except (ValueError, TypeError, AttributeError):
            return
        if not any(usage.values()):
            return
        for client in self.state["clients"]:
            client["used"] += usage.get(client["name"], 0)
        self.save()

    def change_live(self, tunnel, active, added, removed):
        """Add and remove users in the running Xray without a restart."""
        inbounds = core.user_inbounds(tunnel, [c for c in active if c["name"] in added])
        if removed:
            for inbound in inbounds:
                output = self.api("rmu", "-tag=" + inbound["tag"],
                                  *["user-" + name for name in sorted(removed)])
                if not re.search(r"Removed %d user" % len(removed), output):
                    return False
        if added:
            path = os.path.join(self.data, "add-users.json")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump({"inbounds": inbounds}, handle)
                output = self.api("adu", path)
            finally:
                os.unlink(path)
            if not re.search(r"Added %d user" % (len(added) * len(inbounds)), output):
                return False
        return True

    def sync(self, clients):
        """Make the running Xray serve exactly the active ones of `clients`."""
        tunnel = self.state["tunnel"]
        active = core.active_clients(clients)
        names = {c["name"] for c in active}
        applied = self.state["applied"]
        if tunnel and (applied is None or names != set(applied)):
            live = False
            if applied is not None and self.service_active():
                self.write_config(tunnel, active)
                live = self.change_live(
                    tunnel, active, names - set(applied), set(applied) - names)
            if not live:
                self.state["applied"] = None
                self.save()  # if the restart fails, the next tick starts from scratch
                self.apply_local(tunnel, active)
            self.state["applied"] = sorted(names)
        self.state["clients"] = clients
        self.save()

    def tick(self):
        """Count traffic and cut off customers whose time or quota ran out."""
        with self.lock:
            if self.job["running"] or not self.state["tunnel"]:
                return
            self.collect_usage()
            self.sync(self.state["clients"])

    def watch(self, seconds=60):
        def body():
            while True:
                time.sleep(seconds)
                try:
                    self.tick()
                except Exception as error:
                    print("watch failed:", repr(error), flush=True)

        threading.Thread(target=body, daemon=True).start()

    def probe(self, path="main"):
        """Request a tiny page through the whole tunnel; returns milliseconds."""
        with self.lock:
            tunnel = self.state["tunnel"]
        if not tunnel:
            raise UserError("هنوز تونلی ساخته نشده.")
        p, port = tunnel["probe"], tunnel["probe"]["port"]
        if path == "game":
            if not tunnel.get("game"):
                raise UserError("مسیر گیم فعال نیست.")
            port = tunnel["game"]["probe_port"]
        proxy = "http://%s:%s@127.0.0.1:%d" % (p["user"], p["pass"], port)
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

    def add_client(self, name, days="", quota_gb=""):
        with self.lock:
            self._idle()
            client = core.new_client(name, days, quota_gb)
            # Xray compares user emails without case.
            if any(c["name"].lower() == client["name"].lower() for c in self.state["clients"]):
                raise UserError("این نام قبلاً ثبت شده.")
            self.sync(self.state["clients"] + [client])

    def update_client(self, form):
        """Renew, change quota, reset usage, or pause. Links stay the same."""
        with self.lock:
            self._idle()
            self.collect_usage()
            clients = [dict(c) for c in self.state["clients"]]
            client = next((c for c in clients if c["name"] == form.get("name")), None)
            if not client:
                raise UserError("این مشتری پیدا نشد.")
            if "days" in form:
                days = core.check_days(form["days"])
                client["expires"] = int(time.time()) + days * 86400 if days else 0
            if "quota_gb" in form:
                client["quota"] = core.check_quota(form["quota_gb"])
            if form.get("reset") is True:
                client["used"] = 0
            if isinstance(form.get("enabled"), bool):
                client["enabled"] = form["enabled"]
            self.sync(clients)

    def remove_client(self, name):
        with self.lock:
            self._idle()
            self.collect_usage()
            self.sync([c for c in self.state["clients"] if c["name"] != name])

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
            "game": None,
        }
        if form.get("game"):
            options["game"] = {
                "port": core.check_port(form.get("game_port")),
                "exit_port": core.check_port(form.get("game_exit_port")),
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

    def make_cert(self, name):
        output = self.run(os.path.join(self.app, "xray"), "tls", "cert", "-domain=" + name,
                          "-name=" + name, "-org=" + name, "-expire=87600h")
        try:
            made = json.loads(output.stdout.decode("utf-8", "replace"))
            cert = {"certificate": made["certificate"], "key": made["key"]}
            core.cert_pin(cert["certificate"])
            return cert
        except (ValueError, KeyError, TypeError):
            raise UserError("ساخت گواهی مسیر گیم ناموفق بود.")

    @staticmethod
    def free_local_port():
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            return free.getsockname()[1]

    def deploy(self, connection, options):
        self.log("بررسی پورت و دامنه روی سرور ایران")
        self.check_unit_is_ours()
        self.check_port_free(options["port"])
        if options["game"]:
            self.check_port_free(options["game"]["port"], socket.SOCK_DGRAM)
        if not self.check_sni(options["sni"]):
            self.log("هشدار: این دامنه HTTP/2 ندارد؛ دامنهٔ دیگری بهتر است.")
        local_asset = core.asset_for(os.uname().machine)
        with connection as ssh:
            self.log("اتصال به سرور خارج")
            facts = ssh.script(remote.PREFLIGHT)
            exit_asset = core.asset_for(facts.get("ARCH", ""))
            exit_memory = int(facts["MEM"]) * 1024 if facts.get("MEM", "").isdigit() else 0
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
            with self.lock:
                old = self.state["tunnel"]
                clients = self.state["clients"] or [core.new_client("user1")]
            tunnel = core.new_tunnel(options["iran_host"], options["port"], options["sni"],
                                     private, public, self.free_local_port())
            tunnel["bbr"] = {"iran": self.has_bbr(), "exit": facts.get("BBR") == "1"}
            if not all(tunnel["bbr"].values()):
                self.log("BBR روی هر دو سرور در دسترس نیست؛ تونل بدون آن هم کار می‌کند.")
            if old:  # keep existing user links working after a redeploy
                for field in ("private_key", "public_key", "short_id"):
                    tunnel[field] = old[field]
            if options["game"]:
                old_cert = self.state.get("game_cert")
                entry_cert = old_cert or self.make_cert(options["sni"])
                tunnel["game"] = core.new_game(
                    options["game"]["port"], connection.host, options["game"]["exit_port"],
                    entry_cert, self.make_cert(options["sni"]), self.free_local_port())
                # Kept apart from the tunnel so customers' pinned links survive.
                self.state["game_cert"] = entry_cert
            with self.lock:
                active = core.active_clients(clients)
                self.apply_local(tunnel, active)
                self.state.update(tunnel=tunnel, clients=clients, exit=None,
                                  applied=sorted(c["name"] for c in active))
                self.save()

            self.log("نصب سرویس روی سرور خارج")
            encode = lambda text: base64.b64encode(text.encode()).decode()
            ssh.script(
                remote.INSTALL.replace("@ASSET@", exit_asset)
                .replace("@GAME_PORT@", str((options["game"] or {}).get("exit_port", 0)))
                .replace("@CONFIG@", encode(json.dumps(core.exit_config(tunnel))))
                .replace("@UNIT@", encode(
                    core.unit_file(
                    "XTunnel exit (foreign side)", remote.EXIT_DIR, memory_bytes=exit_memory))),
                timeout=180)
            with self.lock:
                self.state["exit"] = {"host": connection.host, "xray": options["tag"]}
                self.save()

        self.log("تست عبور ترافیک از تونل")
        for attempt in range(6):
            try:
                self.log("تونل وصل است؛ زمان پاسخ %d میلی‌ثانیه" % self.probe())
                break
            except UserError:
                time.sleep(4)
        else:
            raise UserError(
                "هر دو سرویس نصب شدند ولی ترافیک رد نشد. باز بودن پورت %d/TCP را در فایروال سرور "
                "ایران و پنل دیتاسنتر بررسی کن؛ پنل به فایروال دست نمی‌زند." % options["port"])
        if options["game"]:
            try:
                self.log("مسیر گیم بین دو سرور وصل است؛ زمان پاسخ %d میلی‌ثانیه"
                         % self.probe("game"))
            except UserError:
                self.log("هشدار: مسیر گیم وصل نشد. پورت %d/UDP را در فایروال سرور خارج باز کن؛ "
                         "اگر باز است، شاید UDP در مسیر بسته باشد. مسیر اصلی کار می‌کند."
                         % options["game"]["exit_port"])
            self.log("پورت %d/UDP سرور ایران هم باید برای مشتری‌ها باز باشد."
                     % options["game"]["port"])

    def remove(self, connection):
        with self.lock:
            known_exit = self.state["exit"]
        if known_exit and known_exit["host"] != connection.host:
            raise UserError("این سرور با سرور خارجِ ثبت‌شده یکی نیست.")
        with connection as ssh:
            self.log("حذف سرویس از سرور خارج")
            ssh.script(remote.REMOVE)
        with self.lock:
            self.collect_usage()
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
            self.state.update(tunnel=None, exit=None, applied=None)
            self.save()
        self.log("تونل حذف شد؛ فهرست کاربران نگه داشته شد.")
