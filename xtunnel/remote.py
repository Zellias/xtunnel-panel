"""SSH through the system OpenSSH client, plus the scripts run on the exit server.

Credentials live only in memory (or a 0600 temp file for a pasted key) while a
job runs. They are never written to the panel's state.
"""
import os
import re
import shutil
import subprocess
import tempfile

from .core import UserError

EXIT_DIR = "/opt/xtunnel-exit"
EXIT_UNIT = "xtunnel-exit.service"

# Shared by every script: refuse to touch anything this project did not create.
_GUARD = r"""
set -eu
export LC_ALL=C
D=/opt/xtunnel-exit
M="$D/.managed-by-xtunnel"
U=/etc/systemd/system/xtunnel-exit.service
fail() { echo "XT_ERR=$1"; exit 1; }
[ "$(id -u)" = 0 ] || fail root
if [ -e "$D" ] && [ ! -f "$M" ]; then fail foreign_dir; fi
if [ -e "$U" ] && ! grep -q '^# managed-by-xtunnel' "$U"; then fail foreign_unit; fi
"""

PREFLIGHT = _GUARD + r"""
[ -d /run/systemd/system ] || fail systemd
command -v curl >/dev/null || fail curl
command -v unzip >/dev/null || command -v python3 >/dev/null || fail unzip
echo "XT_ARCH=$(uname -m)"
echo "XT_MEM=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
# Loading the module only offers BBR; the system default stays as it is.
/sbin/modprobe -q tcp_bbr 2>/dev/null || true
if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then echo XT_BBR=1; fi
"""

DOWNLOAD = _GUARD + r"""
umask 022
mkdir -p "$D/dl"; : > "$M"
B="https://github.com/XTLS/Xray-core/releases/download/@TAG@"
for a in @ASSETS@; do
  curl -fsSL --retry 3 --connect-timeout 20 -o "$D/dl/$a" "$B/$a" || fail download
  curl -fsSL --retry 3 --connect-timeout 20 -o "$D/dl/$a.dgst" "$B/$a.dgst" || fail download
  want=$(sed -n 's/^SHA2-256= *//p' "$D/dl/$a.dgst" | tr -d '\r ')
  have=$(sha256sum "$D/dl/$a" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$have" ] || fail checksum
  echo "XT_SHA_$a=$have"
done
"""

INSTALL = _GUARD + r"""
umask 022
[ -f "$M" ] || fail foreign_dir
rm -rf "$D/new"; mkdir -p "$D/new"
if command -v unzip >/dev/null; then
  unzip -o -q "$D/dl/@ASSET@" xray geoip.dat -d "$D/new"
else
  python3 -m zipfile -e "$D/dl/@ASSET@" "$D/new"
fi
if [ '@GAME_PORT@' != 0 ] && command -v ss >/dev/null; then
  pid=$(systemctl show -p MainPID --value xtunnel-exit.service 2>/dev/null || echo 0)
  if ss -H -lunp 'sport = :@GAME_PORT@' | grep -v "pid=${pid:-0}," | grep -q .; then
    rm -rf "$D/new"; fail udp_port
  fi
fi
id xtunnel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin xtunnel
chmod 755 "$D/new/xray"; chmod 644 "$D/new/geoip.dat"
(umask 077; printf %s '@CONFIG@' | base64 -d > "$D/new/config.json")
XRAY_LOCATION_ASSET="$D/new" "$D/new/xray" run -test -config "$D/new/config.json" >"$D/new/test.log" 2>&1 \
  || { tail -n 5 "$D/new/test.log"; fail config; }
chown root:xtunnel "$D/new/config.json"; chmod 640 "$D/new/config.json"
for f in xray geoip.dat config.json; do
  [ ! -f "$D/$f" ] || cp -p "$D/$f" "$D/$f.prev"
  mv -f "$D/new/$f" "$D/$f"
done
printf %s '@UNIT@' | base64 -d > "$U"
systemctl daemon-reload
systemctl enable xtunnel-exit.service >/dev/null 2>&1
systemctl restart xtunnel-exit.service || true
sleep 3
if ! systemctl is-active --quiet xtunnel-exit.service; then
  journalctl -u xtunnel-exit.service -n 8 --no-pager -o cat || true
  if [ -f "$D/config.json.prev" ]; then
    for f in xray geoip.dat config.json; do mv -f "$D/$f.prev" "$D/$f"; done
    systemctl restart xtunnel-exit.service || true
  fi
  fail start
fi
rm -rf "$D/new" "$D/dl"
echo XT_OK=1
"""

REMOVE = _GUARD + r"""
if [ -f "$U" ]; then
  systemctl disable --now xtunnel-exit.service >/dev/null 2>&1 || true
  rm -f "$U"; systemctl daemon-reload
fi
[ ! -f "$M" ] || rm -rf "$D"
echo XT_OK=1
"""

ERRORS = {
    "root": "روی سرور خارج دسترسی root یا sudo بدون رمز لازم است.",
    "foreign_dir": "پوشهٔ /opt/xtunnel-exit از قبل هست و مال این پنل نیست؛ دست نزدم.",
    "foreign_unit": "سرویس xtunnel-exit از قبل هست و مال این پنل نیست؛ دست نزدم.",
    "systemd": "سرور خارج systemd ندارد.",
    "curl": "برنامهٔ curl روی سرور خارج نصب نیست.",
    "unzip": "روی سرور خارج unzip یا python3 لازم است.",
    "download": "دانلود Xray روی سرور خارج ناموفق بود.",
    "checksum": "هش فایل Xray درست نبود؛ نصب متوقف شد.",
    "udp_port": "پورت UDP گیم روی سرور خارج در حال استفاده است؛ پورت دیگری بده.",
    "config": "Xray کانفیگ سرور خارج را نپذیرفت.",
    "start": "سرویس سرور خارج اجرا نشد؛ نسخهٔ قبلی در صورت وجود برگشت.",
}


def parse_output(text):
    return dict(re.findall(r"^XT_([A-Za-z0-9_.-]+)=(.*)$", text, re.M))


def scan_host_key(host, port):
    """Return (known_hosts text, [fingerprints]) for the user to confirm."""
    try:
        scan = subprocess.run(
            ["ssh-keyscan", "-T", "10", "-p", str(port), "--", host],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=40)
    except (OSError, subprocess.TimeoutExpired):
        raise UserError("خواندن کلید سرور خارج ممکن نشد.")
    lines = [l for l in scan.stdout.decode("utf-8", "replace").splitlines()
             if l and not l.startswith("#")]
    if not lines:
        raise UserError("سرور خارج روی این آدرس و پورت SSH جواب نداد.")
    known = "\n".join(lines) + "\n"
    shown = subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=known.encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    prints = []
    for line in shown.stdout.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            prints.append("%s %s" % (parts[-1].strip("()"), parts[1]))
    if not prints:
        raise UserError("اثر انگشت کلید سرور خوانده نشد.")
    return known, sorted(prints)


class SSH:
    """Context manager holding the temp files for one job."""

    def __init__(self, host, port, user, known_hosts, password="", key=""):
        if not password and not key:
            raise UserError("رمز یا کلید خصوصی SSH لازم است.")
        if re.search(r"[\x00\r\n]", password):
            raise UserError("رمز SSH نویسهٔ نامعتبر دارد.")
        self.host, self.port, self.user = host, port, user
        self.known_hosts, self.password, self.key = known_hosts, password, key
        self.dir = None

    def _write(self, name, text, mode):
        path = os.path.join(self.dir, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w", newline="\n") as handle:
            handle.write(text)
        return path

    def __enter__(self):
        self.dir = tempfile.mkdtemp(prefix="xtunnel-")
        try:
            known = self._write("known_hosts", self.known_hosts, 0o600)
            self.args = [
                "ssh", "-T", "-F", "/dev/null", "-p", str(self.port), "-l", self.user,
                "-o", "UserKnownHostsFile=" + known,
                "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "StrictHostKeyChecking=yes",
                "-o", "ConnectTimeout=20",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=4",
                "-o", "IdentitiesOnly=yes",
            ]
            self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
            if self.key:
                path = self._write(
                    "key", self.key.replace("\r\n", "\n").strip() + "\n", 0o600)
                self.args += ["-i", path, "-o", "BatchMode=yes"]
            else:
                ask = self._write(
                    "askpass", '#!/bin/sh\nprintf "%s\\n" "$XTUNNEL_SSH_PASSWORD"\n', 0o700)
                self.env.update(SSH_ASKPASS=ask, SSH_ASKPASS_REQUIRE="force",
                                DISPLAY="none", XTUNNEL_SSH_PASSWORD=self.password)
                self.args += [
                    "-o", "PubkeyAuthentication=no",
                    "-o", "PreferredAuthentications=password,keyboard-interactive",
                    "-o", "NumberOfPasswordPrompts=1"]
            self.args += ["--", self.host,
                          "sh -s" if self.user == "root" else "sudo -n sh -s"]
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
        self.password = self.key = ""
        self.env = {}

    def _run(self, script, stdout, timeout):
        try:
            # A new session detaches the tty, so old ssh versions use askpass too.
            return subprocess.run(
                self.args, input=script.encode(), stdout=stdout, stderr=subprocess.PIPE,
                env=self.env, timeout=timeout, start_new_session=True)
        except subprocess.TimeoutExpired:
            raise UserError("ارتباط SSH با سرور خارج بیش از حد طول کشید.")
        except OSError:
            raise UserError("برنامهٔ ssh روی سرور ایران پیدا نشد.")

    def _explain(self, result, output=""):
        error = result.stderr.decode("utf-8", "replace")
        code = parse_output(output).get("ERR")
        if code:
            extra = [l for l in output.splitlines() if l and not l.startswith("XT_")]
            return ERRORS.get(code, code) + ("\n" + "\n".join(extra[-8:]) if extra else "")
        if "Permission denied" in error:
            return "ورود SSH رد شد؛ نام کاربری، رمز یا کلید را بررسی کن."
        if "Host key verification failed" in error:
            return "کلید سرور با اثر انگشت تأییدشده یکی نیست؛ اتصال متوقف شد."
        if "sudo" in error:
            return ERRORS["root"]
        tail = [l for l in error.splitlines() if l.strip()][-3:]
        return "اجرای دستور روی سرور خارج ناموفق بود.\n" + "\n".join(tail)

    def script(self, text, timeout=120):
        result = self._run(text, subprocess.PIPE, timeout)
        output = result.stdout.decode("utf-8", "replace")
        if result.returncode != 0:
            raise UserError(self._explain(result, output))
        return parse_output(output)

    def fetch(self, remote_path, local_path, timeout=900):
        with open(local_path, "wb") as handle:
            result = self._run("exec cat '%s'\n" % remote_path, handle, timeout)
        if result.returncode != 0:
            raise UserError(self._explain(result))
