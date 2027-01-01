"""Pure logic: input validation and Xray config generation. No I/O here."""
import hashlib
import ipaddress
import re
import secrets
import ssl
import time
import uuid
from urllib.parse import quote, urlencode

# The config fields below were checked against the source of this release.
DEFAULT_XRAY = "v26.12.31"
FLOW = "xtls-rprx-vision"
ASSETS = {
    "x86_64": "Xray-linux-64.zip",
    "amd64": "Xray-linux-64.zip",
    "aarch64": "Xray-linux-arm64-v8a.zip",
    "arm64": "Xray-linux-arm64-v8a.zip",
}

GB = 1024 ** 3
# Every reverse link keeps at least one TCP connection and adds one every two
# seconds while its connections average more than 16 streams. Several links mean
# a lost packet stalls fewer users and a rush of users is absorbed faster.
LINKS = 6
# All game traffic of one outbound shares one QUIC connection, so spread it.
GAME_LANES = 4
API_SOCKET = "/run/xtunnel/api.sock"

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = re.compile(r"(?:%s\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]" % _LABEL)


class UserError(Exception):
    """An error whose text is safe and useful to show in the panel."""


def check_domain(value):
    value = str(value or "").strip().lower()
    if len(value) > 253 or not _DOMAIN.fullmatch(value):
        raise UserError("دامنه معتبر نیست.")
    return value


def check_host(value):
    value = str(value or "").strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        return check_domain(value)
    except UserError:
        raise UserError("آدرس سرور باید IP یا دامنهٔ معتبر باشد.")


def check_port(value):
    try:
        port = int(str(value).strip())
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise UserError("پورت باید بین ۱ تا ۶۵۵۳۵ باشد.")
    return port


def check_ssh_user(value):
    value = str(value or "").strip()
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value):
        raise UserError("نام کاربری SSH معتبر نیست.")
    return value


def check_tag(value):
    value = str(value or DEFAULT_XRAY).strip()
    if not re.fullmatch(r"v\d{1,4}\.\d{1,3}\.\d{1,3}", value):
        raise UserError("نسخهٔ Xray باید شبیه %s باشد." % DEFAULT_XRAY)
    return value


def check_client_name(value):
    value = str(value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", value):
        raise UserError("نام کاربر فقط حروف انگلیسی، عدد، خط تیره و زیرخط (حداکثر ۳۲).")
    return value


def asset_for(arch):
    try:
        return ASSETS[arch.strip().lower()]
    except KeyError:
        raise UserError("معماری پردازنده پشتیبانی نمی‌شود: %s" % arch[:40])


def parse_x25519(text):
    private = re.search(r"^Private\s?Key:\s*(\S+)", text, re.M | re.I)
    public = re.search(r"^(?:Password[^:\n]*|Public\s?Key):\s*(\S+)", text, re.M | re.I)
    if not private or not public:
        raise UserError("خروجی ساخت کلید Xray شناخته نشد.")
    return private.group(1), public.group(1)


def check_days(value):
    """Days of service; empty means no expiry."""
    text = str(value if value is not None else "").strip()
    if not text:
        return 0
    if not re.fullmatch(r"[0-9]{1,4}", text) or not 1 <= int(text) <= 3650:
        raise UserError("مدت اعتبار باید عددی بین ۱ تا ۳۶۵۰ روز باشد، یا خالی برای نامحدود.")
    return int(text)


def check_quota(value):
    """Quota in GB, returned in bytes; empty means unlimited."""
    text = str(value if value is not None else "").strip()
    if not text:
        return 0
    if not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,2})?", text) or float(text) <= 0:
        raise UserError("سقف حجم باید عددی مثبت به گیگابایت باشد، یا خالی برای نامحدود.")
    return int(float(text) * GB)


def new_client(name, days="", quota_gb=""):
    days = check_days(days)
    return upgrade_client({
        "name": check_client_name(name),
        "id": str(uuid.uuid4()),
        "quota": check_quota(quota_gb),
        "expires": int(time.time()) + days * 86400 if days else 0,
    })


def upgrade_client(client):
    """Fill in fields missing from clients saved by the first version."""
    defaults = {"auth": secrets.token_hex(16), "enabled": True,
                "quota": 0, "used": 0, "expires": 0}
    return dict(defaults, **client)


def client_status(client, now=None):
    now = time.time() if now is None else now
    if not client["enabled"]:
        return "disabled"
    if client["expires"] and client["expires"] <= now:
        return "expired"
    if client["quota"] and client["used"] >= client["quota"]:
        return "quota"
    return "active"


def active_clients(clients, now=None):
    return [c for c in clients if client_status(c, now) == "active"]


def parse_usage(stats):
    """Turn `xray api statsquery` JSON into {client name: bytes}."""
    usage = {}
    for item in stats.get("stat") or []:
        match = re.fullmatch(r"user>>>user-(.+)>>>traffic>>>(?:uplink|downlink)",
                             str(item.get("name", "")))
        if match:
            usage[match.group(1)] = usage.get(match.group(1), 0) + int(item.get("value") or 0)
    return usage


def cert_pin(certificate_lines):
    pem = "\n".join(certificate_lines) + "\n"
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def new_game(port, exit_host, exit_port, entry_cert, exit_cert, probe_port):
    """The UDP path: user -> Iran -> foreign server, Hysteria2 on both legs."""
    return {
        "port": port,
        "exit_host": exit_host,
        "exit_port": exit_port,
        "entry_cert": entry_cert,
        "exit_cert": exit_cert,
        "exit_auth": secrets.token_hex(24),
        "obfs": secrets.token_hex(16),
        "probe_port": probe_port,
    }


def new_tunnel(iran_host, port, sni, private, public, probe_port, links=LINKS):
    return {
        "iran_host": iran_host,
        "port": port,
        "sni": sni,
        "private_key": private,
        "public_key": public,
        "short_id": secrets.token_hex(8),
        "links": [str(uuid.uuid4()) for _ in range(links)],
        "probe": {
            "port": probe_port,
            "user": secrets.token_hex(8),
            "pass": secrets.token_hex(16),
        },
    }


def _sockopt(tunnel, side):
    """Drop dead connections in about 30 s; use BBR where the kernel has it."""
    options = {"tcpKeepAliveIdle": 20, "tcpKeepAliveInterval": 10, "tcpUserTimeout": 30000}
    if (tunnel.get("bbr") or {}).get(side):
        options["tcpCongestion"] = "bbr"
    return options


def _policy(**extra):
    # Xray's default buffer is 512 KB on x86 but only 4 KB on arm64.
    return {"levels": {"0": dict(extra, bufferSize=256)}}


def _hysteria_stream(tls, auth="", obfs=""):
    settings = {"version": 2}
    if auth:
        settings["auth"] = auth
    mask = {"quicParams": {
        "congestion": "bbr",
        "keepAlivePeriod": 5,
        "maxIdleTimeout": 20,
        "maxIncomingStreams": 8192,
        "maxConnectionReceiveWindow": 64 * 1024 ** 2,
    }}
    if obfs:
        mask["udp"] = [{"type": "salamander", "settings": {"password": obfs}}]
    return {
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": dict(tls, alpn=["h3"]),
        "hysteriaSettings": settings,
        "finalmask": mask,
    }


def user_inbounds(tunnel, clients, accounts=()):
    """The public inbounds; `accounts` are extra VLESS accounts (reverse links)."""
    accounts = list(accounts) + [
        {"id": c["id"], "flow": FLOW, "email": "user-" + c["name"]} for c in clients
    ]
    inbounds = [
            {
                "tag": "entry",
                "listen": "0.0.0.0",
                "port": tunnel["port"],
                "protocol": "vless",
                "settings": {"decryption": "none", "clients": accounts},
                "streamSettings": {
                    "sockopt": _sockopt(tunnel, "iran"),
                    "security": "reality",
                    "realitySettings": {
                        "target": tunnel["sni"] + ":443",
                        "serverNames": [tunnel["sni"]],
                        "privateKey": tunnel["private_key"],
                        "shortIds": [tunnel["short_id"]],
                    },
                },
            },
    ]
    game = tunnel.get("game")
    if game:
        inbounds.append({
            "tag": "game",
            "listen": "0.0.0.0",
            "port": game["port"],
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "clients": [{"auth": c["auth"], "email": "user-" + c["name"]} for c in clients],
            },
            "streamSettings": _hysteria_stream({"certificates": [game["entry_cert"]]}),
        })
    return inbounds


def iran_config(tunnel, clients):
    """Public side: accepts users and the reverse links coming from abroad."""
    links = [
        {"id": link, "flow": FLOW, "email": "link-%d" % i, "reverse": {"tag": "reverse-out"}}
        for i, link in enumerate(tunnel["links"])
    ]
    inbounds = user_inbounds(tunnel, clients, links)
    # First outbound is the default, so unmatched traffic is dropped.
    outbounds = [{"tag": "block", "protocol": "blackhole"}]
    rules = [{"type": "field", "inboundTag": ["entry", "probe"], "outboundTag": "reverse-out"}]
    balancers = []

    def add_probe(tag, port):
        probe = tunnel["probe"]
        inbounds.append({
            "tag": tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http",
            "settings": {"accounts": [{"user": probe["user"], "pass": probe["pass"]}]},
        })

    add_probe("probe", tunnel["probe"]["port"])
    game = tunnel.get("game")
    if game:
        # A random account nobody holds, so the user list is never empty.
        inbounds[1]["settings"]["clients"].append(
            {"auth": secrets.token_hex(24), "email": "nobody"})
        add_probe("probe-game", game["probe_port"])
        for lane in range(GAME_LANES):
            outbounds.append({
                "tag": "game-out-%d" % lane,
                "protocol": "hysteria",
                "settings": {"version": 2, "address": game["exit_host"],
                             "port": game["exit_port"]},
                "streamSettings": _hysteria_stream(
                    {"serverName": tunnel["sni"],
                     "pinnedPeerCertSha256": cert_pin(game["exit_cert"]["certificate"])},
                    game["exit_auth"], game["obfs"]),
            })
        balancers.append({"tag": "game-lanes", "selector": ["game-out-"],
                          "strategy": {"type": "random"}})
        rules.append(
            {"type": "field", "inboundTag": ["game", "probe-game"], "balancerTag": "game-lanes"})
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "stats": {},
        "policy": _policy(statsUserUplink=True, statsUserDownlink=True),
        # A socket inside a 0700 directory: other local users cannot reach the API.
        "api": {"tag": "api", "listen": API_SOCKET,
                "services": ["HandlerService", "StatsService"]},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules, "balancers": balancers},
    }


def exit_config(tunnel):
    """Foreign side: dials into Iran and releases the traffic to the internet."""
    outbounds = [
        {"tag": "block", "protocol": "blackhole"},
        {
            "tag": "internet",
            "protocol": "freedom",
            "settings": {
                "firewall": [
                    {"action": "allow", "network": "tcp,udp", "ip": ["!geoip:private"]}
                ]
            },
        },
    ]
    for i, link in enumerate(tunnel["links"]):
        outbounds.append(
            {
                "tag": "link-%d" % i,
                "protocol": "vless",
                "settings": {
                    "address": tunnel["iran_host"],
                    "port": tunnel["port"],
                    "id": link,
                    "encryption": "none",
                    "flow": FLOW,
                    "reverse": {"tag": "reverse-in"},
                },
                "streamSettings": {
                    "sockopt": _sockopt(tunnel, "exit"),
                    "security": "reality",
                    "realitySettings": {
                        "serverName": tunnel["sni"],
                        "fingerprint": "chrome",
                        "password": tunnel["public_key"],
                        "shortId": tunnel["short_id"],
                        "spiderX": "/",
                    },
                },
            }
        )
    config = {
        "log": {"loglevel": "warning", "access": "none"},
        "policy": _policy(),
        "inbounds": [],
        "outbounds": outbounds,
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["reverse-in", "game-in"],
                 "outboundTag": "internet"}
            ]
        },
    }
    game = tunnel.get("game")
    if game:
        config["inbounds"].append({
            "tag": "game-in",
            "listen": "0.0.0.0",
            "port": game["exit_port"],
            "protocol": "hysteria",
            "settings": {"version": 2,
                         "clients": [{"auth": game["exit_auth"], "email": "iran"}]},
            "streamSettings": _hysteria_stream(
                {"certificates": [game["exit_cert"]]}, obfs=game["obfs"]),
        })
    return config


def client_link(tunnel, client):
    host = tunnel["iran_host"]
    if ":" in host:
        host = "[%s]" % host
    query = urlencode(
        {
            "encryption": "none",
            "flow": FLOW,
            "type": "tcp",
            "security": "reality",
            "sni": tunnel["sni"],
            "fp": "chrome",
            "pbk": tunnel["public_key"],
            "sid": tunnel["short_id"],
            "spx": "/",
        }
    )
    return "vless://%s@%s:%d?%s#%s" % (
        client["id"], host, tunnel["port"], query, quote(client["name"]))


def game_link(tunnel, client):
    """Hysteria2 share link. `insecure` only skips the CA check; the pin replaces it."""
    game = tunnel.get("game")
    if not game:
        return ""
    query = urlencode({
        "sni": tunnel["sni"],
        "alpn": "h3",
        "insecure": "1",
        "pinSHA256": cert_pin(game["entry_cert"]["certificate"]),
    })
    return "hysteria2://%s@%s:%d/?%s#%s" % (
        client["auth"], tunnel["iran_host"], game["port"], query,
        quote(client["name"] + "-game"))


def unit_file(description, directory, runtime="", memory_bytes=0):
    extra = ""
    if memory_bytes:
        # Go collects garbage harder near this limit instead of meeting the OOM killer.
        extra += "Environment=GOMEMLIMIT=%dMiB\n" % max(128, memory_bytes * 6 // 10 // 1024 ** 2)
    if runtime:
        extra += "RuntimeDirectory=%s\nRuntimeDirectoryMode=0700\n" % runtime
    return """# managed-by-xtunnel
[Unit]
Description=%s
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=xtunnel
Group=xtunnel
ExecStartPre=-+/sbin/modprobe -q tcp_bbr
ExecStart=%s/xray run -config %s/config.json
Environment=XRAY_LOCATION_ASSET=%s
Restart=always
RestartSec=3
LimitNOFILE=524288
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
%s
[Install]
WantedBy=multi-user.target
""" % (
        description, directory, directory, directory, extra)
