"""Pure logic: input validation and Xray config generation. No I/O here."""
import ipaddress
import re
import secrets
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


def new_client(name):
    return {"name": check_client_name(name), "id": str(uuid.uuid4())}


def new_tunnel(iran_host, port, sni, private, public, probe_port, links=2):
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


def iran_config(tunnel, clients):
    """Public side: accepts users and the reverse links coming from abroad."""
    accounts = [
        {"id": link, "flow": FLOW, "email": "link-%d" % i, "reverse": {"tag": "reverse-out"}}
        for i, link in enumerate(tunnel["links"])
    ] + [
        {"id": c["id"], "flow": FLOW, "email": "user-" + c["name"]} for c in clients
    ]
    probe = tunnel["probe"]
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {
                "tag": "entry",
                "listen": "0.0.0.0",
                "port": tunnel["port"],
                "protocol": "vless",
                "settings": {"decryption": "none", "clients": accounts},
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {
                        "target": tunnel["sni"] + ":443",
                        "serverNames": [tunnel["sni"]],
                        "privateKey": tunnel["private_key"],
                        "shortIds": [tunnel["short_id"]],
                    },
                },
            },
            {
                "tag": "probe",
                "listen": "127.0.0.1",
                "port": probe["port"],
                "protocol": "http",
                "settings": {"accounts": [{"user": probe["user"], "pass": probe["pass"]}]},
            },
        ],
        # First outbound is the default, so unmatched traffic is dropped.
        "outbounds": [{"tag": "block", "protocol": "blackhole"}],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["entry", "probe"], "outboundTag": "reverse-out"}
            ]
        },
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
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "outbounds": outbounds,
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["reverse-in"], "outboundTag": "internet"}
            ]
        },
    }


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


def unit_file(description, directory):
    return """# managed-by-xtunnel
[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
User=xtunnel
Group=xtunnel
ExecStart=%s/xray run -config %s/config.json
Environment=XRAY_LOCATION_ASSET=%s
Restart=always
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
""" % (description, directory, directory, directory)
