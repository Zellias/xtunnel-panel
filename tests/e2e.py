"""End-to-end and load test. DESTRUCTIVE: run only on a throwaway Linux machine.

It installs the panel, lets it deploy both sides to this same machine over SSH,
then pushes traffic through the real tunnel with a separate Xray client.

Usage (root): python3 tests/e2e.py SSH_PRIVATE_KEY
Needs: systemd, an SSH server that accepts the key for root@127.0.0.1.
"""
import asyncio
import http.client
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from xtunnel import core  # noqa: E402

SNI = os.environ.get("E2E_SNI", "www.microsoft.com")
PASSWORD = "e2e-throwaway-password"
USERS = 20
LEVELS = (1, 50, 200, 500)
MAIN_PORT, GAME_PORT, GAME_EXIT_PORT = 2443, 2443, 28443
ORIGIN, UDP_ECHO = 18080, 18081
ENTRY, EXIT = "xtunnel-xray", "xtunnel-exit"
report = []


def say(text):
    print(text, flush=True)
    report.append(text)


def sh(*args, check=True, **kw):
    return subprocess.run(args, check=check, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, **kw).stdout.decode("utf-8", "replace")


class Panel:
    cookie = ""

    def call(self, path, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", 8787, timeout=120)
        headers = {"X-XTunnel": "1", "Cookie": self.cookie}
        connection.request("GET" if body is None else "POST", path,
                           None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        data = json.loads(response.read())
        if response.getheader("Set-Cookie"):
            self.cookie = response.getheader("Set-Cookie").split(";")[0]
        connection.close()
        if response.status != 200:
            raise AssertionError("%s: %s" % (path, data))
        return data


def deploy(panel, key):
    form = {"host": "127.0.0.1", "ssh_port": "22"}
    form.update(prints=panel.call("/api/scan", form)["prints"], ssh_user="root", key=key,
                iran_host="127.0.0.1", port=MAIN_PORT, sni=SNI, xray=core.DEFAULT_XRAY,
                game=True, game_port=GAME_PORT, game_exit_port=GAME_EXIT_PORT)
    panel.call("/api/deploy", form)
    while True:
        job = panel.call("/api/state")["job"]
        if not job["running"]:
            break
        time.sleep(1)
    print("\n".join(job["log"]), flush=True)
    assert job["done"], job["error"]
    panel.call("/api/probe", {"game": True})
    say("deploy: both paths carry traffic")


def client_config(state):
    """A customer-side Xray: one local HTTP proxy per user and path."""
    tunnel = state["tunnel"]
    inbounds, outbounds, rules = [], [], []

    def route(tag, inbound, outbound):
        inbounds.append(dict(inbound, tag="in-" + tag, listen="127.0.0.1"))
        outbounds.append(dict(outbound, tag="out-" + tag))
        rules.append({"type": "field", "inboundTag": ["in-" + tag], "outboundTag": "out-" + tag})

    pin = core.cert_pin(tunnel["game"]["entry_cert"]["certificate"])
    for i, client in enumerate(state["clients"]):
        main = {"protocol": "vless",
                "settings": {"address": "127.0.0.1", "port": MAIN_PORT, "id": client["id"],
                             "encryption": "none", "flow": core.FLOW},
                "streamSettings": {"security": "reality", "realitySettings": {
                    "serverName": SNI, "fingerprint": "chrome",
                    "password": tunnel["public_key"], "shortId": tunnel["short_id"]}}}
        game = {"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": GAME_PORT},
                "streamSettings": {
                    "network": "hysteria", "security": "tls",
                    "tlsSettings": {"serverName": SNI, "alpn": ["h3"],
                                    "pinnedPeerCertSha256": pin},
                    "hysteriaSettings": {"version": 2, "auth": client["auth"]}}}
        route("main-%d" % i, {"port": 21000 + i, "protocol": "http"}, main)
        route("game-%d" % i, {"port": 22000 + i, "protocol": "http"}, game)
        route("udp-%d" % i, {"port": 23000 + i, "protocol": "tunnel", "settings": {
            "address": "127.0.0.1", "port": UDP_ECHO, "network": "udp"}}, game)
    return {"log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": outbounds,
            "routing": {"rules": rules}}


async def origin(reader, writer):
    try:
        size = int(await reader.readline())
        block = b"x" * 65536
        while size > 0:
            writer.write(block[:size])
            size -= 65536
            await writer.drain()
    except (OSError, ValueError):
        pass
    finally:
        writer.close()


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.transport.sendto(data, address)


async def fetch(port, size, timeout=30):
    """Seconds to open a tunnelled connection and read `size` bytes, or None."""
    start, writer = time.monotonic(), None

    async def body():
        nonlocal writer
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\n\r\n" % ORIGIN)
        if b" 200 " not in await reader.readline():
            raise OSError("proxy refused")
        while (await reader.readline()).strip():
            pass
        writer.write(b"%d\n" % size)
        await reader.readexactly(size)

    try:
        await asyncio.wait_for(body(), timeout)
        return time.monotonic() - start
    except (OSError, EOFError, asyncio.TimeoutError):
        return None
    finally:
        if writer:
            writer.close()


async def load(base, parallel, users, size=20000, each=5):
    async def worker(i):
        return [await fetch(base + users[i % len(users)], size) for _ in range(each)]
    results = [x for part in await asyncio.gather(*map(worker, range(parallel))) for x in part]
    good = sorted(x for x in results if x is not None)
    return len(results) - len(good), good


async def udp_loss(ports, packets=200):
    got = set()

    class Receiver(asyncio.DatagramProtocol):
        def datagram_received(self, data, address):
            got.add((address[1], data))

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Receiver, local_addr=("127.0.0.1", 0))
    for n in range(packets):  # about 60 packets a second per player, like a game
        for port in ports:
            transport.sendto(b"%d" % n, ("127.0.0.1", port))
        await asyncio.sleep(1 / 60)
    await asyncio.sleep(2)
    transport.close()
    return 1 - len(got) / (packets * len(ports))


def main_pid(unit):
    return sh("systemctl", "show", "-p", "MainPID", "--value", unit).strip()


def memory_mb(unit):
    with open("/proc/%s/status" % main_pid(unit)) as handle:
        return next(int(l.split()[1]) // 1024 for l in handle if l.startswith("VmRSS"))


async def recover(unit, everyone):
    sh("systemctl", "kill", "-s", "KILL", unit)
    start = time.monotonic()
    while time.monotonic() - start < 90:
        await asyncio.sleep(1)
        main, game = await asyncio.gather(fetch(21000, 100, 5), fetch(22000, 100, 5))
        if main and game:
            failed, _ = await load(21000, 50, everyone, each=2)
            say("crash of %s: back after %.0f s, then %d/100 failures"
                % (unit, time.monotonic() - start, failed))
            assert failed == 0
            return
    raise AssertionError("%s did not recover" % unit)


async def traffic(panel, state):
    server = await asyncio.start_server(origin, "127.0.0.1", ORIGIN, backlog=2048)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Echo, local_addr=("127.0.0.1", UDP_ECHO))
    everyone = list(range(USERS))

    # The exit must not let customers reach the server's own private services.
    assert await fetch(21000, 100, 8) is None and await fetch(22000, 100, 8) is None
    say("private addresses behind the exit are blocked")
    path = "/opt/xtunnel-exit/config.json"
    with open(path) as handle:
        config = json.load(handle)
    internet = next(o for o in config["outbounds"] if o["tag"] == "internet")
    internet["settings"]["firewall"].insert(
        0, {"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1"]})
    with open(path, "w") as handle:
        json.dump(config, handle)
    sh("systemctl", "restart", EXIT)
    await asyncio.sleep(12)

    pids = {u: main_pid(u) for u in (ENTRY, EXIT, "xtunnel-panel")}
    for name, base in (("main", 21000), ("game", 22000)):
        for parallel in LEVELS:
            failed, good = await load(base, parallel, everyone)
            say("%s, %3d parallel: %d/%d failed, median %.0f ms, p95 %.0f ms, entry %d MB, exit %d MB"
                % (name, parallel, failed, parallel * 5, statistics.median(good) * 1000,
                   good[int(len(good) * .95)] * 1000, memory_mb(ENTRY), memory_mb(EXIT)))
            assert failed == 0

    loss = await udp_loss([23000 + i for i in everyone])
    say("game UDP, %d players: %.2f%% loss" % (USERS, loss * 100))
    assert loss < 0.01
    idle = await udp_loss([23000])
    busy, (failed, _) = await asyncio.gather(
        udp_loss([23000]), load(21000, 100, everyone[1:], size=500000))
    say("game UDP alone %.2f%% loss, during heavy downloads %.2f%% loss" % (idle * 100, busy * 100))
    assert busy < 0.02 and failed == 0

    # Pausing one customer under load must not disturb anyone else.
    async def pause():
        await asyncio.sleep(0.5)
        await loop.run_in_executor(None, panel.call, "/api/clients/update",
                                   {"name": state["clients"][0]["name"], "enabled": False})
    (failed, _), _ = await asyncio.gather(load(21000, 200, everyone[1:], each=20), pause())
    assert await fetch(21000, 100, 5) is None, "paused customer still connects"
    say("one customer paused under load: %d/4000 failures for the others" % failed)
    assert failed == 0
    await loop.run_in_executor(None, panel.call, "/api/clients/update",
                               {"name": state["clients"][0]["name"], "enabled": True})
    assert await fetch(21000, 100) is not None, "resumed customer cannot connect"
    assert pids == {u: main_pid(u) for u in pids}, "a service restarted during the load"
    say("no service restarted or crashed during the load")

    # Accounting: 20 MB downloaded by one customer, counted within 5%.
    await loop.run_in_executor(None, panel.call, "/api/clients/update",
                               {"name": state["clients"][1]["name"], "reset": True})
    assert await fetch(21001, 20 * 1024 ** 2, 60) is not None
    await asyncio.sleep(2)
    await loop.run_in_executor(None, panel.call, "/api/clients/update",
                               {"name": state["clients"][1]["name"]})
    clients = (await loop.run_in_executor(None, panel.call, "/api/state"))["clients"]
    used = clients[1]["used"] / 1024 ** 2
    say("20 MB download counted as %.1f MB" % used)
    assert 19 <= used <= 21

    await recover(EXIT, everyone)
    await recover(ENTRY, everyone)
    server.close()


def main():
    with open(sys.argv[1]) as handle:
        key = handle.read()
    print(sh("sh", os.path.join(ROOT, "install.sh")).split("Panel password")[0])
    sh(sys.executable, "-m", "xtunnel", "set-password", cwd=ROOT, input=PASSWORD.encode() + b"\n")
    panel = Panel()
    panel.call("/api/login", {"password": PASSWORD})
    deploy(panel, key)
    for i in range(1, USERS):  # deploy created the first one
        panel.call("/api/clients/add", {"name": "load%d" % i})
    with open("/var/lib/xtunnel/state.json") as handle:
        state = json.load(handle)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(client_config(state), handle)
    customer = subprocess.Popen(["/opt/xtunnel/core/xray", "run", "-config", handle.name],
                                stdout=subprocess.DEVNULL)
    try:
        time.sleep(3)
        asyncio.run(traffic(panel, state))
    finally:
        customer.kill()
        os.unlink(handle.name)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as handle:
                handle.write("\n".join("- " + line for line in report) + "\n")


if __name__ == "__main__":
    if os.name != "posix" or os.geteuid() != 0 or len(sys.argv) != 2:
        sys.exit(__doc__)
    main()
