import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from xtunnel import core, remote  # noqa: E402
from xtunnel.__main__ import Auth, Handler  # noqa: E402
from xtunnel.core import UserError  # noqa: E402
from xtunnel.manager import Manager  # noqa: E402

PASSWORD = "test-password-123"


def sample_tunnel():
    return core.new_tunnel("192.0.2.10", 443, "www.example.com", "PRIV", "PUB", 40000)


class CoreTests(unittest.TestCase):
    def test_rejects_shell_and_option_injection(self):
        for bad in ("-oProxyCommand=x", "a;b.com", "a b.com", "$(id).com", "", "x\ny.com"):
            with self.assertRaises(UserError, msg=bad):
                core.check_host(bad)
        for bad in ("latest;id", "v1.2", "v1.2.3\n"):
            if bad.strip() != "v1.2.3":
                with self.assertRaises(UserError):
                    core.check_tag(bad)
        for bad in ("-root", "a b", "Root;"):
            with self.assertRaises(UserError):
                core.check_ssh_user(bad)

    def test_accepts_normal_values(self):
        self.assertEqual(core.check_host(" 192.0.2.1 "), "192.0.2.1")
        self.assertEqual(core.check_host("2001:db8::1"), "2001:db8::1")
        self.assertEqual(core.check_host("vps.Example.com"), "vps.example.com")

    def test_key_formats(self):
        new = "PrivateKey: aaa\nPassword (PublicKey): bbb\nHash32: ccc\n"
        old = "Private key: aaa\nPublic key: bbb\n"
        self.assertEqual(core.parse_x25519(new), ("aaa", "bbb"))
        self.assertEqual(core.parse_x25519(old), ("aaa", "bbb"))

    def test_both_sides_agree(self):
        tunnel = sample_tunnel()
        iran = core.iran_config(tunnel, [core.new_client("ali")])
        out = core.exit_config(tunnel)
        accounts = iran["inbounds"][0]["settings"]["clients"]
        links = {a["id"] for a in accounts if "reverse" in a}
        dialed = [o for o in out["outbounds"] if o["protocol"] == "vless"]
        self.assertEqual(links, {o["settings"]["id"] for o in dialed})
        self.assertNotIn(accounts[-1]["id"], links)
        self.assertEqual(iran["outbounds"][0]["protocol"], "blackhole")
        self.assertEqual(out["outbounds"][0]["protocol"], "blackhole")
        self.assertNotIn("PRIV", json.dumps(out))

    def test_client_link(self):
        link = core.client_link(sample_tunnel(), {"name": "ali", "id": "ID"})
        self.assertTrue(link.startswith("vless://ID@192.0.2.10:443?"))
        self.assertNotIn("PRIV", link)


class RemoteTests(unittest.TestCase):
    def test_scripts_are_valid_shell(self):
        shell = os.environ.get("TEST_SH") or shutil.which("sh")
        if not shell:
            self.skipTest("no sh")
        for text in (remote.PREFLIGHT, remote.DOWNLOAD, remote.INSTALL, remote.REMOVE):
            result = subprocess.run([shell, "-n"], input=text.encode(), stderr=subprocess.PIPE)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_password_is_not_in_arguments_and_files_are_removed(self):
        with remote.SSH("192.0.2.1", 22, "root", "known\n", password="s3cret'$x") as ssh:
            folder = ssh.dir
            self.assertNotIn("s3cret", " ".join(ssh.args))
            for name in os.listdir(folder):
                with open(os.path.join(folder, name)) as handle:
                    self.assertNotIn("s3cret", handle.read())
        self.assertFalse(os.path.exists(folder))


class WebTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        auth = Auth(os.path.join(self.dir, "auth.json"))
        auth.set_password(PASSWORD)
        self.manager = Manager(self.dir, self.dir, self.dir)
        handler = type("H", (Handler,), {"manager": self.manager, "auth": auth})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        connection.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = connection.getresponse()
        data = response.read()
        connection.close()
        return response, data

    def login(self):
        response, _ = self.call("POST", "/api/login", {"password": PASSWORD}, X_XTunnel="1")
        self.assertEqual(response.status, 200)
        return response.getheader("Set-Cookie").split(";")[0]

    def test_access_control(self):
        self.assertEqual(self.call("GET", "/api/state")[0].status, 401)
        self.assertEqual(self.call("GET", "/", Host="evil.example")[0].status, 403)
        cookie = self.login()
        self.assertEqual(self.call("GET", "/api/state", Cookie=cookie)[0].status, 200)
        # CSRF: a valid cookie without the custom header is refused
        self.assertEqual(
            self.call("POST", "/api/clients/add", {"name": "x"}, Cookie=cookie)[0].status, 403)
        wrong = self.call("POST", "/api/login", {"password": "nope"}, X_XTunnel="1")[0]
        self.assertEqual(wrong.status, 400)

    def test_state_hides_secrets(self):
        self.manager.state["tunnel"] = sample_tunnel()
        _, data = self.call("GET", "/api/state", Cookie=self.login())
        self.assertNotIn(b"PRIV", data)
        for link in self.manager.state["tunnel"]["links"]:
            self.assertNotIn(link.encode(), data)

    def test_deploy_needs_confirmed_fingerprint(self):
        response, _ = self.call(
            "POST", "/api/deploy",
            {"host": "192.0.2.1", "ssh_port": "22", "iran_host": "192.0.2.2", "port": "443",
             "sni": "www.example.com", "password": "x"},
            Cookie=self.login(), X_XTunnel="1")
        self.assertEqual(response.status, 400)

    def test_clients_persist(self):
        self.manager.add_client("ali")
        with self.assertRaises(UserError):
            self.manager.add_client("ali")
        self.assertEqual(Manager(self.dir).state["clients"][0]["name"], "ali")

    def test_busy_port_is_refused(self):
        with socket.socket() as busy:
            busy.bind(("0.0.0.0", 0))
            busy.listen(1)
            with self.assertRaises(UserError):
                self.manager.check_port_free(busy.getsockname()[1])

    def test_failed_apply_keeps_old_clients(self):
        self.manager.state["tunnel"] = sample_tunnel()
        with mock.patch.object(self.manager, "apply_local", side_effect=UserError("x")):
            with self.assertRaises(UserError):
                self.manager.add_client("ali")
        self.assertEqual(self.manager.state["clients"], [])


if __name__ == "__main__":
    unittest.main()
