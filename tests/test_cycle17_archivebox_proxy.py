"""Synthetic regression coverage for ArchiveBox's outbound fetch proxy."""

from __future__ import annotations

import http.client
import re
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
CONTAINERS_DIR = ROOT / "containers"
HUB_DIR = CONTAINERS_DIR / "hub"
if str(CONTAINERS_DIR) not in sys.path:
    sys.path.insert(0, str(CONTAINERS_DIR))
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

from common import url_security  # noqa: E402


def _service_blocks(text: str) -> dict[str, str]:
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)
        if match:
            current = match.group(1)
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    return {name: "\n".join(lines) for name, lines in blocks.items()}


def _environment(block: str) -> dict[str, str]:
    lines = block.splitlines()
    values: dict[str, str] = {}
    in_environment = False
    for line in lines:
        if re.fullmatch(r"    environment:\s*", line):
            in_environment = True
            continue
        if in_environment and line.strip() and not line.startswith("      "):
            break
        if not in_environment:
            continue
        item = line.strip()
        if item.startswith("- "):
            item = item[2:]
        if "=" in item:
            key, value = item.split("=", 1)
            values[key.strip()] = value.strip().strip("'\"")
        elif ":" in item:
            key, value = item.split(":", 1)
            values[key.strip()] = value.strip().strip("'\"")
    return values


def _section_body(block: str, section: str) -> str:
    match = re.search(
        rf"(?m)^    {re.escape(section)}:\n(?P<body>(?:^ {{6,}}[^\n]*\n)*)",
        block,
    )
    return match.group("body") if match else ""


class _SyntheticUpstream:
    def __init__(self, response: bytes):
        self.response = response
        self.requests = bytearray()
        self.closed = False

    def sendall(self, payload: bytes) -> None:
        self.requests.extend(payload)

    def recv(self, size: int) -> bytes:
        chunk, self.response = self.response[:size], self.response[size:]
        return chunk

    def close(self) -> None:
        self.closed = True


class FilteringProxyRuntimeTests(unittest.TestCase):
    def test_proxy_accepts_mock_public_target_and_rechecks_private_redirect(self):
        redirect_response = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://127.0.0.1/private\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        upstream = _SyntheticUpstream(redirect_response)
        real_getaddrinfo = socket.getaddrinfo

        def synthetic_dns(host, port, *args, **kwargs):
            if host == "public.example":
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))]
            return real_getaddrinfo(host, port, *args, **kwargs)

        with (
            url_security.FilteringProxy() as proxy,
            mock.patch.object(url_security.socket, "getaddrinfo", side_effect=synthetic_dns),
            mock.patch.object(url_security, "_connect_pinned", return_value=upstream) as connect,
        ):
            self.assertEqual(proxy.host, "127.0.0.1")
            first = http.client.HTTPConnection(proxy.host, proxy.port, timeout=2)
            first.request("GET", "http://public.example/start")
            response = first.getresponse()
            self.assertEqual(response.status, 302)
            self.assertEqual(response.getheader("Location"), "http://127.0.0.1/private")
            response.read()
            first.close()

            # A redirect is a new proxy request; the destination is validated again.
            redirected = http.client.HTTPConnection(proxy.host, proxy.port, timeout=2)
            redirected.request("GET", "http://127.0.0.1/private")
            blocked = redirected.getresponse()
            self.assertEqual(blocked.status, 403)
            blocked.read()
            redirected.close()

        connect.assert_called_once()
        self.assertIn(b"GET /start HTTP/1.1", upstream.requests)
        self.assertTrue(upstream.closed)

    def test_loopback_and_private_targets_are_rejected(self):
        for target in ("http://127.0.0.1/", "https://192.168.1.20/", "http://localhost/"):
            with self.subTest(target=target), self.assertRaises(url_security.UnsafeURL):
                url_security.validate_url(target)

    def test_private_connect_is_rejected_without_opening_upstream(self):
        with url_security.FilteringProxy() as proxy:
            with socket.create_connection((proxy.host, proxy.port), timeout=2) as client:
                client.sendall(
                    b"CONNECT 127.0.0.1:8000 HTTP/1.1\r\n"
                    b"Host: 127.0.0.1:8000\r\n\r\n"
                )
                response = client.recv(4096)
        self.assertIn(b" 403 ", response.split(b"\r\n", 1)[0])

    def test_proxy_can_bind_configured_loopback_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        with url_security.FilteringProxy(bind_host="127.0.0.1", bind_port=port) as proxy:
            self.assertEqual(proxy.host, "127.0.0.1")
            self.assertEqual(proxy.port, port)

    def test_hub_does_not_open_http_listener_when_proxy_bind_fails(self):
        import app as hub_app

        http_server_factory = mock.Mock()
        with mock.patch.object(
            hub_app.url_security,
            "FilteringProxy",
            side_effect=OSError("synthetic address already in use"),
        ):
            with self.assertRaisesRegex(OSError, "synthetic address already in use"):
                hub_app._run_hub_server(http_server_factory=http_server_factory)
        http_server_factory.assert_not_called()

    def test_sigterm_closes_http_server_and_filtering_proxy(self):
        import app as hub_app

        events = []

        class FakeProxy:
            url = "http://127.0.0.1:8096"

            def start(self):
                events.append("proxy-start")
                return self

            def close(self):
                events.append("proxy-close")

        class FakeHTTPServer:
            def serve_forever(self):
                events.append("http-serve")
                handler = hub_app.signal.getsignal(hub_app.signal.SIGTERM)
                handler(hub_app.signal.SIGTERM, None)

            def shutdown(self):
                events.append("http-shutdown")

            def server_close(self):
                events.append("http-close")

        fake_proxy = FakeProxy()

        with (
            mock.patch.object(hub_app.url_security, "FilteringProxy", return_value=fake_proxy),
            mock.patch.object(hub_app, "initialize_runtime_storage"),
        ):
            hub_app._run_hub_server(http_server_factory=lambda address, handler: FakeHTTPServer())

        self.assertIn("http-close", events)
        self.assertIn("http-shutdown", events)
        self.assertEqual(events[0], "proxy-start")
        self.assertEqual(events[-1], "proxy-close")


class ArchiveBoxProxyComposeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = (ROOT / "compose.yml").read_text(encoding="utf-8")
        cls.services = _service_blocks(cls.compose)

    def test_archivebox_waits_for_hub_health(self):
        archivebox = self.services["archivebox"]
        body = _section_body(archivebox, "depends_on")
        self.assertTrue(body, "ArchiveBox must declare an osint-hub health dependency")
        self.assertRegex(body, r"(?m)^      osint-hub:\s*$")
        self.assertRegex(body, r"(?m)^        condition:\s*service_healthy\s*$")

    def test_proxy_configuration_is_internal_and_exclusive(self):
        archivebox = self.services["archivebox"]
        env = _environment(archivebox)
        self.assertEqual(env.get("PLUGINS"), "wget,readability,title")

        proxy_url = "http://127.0.0.1:8096"
        for key in (
            "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY",
            "http_proxy", "https_proxy", "ftp_proxy",
        ):
            with self.subTest(variable=key):
                self.assertEqual(env.get(key), proxy_url)
        for key in ("NO_PROXY", "no_proxy"):
            with self.subTest(variable=key):
                self.assertEqual(env.get(key), "")

        chrome_args = env.get("CHROME_ARGS_EXTRA", "")
        self.assertIn("--proxy-server=http://127.0.0.1:8096", chrome_args)
        self.assertIn("--proxy-bypass-list=<-loopback>", chrome_args)

        port_blocks = [
            _section_body(self.services[name], "ports")
            for name in ("sentinel-dvpn", "portainer")
        ]
        self.assertTrue(any(port_blocks), "Expected existing host port publications to stay explicit")
        self.assertFalse(
            any(re.search(r"(?<!\d)8096(?!\d)", block) for block in port_blocks),
            "The filtering proxy must not be published on the host",
        )


if __name__ == "__main__":
    unittest.main()
