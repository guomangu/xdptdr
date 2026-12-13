"""Isolated Chromium smoke test for dossier action overflow at mobile width."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
IMAGE = "localhost/osint-renderer:local"

FIXTURE_TEMPLATE = r"""<!doctype html>
<html lang="fr" data-theme="dim">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>__BASE_CSS__</style>
  <style>__LAYOUT_CSS__</style>
</head>
<body class="view-dossiers">
  <div class="app-shell">
    <aside class="rail-left" aria-hidden="true"></aside>
    <main class="main-col">
      <section class="tab-panel active">
        <h1 id="dossiers-title">Dossiers</h1>
        <div class="dossier-card" id="synthetic-dossier">
          <div class="dossier-head">
            <div class="dossier-title-col">
              <div class="row" style="gap:6px; align-items:center;">
                <strong class="dossier-name">Synthetic Aster Example mobile layout fixture with a deliberately long fictional title</strong>
                <code class="dossier-id">#synthetic-review-inv-390px-fixture</code>
              </div>
              <div class="dossier-meta"><span>synthetic timestamp</span><span>· synthetic source</span></div>
            </div>
            <div class="dossier-actions" id="synthetic-actions">
              <button type="button" class="sm">Ouvrir</button>
              <button type="button" class="sec sm">Relancer en respectant les refus</button>
              <button type="button" class="sec sm">Arbre</button>
              <button type="button" class="sec sm">Graphe</button>
              <button type="button" class="sec sm">Recherches complémentaires</button>
              <a href="#synthetic-export-md"><button type="button" class="sec sm">MD</button></a>
              <a href="#synthetic-export-json"><button type="button" class="sec sm">JSON</button></a>
              <button type="button" class="danger sm">Supprimer</button>
            </div>
          </div>
          <div class="dossier-tags-wrap"><span class="dossier-chip">synthetic-tag</span></div>
        </div>
      </section>
    </main>
  </div>
  <pre id="qa-report"></pre>
  <script>
    const card = document.getElementById('synthetic-dossier').getBoundingClientRect();
    const actions = document.getElementById('synthetic-actions');
    const boxes = Array.from(actions.querySelectorAll('button, a')).map(el => {
      const rect = el.getBoundingClientRect();
      return {
        tag: el.tagName.toLowerCase(),
        label: (el.innerText || el.textContent || '').trim(),
        left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom,
        width: rect.width, height: rect.height,
      };
    });
    document.getElementById('qa-report').textContent = JSON.stringify({
      innerWidth: window.innerWidth,
      clientWidth: document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
      mobileRule: window.matchMedia('(max-width: 767px)').matches,
      card: {left: card.left, right: card.right, width: card.width},
      actions: boxes,
    });
  </script>
</body>
</html>
"""

CONTAINER_HARNESS = r'''
import base64
import json
import os
import socket
import struct
import subprocess
import time
import urllib.request

def read_exact(sock, count):
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise RuntimeError("Chromium DevTools socket closed")
        chunks.extend(part)
    return bytes(chunks)

def send_frame(sock, text):
    payload = text.encode("utf-8")
    mask = os.urandom(4)
    size = len(payload)
    if size < 126:
        header = bytes((0x81, 0x80 | size))
    elif size < 65536:
        header = bytes((0x81, 0x80 | 126)) + struct.pack("!H", size)
    else:
        header = bytes((0x81, 0x80 | 127)) + struct.pack("!Q", size)
    sock.sendall(header + mask + bytes(value ^ mask[i % 4] for i, value in enumerate(payload)))

def receive_frame(sock):
    first, second = read_exact(sock, 2)
    opcode = first & 0x0F
    size = second & 0x7F
    if size == 126:
        size = struct.unpack("!H", read_exact(sock, 2))[0]
    elif size == 127:
        size = struct.unpack("!Q", read_exact(sock, 8))[0]
    mask = read_exact(sock, 4) if second & 0x80 else None
    payload = read_exact(sock, size)
    if mask:
        payload = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
    return opcode, payload

process = subprocess.Popen(
    [
        "/usr/bin/chromium", "--headless=new", "--no-sandbox", "--disable-gpu",
        "--disable-dev-shm-usage", "--disable-extensions", "--disable-background-networking",
        "--disable-quic", "--disable-sync", "--no-first-run", "--window-size=500,844",
        "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=9222",
        "--remote-allow-origins=*", "--user-data-dir=/tmp/mobile-overflow-profile", "about:blank",
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
sock = None
try:
    targets = None
    for _ in range(100):
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open("http://127.0.0.1:9222/json/list", timeout=1) as response:
                targets = json.loads(response.read().decode("utf-8"))
            if targets:
                break
        except Exception:
            time.sleep(0.05)
    if not targets:
        raise RuntimeError("Chromium DevTools endpoint did not start")
    ws = targets[0]["webSocketDebuggerUrl"]
    parts = __import__("urllib.parse", fromlist=["urlsplit"]).urlsplit(ws)
    sock = socket.create_connection((parts.hostname, parts.port), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    request = (
        f"GET {parts.path} HTTP/1.1\r\nHost: {parts.hostname}:{parts.port}\r\n"
        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nOrigin: http://localhost\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))
    response_head = bytearray()
    while not response_head.endswith(b"\r\n\r\n"):
        response_head.extend(sock.recv(1))
    if b" 101 " not in response_head.splitlines()[0]:
        raise RuntimeError("WebSocket upgrade refused: " + response_head.decode("latin1"))

    next_id = 0
    def command(method, params=None):
        global next_id
        next_id += 1
        command_id = next_id
        send_frame(sock, json.dumps({"id": command_id, "method": method, "params": params or {}}))
        while True:
            opcode, payload = receive_frame(sock)
            if opcode == 8:
                raise RuntimeError("Chromium DevTools websocket closed")
            if opcode != 1:
                continue
            message = json.loads(payload.decode("utf-8"))
            if message.get("id") == command_id:
                if "error" in message:
                    raise RuntimeError(str(message["error"]))
                return message.get("result", {})

    command("Page.enable")
    command("Runtime.enable")
    command("Emulation.setDeviceMetricsOverride", {
        "width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True,
    })
    command("Page.navigate", {"url": "file:///qa/mobile.html"})
    for _ in range(100):
        state = command("Runtime.evaluate", {
            "expression": "({url: location.href, ready: document.readyState})", "returnByValue": True,
        })
        current = state.get("result", {}).get("value", {})
        if current.get("url") == "file:///qa/mobile.html" and current.get("ready") == "complete":
            break
        time.sleep(0.05)
    expression = """(() => {
      const card = document.getElementById('synthetic-dossier').getBoundingClientRect();
      const actions = document.getElementById('synthetic-actions');
      return {
        innerWidth: window.innerWidth,
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
        mobileRule: matchMedia('(max-width: 767px)').matches,
        card: {left: card.left, right: card.right, width: card.width},
        actions: Array.from(actions.querySelectorAll('button, a')).map(el => {
          const rect = el.getBoundingClientRect();
          return {tag: el.tagName.toLowerCase(), label: (el.innerText || el.textContent || '').trim(),
            left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom,
            width: rect.width, height: rect.height};
        }),
      };
    })()"""
    answer = command("Runtime.evaluate", {"expression": expression, "returnByValue": True})
    report = answer.get("result", {}).get("value")
    if not report:
        raise RuntimeError("Chromium returned no layout metrics: " + json.dumps(answer))
    print(json.dumps(report))
finally:
    if sock:
        try:
            sock.close()
        except Exception:
            pass
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)
'''


@unittest.skipUnless(shutil.which("podman"), "Podman is required for isolated Chromium layout smoke test")
class TestMobileDossierOverflowRuntime(unittest.TestCase):
    def test_390px_viewport_keeps_dossier_actions_visible_and_within_card(self):
        image = subprocess.run(
            ["podman", "image", "exists", IMAGE], capture_output=True, text=True, timeout=10, check=False,
        )
        if image.returncode != 0:
            self.skipTest(f"cached Chromium renderer image unavailable: {image.stderr.strip()}")

        base_css = (HUB_DIR / "static" / "css" / "01-base.css").read_text(encoding="utf-8")
        layout_css = (HUB_DIR / "static" / "css" / "02-layout.css").read_text(encoding="utf-8")
        fixture_html = FIXTURE_TEMPLATE.replace("__BASE_CSS__", base_css).replace("__LAYOUT_CSS__", layout_css)

        with tempfile.TemporaryDirectory(prefix="synthetic-mobile-overflow-") as temp_dir:
            fixture_dir = Path(temp_dir)
            (fixture_dir / "mobile.html").write_text(fixture_html, encoding="utf-8")
            volume = f"{fixture_dir}:/qa:ro,Z"
            result = subprocess.run(
                [
                    "podman", "run", "--rm", "--network=none", "--volume", volume,
                    "--entrypoint", "python3", IMAGE, "-c", CONTAINER_HARNESS,
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )

        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        metrics = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(metrics["innerWidth"], 390, metrics)
        self.assertEqual(metrics["clientWidth"], 390, metrics)
        self.assertTrue(metrics["mobileRule"], metrics)
        self.assertLessEqual(metrics["scrollWidth"], metrics["clientWidth"], metrics)
        self.assertGreaterEqual(len(metrics["actions"]), 8, metrics)

        card = metrics["card"]
        for action in metrics["actions"]:
            with self.subTest(action=action["label"], tag=action["tag"]):
                self.assertGreaterEqual(action["left"], card["left"] - 1, action)
                self.assertLessEqual(action["right"], card["right"] + 1, action)
                self.assertGreater(action["width"], 0, action)
                self.assertGreaterEqual(action["height"], 44, action)


if __name__ == "__main__":
    unittest.main()
