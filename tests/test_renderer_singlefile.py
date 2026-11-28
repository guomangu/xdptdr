#!/usr/bin/env python3
"""
LOT 6 — Tests : capture SingleFile (renderer/singlefile.py), inspection
forensique locale des snapshots (forensics.py), référencement Coffre
(vault.store_snapshot_archive) et profils Docker Compose (default vs full).
Aucun appel réseau ni Chromium requis.
"""

import gzip
import hashlib
import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HUB_DIR = ROOT / "containers" / "hub"
RENDERER_DIR = ROOT / "containers" / "renderer"
FORENSICS_DIR = ROOT / "containers" / "forensics"
for p in (str(HUB_DIR), str(RENDERER_DIR), str(FORENSICS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import singlefile  # noqa: E402  (containers/renderer, stdlib pur)

ONION_V3 = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"


class TestSingleFileBuilder(unittest.TestCase):
    def test_detect_onion(self):
        self.assertTrue(singlefile.detect_onion(f"http://{ONION_V3}/x"))
        self.assertFalse(singlefile.detect_onion("https://exemple.fr"))
        self.assertFalse(singlefile.detect_onion("http://abcdefghijklmnop.onion/"))  # v2 obsolète

    def test_chromium_proxy_flags_onion_only(self):
        flags = singlefile.chromium_proxy_flags(f"http://{ONION_V3}/")
        self.assertTrue(any("socks5://127.0.0.1:9050" in f for f in flags))
        self.assertTrue(any("MAP * ~NOTFOUND" in f for f in flags))  # DNS via Tor uniquement
        self.assertEqual(singlefile.chromium_proxy_flags("https://exemple.fr"), [])

    def test_build_singlefile_inlines_resources(self):
        fetched = []

        def fetcher(url, max_bytes):
            fetched.append(url)
            if url.endswith(".css"):
                return b"body{color:red}"
            if url.endswith(".png"):
                return b"\x89PNG fake"
            if url.endswith(".js"):
                return b"console.log(1)"
            return None

        dom = (
            '<html><head><link rel="stylesheet" href="/style.css"></head>'
            '<body><img src="img/logo.png"><script src="/app.js"></script>'
            '<a href="/page">lien</a></body></html>'
        )
        out = singlefile.build_singlefile_html(dom, base_url="https://exemple.fr/", resource_fetcher=fetcher)
        self.assertIn("data:text/css;base64,", out)
        self.assertIn("data:image/png;base64,", out)
        self.assertIn("javascript;base64,", out)
        self.assertNotIn('href="/style.css"', out)
        self.assertIn('href="/page"', out)  # les liens internes restent des liens
        self.assertEqual(len(fetched), 3)

    def test_build_singlefile_bounded(self):
        def fetcher(url, max_bytes):
            return b"x" * 10

        dom = "".join(f'<img src="https://cdn.exemple.fr/i{n}.png">' for n in range(200))
        out = singlefile.build_singlefile_html(dom, base_url="https://exemple.fr/", resource_fetcher=fetcher, max_resources=60)
        self.assertEqual(out.count("data:image/png;base64,"), 60)

    def test_gzip_sha256_roundtrip(self):
        raw = "<html><title>preuve</title></html>"
        gz = singlefile.gzip_bytes(raw)
        self.assertEqual(gzip.decompress(gz).decode("utf-8"), raw)
        sha = singlefile.sha256_hex(raw)
        self.assertEqual(len(sha), 64)
        self.assertEqual(singlefile.snapshot_filename(sha), f"{sha[:16]}.html.gz")


class TestForensicsSnapshot(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["FORENSICS_DATA_DIR"] = self._tmpdir.name
        import forensics
        importlib.reload(forensics)
        self.forensics = forensics
        self.snap_dir = Path(self._tmpdir.name) / "snapshots"
        self.snap_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_safe_snapshot_path_traversal_blocked(self):
        self.assertIsNone(self.forensics.safe_snapshot_path("/etc/passwd"))
        self.assertIsNone(self.forensics.safe_snapshot_path(str(self.snap_dir / ".." / "secret.html.gz")))
        self.assertIsNone(self.forensics.safe_snapshot_path(str(self.snap_dir / "x.txt")))
        self.assertIsNone(self.forensics.safe_snapshot_path(str(self.snap_dir / "missing.html.gz")))

    def test_inspect_snapshot_local_integrity(self):
        raw = "<html><head><title>Preuve</title><meta property='og:description' content='desc'></head><body>contact: a@b.fr</body></html>"
        sha = hashlib.sha256(raw.encode()).hexdigest()
        p = self.snap_dir / f"{sha[:16]}.html.gz"
        p.write_bytes(gzip.compress(raw.encode()))
        self.assertEqual(str(self.forensics.safe_snapshot_path(str(p))), str(p))
        res = self.forensics.inspect_snapshot_local(str(p))
        self.assertTrue(res["ok"])
        self.assertEqual(res["sha256"], sha)
        self.assertTrue(res["sha256_matches_filename"])
        self.assertEqual(res["title"], "Preuve")
        self.assertIn("a@b.fr", res["entities"]["emails"])
        # nom de fichier incohérent avec le contenu -> détecté
        bad = self.snap_dir / ("0" * 16 + ".html.gz")
        bad.write_bytes(gzip.compress(raw.encode()))
        res_bad = self.forensics.inspect_snapshot_local(str(bad))
        self.assertTrue(res_bad["ok"])
        self.assertFalse(res_bad["sha256_matches_filename"])


class TestVaultSnapshotAndComposeProfiles(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        importlib.reload(vault)
        self.vault = vault
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_store_snapshot_archive(self):
        raw = b"<html><title>snap</title></html>"
        content_sha = hashlib.sha256(raw).hexdigest()
        gz_path = Path(self._tmpdir.name) / "snapshots" / f"{content_sha[:16]}.html.gz"
        gz_path.parent.mkdir(parents=True, exist_ok=True)
        gz_bytes = gzip.compress(raw)
        gz_path.write_bytes(gz_bytes)
        file_sha = hashlib.sha256(gz_bytes).hexdigest()
        res = self.vault.store_snapshot_archive("inv_snap", "exemple.fr", "https://exemple.fr/", content_sha, str(gz_path), title="snap", size_bytes=len(gz_bytes))
        self.assertTrue(res["ok"])
        self.assertEqual(res["sha256"], file_sha)          # empreinte du fichier .gz stocké
        self.assertEqual(res["content_sha256"], content_sha)  # empreinte du HTML (renderer)
        self.assertEqual(res["findings_added"], 1)
        sr = self.vault.search_vault(query="Snapshot SingleFile", inv_id="inv_snap")
        self.assertEqual(len(sr["findings"]), 1)
        self.assertEqual(sr["findings"][0]["archive_id"], res["archive_id"])
        # vérification d'intégrité SHA-256 + HMAC de bout en bout (verify_archive)
        ver = self.vault.verify_archive(res["archive_id"])
        self.assertTrue(ver["ok"])
        self.assertTrue(ver["valid"], ver)
        self.assertTrue(ver["sha256_match"])
        self.assertTrue(ver["hmac_match"])

    def _svc_block(self, compose, svc):
        import re as _re
        m = _re.search(r"(?ms)^  " + _re.escape(svc) + r"\n(.*?)(?=^  [a-z]|\Z)", compose)
        self.assertIsNotNone(m, svc)
        return m.group(1)

    def test_compose_profiles_and_no_public_exposure(self):
        import re as _re
        compose = (ROOT / "compose.yml").read_text(encoding="utf-8")
        # services lourds sous profil "full"
        for svc in ("spiderfoot:", "archivebox:", "portainer:"):
            self.assertIn('profiles: ["full"]', self._svc_block(compose, svc), svc)
        # cœur léger + nouveaux micro-services présents sans profil
        for svc in ("darkweb:", "netrecon:", "osint-hub:", "osint-tor:"):
            block = self._svc_block(compose, svc)
            self.assertNotIn("profiles:", block, svc)
        # budgets mémoire
        self.assertIn("mem_limit: 128m", self._svc_block(compose, "darkweb:"))
        self.assertIn("mem_limit: 96m", self._svc_block(compose, "netrecon:"))
        # aucune publication de port sur 0.0.0.0 de l'hôte : toutes les entrées ports: commencent par 127.0.0.1
        for m in _re.finditer(r'^\s+-\s+"([^"]+)"\s*$', compose, flags=_re.M):
            entry = m.group(1)
            if ":" in entry and not entry.startswith("./") and not entry.startswith("${"):
                self.assertTrue(entry.startswith("127.0.0.1:"), f"port non loopback: {entry}")
        # hub ne dépend plus des services du profil full
        hub_block = self._svc_block(compose, "osint-hub:")
        self.assertNotIn("- spiderfoot", hub_block)
        self.assertNotIn("- archivebox", hub_block)
        # osint-stack.sh gère le profil full + les nouvelles images
        sh = (ROOT / "osint-stack.sh").read_text(encoding="utf-8")
        self.assertIn("--profile full", sh)
        self.assertIn("IMG_DARKWEB", sh)
        self.assertIn("IMG_NETRECON", sh)
        self.assertIn("STACK_PROFILE", sh)


if __name__ == "__main__":
    unittest.main()
