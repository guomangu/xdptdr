"""Tests de l'architecture frontale modulaire (≤ 500 lignes/fichier) et du routage /static/."""

import re
import sys
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import app as hub_app  # noqa: E402


class TestModularUI(unittest.TestCase):
    def test_all_frontend_files_under_500_lines(self):
        index_path = HUB_DIR / "index.html"
        static_dir = HUB_DIR / "static"
        self.assertTrue(index_path.is_file(), "index.html manquant")
        self.assertTrue(static_dir.is_dir(), "static/ manquant")

        files = [index_path] + sorted(p for p in static_dir.rglob("*") if p.is_file())
        self.assertGreaterEqual(len(files), 10, "L'interface doit être découpée en composants modulaires")
        for path in files:
            line_count = len(path.read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(
                line_count,
                500,
                f"{path.relative_to(HUB_DIR)} dépasse la limite de 500 lignes ({line_count})",
            )

    def test_all_referenced_static_assets_exist(self):
        html = (HUB_DIR / "index.html").read_text(encoding="utf-8")
        refs = re.findall(r'(?:href|src)="(/static/[^"]+)"', html)
        self.assertGreaterEqual(len(refs), 10)
        for ref in refs:
            rel = ref[len("/static/"):]
            target = (HUB_DIR / "static" / rel).resolve()
            target.relative_to((HUB_DIR / "static").resolve())
            self.assertTrue(target.is_file(), f"Ressource référencée absente : {ref}")

    def test_static_handler_serves_and_blocks_traversal(self):
        sent = {}

        class _FakeHandler(hub_app.HubHandler):
            def __init__(self, path):
                self.path = path

            def _send_bytes(self, data, content_type, status=200, extra_headers=None):
                sent["status"] = status
                sent["content_type"] = content_type
                sent["len"] = len(data)

            def _send_json(self, obj, status=200):
                sent["status"] = status
                sent["json"] = obj

        # Ressource valide
        sent.clear()
        _FakeHandler("/static/css/01-base.css").do_GET()
        self.assertEqual(sent.get("status"), 200)
        self.assertIn("text/css", sent.get("content_type", ""))
        self.assertGreater(sent.get("len", 0), 100)

        # Tentative de traversée de répertoire
        sent.clear()
        _FakeHandler("/static/../app.py").do_GET()
        self.assertEqual(sent.get("status"), 403)

        # Ressource inexistante
        sent.clear()
        _FakeHandler("/static/js/does-not-exist.js").do_GET()
        self.assertEqual(sent.get("status"), 404)


if __name__ == "__main__":
    unittest.main()
