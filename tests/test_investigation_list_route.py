"""Synthetic API contracts for valid-empty and unreadable dossier storage."""

import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
sys.path.insert(0, str(HUB_DIR))


class RouteCaptureHandler:
    def __init__(self):
        self.payload = None
        self.status = None

    def _send_json(self, payload, status=200):
        self.payload = payload
        self.status = status


class InvestigationListRouteTests(unittest.TestCase):
    def setUp(self):
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.temp_dir = tempfile.TemporaryDirectory(prefix="synthetic-investigation-route-")
        os.environ["HUB_DATA_DIR"] = self.temp_dir.name

        import app
        from routes import investigations_routes

        self.app = importlib.reload(app)
        self.routes = importlib.reload(investigations_routes)
        self.app.INVESTIGATIONS_FILE = Path(self.temp_dir.name) / "investigations.json"

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.temp_dir.cleanup()

    def request_list(self):
        handler = RouteCaptureHandler()
        handled = self.routes.handle_get(
            handler,
            urllib.parse.urlparse("/api/investigations"),
            {},
            self.app,
        )
        self.assertTrue(handled)
        return handler

    def assert_valid_empty(self, response):
        self.assertEqual(response.status, 200)
        self.assertEqual(response.payload, {"ok": True, "items": []})

    def assert_storage_error_is_generic(self, response, secret_marker):
        self.assertGreaterEqual(response.status, 500)
        self.assertLess(response.status, 600)
        self.assertFalse(response.payload["ok"])
        message = response.payload["error"]
        self.assertEqual(message, "Impossible de charger les dossiers sauvegardés.")
        serialized = json.dumps(response.payload, ensure_ascii=False)
        self.assertNotIn(secret_marker, serialized)
        self.assertNotIn(str(self.app.INVESTIGATIONS_FILE), serialized)

    def test_missing_storage_file_is_a_valid_empty_result(self):
        self.assertFalse(self.app.INVESTIGATIONS_FILE.exists())
        self.assert_valid_empty(self.request_list())

    def test_empty_json_list_is_a_valid_empty_result(self):
        self.app.INVESTIGATIONS_FILE.write_text("[]", encoding="utf-8")
        self.assert_valid_empty(self.request_list())

    def test_valid_dossier_list_is_preserved(self):
        expected = [{"id": "synthetic-inv", "target": "Aster Example"}]
        self.app.INVESTIGATIONS_FILE.write_text(json.dumps(expected), encoding="utf-8")

        response = self.request_list()

        self.assertEqual(response.status, 200)
        self.assertEqual(response.payload, {"ok": True, "items": expected})

    def test_malformed_json_wrong_root_and_invalid_item_are_storage_errors(self):
        invalid_payloads = (
            ("{\"private\":", "private"),
            ("{\"marker\":\"SYNTHETIC-ROOT-SECRET\"}", "SYNTHETIC-ROOT-SECRET"),
            ("[\"SYNTHETIC-ITEM-SECRET\"]", "SYNTHETIC-ITEM-SECRET"),
        )
        for payload, marker in invalid_payloads:
            with self.subTest(payload=payload):
                self.app.INVESTIGATIONS_FILE.write_text(payload, encoding="utf-8")
                self.assert_storage_error_is_generic(self.request_list(), marker)

    def test_storage_read_exception_is_not_returned_to_the_client(self):
        self.app.INVESTIGATIONS_FILE.write_text("[]", encoding="utf-8")
        original_read_text = Path.read_text
        marker = "SYNTHETIC-IO-SECRET"

        def fail_only_investigation_file(path, *args, **kwargs):
            if path == self.app.INVESTIGATIONS_FILE:
                raise OSError(marker)
            return original_read_text(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", new=fail_only_investigation_file):
            response = self.request_list()

        self.assert_storage_error_is_generic(response, marker)

    def test_symlink_to_valid_storage_is_rejected_without_leaking_its_contents(self):
        target = Path(self.temp_dir.name) / "synthetic-valid-target.json"
        marker = "SYNTHETIC-SYMLINK-SECRET"
        target.write_text(json.dumps([{"id": marker}]), encoding="utf-8")
        try:
            self.app.INVESTIGATIONS_FILE.symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks are unavailable in this environment: {exc}")

        response = self.request_list()

        self.assert_storage_error_is_generic(response, marker)


if __name__ == "__main__":
    unittest.main()
