#!/usr/bin/env python3
"""
LOT 5 — Tests : architecture en plugins auto-découverts (connectors/) et
séparation couche stockage (vault_storage.py via vault.py).
- découverte dynamique, tri par priorité (bonus zero-key)
- contrat BaseConnector, exécution run_for + ingestion Coffre + SSE
- contrats historiques préservés (api_contracts, vault_integrity, modular_ui)
"""

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

from connectors import base, registry  # noqa: E402


class _DummyKeyless(base.BaseConnector):
    name = "dummy_keyless"
    supported_types = ("ip",)
    requires_api_key = False
    priority = 20

    async def run(self, observable_type, value, options=None):
        import connector_result
        return [connector_result.normalize_connector_result({
            "connector": "dummy_keyless", "observable_type": "ip", "value": value,
            "query": value, "title": "dummy", "snippet": "ok", "confidence": 0.9,
            "provenance": {"source_name": "dummy", "source_url": "http://x", "via_tor": False, "collected_at": "2026-01-01T00:00:00Z"},
        })]


class _DummyKeyed(base.BaseConnector):
    name = "dummy_keyed"
    supported_types = ("ip",)
    requires_api_key = True
    priority = 20  # même priorité brute que _DummyKeyless : le bonus zero-key doit trancher

    async def run(self, observable_type, value, options=None):
        return []


class TestRegistry(unittest.TestCase):
    def setUp(self):
        registry._REGISTRY_CACHE = None

    def test_discovery_finds_builtin_connectors(self):
        conns = registry.discover_connectors()
        names = {c.name for c in conns}
        self.assertIn("keyless_net", names)
        self.assertIn("darkweb_search", names)
        self.assertIn("netrecon", names)
        for c in conns:
            self.assertIsInstance(c, base.BaseConnector)
            self.assertFalse(c.requires_api_key, f"{c.name} ne doit pas exiger de clé API")

    def test_priority_bonus_keyless(self):
        k = _DummyKeyless()
        d = _DummyKeyed()
        # même priorité brute (20) : le connecteur zero-key passe devant grâce au bonus
        self.assertLess(k.effective_priority, d.effective_priority)
        self.assertEqual(k.effective_priority, 20 - base.BaseConnector.KEYLESS_BONUS)
        self.assertEqual(d.effective_priority, 20)

    def test_get_connectors_for_sorted_and_keyless_only(self):
        registry._REGISTRY_CACHE = None
        conns = registry.get_connectors_for("domain", keyless_only=True)
        self.assertTrue(conns)
        self.assertTrue(all(not c.requires_api_key for c in conns))
        prios = [c.effective_priority for c in conns]
        self.assertEqual(prios, sorted(prios))
        self.assertIn("keyless_net", {c.name for c in conns})
        # type non supporté -> liste vide
        self.assertEqual(registry.get_connectors_for("pgp_key", keyless_only=True), [])

    def test_base_contract(self):
        c = _DummyKeyless()
        self.assertTrue(c.supports("IP"))
        self.assertFalse(c.supports("domain"))
        desc = c.describe()
        self.assertEqual(desc["name"], "dummy_keyless")
        self.assertFalse(desc["requires_api_key"])


class TestRunForAndVaultStorage(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import connector_result
        import vault_storage
        for mod in (vault, connector_result, vault_storage):
            importlib.reload(mod)
        self.vault = vault
        self.vault_storage = vault_storage
        self.vault.init_db()
        registry._REGISTRY_CACHE = None

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_run_for_ingests_and_publishes_sse(self):
        # remplace temporairement la découverte par un connecteur factice
        registry._REGISTRY_CACHE = [_DummyKeyless()]
        events = []
        res = registry.run_for(
            "ip", "1.2.3.4", inv_id="inv_reg", target="1.2.3.4",
            sse_publish=lambda i, e, d: events.append((i, e, d)),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["connectors"], ["dummy_keyless"])
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["stored"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][1], "connector.hit")
        sr = self.vault.search_vault(query="1.2.3.4", inv_id="inv_reg")
        self.assertEqual(len(sr["findings"]), 1)

    def test_vault_storage_layer_directly(self):
        db = Path(self._tmpdir.name) / "direct.db"
        self.vault_storage.init_db(db)
        self.vault_storage.put_cached_call(db, "engine_x", {"ok": True, "v": 1}, 1, "Hello World")
        hit = self.vault_storage.get_cached_call(db, "engine_x", "hello world")
        self.assertTrue(hit and hit["cached"])
        r = self.vault_storage.enqueue_pivot(db, "inv_s", "type:email", "a@b.fr")
        self.assertTrue(r["enqueued"])
        self.assertEqual(len(self.vault_storage.list_pivot_queue(db, "inv_s")), 1)
        self.vault_storage.update_pivot_status(db, r["item"]["id"], "done", connectors_run=["x"], findings_produced=2)
        item = self.vault_storage.list_pivot_queue(db, "inv_s", status="done")[0]
        self.assertEqual(item["findings_produced"], 2)
        stats = self.vault_storage.get_call_cache_stats(db)
        self.assertEqual(stats["total_calls"], 1)
        cleared = self.vault_storage.clear_call_cache(db)
        self.assertEqual(cleared["deleted"], 1)

    def test_vault_public_signatures_preserved(self):
        # signatures publiques utilisées par mcp_server.py et test_vault_integrity.py
        for fn in ("store_findings", "search_vault", "get_vault_tree", "seal_export_content",
                   "get_cached_call", "put_cached_call", "enqueue_pivot", "list_pivot_queue",
                   "update_pivot_status", "init_db", "get_graph_data", "reclassify_investigation"):
            self.assertTrue(callable(getattr(self.vault, fn)), fn)
        self.vault.put_cached_call("searxng", {"ok": True}, 1, "q1")
        self.assertIsNotNone(self.vault.get_cached_call("searxng", "q1"))


if __name__ == "__main__":
    unittest.main()
