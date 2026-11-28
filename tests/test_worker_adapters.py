#!/usr/bin/env python3
"""
Plan d'amélioration §3 — Sprint 4 : adaptateurs BaseConnector pour les
microservices workers (socmint, forensics, renderer, spiderfoot, deep/webcheck),
enveloppe normalisée §3.2 et événements SSE de cycle de vie.
"""

import asyncio
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

HUB = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub"))


class TestWorkerAdapters(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import sse_bus
        import connector_result
        import importlib
        importlib.reload(vault)
        importlib.reload(sse_bus)
        importlib.reload(connector_result)
        self.vault = vault
        self.sse_bus = sse_bus
        self.connector_result = connector_result
        self.vault.init_db()
        from connectors import registry
        importlib.reload(registry)
        registry._REGISTRY_CACHE = None
        self.registry = registry

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_registry_discovers_worker_adapters(self):
        names = [c.name for c in self.registry.discover_connectors()]
        for expected in ("socmint_worker", "forensics_worker", "renderer_worker", "spiderfoot", "deep_webcheck",
                         "keyless_net", "darkweb_search", "netrecon"):
            self.assertIn(expected, names)

    def test_describe_exposes_capabilities_and_opsec(self):
        for c in self.registry.discover_connectors():
            d = c.describe()
            self.assertIn("opsec_route", d)
            self.assertIn("output_types", d)
            self.assertIn(d["opsec_route"], ("tor_socks5", "sentinel_dvpn", "clearnet", "dvpn"))
            h = c.health()
            self.assertIn("status", h)

    def test_build_result_plan_schema_and_legacy_ingestion(self):
        from connectors.base import build_result
        r = build_result("socmint_worker", "alice_dev", "username", "url", "https://github.com/alice_dev",
                         title="GitHub", confidence=0.94, latency_ms=842, opsec_route="tor_socks5",
                         pivot_candidates=[{"type": "email", "value": "alice@proton.me", "priority": 0.9}])
        for field in ("connector", "status", "query", "input_type", "latency_ms", "opsec_route",
                      "entities", "pivot_candidates", "evidence_hash", "error"):
            self.assertIn(field, r)
        self.assertTrue(r["evidence_hash"].startswith("sha256:"))
        self.assertEqual(r["pivot_candidates"][0]["value"], "alice@proton.me")
        # ingestion Coffre inchangée (champs legacy présents)
        self.assertEqual(r["observable_type"], "url")
        ingest = self.connector_result.ingest_connector_results([r], inv_id="inv_adapt", target="alice_dev")
        self.assertEqual(ingest["ingested"], 1)
        self.assertEqual(ingest["stored"], 1)

    def test_socmint_adapter_run_with_lifecycle_events(self):
        import connectors.socmint_adapter as sa

        def fake_post(url, payload, timeout=30.0, headers=None):
            self.assertTrue(url.startswith("http://127.0.0.1:8091/lookup/username"))
            return {"ok": True, "sites": [
                {"site": "GitHub", "url": "https://github.com/alice_dev", "found": True},
                {"site": "Reddit", "url": "https://reddit.com/u/alice_dev", "found": True},
            ], "emails": ["alice@proton.me"]}

        sa.post_json_sync = fake_post
        adapter = next(c for c in self.registry.discover_connectors() if c.name == "socmint_worker")
        results = asyncio.run(adapter.run("username", "alice_dev", {"inv_id": "inv_adapt2"}))
        self.assertEqual(len(results), 3)
        self.assertTrue(all(r["connector"] == "socmint_worker" for r in results))
        self.assertTrue(all(r["opsec_route"] == "tor_socks5" for r in results))
        events = [e["event"] for e in self.sse_bus.BUS.get_since("inv_adapt2", 0)]
        self.assertIn("connector.started", events)
        self.assertIn("connector.entity_found", events)
        self.assertIn("connector.completed", events)

    def test_renderer_adapter_onion_uses_tor(self):
        import connectors.renderer_adapter as ra

        def fake_post(url, payload, timeout=90.0, headers=None):
            self.assertTrue(payload.get("use_tor"))
            return {"ok": True, "sha256": "ab" * 32, "path": "/data/snapshots/x.html.gz", "title": "Onion", "size_bytes": 10}

        ra.post_json_sync = fake_post
        adapter = next(c for c in self.registry.discover_connectors() if c.name == "renderer_worker")
        results = asyncio.run(adapter.run("url", "http://abcdefghijklmnopqrstuvwxyz234567.onion/page", {"inv_id": "inv_onion"}))
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["opsec_route"] == "tor_socks5" for r in results))
        self.assertTrue(any(r["observable_type"] == "hash" for r in results))

    def test_forensics_adapter_maps_entities(self):
        import connectors.forensics_adapter as fa

        def fake_post(url, payload, timeout=60.0, headers=None):
            return {"ok": True, "metadata": {"Author": "Jean Dupont", "GPS": {"latitude": 48.85, "longitude": 2.35}},
                    "entities": {"emails": ["contact@exemple.fr"]}}

        fa.post_json_sync = fake_post
        adapter = next(c for c in self.registry.discover_connectors() if c.name == "forensics_worker")
        results = asyncio.run(adapter.run("url", "https://exemple.fr/doc.pdf", {"inv_id": "inv_for"}))
        values = {r["value"] for r in results}
        self.assertIn("Jean Dupont", values)
        self.assertIn("contact@exemple.fr", values)
        events = [e["event"] for e in self.sse_bus.BUS.get_since("inv_for", 0)]
        self.assertIn("connector.completed", events)

    def test_deep_webcheck_adapter_unifies_sources(self):
        import connectors.deep_webcheck_adapter as da
        import deep_sources
        import webcheck

        orig_crtsh = deep_sources.query_crtsh_logs
        orig_wayback = deep_sources.query_wayback_cdx
        orig_wc = webcheck.run_webcheck
        deep_sources.query_crtsh_logs = lambda *a, **k: {"results": [{"value": "www.exemple.fr", "type": "domain", "title": "SAN"}]}
        deep_sources.query_wayback_cdx = lambda *a, **k: {"results": [{"value": "https://web.archive.org/web/exemple.fr", "type": "url"}]}
        webcheck.run_webcheck = lambda *a, **k: {"ok": True, "host": "exemple.fr"}
        webcheck.webcheck_to_findings = lambda wc, target="": [{"value": "https://exemple.fr/", "title": "Home", "confidence": 0.9}]
        try:
            adapter = next(c for c in self.registry.discover_connectors() if c.name == "deep_webcheck")
            results = asyncio.run(adapter.run("domain", "exemple.fr", {"inv_id": "inv_deep"}))
        finally:
            deep_sources.query_crtsh_logs = orig_crtsh
            deep_sources.query_wayback_cdx = orig_wayback
            webcheck.run_webcheck = orig_wc
        values = {r["value"] for r in results}
        self.assertIn("www.exemple.fr", values)
        self.assertIn("https://exemple.fr/", values)
        self.assertTrue(all(r["connector"] == "deep_webcheck" for r in results))

    def test_get_connectors_for_sorted_keyless_first(self):
        conns = self.registry.get_connectors_for("domain", keyless_only=True)
        self.assertTrue(conns)
        prios = [c.effective_priority for c in conns]
        self.assertEqual(prios, sorted(prios))
        self.assertTrue(all(not c.requires_api_key for c in conns))


if __name__ == "__main__":
    unittest.main()
