"""Tests unitaires Lot 4 : Actions asynchrones, Bus SSE et Synchronisation serveur du Triage."""

import sys
import tempfile
import time
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import app as hub_app  # noqa: E402
import sse_bus  # noqa: E402
import vault  # noqa: E402


class TestAsyncActionsAndSSE(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old_dir = vault.DATA_DIR
        self._old_db = vault.DB_PATH
        self._old_arch = vault.ARCHIVES_DIR
        self._old_key = vault.SECRET_KEY_PATH
        tmp_path = Path(self._tmp.name)
        vault.DATA_DIR = tmp_path
        vault.DB_PATH = tmp_path / "vault.db"
        vault.ARCHIVES_DIR = tmp_path / "archives"
        vault.SECRET_KEY_PATH = tmp_path / "vault_secret.key"
        vault.init_db()

    def tearDown(self):
        vault.DATA_DIR = self._old_dir
        vault.DB_PATH = self._old_db
        vault.ARCHIVES_DIR = self._old_arch
        vault.SECRET_KEY_PATH = self._old_key
        self._tmp.cleanup()

    def test_sse_bus_publish_replay_and_memory_bound(self):
        bus = sse_bus.SSEBus(maxlen=256, max_channels=4)
        for i in range(300):
            bus.publish("inv_mem", "finding.upserted", {"idx": i})
        self.assertEqual(bus.channel_size("inv_mem"), 256)
        replayed = bus.get_since("inv_mem", last_event_id=295)
        self.assertEqual(len(replayed), 5)
        self.assertEqual(replayed[-1]["data"]["idx"], 299)

        # Vérifie le format SSE et le ping
        chunks = list(bus.iter_stream("inv_empty", last_event_id=0, ping_interval=0.05, max_pings=1))
        self.assertEqual(chunks, [b": ping\n\n"])

    def test_dispatch_never_409_even_when_investigate_lock_held(self):
        vault.store_findings("inv_conc", "Alice Martin", [{
            "source": "searxng", "title": "Profil Alice",
            "value": "https://example.org/alice", "url": "https://example.org/alice",
            "snippet": "Alice Martin",
        }])
        f1 = [f for f in vault.search_vault(query="", inv_id="inv_conc")["findings"] if f.get("url") == "https://example.org/alice"][0]
        # On verrouille volontairement _INVESTIGATE_LOCK comme si une recherche tournait
        acquired = hub_app._INVESTIGATE_LOCK.acquire(blocking=False)
        self.assertTrue(acquired)
        try:
            resp, status = hub_app.dispatch_async_action({
                "inv_id": "inv_conc",
                "action": "triage_set",
                "payload": {"finding_id": f1["id"], "triage_state": "validated"},
                "client_seq": 7,
            })
            self.assertEqual(status, 202)
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["status"], "accepted")
            self.assertEqual(resp["client_seq"], 7)
        finally:
            hub_app._INVESTIGATE_LOCK.release()

        # Attendre la fin du worker du pool
        deadline = time.time() + 3.0
        while time.time() < deadline:
            res = vault.search_vault(query="", inv_id="inv_conc")
            found = next((x for x in res["findings"] if x["id"] == f1["id"]), None)
            if found and found.get("triage_state") == "validated":
                break
            time.sleep(0.05)

        res = vault.search_vault(query="", inv_id="inv_conc")
        found = next((x for x in res["findings"] if x["id"] == f1["id"]), None)
        self.assertIsNotNone(found)
        self.assertEqual(found["triage_state"], "validated")
        self.assertEqual(found["confidence"], 1.0)
        self.assertIn("qual:human_validated", found["tags"])

    def test_triage_reject_and_reject_source_skip_derived_pivots(self):
        vault.store_findings("inv_tri", "Alice Martin", [
            {"source": "searxng", "title": "Noise 1", "value": "https://spam.example.com/a", "url": "https://spam.example.com/a", "snippet": "spam"},
            {"source": "searxng", "title": "Noise 2", "value": "https://spam.example.com/b", "url": "https://spam.example.com/b", "snippet": "spam"},
            {"source": "searxng", "title": "Good", "value": "https://trusted.example.org/alice", "url": "https://trusted.example.org/alice", "snippet": "Alice"},
        ])
        by_url = {f.get("url"): f for f in vault.search_vault(query="", inv_id="inv_tri")["findings"]}
        f1 = by_url["https://spam.example.com/a"]
        f2 = by_url["https://spam.example.com/b"]
        f3 = by_url["https://trusted.example.org/alice"]
        vault.enqueue_pivot("inv_tri", "type:email", "spam1@spam.example.com", source_finding_id=f1["id"])
        vault.enqueue_pivot("inv_tri", "type:email", "spam2@spam.example.com", source_finding_id=f2["id"])
        vault.enqueue_pivot("inv_tri", "type:email", "alice@trusted.example.org", source_finding_id=f3["id"])

        # Rejet unitaire de f1 -> family:noise, confidence 0.0, pivot dérivé skipped
        r_one = vault.set_finding_triage("inv_tri", f1["id"], "rejected")
        self.assertTrue(r_one["ok"])
        self.assertEqual(r_one["family"], "family:noise")
        self.assertEqual(r_one["confidence"], 0.0)
        self.assertEqual(r_one["skipped_pivots"], 1)

        # Rejet en lot par domaine spam.example.com -> rejette f2 mais pas f3
        r_dom = vault.reject_findings_by_source_domain("inv_tri", "spam.example.com")
        self.assertTrue(r_dom["ok"])
        self.assertEqual(r_dom["cascade_ids"], [f2["id"]])
        self.assertEqual(r_dom["skipped_pivots"], 1)

        pending = vault.list_pivot_queue("inv_tri", status="pending")
        self.assertEqual([p["entity_raw"] for p in pending], ["alice@trusted.example.org"])

    def test_root_domain_dedup_queries_and_persistent_rejections(self):
        # 1. Domaine racine eTLD+1 (ignore sous-domaines et sous-sous-domaines)
        self.assertEqual(vault.extract_root_domain("https://fr.m.linkedin.com/in/alice"), "linkedin.com")
        self.assertEqual(vault.extract_root_domain("blog.sub.example.co.uk"), "example.co.uk")
        self.assertEqual(vault.extract_root_domain("192.168.1.42"), "192.168.1.42")

        # 2. Rejet de domaine par sous-domaine rejette tous les sous-domaines du domaine racine
        vault.store_findings("inv_dom", "Alice", [
            {"source": "searxng", "title": "A", "value": "https://fr.linkedin.com/in/a", "url": "https://fr.linkedin.com/in/a", "snippet": "A"},
            {"source": "searxng", "title": "B", "value": "https://m.uk.linkedin.com/in/b", "url": "https://m.uk.linkedin.com/in/b", "snippet": "B"},
            {"source": "searxng", "title": "C", "value": "https://github.com/alice", "url": "https://github.com/alice", "snippet": "C"},
        ])
        r = vault.reject_findings_by_source_domain("inv_dom", "fr.linkedin.com")
        self.assertEqual(r["domain"], "linkedin.com")
        self.assertEqual(r["rejected_count"], 2)

        # 3. Persistance des refus (normalisée) bloque tout retour dans pivot_queue
        vault.add_rejected_item("inv_dom", "term", "Éléphant-Bleu")
        self.assertTrue(vault.is_rejected_value("inv_dom", "elephant bleu"))
        self.assertTrue(vault.is_rejected_value("inv_dom", "@Elephant_Bleu"))
        enq = vault.enqueue_pivot("inv_dom", "type:keyword", "elephant bleu")
        self.assertFalse(enq["enqueued"])
        self.assertTrue(enq.get("rejected"))

        # 4. Déduplication des requêtes déjà exécutées
        fresh1, skip1 = vault.filter_unexecuted_queries("inv_dom", "searxng", ['"Alice" Colmar', '"Alice"  colmar'])
        self.assertEqual(len(fresh1), 1)
        self.assertEqual(len(skip1), 1)
        vault.record_executed_query("inv_dom", "searxng", fresh1[0], result_count=3)
        fresh2, skip2 = vault.filter_unexecuted_queries("inv_dom", "searxng", ['"Alice" Colmar', '"Alice" Lyon'])
        self.assertEqual(fresh2, ['"Alice" Lyon'])
        self.assertEqual(skip2, ['"Alice" Colmar'])

    def test_darkweb_query_cleanup_and_fallback_when_ahmia_form_gated(self):
        import darkweb
        self.assertEqual(darkweb._clean_darkweb_query('"Alice Martin" -bruit -spam'), "Alice Martin")

        # Simule un fallback SearXNG lorsque Ahmia Clearnet est indisponible ou renvoie le formulaire
        old_opener = darkweb.urllib.request.build_opener
        old_tor = darkweb.check_tor_socks
        try:
            class _FakeResp:
                def __enter__(self): return self
                def __exit__(self, *a): pass
                def read(self, n=-1): return b'<html><form id="searchForm"></form></html>'
            class _FakeOpener:
                def open(self, req, timeout=10.0): return _FakeResp()
            darkweb.urllib.request.build_opener = lambda *a, **kw: _FakeOpener()
            darkweb.check_tor_socks = lambda *a, **kw: {"up": False, "host": "127.0.0.1", "port": 9050}

            res = darkweb.search_ahmia_passive(
                '"Alice Martin" -spam',
                inv_id="inv_dw",
                target="Alice Martin",
                force_refresh=True,
                fallback_searxng_fn=lambda q: {"ok": True, "results": [{"title": "Onion leak", "url": "https://example.org/onion-ref", "content": "mention"}]},
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["engine"], "searxng-darkweb-fallback")
            self.assertEqual(len(res["results"]), 1)
            self.assertEqual(res["findings_added"], 1)
            self.assertIn("formulaire", res["warning"].lower())
        finally:
            darkweb.urllib.request.build_opener = old_opener
            darkweb.check_tor_socks = old_tor


if __name__ == "__main__":
    unittest.main()
