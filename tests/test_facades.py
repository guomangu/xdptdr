#!/usr/bin/env python3
"""
Plan d'amélioration §2 — Sprint 1 : déconstruction modulaire des 4 monolithes
du Hub avec façades de ré-exportation (routes/, vault_*.py, tree_*.py,
data/taxonomy_rules.json) — les imports historiques doivent continuer de
fonctionner sans modification.
"""

import json
import os
import sys
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))


class TestModularFacades(unittest.TestCase):
    def test_taxonomy_rules_externalized_and_loaded(self):
        import taxonomy
        rules_path = HUB_DIR / "data" / "taxonomy_rules.json"
        self.assertTrue(rules_path.is_file())
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(raw), 25)
        for name in ("TYPE_LABELS", "DOMAIN_LABELS", "MULTIWORD_ROLES", "KNOWN_LOCATIONS", "DEPARTMENTS", "_STOPWORDS_FR_EN"):
            self.assertIn(name, raw)
            self.assertTrue(hasattr(taxonomy, name), name)
        self.assertIsInstance(taxonomy._STOPWORDS_FR_EN, set)
        self.assertIsInstance(taxonomy.SOCIAL_HOSTS, tuple)
        self.assertEqual(taxonomy.postal_to_department("68000"), "Haut-Rhin")
        spec = taxonomy.parse_target_spec("guillaume anguenot 1998 developpeur web colmar 68000")
        self.assertEqual(spec["kind"], "person")

    def test_tree_engine_facade_reexports_scoring_and_builder(self):
        import tree_engine
        for fn in ("enrich_and_score_findings", "resolve_identity_clusters", "correlate_temporal_lifecycle",
                   "compute_temporal_profile", "build_probabilistic_profiles", "normalized_shannon_entropy",
                   "partition_recursive", "compress_single_child_chains", "build_recursive_tree",
                   "render_tree_markdown", "invalidate_tree_cache", "get_cached_tree", "put_cached_tree"):
            self.assertTrue(callable(getattr(tree_engine, fn)), fn)
        self.assertEqual(len(tree_engine.FACET_EXTRACTORS), 11)
        import tree_scoring, tree_builder
        self.assertEqual(tree_engine.build_recursive_tree.__module__, "tree_builder")
        self.assertEqual(tree_engine.enrich_and_score_findings.__module__, "tree_scoring")
        facade_lines = len((HUB_DIR / "tree_engine.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(facade_lines, 400, "tree_engine.py doit rester une façade mince")

    def test_vault_facade_reexports_all_domains(self):
        import vault
        for fn in ("store_findings", "search_vault", "get_vault_tree", "get_graph_data", "get_vault_tags",
                   "get_vault_profiles", "build_investigation_portrait", "reclassify_investigation", "merge_findings",
                   "resolve_conflict", "archive_url", "verify_archive", "verify_all_archives", "get_archive_content",
                   "store_snapshot_archive", "enqueue_pivot", "list_pivot_queue", "update_pivot_status",
                   "set_finding_triage", "learn_term", "search_terms", "get_terms_for_inv", "get_cached_call",
                   "put_cached_call", "clear_call_cache", "init_db", "compute_hmac_seal", "seal_export_content",
                   "classify_finding", "get_vault_stats", "get_critical_correlations", "get_conflicts",
                   "save_extracted_entities", "get_extracted_entities", "get_pivoted_entities", "record_autopivot_entity",
                   "has_executed_query", "record_executed_query", "extend_investigation_root_target"):
            self.assertTrue(callable(getattr(vault, fn)), fn)
        import vault_entities, vault_timeline, vault_graph
        self.assertEqual(vault.store_findings.__module__, "vault_entities")
        self.assertEqual(vault.archive_url.__module__, "vault_timeline")
        self.assertEqual(vault.get_graph_data.__module__, "vault_graph")
        facade_lines = len((HUB_DIR / "vault.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(facade_lines, 600, "vault.py doit rester une façade mince")

    def test_app_routes_package_and_thin_handler(self):
        import app
        import routes
        for mod in ("system_routes", "investigations_routes", "vault_routes", "connectors_routes", "control_api_routes"):
            m = __import__(f"routes.{mod}", fromlist=["x"])
            self.assertTrue(hasattr(m, "handle_get") or hasattr(m, "handle_post"), mod)
        self.assertTrue(callable(routes.dispatch_get))
        self.assertTrue(callable(routes.dispatch_post))
        # HubHandler reste le point d'entrée HTTP (rétrocompat tests)
        self.assertTrue(hasattr(app, "HubHandler"))
        import inspect
        src = inspect.getsource(app.HubHandler.do_GET)
        self.assertIn("http_router.dispatch_get", src)
        self.assertLessEqual(len(src.splitlines()), 12)
        src_post = inspect.getsource(app.HubHandler.do_POST)
        self.assertIn("http_router.dispatch_post", src_post)
        self.assertLessEqual(len(src_post.splitlines()), 12)

    def test_app_business_api_preserved_on_facade(self):
        import app
        for fn in ("perform_investigation", "dispatch_async_action", "dispatch_mcp", "extract_pivot_candidates",
                   "run_zero_key_pivot", "explain_investigation", "get_global_health", "searxng_search",
                   "build_osint_queries", "sanitize_person_queries", "run_unified_searxng", "run_delta_searxng",
                   "expand_target_with_terms", "learned_expansions_for_target", "start_autopivot", "stop_autopivot",
                   "_investigate_begin", "_investigate_end", "investigate_status", "load_investigations",
                   "save_investigations", "log_activity", "run_socmint_sync", "run_webcheck_cached",
                   "run_forensics_inspect", "enrich_email_gravatar", "sf_start_scan"):
            self.assertTrue(hasattr(app, fn), fn)
        self.assertTrue(hasattr(app, "_INVESTIGATE_LOCK"))


if __name__ == "__main__":
    unittest.main()
