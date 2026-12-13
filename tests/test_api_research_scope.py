#!/usr/bin/env python3
"""Synthetic API regressions for limited research and DOB-scoped queries."""

from contextlib import ExitStack
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import urlsplit
from unittest import mock


HUB_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "containers", "hub")
)
if HUB_DIR not in sys.path:
    sys.path.insert(0, HUB_DIR)

import investigation_service


SYNTHETIC_TARGET = "Aster Example née le 23/04/1991"
SYNTHETIC_URL = "https://directory.example.invalid/profile/aster-example.pdf"
SYNTHETIC_QUERY = "Aster Example 23/04/1991"


class _RouteCaptureHandler:
    def __init__(self):
        self.responses = []

    def _send_json(self, payload, status=200):
        self.responses.append((status, payload))


class TestSyntheticResearchScope(unittest.TestCase):
    def setUp(self):
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.temp_dir = tempfile.TemporaryDirectory(prefix="xdptdr-research-scope-")
        os.environ["HUB_DATA_DIR"] = self.temp_dir.name

        import apikeys
        import vault
        import app
        from routes import investigations_routes
        import mcp_server

        self.apikeys = importlib.reload(apikeys)
        self.vault = importlib.reload(vault)
        self.app = importlib.reload(app)
        self.routes = importlib.reload(investigations_routes)
        self.mcp_server = importlib.reload(mcp_server)
        self.app.INVESTIGATIONS_FILE = Path(self.temp_dir.name) / "investigations.json"
        self.vault.init_db()

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.temp_dir.cleanup()

    @staticmethod
    def _classification():
        return {
            "category": "document",
            "tags": ["type:web_page", "qual:corroborated"],
            "data_type": "type:web_page",
            "data_domain": "domain:identity_civil",
            "family": "family:direct",
            "anchor_score": 0.92,
            "matched_qualifiers": ["birth_date"],
        }

    @staticmethod
    def _synthetic_search_result():
        return {
            "ok": True,
            "queries": [SYNTHETIC_QUERY],
            "count": 1,
            "results": [{
                "title": "Aster Example — fictional document",
                "url": SYNTHETIC_URL,
                "content": "Fictional test fixture; no real person or source.",
                "engine": "synthetic-engine",
                "engines": ["synthetic-engine"],
                "publishedDate": "",
            }],
            "entities": {"contacts": []},
            "search_status": "results",
            "engine_status": {"synthetic-engine": {"status": "results"}},
            "identity_status": "candidate_match",
            "enrichment_incomplete": False,
            "incomplete_enrichments": [],
        }

    def _post_investigate(self, body):
        handler = _RouteCaptureHandler()
        with mock.patch.object(self.app, "_investigate_begin", return_value=True), \
             mock.patch.object(self.app, "_investigate_end"):
            handled = self.routes.handle_post(
                handler, urlsplit("/api/investigate"), body, A=self.app
            )
        self.assertTrue(handled)
        self.assertEqual(len(handler.responses), 1)
        return handler.responses[0]

    def _stub_external_launchers(self, stack, calls):
        """Replace all task starters with spies so a test cannot reach services."""
        import keyless_providers

        def record(name, result=None):
            def invoke(*args, **kwargs):
                calls.append((name, args, kwargs))
                return result
            return invoke

        patches = (
            (self.app, "http_json", record("unexpected_http", {
                "ok": False, "status": 0, "error": "blocked by synthetic test", "json": None,
            })),
            (self.app, "http_request", record("unexpected_http", {
                "ok": False, "status": 0, "error": "blocked by synthetic test", "body": "",
            })),
            (self.app, "get_global_health", record("service_health_probes", {
                "services": {"sentinel": {"public_ip": {"ip": "synthetic-ip"}}},
            })),
            (self.app, "sf_start_scan", record("spiderfoot", {"ok": False, "error": "stubbed"})),
            (self.app, "run_socmint_async", record("socmint")),
            (self.app, "run_person_enrichments_async", record("person_enrich")),
            (self.app, "run_auto_forensics_async", record("forensics")),
            (self.app, "run_github_enrichment_async", record("github")),
            (self.app, "run_deep_sources_async", record("deep_sources")),
            (self.app, "enrich_email_gravatar", record("gravatar_dhash")),
            (self.app, "compute_avatar_dhash", record("gravatar_dhash", "")),
            (self.app, "query_opendata_gouv_entreprises", record("keyless_sources", 0)),
            (self.app, "query_orcid_public", record("person_enrich", 0)),
            (self.app, "run_socmint_sync", record("socmint")),
            (self.app, "run_zero_key_pivot", record("keyless_sources", {"ok": True})),
            (self.app, "start_autopivot", record("auto_pivot", {"started": True})),
            (self.app, "_maybe_rotate_vpn_on_saturation", record("sentinel_vpn_rotation", False)),
            (self.app.connectors_registry, "run_for", record("keyless_sources", {"ok": True})),
            (keyless_providers, "enrich_observable", record("keyless_sources", {"ok": True})),
            (self.vault, "archive_batch_async", record("auto_archive")),
            (self.vault, "_run_webcheck_async", record("webcheck")),
            (self.app.taxonomy, "generate_identity_variants", record("identity_variants", [])),
        )
        for owner, attr, replacement in patches:
            stack.enter_context(mock.patch.object(owner, attr, side_effect=replacement))

        deep_source_names = (
            "enrich_git_identity_artifacts", "query_pgp_keyserver", "query_crtsh_logs",
            "query_wayback_cdx", "query_telegram_public", "query_paste_mirrors",
        )
        for attr in deep_source_names:
            stack.enter_context(mock.patch.object(
                self.app.deep_sources, attr, side_effect=record("deep_sources", {"findings_added": 0})
            ))

    def test_api_legacy_defaults_keep_external_enrichments_enabled(self):
        calls = []
        with ExitStack() as stack:
            self._stub_external_launchers(stack, calls)
            searx = mock.Mock(return_value=self._synthetic_search_result())
            stack.enter_context(mock.patch.object(self.app, "run_unified_searxng", searx))
            stack.enter_context(mock.patch.object(
                self.app.taxonomy, "classify_and_tag", return_value=self._classification()
            ))

            status, payload = self._post_investigate({"target": SYNTHETIC_TARGET})

        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["enrichment_controls"], {
            "searxng": {"requested": True, "status": payload["search_status"]},
            "external_enrichments": {"requested": True, "status": "enabled"},
            "automatic_tasks_suppressed": [],
        })
        called = {name for name, _, _ in calls}
        for expected in (
            "service_health_probes", "spiderfoot", "person_enrich", "github",
            "deep_sources", "auto_archive", "forensics", "auto_pivot",
        ):
            self.assertIn(expected, called, f"legacy default did not start {expected}: {called!r}")
        searx.assert_called_once()
        self.assertTrue(searx.call_args.kwargs["allow_vpn_rotate"])

    def test_limited_api_runs_only_searxng_and_reports_suppressed_tasks(self):
        calls = []
        with ExitStack() as stack:
            self._stub_external_launchers(stack, calls)
            searx = mock.Mock(return_value=self._synthetic_search_result())
            stack.enter_context(mock.patch.object(self.app, "run_unified_searxng", searx))
            stack.enter_context(mock.patch.object(
                self.app.taxonomy, "classify_and_tag", return_value=self._classification()
            ))

            status, payload = self._post_investigate({
                "target": SYNTHETIC_TARGET,
                "run_external_enrichments": False,
            })

        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["ok"])
        self.assertIsNone(payload["investigation"]["sf_usecase"])
        searx.assert_called_once()
        self.assertEqual(searx.call_args.kwargs.get("preset", "general"), "general")
        self.assertFalse(searx.call_args.kwargs["allow_vpn_rotate"])
        self.assertEqual(calls, [], f"limited mode started external work: {calls!r}")
        controls = payload["enrichment_controls"]
        self.assertEqual(controls["searxng"], {
            "requested": True,
            "status": payload["search_status"],
        })
        self.assertEqual(controls["external_enrichments"], {
            "requested": False,
            "status": "ignored",
        })
        self.assertEqual(set(controls["automatic_tasks_suppressed"]), {
            "spiderfoot", "socmint", "auto_archive", "forensics", "webcheck",
            "gravatar_dhash", "person_enrich", "github", "deep_sources",
            "keyless_sources", "auto_pivot", "sentinel_vpn_rotation",
            "service_health_probes",
        })

    def test_mcp_schema_accepts_optional_limited_mode_flag_and_propagates_it(self):
        listed = self.app.dispatch_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool = next(
            item for item in listed["result"]["tools"]
            if item["name"] == "osint_investigate"
        )
        schema = tool["inputSchema"]
        self.assertIn("run_external_enrichments", schema["properties"])
        self.assertNotIn("run_external_enrichments", schema.get("required", []))
        self.assertEqual(schema["properties"]["run_external_enrichments"]["type"], "boolean")
        self.assertIs(schema["properties"]["run_external_enrichments"]["default"], True)
        self.assertIn("run_searxng", schema["properties"])
        self.assertNotIn("run_searxng", schema.get("required", []))
        self.assertEqual(schema["properties"]["run_searxng"]["type"], "boolean")
        self.assertIs(schema["properties"]["run_searxng"]["default"], True)

        argument_cases = (
            ({"target": SYNTHETIC_TARGET}, True, True),
            ({"target": SYNTHETIC_TARGET, "run_external_enrichments": False}, True, False),
            ({"target": SYNTHETIC_TARGET, "run_searxng": False, "run_external_enrichments": False}, False, False),
        )
        with mock.patch.object(self.app, "perform_investigation", return_value={"ok": True}) as perform:
            for req_id, (arguments, expected_searx, expected_external) in enumerate(argument_cases, start=2):
                with self.subTest(arguments=arguments):
                    response = self.app.dispatch_mcp({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": "osint_investigate", "arguments": arguments},
                    })
                    self.assertNotIn("error", response)
                    self.assertFalse(response["result"]["isError"])
                    self.assertTrue(json.loads(response["result"]["content"][0]["text"])["ok"])
                    self.assertEqual(perform.call_args.kwargs["run_searx"], expected_searx)
                    self.assertEqual(
                        perform.call_args.kwargs["run_external_enrichments"], expected_external
                    )

    def test_limited_mode_429_and_503_are_single_searx_requests_without_sentinel_rotation(self):
        for rate_status in (429, 503):
            with self.subTest(status=rate_status):
                calls = []
                with ExitStack() as stack:
                    self._stub_external_launchers(stack, calls)
                    stack.enter_context(mock.patch.object(
                        self.app, "build_osint_queries", return_value=[SYNTHETIC_QUERY]
                    ))
                    stack.enter_context(mock.patch.object(
                        self.app, "sanitize_person_queries", side_effect=lambda queries, _target: list(queries)
                    ))
                    http_call = stack.enter_context(mock.patch.object(
                        self.app, "http_json", return_value={
                            "ok": False,
                            "status": rate_status,
                            "error": f"synthetic HTTP {rate_status}",
                            "json": None,
                        },
                    ))
                    searx_call = stack.enter_context(mock.patch.object(
                        self.app, "searxng_search", wraps=self.app.searxng_search
                    ))
                    unified_call = stack.enter_context(mock.patch.object(
                        self.app, "run_unified_searxng", wraps=self.app.run_unified_searxng
                    ))

                    status, payload = self._post_investigate({
                        "target": SYNTHETIC_TARGET,
                        "run_external_enrichments": False,
                    })

                self.assertEqual(status, 200, payload)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["search_status"], "degraded")
                self.assertEqual(payload["enrichment_controls"]["searxng"]["status"], "degraded")
                self.assertEqual(calls, [], f"limited mode started external work: {calls!r}")
                searx_call.assert_called_once()
                self.assertFalse(unified_call.call_args.kwargs["allow_vpn_rotate"])
                http_call.assert_called_once()
                request_url = http_call.call_args.args[0]
                self.assertTrue(request_url.startswith(self.app.SEARXNG_URL + "/search?"), request_url)
                self.assertNotIn("sentinel", request_url.lower())


class TestSyntheticDobScopedQueries(unittest.TestCase):
    def setUp(self):
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.temp_dir = tempfile.TemporaryDirectory(prefix="xdptdr-dob-search-")
        os.environ["HUB_DATA_DIR"] = self.temp_dir.name
        import vault
        import app
        self.vault = importlib.reload(vault)
        self.app = importlib.reload(app)
        self.app.INVESTIGATIONS_FILE = Path(self.temp_dir.name) / "investigations.json"
        self.vault.init_db()

    def tearDown(self):
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        self.temp_dir.cleanup()
        import vault
        import app
        importlib.reload(vault)
        importlib.reload(app)

    def test_valid_dob_is_retained_raw_and_iso_in_every_general_query(self):
        queries = investigation_service.build_osint_queries(SYNTHETIC_TARGET, preset="general")

        self.assertGreaterEqual(len(queries), 3)
        for query in queries:
            with self.subTest(query=query):
                self.assertIn("23/04/1991", query)
                self.assertIn("1991-04-23", query)
        self.assertFalse(
            any("aster" in query.lower() and "example" in query.lower() and
                "23/04/1991" not in query and "1991-04-23" not in query
                for query in queries),
            f"DOB-free person query leaked into the plan: {queries!r}",
        )

    def test_empty_unified_results_keep_raw_and_iso_dob_in_every_fallback_query(self):
        calls = []

        def empty_search(query, **kwargs):
            calls.append((query, kwargs))
            return {"ok": True, "results": [], "unresponsive_engines": []}

        with mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
            result = self.app.run_unified_searxng(SYNTHETIC_TARGET)

        self.assertTrue(result["ok"])
        self.assertEqual(result["search_status"], "no_results")
        self.assertGreater(len(calls), 1, "empty results should exercise the controlled fallback")
        self.assertCountEqual([query for query, _ in calls], result["queries"])
        for query, _kwargs in calls:
            with self.subTest(query=query):
                self.assertIn("23/04/1991", query)
                self.assertIn("1991-04-23", query)

    def test_empty_delta_dob_fallback_keeps_raw_and_iso_date(self):
        calls = []

        def empty_search(query, **kwargs):
            calls.append(query)
            return {"ok": True, "results": [], "unresponsive_engines": []}

        full_target = f"{SYNTHETIC_TARGET}"
        with mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
            result = self.app.run_delta_searxng(
                SYNTHETIC_TARGET, ["Nova"], full_target, preset="general"
            )

        self.assertTrue(result["queries"])
        fallback_query = result["queries"][-1]
        self.assertIn("Nova", fallback_query)
        self.assertIn("23/04/1991", fallback_query)
        self.assertIn("1991-04-23", fallback_query)
        self.assertEqual(calls, result["queries"])

    def test_delta_query_fallback_still_works_for_synthetic_person_without_dob(self):
        calls = []

        def empty_search(query, **kwargs):
            calls.append(query)
            return {"ok": True, "results": [], "unresponsive_engines": []}

        with mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
            result = self.app.run_delta_searxng(
                "Aster Example", ["Nova"], "Aster Example", preset="general"
            )

        self.assertEqual(result["queries"], ['"aster example" Nova'])
        self.assertEqual(calls, ['"aster example" Nova'])

    def test_empty_unified_no_dob_fallback_remains_available(self):
        calls = []

        def empty_search(query, **kwargs):
            calls.append(query)
            return {"ok": True, "results": [], "unresponsive_engines": []}

        with mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
            result = self.app.run_unified_searxng("Aster Example", preset="general")

        self.assertTrue(result["ok"])
        self.assertTrue(result["fallback_used"])
        self.assertGreater(len(calls), 3)
        self.assertCountEqual(calls, result["queries"])
        self.assertTrue(all("aster" in query.lower() and "example" in query.lower() for query in calls))

    def test_person_queries_without_dob_keep_legacy_general_plan(self):
        queries = investigation_service.build_osint_queries("Aster Example", preset="general")

        self.assertEqual(queries, [
            '"aster example"',
            '"aster example" (contact OR email OR phone OR telephone OR address)',
            '"aster example" (employment OR work OR company OR profession OR job)',
        ])


if __name__ == "__main__":
    unittest.main()
