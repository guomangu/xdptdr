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
from urllib.parse import parse_qs, urlsplit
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
SYNTHETIC_DOB_INPUTS = (
    "23/04/1991",
    "1991-04-23",
    "23 avril 1991",
    "April 23, 1991",
)
SYNTHETIC_DOB_QUERY_FORMS = (
    "1991-04-23",
    "23/04/1991",
    "23/4/1991", "23-4-1991", "23.4.1991",
    "23-04-1991", "23.04.1991",
    "23 April 1991",
    "April 23, 1991",
    "23 avril 1991",
)
SEARXNG_ENGINE_ALLOWLIST = (
    "google cse", "duckduckgo", "braveapi", "mojeek", "startpage", "github",
)
SYNTHETIC_ENGINE_SELECTION = ["mojeek", "startpage"]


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

    def _mcp_investigate(self, arguments, req_id=50):
        return self.app.dispatch_mcp({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": "osint_investigate", "arguments": arguments},
        })

    @staticmethod
    def _mcp_tool_payload(response):
        result = response.get("result") or {}
        if result.get("isError"):
            return {"ok": False, "error": result.get("content", [{}])[0].get("text", "")}
        return json.loads(result["content"][0]["text"])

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
            "searxng": {"requested": True, "status": payload["search_status"], "engines": []},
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
            "engines": [],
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

    def test_rest_engines_absent_empty_and_allowed_values_reach_unified_and_response(self):
        engine_cases = (
            ("absent", None, []),
            ("empty", [], []),
            ("selected", SYNTHETIC_ENGINE_SELECTION, SYNTHETIC_ENGINE_SELECTION),
            ("github", ["github"], ["github"]),
        )
        for case_name, supplied, expected in engine_cases:
            with self.subTest(case=case_name):
                calls = []
                with ExitStack() as stack:
                    self._stub_external_launchers(stack, calls)
                    stack.enter_context(mock.patch.object(
                        self.app, "searxng_engine_selection_error", return_value=None
                    ))
                    unified = mock.Mock(return_value=self._synthetic_search_result())
                    stack.enter_context(mock.patch.object(self.app, "run_unified_searxng", unified))
                    stack.enter_context(mock.patch.object(
                        self.app.taxonomy, "classify_and_tag", return_value=self._classification()
                    ))

                    body = {
                        "target": SYNTHETIC_TARGET,
                        "run_external_enrichments": False,
                    }
                    if supplied is not None:
                        body["searxng_engines"] = list(supplied)
                    status, payload = self._post_investigate(body)

                self.assertEqual(status, 200, payload)
                self.assertTrue(payload["ok"])
                self.assertEqual(calls, [], f"limited mode started non-search work: {calls!r}")
                unified.assert_called_once()
                self.assertEqual(unified.call_args.kwargs["searxng_engines"], expected)
                self.assertEqual(payload["enrichment_controls"]["searxng"]["engines"], expected)

    def test_rest_allowed_engine_list_reaches_delta_and_response(self):
        calls = []
        inv_id = "synthetic-engine-delta"
        max_selection = list(SEARXNG_ENGINE_ALLOWLIST[:5])
        self.app.save_investigations([{
            "id": inv_id,
            "name": "Synthetic Aster Example",
            "target": SYNTHETIC_TARGET,
            "target_type": "person",
            "searxng_queries": [],
            "searxng_results": [],
            "entities": {},
        }])
        with ExitStack() as stack:
            self._stub_external_launchers(stack, calls)
            stack.enter_context(mock.patch.object(
                self.app, "searxng_engine_selection_error", return_value=None
            ))
            delta_result = dict(self._synthetic_search_result(), delta=True)
            delta = mock.Mock(return_value=delta_result)
            stack.enter_context(mock.patch.object(self.app, "run_delta_searxng", delta))

            status, payload = self._post_investigate({
                "target": SYNTHETIC_TARGET,
                "inv_id": inv_id,
                "append_tokens": ["synthetic-new-token"],
                "run_external_enrichments": False,
                "searxng_engines": max_selection,
            })

        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["incremental"])
        self.assertEqual(calls, [], f"limited delta started non-search work: {calls!r}")
        delta.assert_called_once()
        self.assertEqual(delta.call_args.kwargs["searxng_engines"], max_selection)
        self.assertEqual(
            payload["enrichment_controls"]["searxng"]["engines"],
            max_selection,
        )

    def test_mcp_engines_schema_defaults_and_selection_are_forwarded(self):
        listed = self.app.dispatch_mcp({"jsonrpc": "2.0", "id": 51, "method": "tools/list"})
        tool = next(
            item for item in listed["result"]["tools"]
            if item["name"] == "osint_investigate"
        )
        schema = tool["inputSchema"]
        self.assertIn("searxng_engines", schema["properties"])
        self.assertNotIn("searxng_engines", schema.get("required", []))
        engine_schema = schema["properties"]["searxng_engines"]
        self.assertEqual(engine_schema["type"], "array")
        self.assertEqual(engine_schema["items"]["type"], "string")
        self.assertCountEqual(engine_schema["items"]["enum"], SEARXNG_ENGINE_ALLOWLIST)
        self.assertEqual(engine_schema["maxItems"], 5)
        self.assertIs(engine_schema["uniqueItems"], True)
        self.assertEqual(engine_schema.get("default"), [])

        cases = (
            ({"target": SYNTHETIC_TARGET}, []),
            ({"target": SYNTHETIC_TARGET, "searxng_engines": []}, []),
            ({"target": SYNTHETIC_TARGET, "searxng_engines": SYNTHETIC_ENGINE_SELECTION}, SYNTHETIC_ENGINE_SELECTION),
            ({"target": SYNTHETIC_TARGET, "searxng_engines": ["github"]}, ["github"]),
        )
        with mock.patch.object(self.app, "searxng_engine_selection_error", return_value=None), \
             mock.patch.object(self.app, "perform_investigation", return_value={"ok": True}) as perform:
            for req_id, (arguments, expected) in enumerate(cases, start=52):
                with self.subTest(arguments=arguments):
                    response = self._mcp_investigate(arguments, req_id=req_id)
                    self.assertNotIn("error", response)
                    self.assertTrue(self._mcp_tool_payload(response)["ok"])
                    self.assertEqual(perform.call_args.kwargs["searxng_engines"], expected)

    def test_rest_and_mcp_reject_invalid_engine_selections(self):
        invalid_selections = (
            ("null", None),
            ("scalar", "google cse"),
            ("unknown", ["not-a-searx-engine"]),
            ("duplicate", ["braveapi", "braveapi"]),
            ("over-limit", [*SEARXNG_ENGINE_ALLOWLIST, "google cse"]),
        )
        for case_name, selection in invalid_selections:
            with self.subTest(route="REST", case=case_name):
                with mock.patch.object(self.app, "perform_investigation") as perform:
                    status, payload = self._post_investigate({
                        "target": SYNTHETIC_TARGET,
                        "run_external_enrichments": False,
                        "searxng_engines": selection,
                    })
                self.assertEqual(status, 400, payload)
                self.assertFalse(payload["ok"])
                perform.assert_not_called()

            with self.subTest(route="MCP", case=case_name):
                with mock.patch.object(self.app, "perform_investigation") as perform:
                    response = self._mcp_investigate({
                        "target": SYNTHETIC_TARGET,
                        "searxng_engines": selection,
                    }, req_id=70)
                result = self._mcp_tool_payload(response)
                self.assertFalse(result["ok"], result)
                perform.assert_not_called()

    def test_unified_and_delta_send_google_cse_engine_name_verbatim(self):
        searx = mock.Mock(return_value={
            "ok": True,
            "results": [],
            "unresponsive_engines": [],
        })
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                self.app, "build_osint_queries", return_value=[SYNTHETIC_QUERY]
            ))
            stack.enter_context(mock.patch.object(
                self.app, "sanitize_person_queries", side_effect=lambda queries, _target: list(queries)
            ))
            stack.enter_context(mock.patch.object(self.app, "searxng_search", searx))

            self.app.run_unified_searxng(
                SYNTHETIC_TARGET, searxng_engines=["mojeek"]
            )
            unified_engines = searx.call_args.kwargs["engines"]
            searx.reset_mock()

            self.app.run_delta_searxng(
                SYNTHETIC_TARGET,
                ["synthetic-new-token"],
                SYNTHETIC_TARGET,
                preset="general",
                searxng_engines=["mojeek"],
            )
            delta_engines = searx.call_args.kwargs["engines"]

        self.assertEqual(unified_engines, "mojeek")
        self.assertEqual(delta_engines, "mojeek")

    def test_mojeek_engine_is_preflighted_and_url_encoded_without_network(self):
        config = {
            "ok": True,
            "status": 200,
            "json": {"engines": [
                {"name": "mojeek", "enabled": True},
                {"name": "startpage", "enabled": True},
            ]},
        }
        search = {
            "ok": True,
            "status": 200,
            "json": {"results": [], "unresponsive_engines": []},
        }
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            if urlsplit(url).path.endswith("/config"):
                return config
            if urlsplit(url).path.endswith("/search"):
                return search
            self.fail(f"unexpected synthetic HTTP URL: {url}")

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation") as rotate:
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="mojeek",
                force_refresh=True,
                _allow_rotate=False,
                allow_vpn_rotate=False,
            )

        self.assertTrue(result["ok"])
        self.assertEqual([urlsplit(url).path.rsplit("/", 1)[-1] for url in requests], ["config", "search"])
        request_url = requests[-1]
        params = parse_qs(urlsplit(request_url).query)
        self.assertEqual(params["engines"], ["mojeek"])
        self.assertNotIn("categories", params)
        self.assertIn("engines=mojeek", request_url)
        rotate.assert_not_called()

    def test_github_engine_is_preflighted_without_categories_and_filters_provenance(self):
        requested = {
            "title": "Synthetic GitHub repository result",
            "url": "https://github.example.invalid/aster-example/synthetic-project",
            "content": "Synthetic repository fixture; no real person or repository.",
            "engine": "github",
            "engines": ["github"],
        }
        mixed = {
            "title": "Synthetic mixed GitHub and DuckDuckGo result",
            "url": "https://github.example.invalid/mixed",
            "content": "A result attributed to GitHub and an unrequested source.",
            "engine": "github",
            "engines": ["github", "duckduckgo"],
        }
        unexpected = {
            "title": "Synthetic DuckDuckGo fallback",
            "url": "https://duckduckgo.example.invalid/result",
            "content": "An unrequested engine result.",
            "engine": "duckduckgo",
            "engines": ["duckduckgo"],
        }
        unattributed = {
            "title": "Synthetic result without engine provenance",
            "url": "https://unattributed.example.invalid/result",
            "content": "No engine attribution is available.",
        }
        config = {
            "ok": True,
            "status": 200,
            "json": {"engines": [
                {"name": "github", "enabled": True},
                {"name": "duckduckgo", "enabled": True},
            ]},
        }
        search = {
            "ok": True,
            "status": 200,
            "json": {
                "results": [requested, mixed, unexpected, unattributed],
                "unresponsive_engines": [],
            },
        }
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            if urlsplit(url).path.endswith("/config"):
                return config
            if urlsplit(url).path.endswith("/search"):
                params = parse_qs(urlsplit(url).query)
                self.assertEqual(params.get("engines"), ["github"])
                self.assertNotIn("categories", params)
                return search
            self.fail(f"unexpected synthetic HTTP URL: {url}")

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation") as rotate:
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                categories="general",
                engines="github",
                force_refresh=True,
                _allow_rotate=False,
                allow_vpn_rotate=False,
                inv_id="synthetic-github-selection",
            )

        self.assertTrue(result["ok"], result)
        self.assertEqual([item["url"] for item in result["results"]], [requested["url"]])
        self.assertEqual(result["count"], 1)
        self.assertEqual(
            [urlsplit(url).path.rsplit("/", 1)[-1] for url in requests],
            ["config", "search"],
        )
        rotate.assert_not_called()

    def test_inactive_github_engine_fails_before_cache_and_search(self):
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            self.assertTrue(urlsplit(url).path.endswith("/config"), url)
            return {
                "ok": True,
                "status": 200,
                "json": {"engines": [{"name": "github", "enabled": False}]},
            }

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.vault, "get_cached_call") as cached, \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation") as rotate:
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="github",
                force_refresh=False,
                _allow_rotate=False,
                allow_vpn_rotate=False,
            )

        self.assertFalse(result["ok"], result)
        self.assertEqual(result.get("results"), [])
        self.assertEqual(len(requests), 1)
        self.assertTrue(urlsplit(requests[0]).path.endswith("/config"))
        cached.assert_not_called()
        rotate.assert_not_called()

    def test_inactive_selection_fails_before_cache_and_search(self):
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            self.assertTrue(urlsplit(url).path.endswith("/config"), url)
            return {
                "ok": True,
                "status": 200,
                "json": {"engines": [
                    {"name": "mojeek", "enabled": False},
                    {"name": "startpage", "enabled": False},
                ]},
            }

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.vault, "get_cached_call") as cached, \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation") as rotate:
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="mojeek,startpage",
                force_refresh=False,
                _allow_rotate=False,
                allow_vpn_rotate=False,
            )

        self.assertFalse(result["ok"], result)
        self.assertEqual(result.get("results"), [])
        self.assertEqual(len(requests), 1)
        self.assertTrue(urlsplit(requests[0]).path.endswith("/config"))
        cached.assert_not_called()
        rotate.assert_not_called()

    def test_config_preflight_uses_local_forwarded_headers(self):
        reset = getattr(self.app, "reset_searxng_engine_config_cache", None)
        if callable(reset):
            reset()
        config = {
            "ok": True,
            "status": 200,
            "json": {"engines": [{"name": "mojeek", "enabled": True}]},
        }
        with mock.patch.object(self.app, "http_json", return_value=config) as request:
            self.assertIsNone(self.app.searxng_engine_selection_error(["mojeek"], force_refresh=True))

        self.assertEqual(request.call_args.args[0], self.app.SEARXNG_URL.rstrip("/") + "/config")
        self.assertEqual(request.call_args.kwargs.get("headers"), {
            "X-Forwarded-For": "127.0.0.1",
            "X-Real-IP": "127.0.0.1",
        })

    def test_strict_selection_filters_unrequested_sources_before_results_and_cache(self):
        requested = {
            "title": "Synthetic Mojeek result",
            "url": "https://mojeek.example.invalid/result",
            "content": "Synthetic requested-engine result",
            "engine": "mojeek",
            "engines": ["mojeek"],
        }
        requested_startpage = {
            "title": "Synthetic Startpage result",
            "url": "https://startpage.example.invalid/result",
            "content": "Synthetic result from the other configured no-key engine",
            "engine": "startpage",
            "engines": ["startpage"],
        }
        unexpected = {
            "title": "Synthetic Wikipedia fallback",
            "url": "https://wikipedia.example.invalid/result",
            "content": "Synthetic unrequested-engine result",
            "engine": "wikipedia",
            "engines": ["wikipedia"],
        }
        mixed = {
            "title": "Synthetic mixed source result",
            "url": "https://mixed.example.invalid/result",
            "content": "A result attributed to Mojeek and an unrequested source",
            "engine": "mojeek",
            "engines": ["mojeek", "duckduckgo"],
        }
        unattributed = {
            "title": "Synthetic source-less result",
            "url": "https://source-less.example.invalid/result",
            "content": "Unattributed synthetic result",
        }
        config = {
            "ok": True,
            "status": 200,
            "json": {"engines": [
                {"name": "mojeek", "enabled": True},
                {"name": "startpage", "enabled": True},
            ]},
        }
        search = {
            "ok": True,
            "status": 200,
            "json": {
                "results": [requested, requested_startpage, unexpected, mixed, unattributed],
                "unresponsive_engines": [],
            },
        }
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            if urlsplit(url).path.endswith("/config"):
                return config
            if urlsplit(url).path.endswith("/search"):
                return search
            self.fail(f"unexpected synthetic HTTP URL: {url}")

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation"):
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="mojeek,startpage",
                force_refresh=True,
                _allow_rotate=False,
                allow_vpn_rotate=False,
                inv_id="synthetic-strict-cache",
            )

        self.assertEqual(
            [item["url"] for item in result["results"]],
            [requested["url"], requested_startpage["url"]],
        )
        self.assertEqual(result["count"], 2)
        self.assertEqual(len(requests), 2)
        search_params = parse_qs(urlsplit(requests[1]).query)
        self.assertEqual(search_params["engines"], ["mojeek,startpage"])
        self.assertNotIn("categories", search_params)
        cached = self.vault.get_cached_call(
            "searxng", SYNTHETIC_QUERY, "general", "mojeek,startpage",
            inv_id="synthetic-strict-cache",
        )
        self.assertIsNotNone(cached)
        self.assertEqual(
            [item["url"] for item in cached["results"]],
            [requested["url"], requested_startpage["url"]],
        )

    def test_legacy_mixed_cache_is_discarded_and_refetched_under_strict_selection(self):
        legacy_cache = {
            "ok": True,
            "query": SYNTHETIC_QUERY,
            "count": 2,
            "results": [
                {
                    "title": "Synthetic allowed cache item",
                    "url": "https://mojeek.example.invalid/cached",
                    "engine": "mojeek",
                    "engines": ["mojeek"],
                },
                {
                    "title": "Synthetic old fallback cache item",
                    "url": "https://wikipedia.example.invalid/cached",
                    "engine": "wikipedia",
                    "engines": ["wikipedia"],
                },
            ],
            "unresponsive_engines": [],
        }
        self.vault.put_cached_call(
            "searxng", legacy_cache, 2, SYNTHETIC_QUERY, "general", "mojeek,startpage",
            inv_id="synthetic-legacy-cache",
        )
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            if urlsplit(url).path.endswith("/config"):
                return {
                    "ok": True,
                    "status": 200,
                    "json": {"engines": [
                        {"name": "mojeek", "enabled": True},
                        {"name": "startpage", "enabled": True},
                    ]},
                }
            self.assertTrue(urlsplit(url).path.endswith("/search"), url)
            return {
                "ok": True,
                "status": 200,
                "json": {"results": [{
                    "title": "Synthetic fresh Mojeek result",
                    "url": "https://mojeek.example.invalid/fresh",
                    "content": "Fresh result from requested source",
                    "engine": "mojeek",
                    "engines": ["mojeek"],
                }], "unresponsive_engines": []},
            }

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation"):
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="mojeek,startpage",
                force_refresh=False,
                _allow_rotate=False,
                allow_vpn_rotate=False,
                inv_id="synthetic-legacy-cache",
            )

        self.assertEqual([urlsplit(url).path.rsplit("/", 1)[-1] for url in requests], ["config", "search"])
        self.assertEqual([item["url"] for item in result["results"]], ["https://mojeek.example.invalid/fresh"])
        self.assertFalse(any("wikipedia.example.invalid" in item["url"] for item in result["results"]))
        cached = self.vault.get_cached_call(
            "searxng", SYNTHETIC_QUERY, "general", "mojeek,startpage",
            inv_id="synthetic-legacy-cache",
        )
        self.assertIsNotNone(cached)
        self.assertEqual([item["url"] for item in cached["results"]], ["https://mojeek.example.invalid/fresh"])

    def test_unexpected_only_response_is_empty_and_never_promoted(self):
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            if urlsplit(url).path.endswith("/config"):
                return {
                    "ok": True,
                    "status": 200,
                    "json": {"engines": [
                        {"name": "mojeek", "enabled": True},
                        {"name": "startpage", "enabled": True},
                    ]},
                }
            self.assertTrue(urlsplit(url).path.endswith("/search"), url)
            return {
                "ok": True,
                "status": 200,
                "json": {"results": [{
                    "title": "Synthetic Wikipedia fallback",
                    "url": "https://wikipedia.example.invalid/result",
                    "content": "Synthetic unrequested result",
                    "engine": "wikipedia",
                    "engines": ["wikipedia"],
                }], "unresponsive_engines": []},
            }

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation"):
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="mojeek,startpage",
                force_refresh=True,
                _allow_rotate=False,
                allow_vpn_rotate=False,
            )

        self.assertEqual(result["results"], [])
        self.assertEqual(result["count"], 0)
        self.assertEqual(len(requests), 2)
        cached = self.vault.get_cached_call(
            "searxng", SYNTHETIC_QUERY, "general", "mojeek,startpage"
        )
        if cached is not None:
            self.assertEqual(cached["results"], [])

    def test_api_inactive_selection_rejects_before_perform_for_rest_and_mcp(self):
        for route_name in ("REST", "MCP"):
            for engine_name in ("braveapi", "google cse"):
                with self.subTest(route=route_name, engine=engine_name):
                    reset = getattr(self.app, "reset_searxng_engine_config_cache", None)
                    if callable(reset):
                        reset()
                    requests = []

                    def fake_http(url, **kwargs):
                        requests.append(url)
                        self.assertTrue(urlsplit(url).path.endswith("/config"), url)
                        return {
                            "ok": True,
                            "status": 200,
                            "json": {"engines": [
                                {"name": "mojeek", "enabled": True},
                                {"name": "startpage", "enabled": True},
                                {"name": "braveapi", "enabled": False},
                                {"name": "google cse", "enabled": False},
                                {"name": "duckduckgo", "enabled": False},
                            ]},
                        }

                    with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
                         mock.patch.object(self.app, "perform_investigation") as perform:
                        if route_name == "REST":
                            status, payload = self._post_investigate({
                                "target": SYNTHETIC_TARGET,
                                "run_external_enrichments": False,
                                "run_spiderfoot": False,
                                "searxng_engines": [engine_name],
                            })
                            self.assertEqual(status, 503, payload)
                            self.assertFalse(payload["ok"])
                        else:
                            response = self._mcp_investigate({
                                "target": SYNTHETIC_TARGET,
                                "run_external_enrichments": False,
                                "run_spiderfoot": False,
                                "searxng_engines": [engine_name],
                            }, req_id=72)
                            payload = self._mcp_tool_payload(response)
                            self.assertFalse(payload["ok"], payload)

                    self.assertTrue(requests, "expected the local config preflight")
                    self.assertTrue(all(urlsplit(url).path.endswith("/config") for url in requests), requests)
                    self.assertFalse(any(urlsplit(url).path.endswith("/search") for url in requests), requests)
                    self.assertNotIn("wikipedia.example.invalid", json.dumps(payload))
                    perform.assert_not_called()
                    self.assertEqual(self.app.load_investigations(), [])

    def test_api_unavailable_config_fails_closed_before_search_or_dossier(self):
        for route_name in ("REST", "MCP"):
            with self.subTest(route=route_name):
                reset = getattr(self.app, "reset_searxng_engine_config_cache", None)
                if callable(reset):
                    reset()
                requests = []

                def unavailable_config(url, **kwargs):
                    requests.append(url)
                    self.assertTrue(urlsplit(url).path.endswith("/config"), url)
                    return {
                        "ok": False,
                        "status": 503,
                        "error": "synthetic unavailable configuration",
                        "json": None,
                    }

                with mock.patch.object(self.app, "http_json", side_effect=unavailable_config), \
                     mock.patch.object(self.app, "perform_investigation") as perform:
                    if route_name == "REST":
                        status, payload = self._post_investigate({
                            "target": SYNTHETIC_TARGET,
                            "run_external_enrichments": False,
                            "searxng_engines": ["mojeek"],
                        })
                        self.assertEqual(status, 503, payload)
                        self.assertFalse(payload["ok"])
                    else:
                        response = self._mcp_investigate({
                            "target": SYNTHETIC_TARGET,
                            "run_external_enrichments": False,
                            "searxng_engines": ["mojeek"],
                        }, req_id=73)
                        payload = self._mcp_tool_payload(response)
                        self.assertFalse(payload["ok"], payload)

                self.assertEqual(len(requests), 1)
                self.assertTrue(urlsplit(requests[0]).path.endswith("/config"))
                perform.assert_not_called()
                self.assertEqual(self.app.load_investigations(), [])

    def test_disabling_searxng_skips_engine_preflight_for_rest_and_mcp(self):
        for route_name in ("REST", "MCP"):
            with self.subTest(route=route_name):
                with mock.patch.object(self.app, "http_json") as http, \
                     mock.patch.object(self.app, "perform_investigation", return_value={"ok": True}) as perform:
                    if route_name == "REST":
                        status, payload = self._post_investigate({
                            "target": SYNTHETIC_TARGET,
                            "run_searxng": False,
                            "run_external_enrichments": False,
                            "searxng_engines": ["mojeek"],
                        })
                        self.assertEqual(status, 200, payload)
                    else:
                        response = self._mcp_investigate({
                            "target": SYNTHETIC_TARGET,
                            "run_searxng": False,
                            "run_external_enrichments": False,
                            "searxng_engines": ["mojeek"],
                        }, req_id=74)
                        payload = self._mcp_tool_payload(response)
                        self.assertTrue(payload["ok"], payload)

                http.assert_not_called()
                perform.assert_called_once()
                self.assertFalse(perform.call_args.kwargs["run_searx"])

    def test_rest_does_not_promote_only_unrequested_engine_fallback(self):
        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            if urlsplit(url).path.endswith("/config"):
                return {
                    "ok": True,
                    "status": 200,
                    "json": {"engines": [
                        {"name": "mojeek", "enabled": True},
                        {"name": "startpage", "enabled": True},
                    ]},
                }
            self.assertTrue(urlsplit(url).path.endswith("/search"), url)
            params = parse_qs(urlsplit(url).query)
            self.assertEqual(params["engines"], ["mojeek,startpage"])
            self.assertNotIn("categories", params)
            return {
                "ok": True,
                "status": 200,
                "json": {"results": [{
                    "title": "Synthetic Wikipedia fallback",
                    "url": "https://wikipedia.example.invalid/result",
                    "content": "Fallback contact fallback-contact@example.invalid",
                    "engine": "wikipedia",
                    "engines": ["wikipedia"],
                }], "unresponsive_engines": []},
            }

        with ExitStack() as stack:
            self._stub_external_launchers(stack, [])
            stack.enter_context(mock.patch.object(self.app, "http_json", side_effect=fake_http))
            stack.enter_context(mock.patch.object(
                self.app, "build_osint_queries", return_value=[SYNTHETIC_QUERY]
            ))
            stack.enter_context(mock.patch.object(
                self.app, "sanitize_person_queries", side_effect=lambda queries, _target: list(queries)
            ))
            status, payload = self._post_investigate({
                "target": SYNTHETIC_TARGET,
                "run_external_enrichments": False,
                "run_spiderfoot": False,
                "searxng_engines": ["mojeek", "startpage"],
            })

        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["searxng"]["enrichment_incomplete"])
        self.assertEqual(payload["searxng"]["search_status"], "degraded")
        self.assertTrue(payload["searxng"]["errors"])
        self.assertEqual(payload["searxng"]["results"], [])
        self.assertEqual(payload["searxng"]["entities"].get("contacts", []), [])
        self.assertEqual(payload["investigation"]["searxng_results"], [])
        self.assertNotIn("fallback-contact@example.invalid", json.dumps(payload))
        self.assertNotIn("wikipedia.example.invalid", json.dumps(payload))
        self.assertEqual(len(requests), 2)
        self.assertEqual([urlsplit(url).path.rsplit("/", 1)[-1] for url in requests], ["config", "search"])

    def test_default_no_key_engines_are_allowlisted_and_keyed_engines_require_preflight(self):
        self.assertEqual(
            investigation_service.validate_searxng_engines(["mojeek", "startpage"]),
            ["mojeek", "startpage"],
        )
        self.assertEqual(investigation_service.validate_searxng_engines(["github"]), ["github"])
        self.assertEqual(
            investigation_service.validate_searxng_engines(["braveapi", "google cse"]),
            ["braveapi", "google cse"],
        )

        requests = []

        def fake_http(url, **kwargs):
            requests.append(url)
            self.assertTrue(urlsplit(url).path.endswith("/config"), url)
            return {
                "ok": True,
                "status": 200,
                "json": {"engines": [
                    {"name": "mojeek", "enabled": True},
                    {"name": "startpage", "enabled": True},
                    {"name": "braveapi", "enabled": False},
                    {"name": "google cse", "enabled": False},
                ]},
            }

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.vault, "get_cached_call") as cached:
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                engines="braveapi",
                force_refresh=False,
                _allow_rotate=False,
                allow_vpn_rotate=False,
            )

        self.assertFalse(result["ok"], result)
        self.assertEqual(result.get("results"), [])
        self.assertEqual(len(requests), 1)
        self.assertTrue(urlsplit(requests[0]).path.endswith("/config"))
        cached.assert_not_called()

    def test_default_search_keeps_general_category_without_explicit_engines(self):
        with mock.patch.object(self.app, "http_json", return_value={
            "ok": True,
            "status": 200,
            "json": {"results": [], "unresponsive_engines": []},
        }) as request, mock.patch.object(self.app, "_maybe_rotate_vpn_on_saturation") as rotate:
            result = self.app.searxng_search(
                SYNTHETIC_QUERY,
                force_refresh=True,
                _allow_rotate=False,
                allow_vpn_rotate=False,
            )

        self.assertTrue(result["ok"])
        request_url = request.call_args.args[0]
        params = parse_qs(urlsplit(request_url).query)
        self.assertEqual(params["categories"], ["general"])
        self.assertNotIn("engines", params)
        rotate.assert_not_called()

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

    def _assert_every_query_has_all_synthetic_dob_forms(self, queries):
        self.assertTrue(queries, "expected person search queries")
        for query in queries:
            query_folded = query.casefold()
            missing = [form for form in SYNTHETIC_DOB_QUERY_FORMS if form.casefold() not in query_folded]
            with self.subTest(query=query):
                self.assertEqual(missing, [], f"DOB forms missing from query: {missing!r}")

    def test_dob_input_spellings_expand_into_every_general_person_query(self):
        for dob_input in SYNTHETIC_DOB_INPUTS:
            with self.subTest(dob_input=dob_input):
                target = f"Aster Example née le {dob_input}"
                queries = investigation_service.build_osint_queries(target, preset="general")
                self.assertGreaterEqual(len(queries), 3)
                self._assert_every_query_has_all_synthetic_dob_forms(queries)

    def test_github_selection_keeps_dob_on_initial_and_fallback_queries(self):
        calls = []

        def empty_search(query, **kwargs):
            calls.append((query, kwargs))
            return {"ok": True, "results": [], "unresponsive_engines": []}

        with mock.patch.object(
            self.app, "searxng_engine_selection_error", return_value=None
        ), mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
            result = self.app.run_unified_searxng(
                SYNTHETIC_TARGET,
                preset="general",
                searxng_engines=["github"],
                allow_vpn_rotate=False,
            )

        self.assertTrue(result["ok"])
        self.assertTrue(result["fallback_used"])
        self.assertGreater(len(calls), 3, "empty results should exercise initial and fallback queries")
        queries = [query for query, _kwargs in calls]
        self._assert_every_query_has_all_synthetic_dob_forms(queries)
        self.assertTrue(all("aster example" in query.casefold() for query in queries))
        self.assertFalse(any(query.strip().casefold() == "aster example" for query in queries))
        self.assertTrue(all(kwargs.get("engines") == "github" for _query, kwargs in calls))

    def test_empty_unified_results_keep_raw_and_iso_dob_in_every_fallback_query(self):
        for dob_input in SYNTHETIC_DOB_INPUTS:
            with self.subTest(dob_input=dob_input):
                calls = []

                def empty_search(query, **kwargs):
                    calls.append((query, kwargs))
                    return {"ok": True, "results": [], "unresponsive_engines": []}

                target = f"Aster Example née le {dob_input}"
                with mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
                    result = self.app.run_unified_searxng(target)

                self.assertTrue(result["ok"])
                self.assertEqual(result["search_status"], "no_results")
                self.assertTrue(result["fallback_used"])
                self.assertGreater(len(calls), 3, "empty results should exercise initial and fallback queries")
                self.assertCountEqual([query for query, _ in calls], result["queries"])
                self._assert_every_query_has_all_synthetic_dob_forms([query for query, _ in calls])

    def test_empty_delta_dob_fallback_keeps_raw_and_iso_date(self):
        for dob_input in SYNTHETIC_DOB_INPUTS:
            with self.subTest(dob_input=dob_input):
                calls = []

                def empty_search(query, **kwargs):
                    calls.append(query)
                    return {"ok": True, "results": [], "unresponsive_engines": []}

                target = f"Aster Example née le {dob_input}"
                with mock.patch.object(self.app, "searxng_search", side_effect=empty_search):
                    result = self.app.run_delta_searxng(
                        target, ["synthetic-new-token"], target, preset="general"
                    )

                self.assertEqual(len(result["queries"]), 1)
                fallback_query = result["queries"][-1]
                self.assertIn("synthetic-new-token", fallback_query)
                self.assertEqual(calls, result["queries"])
                self._assert_every_query_has_all_synthetic_dob_forms([fallback_query])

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
