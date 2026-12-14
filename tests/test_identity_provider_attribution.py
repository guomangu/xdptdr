"""Synthetic, offline contracts for identity-provider attribution safeguards."""

import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest import mock


HUB_DIR = Path(os.environ.get("IDENTITY_PROVIDER_HUB_ROOT", Path(__file__).resolve().parent.parent / "containers" / "hub")).resolve()
REPO_ROOT = HUB_DIR.parent.parent
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

SYNTH_ORCID_ID = "9999-9999-9999-9994"
SYNTH_ORCID_TOKEN = "synthetic-orcid-access-token"
SYNTH_ORCID_CLIENT_ID = "synthetic-orcid-client-id"
SYNTH_ORCID_CLIENT_SECRET = "synthetic-orcid-client-secret"
SYNTH_ORCID_EMAIL_A = "aster.one@contact.invalid"
SYNTH_ORCID_EMAIL_B = "aster.two@contact.invalid"
SYNTH_ORCID_PROFILE_URL = f"https://orcid.org/{SYNTH_ORCID_ID}"
SYNTHETIC_INV_PREFIX = "synthetic-identity-provider-"
SYNTHETIC_PERSON_TARGET = "Aster Example née le 23/04/1991"
SYNTHETIC_COMPANY = "Synthetic Widgets SAS"
SYNTHETIC_SIREN = "999999999"
SYNTHETIC_TOKEN_ERROR = "SYNTHETIC_TOKEN_EXCEPTION_SECRET"
SYNTHETIC_SEARCH_ERROR = "SYNTHETIC_ORCID_EXCEPTION_SECRET"


def _service_blocks(text):
    blocks = {}
    current_name = None
    lines = []
    for line in text.splitlines():
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)
        if match:
            if current_name is not None:
                blocks[current_name] = "\n".join(lines)
            current_name = match.group(1)
            lines = []
        elif current_name is not None:
            lines.append(line)
    if current_name is not None:
        blocks[current_name] = "\n".join(lines)
    return blocks


class IdentityProviderAttributionTests(unittest.TestCase):
    def setUp(self):
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.previous_orcid_client_id = os.environ.get("ORCID_CLIENT_ID")
        self.previous_orcid_client_secret = os.environ.get("ORCID_CLIENT_SECRET")
        self.temp_dir = tempfile.TemporaryDirectory(prefix="xdptdr-identity-provider-")
        os.environ["HUB_DATA_DIR"] = self.temp_dir.name

        import vault_schema
        import vault_storage
        import vault_entities
        import vault_graph
        import vault
        import app
        for module in (vault_schema, vault_storage, vault_entities, vault_graph, vault, app):
            importlib.reload(module)

        self.vault = vault
        self.app = app
        self.vault.init_db()

    def tearDown(self):
        self.temp_dir.cleanup()
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir
        if self.previous_orcid_client_id is None:
            os.environ.pop("ORCID_CLIENT_ID", None)
        else:
            os.environ["ORCID_CLIENT_ID"] = self.previous_orcid_client_id
        if self.previous_orcid_client_secret is None:
            os.environ.pop("ORCID_CLIENT_SECRET", None)
        else:
            os.environ["ORCID_CLIENT_SECRET"] = self.previous_orcid_client_secret

    def _person_spec(self, target=SYNTHETIC_PERSON_TARGET):
        return self.app.taxonomy.parse_target_spec(target)

    def _orcid_profile(self, *, given="Aster", family="Example", emails=()):
        return {
            "orcid-id": SYNTH_ORCID_ID,
            "given-names": given,
            "family-names": family,
            "institution-name": ["Synthetic Institute"],
            "email": list(emails),
        }

    def _oauth_http(self, requests, profiles, *, token_error=None, search_error=None):
        def fake_http(url, **kwargs):
            requests.append((url, kwargs))
            path = urlsplit(url).path
            if path.endswith("/oauth/token"):
                if token_error:
                    return {"ok": False, "status": 401, "error": token_error, "json": None}
                return {
                    "ok": True,
                    "status": 200,
                    "json": {"access_token": SYNTH_ORCID_TOKEN, "token_type": "bearer", "expires_in": 600},
                }
            if "expanded-search" in path:
                if search_error:
                    return {"ok": False, "status": 503, "error": search_error, "json": None}
                return {"ok": True, "status": 200, "json": {"expanded-result": profiles}}
            self.fail(f"Unexpected synthetic HTTP endpoint: {url}")
        return fake_http

    @staticmethod
    def _request_body(kwargs):
        data = kwargs.get("data")
        if isinstance(data, dict):
            return data
        if isinstance(data, bytes):
            data = data.decode("utf-8", errors="replace")
        if isinstance(data, str):
            return {key: values[-1] for key, values in parse_qs(data).items()}
        return {}

    def _findings(self, inv_id):
        return self.vault.search_vault(query="", inv_id=inv_id, limit=100).get("findings", [])

    def _edges(self, inv_id):
        return self.vault.get_graph_data(inv_id=inv_id).get("edges", [])

    def _cache_responses(self, inv_id, engine):
        connection = sqlite3.connect(self.vault.DB_PATH)
        try:
            rows = connection.execute(
                "SELECT response_json FROM external_call_cache WHERE inv_id = ? AND engine = ?",
                (inv_id, engine),
            ).fetchall()
        finally:
            connection.close()
        return [json.loads(row[0]) for row in rows]

    def _business_spec(self, kind="person", target=SYNTHETIC_PERSON_TARGET):
        spec = self._person_spec(target)
        if kind == "organization":
            spec["kind"] = "organization"
            spec["core_entity"] = SYNTHETIC_COMPANY
            spec["core_tokens"] = ["synthetic", "widgets"]
            spec["raw"] = SYNTHETIC_COMPANY
            spec["birth_date"] = ""
            spec["birth_dates"] = []
            spec["years"] = []
            spec["locations"] = []
        return spec

    def _enterprise(self, *, director_first="Aster", director_last="Example", director_dob="1991-04-04"):
        directors = []
        if director_first or director_last:
            directors.append({
                "prenoms": director_first,
                "nom": director_last,
                "date_de_naissance": director_dob,
                "qualite": "Président",
            })
        return {
            "siren": SYNTHETIC_SIREN,
            "nom_complet": "Synthetic Widgets Société Fictive",
            "activite_principale": "62.01Z",
            "siege": {"libelle_commune": "Ville Synthétique", "code_postal": "00000"},
            "dirigeants": directors,
        }

    def _run_enterprises(self, spec, inv_id, results):
        requests = []

        def fake_http(url, **kwargs):
            requests.append((url, kwargs))
            self.assertIn("recherche-entreprises.api.gouv.fr", url)
            return {"ok": True, "status": 200, "json": {"results": results}}

        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "log_activity"):
            stored = self.app.query_opendata_gouv_entreprises(spec, inv_id)
        return stored, requests

    def test_compose_exposes_optional_orcid_credentials_only_to_hub(self):
        compose = (REPO_ROOT / "compose.yml").read_text(encoding="utf-8")
        services = _service_blocks(compose)
        self.assertIn("osint-hub", services)
        hub = services["osint-hub"]
        self.assertRegex(hub, r"(?m)^\s*-\s*ORCID_CLIENT_ID=\$\{ORCID_CLIENT_ID:-\}\s*$")
        self.assertRegex(hub, r"(?m)^\s*-\s*ORCID_CLIENT_SECRET=\$\{ORCID_CLIENT_SECRET:-\}\s*$")
        for name, block in services.items():
            if name == "osint-hub":
                continue
            self.assertNotRegex(block, r"\bORCID_CLIENT_(?:ID|SECRET)\b", f"ORCID credential leaked into {name}")

    def test_orcid_missing_or_partial_config_is_unavailable_without_http(self):
        cases = ({}, {"ORCID_CLIENT_ID": SYNTH_ORCID_CLIENT_ID}, {"ORCID_CLIENT_SECRET": SYNTH_ORCID_CLIENT_SECRET})
        for index, config in enumerate(cases):
            with self.subTest(config=sorted(config)):
                os.environ.pop("ORCID_CLIENT_ID", None)
                os.environ.pop("ORCID_CLIENT_SECRET", None)
                os.environ.update(config)
                calls = []
                logs = []
                inv_id = f"{SYNTHETIC_INV_PREFIX}orcid-unavailable-{index}"
                def unexpected_http(url, **kwargs):
                    calls.append((url, kwargs))
                    return {"ok": True, "status": 200, "json": {"expanded-result": []}}

                with mock.patch.object(self.app, "http_json", side_effect=unexpected_http), \
                     mock.patch.object(self.app, "log_activity", side_effect=lambda *a, **k: logs.append((a, k))):
                    result = self.app.query_orcid_public(self._person_spec(), inv_id)

                self.assertEqual(result, 0)
                self.assertEqual(calls, [])
                self.assertTrue(any("indisponible" in repr(call).lower() for call in logs), logs)
                self.assertTrue(any(call[0][0] == "orcid" for call in logs), logs)
                levels = [call[1].get("level", call[0][2] if len(call[0]) > 2 else "info") for call in logs if call[0] and call[0][0] == "orcid"]
                self.assertIn("warn", levels, logs)
                self.assertFalse(any(SYNTH_ORCID_CLIENT_SECRET in repr(call) for call in logs))
                self.assertFalse(any(item.get("source") == "orcid" for item in self._findings(inv_id)))


    def test_orcid_organization_target_is_skipped_without_http(self):
        os.environ["ORCID_CLIENT_ID"] = SYNTH_ORCID_CLIENT_ID
        os.environ["ORCID_CLIENT_SECRET"] = SYNTH_ORCID_CLIENT_SECRET
        spec = self._business_spec(kind="organization")
        requests = []
        with mock.patch.object(self.app, "http_json", side_effect=lambda url, **kwargs: requests.append(url)), \
             mock.patch.object(self.app, "log_activity"):
            result = self.app.query_orcid_public(spec, f"{SYNTHETIC_INV_PREFIX}orcid-organization")
        self.assertEqual(result, 0)
        self.assertEqual(requests, [])

    def test_orcid_oauth_posts_read_public_then_searches_with_bearer_and_filters_exact_names(self):
        os.environ["ORCID_CLIENT_ID"] = SYNTH_ORCID_CLIENT_ID
        os.environ["ORCID_CLIENT_SECRET"] = SYNTH_ORCID_CLIENT_SECRET
        profiles = [
            self._orcid_profile(given="MARTIN", family="Émilie"),
            self._orcid_profile(given="Émilie", family="Martinier"),
        ]
        requests = []
        logs = []
        fake_http = self._oauth_http(requests, profiles)
        inv_id = f"{SYNTHETIC_INV_PREFIX}orcid-name-match"
        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "log_activity", side_effect=lambda *a, **k: logs.append((a, k))):
            stored = self.app.query_orcid_public(self._person_spec("Émilie Martin"), inv_id)

        self.assertGreater(stored, 0)
        self.assertEqual(len(requests), 2)
        token_url, token_kwargs = requests[0]
        self.assertEqual(urlsplit(token_url).path, "/oauth/token")
        self.assertEqual(token_kwargs.get("method"), "POST")
        self.assertEqual(self._request_body(token_kwargs).get("grant_type"), "client_credentials")
        self.assertEqual(self._request_body(token_kwargs).get("scope"), "/read-public")
        self.assertEqual(self._request_body(token_kwargs).get("client_id"), SYNTH_ORCID_CLIENT_ID)
        self.assertEqual(self._request_body(token_kwargs).get("client_secret"), SYNTH_ORCID_CLIENT_SECRET)
        self.assertIsInstance(token_kwargs.get("data"), bytes)
        token_headers = {str(k).lower(): v for k, v in (token_kwargs.get("headers") or {}).items()}
        self.assertEqual(token_headers.get("content-type"), "application/x-www-form-urlencoded")
        self.assertIs(token_kwargs.get("follow_redirects"), False)

        search_url, search_kwargs = requests[1]
        self.assertIn("expanded-search", urlsplit(search_url).path)
        self.assertEqual(search_kwargs.get("method", "GET"), "GET")
        headers = {str(k).lower(): v for k, v in (search_kwargs.get("headers") or {}).items()}
        self.assertEqual(headers.get("authorization"), f"Bearer {SYNTH_ORCID_TOKEN}")
        self.assertNotIn("access_token", parse_qs(urlsplit(search_url).query))
        self.assertNotIn(SYNTH_ORCID_CLIENT_ID, search_url)
        self.assertNotIn(SYNTH_ORCID_CLIENT_SECRET, search_url)

        profile_findings = [item for item in self._findings(inv_id) if item.get("engine", "").startswith("orcid")]
        self.assertEqual(len(profile_findings), 1)
        self.assertEqual(profile_findings[0].get("value"), SYNTH_ORCID_ID)
        profile = profile_findings[0]
        profile_edges = [edge for edge in self._edges(inv_id) if profile["id"] in (edge["src_finding_id"], edge["dst_finding_id"])]
        forbidden = {"AFFILIATED_WITH", "HAS_PROFILE", "HAS_CONTACT"}
        self.assertFalse(forbidden.intersection({edge.get("relation_type") for edge in profile_edges}), profile_edges)
        candidate_markers = " ".join((str(profile.get("tags") or ""), str(profile.get("triage_status") or ""), str(profile.get("triage_state") or ""))).lower()
        self.assertTrue(any(marker in candidate_markers for marker in ("identity_candidate", "unconfirmed", "qual:candidate")), candidate_markers)

        all_outputs = json.dumps({"stored": stored, "findings": profile_findings, "logs": logs}, ensure_ascii=False)
        self.assertTrue(all(SYNTH_ORCID_CLIENT_SECRET not in url and SYNTH_ORCID_CLIENT_ID not in url for url, _ in requests))
        self.assertNotIn(SYNTH_ORCID_CLIENT_SECRET, all_outputs)
        self.assertNotIn(SYNTH_ORCID_TOKEN, all_outputs)

    def test_orcid_legacy_cache_is_not_reused_by_authenticated_v2(self):
        os.environ["ORCID_CLIENT_ID"] = SYNTH_ORCID_CLIENT_ID
        os.environ["ORCID_CLIENT_SECRET"] = SYNTH_ORCID_CLIENT_SECRET
        inv_id = f"{SYNTHETIC_INV_PREFIX}orcid-v2-cache"
        spec = self._person_spec("Legacy Aster")
        self.vault.put_cached_call("orcid", {
            "ok": True,
            "results": [{
                "orcid-id": "0000-0000-0000-0099",
                "given-names": "Legacy",
                "family-names": "Aster",
                "institution-name": ["Legacy cache fixture"],
                "email": [],
            }],
        }, 1, spec["core_entity"], inv_id=inv_id)
        requests = []
        fake_http = self._oauth_http(requests, [{
            "orcid-id": SYNTH_ORCID_ID,
            "given-names": "Legacy",
            "family-names": "Aster",
            "institution-name": ["Fresh OAuth fixture"],
            "email": [],
        }])
        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "log_activity"):
            self.app.query_orcid_public(spec, inv_id)

        self.assertEqual(len(requests), 2, "legacy unauthenticated cache must not suppress OAuth")
        values = {item.get("value") for item in self._findings(inv_id) if item.get("engine", "").startswith("orcid")}
        self.assertEqual(values, {SYNTH_ORCID_ID})

    def test_orcid_token_and_search_failures_are_generic_and_do_not_leak_secrets(self):
        os.environ["ORCID_CLIENT_ID"] = SYNTH_ORCID_CLIENT_ID
        os.environ["ORCID_CLIENT_SECRET"] = SYNTH_ORCID_CLIENT_SECRET
        for stage in ("token", "search"):
            with self.subTest(stage=stage):
                inv_id = f"{SYNTHETIC_INV_PREFIX}orcid-failure-{stage}"
                requests = []
                logs = []
                fake_http = self._oauth_http(
                    requests,
                    [],
                    token_error=SYNTHETIC_TOKEN_ERROR if stage == "token" else None,
                    search_error=SYNTHETIC_SEARCH_ERROR if stage == "search" else None,
                )
                with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
                     mock.patch.object(self.app, "log_activity", side_effect=lambda *a, **k: logs.append((a, k))):
                    result = self.app.query_orcid_public(self._person_spec(), inv_id)

                self.assertEqual(result, 0)
                self.assertEqual(len(requests), 1 if stage == "token" else 2)
                self.assertEqual(urlsplit(requests[0][0]).path, "/oauth/token")
                if stage == "search":
                    self.assertIn("expanded-search", urlsplit(requests[1][0]).path)
                artifacts = json.dumps({"result": result, "logs": logs, "findings": self._findings(inv_id)}, ensure_ascii=False)
                self.assertNotIn(SYNTHETIC_TOKEN_ERROR, artifacts)
                self.assertNotIn(SYNTHETIC_SEARCH_ERROR, artifacts)
                self.assertNotIn(SYNTH_ORCID_CLIENT_SECRET, artifacts)
                self.assertNotIn(SYNTH_ORCID_TOKEN, artifacts)
                self.assertTrue(any("indisponible" in repr(call).lower() for call in logs), logs)
                self.assertFalse(self._cache_responses(inv_id, "orcid:authenticated-v2"))
                self.assertFalse(any(item.get("engine", "").startswith("orcid") for item in self._findings(inv_id)))

    def test_orcid_emails_are_review_candidates_linked_to_profile_and_decisions_only_change_contact(self):
        os.environ["ORCID_CLIENT_ID"] = SYNTH_ORCID_CLIENT_ID
        os.environ["ORCID_CLIENT_SECRET"] = SYNTH_ORCID_CLIENT_SECRET
        inv_id = f"{SYNTHETIC_INV_PREFIX}orcid-email-review"
        profile = self._orcid_profile(emails=(SYNTH_ORCID_EMAIL_A, SYNTH_ORCID_EMAIL_B))
        requests = []
        fake_http = self._oauth_http(requests, [profile])
        with mock.patch.object(self.app, "http_json", side_effect=fake_http), \
             mock.patch.object(self.app, "log_activity"):
            self.app.query_orcid_public(self._person_spec(), inv_id)

        profiles = [item for item in self._findings(inv_id) if item.get("value") == SYNTH_ORCID_ID]
        self.assertEqual(len(profiles), 1)
        source = profiles[0]
        reviews = self.vault.get_identity_contact_candidates(inv_id)
        by_email = {item.get("value_norm"): item for item in reviews}
        self.assertEqual(set(by_email), {SYNTH_ORCID_EMAIL_A, SYNTH_ORCID_EMAIL_B})
        for item in reviews:
            self.assertEqual(item.get("entity_type"), "type:email")
            self.assertEqual(item.get("finding_id"), source.get("id"))
            self.assertEqual(item.get("source_url"), source.get("url"))
            self.assertEqual(item.get("review_status"), "pending")
        self.assertEqual(self.vault.get_identity_contact_facts(inv_id), [])
        self.assertFalse(any(edge.get("relation_type") == "HAS_CONTACT" for edge in self._edges(inv_id)))
        cached_payloads = self._cache_responses(inv_id, "orcid:authenticated-v2")
        self.assertTrue(cached_payloads)
        cache_json = json.dumps(cached_payloads, ensure_ascii=False)
        self.assertNotIn(SYNTH_ORCID_EMAIL_A, cache_json)
        self.assertNotIn(SYNTH_ORCID_EMAIL_B, cache_json)
        profile_json = json.dumps(source, ensure_ascii=False)
        self.assertNotIn(SYNTH_ORCID_EMAIL_A, profile_json)
        self.assertNotIn(SYNTH_ORCID_EMAIL_B, profile_json)

        accepted = self.vault.set_identity_contact_review(inv_id, by_email[SYNTH_ORCID_EMAIL_A]["candidate_id"], "validated")
        rejected = self.vault.set_identity_contact_review(inv_id, by_email[SYNTH_ORCID_EMAIL_B]["candidate_id"], "rejected")
        self.assertEqual(accepted.get("review_status"), "validated")
        self.assertEqual(rejected.get("review_status"), "rejected")
        source_after = next(item for item in self._findings(inv_id) if item.get("id") == source.get("id"))
        self.assertEqual(source_after.get("triage_state"), source.get("triage_state"))
        self.assertEqual(source_after.get("triage_status"), source.get("triage_status"))
        self.assertEqual(self.vault.get_identity_contact_facts(inv_id), [])
        self.assertFalse(any(edge.get("relation_type") == "HAS_CONTACT" for edge in self._edges(inv_id)))


    def test_enterprise_http_errors_do_not_leak_provider_exception_details(self):
        inv_id = f"{SYNTHETIC_INV_PREFIX}enterprise-error"
        requests = []
        logs = []

        def failed_http(url, **kwargs):
            requests.append((url, kwargs))
            return {"ok": False, "status": 503, "error": SYNTHETIC_SEARCH_ERROR, "json": None}

        with mock.patch.object(self.app, "http_json", side_effect=failed_http), \
             mock.patch.object(self.app, "log_activity", side_effect=lambda *a, **k: logs.append((a, k))):
            result = self.app.query_opendata_gouv_entreprises(self._person_spec(), inv_id)

        self.assertEqual(result, 0)
        self.assertTrue(requests)
        artifacts = json.dumps({"result": result, "logs": logs, "findings": self._findings(inv_id)}, ensure_ascii=False)
        self.assertNotIn(SYNTHETIC_SEARCH_ERROR, artifacts)
        self.assertFalse(any(item.get("source") == "opendata-gouv" for item in self._findings(inv_id)))

    def test_enterprise_person_queries_both_name_orders_and_dob_by_month(self):
        spec = self._business_spec()
        inv_id = f"{SYNTHETIC_INV_PREFIX}enterprise-person-filters"
        _, requests = self._run_enterprises(spec, inv_id, [])

        self.assertEqual(len(requests), 2, "person search should cover both first-last and last-first orders")
        filters = [parse_qs(urlsplit(url).query) for url, _ in requests]
        pairs = {
            (query.get("prenoms_personne", [""])[0].casefold(), query.get("nom_personne", [""])[0].casefold())
            for query in filters
        }
        self.assertEqual(pairs, {("aster", "example"), ("example", "aster")})
        for query in filters:
            self.assertEqual(query.get("type_personne"), ["dirigeant"])
            self.assertEqual(query.get("date_naissance_personne_min"), ["1991-04"])
            self.assertEqual(query.get("date_naissance_personne_max"), ["1991-04"])

    def test_only_exact_director_with_independent_birth_month_anchor_gets_affiliation(self):
        scenarios = (
            ("exact-name-and-month", "Aster", "Example", "1991-04-02", True, SYNTHETIC_PERSON_TARGET),
            ("exact-name-month-conflict", "Aster", "Example", "1991-05-02", False, SYNTHETIC_PERSON_TARGET),
            ("approximate-director", "Aster", "Exampleton", "1991-04-02", False, SYNTHETIC_PERSON_TARGET),
            ("exact-name-no-target-anchor", "Aster", "Example", "1991-04-02", False, "Aster Example"),
            ("no-name-concordance", "Other", "Person", "1991-04-02", False, SYNTHETIC_PERSON_TARGET),
        )
        for label, first, last, birth, should_affiliate, target in scenarios:
            with self.subTest(scenario=label):
                inv_id = f"{SYNTHETIC_INV_PREFIX}enterprise-{label}"
                spec = self._person_spec(target)
                self._run_enterprises(spec, inv_id, [self._enterprise(director_first=first, director_last=last, director_dob=birth)])
                relation_types = {edge.get("relation_type") for edge in self._edges(inv_id)}
                if should_affiliate:
                    self.assertIn("AFFILIATED_WITH", relation_types)
                else:
                    self.assertNotIn("AFFILIATED_WITH", relation_types)



    def test_person_employer_legal_form_does_not_override_name_and_dob_scope(self):
        raw_target = "Aster Example née le 23/04/1991, employé chez Synthetic Widgets SAS"
        spec = self._person_spec(raw_target)
        self.assertEqual(spec.get("kind"), "person")
        self.assertEqual(spec.get("core_tokens"), ["aster", "example"])
        self.assertEqual(spec.get("birth_date"), "1991-04-23")

        for director_dob, should_affiliate in (("1991-05-02", False), ("1991-04-02", True)):
            with self.subTest(director_birth_month=director_dob[:7]):
                inv_id = f"{SYNTHETIC_INV_PREFIX}employer-sas-{director_dob[:7]}"
                _, requests = self._run_enterprises(
                    spec,
                    inv_id,
                    [self._enterprise(director_first="Aster", director_last="Example", director_dob=director_dob)],
                )
                self.assertEqual(len(requests), 2)
                for url, _ in requests:
                    query = parse_qs(urlsplit(url).query)
                    self.assertEqual(query.get("type_personne"), ["dirigeant"])
                    self.assertEqual(query.get("date_naissance_personne_min"), ["1991-04"])
                    self.assertEqual(query.get("date_naissance_personne_max"), ["1991-04"])
                    self.assertNotIn("Synthetic Widgets SAS", query.get("q", [""])[0])
                relation_types = {edge.get("relation_type") for edge in self._edges(inv_id)}
                if should_affiliate:
                    self.assertIn("AFFILIATED_WITH", relation_types)
                else:
                    self.assertNotIn("AFFILIATED_WITH", relation_types)

    def test_synthetic_legal_form_is_a_company_target_without_person_filters(self):
        # The current taxonomy parser classifies multiword text as person. The
        # provider must still recognize this unambiguous corporate suffix.
        spec = self._person_spec(SYNTHETIC_COMPANY)
        self.assertEqual(spec.get("kind"), "person")
        inv_id = f"{SYNTHETIC_INV_PREFIX}enterprise-legal-form"
        _, requests = self._run_enterprises(spec, inv_id, [self._enterprise()])

        self.assertEqual(len(requests), 1)
        query = parse_qs(urlsplit(requests[0][0]).query)
        self.assertIn(SYNTHETIC_COMPANY, query.get("q", [""])[0])
        for person_filter in (
            "nom_personne", "prenoms_personne", "date_naissance_personne_min",
            "date_naissance_personne_max", "type_personne",
        ):
            self.assertNotIn(person_filter, query)
        relation_types = {edge.get("relation_type") for edge in self._edges(inv_id)}
        self.assertNotIn("AFFILIATED_WITH", relation_types)


    def test_company_legal_form_prefix_keeps_full_name_in_query(self):
        spec = self._person_spec("SARL Exemple")
        inv_id = f"{SYNTHETIC_INV_PREFIX}company-prefix-sarl"
        _, requests = self._run_enterprises(spec, inv_id, [])

        self.assertEqual(len(requests), 1)
        query = parse_qs(urlsplit(requests[0][0]).query)
        self.assertEqual(query.get("q"), ["SARL Exemple"])
        for person_filter in (
            "nom_personne", "prenoms_personne", "date_naissance_personne_min",
            "date_naissance_personne_max", "type_personne",
        ):
            self.assertNotIn(person_filter, query)

    def test_siren_target_uses_full_identifier_query_without_person_filters(self):
        spec = self._person_spec("SIREN 999999999")
        spec["siren"] = "999999999"
        inv_id = f"{SYNTHETIC_INV_PREFIX}siren-target"
        _, requests = self._run_enterprises(spec, inv_id, [])

        self.assertEqual(len(requests), 1)
        query = parse_qs(urlsplit(requests[0][0]).query)
        self.assertEqual([value.casefold() for value in query.get("q", [])], ["siren 999999999"])
        for person_filter in (
            "nom_personne", "prenoms_personne", "date_naissance_personne_min",
            "date_naissance_personne_max", "type_personne",
        ):
            self.assertNotIn(person_filter, query)

    def test_ambiguous_text_target_uses_only_company_text_query(self):
        spec = self._person_spec("Synthetic ambiguous project")
        spec["kind"] = "keyword"
        spec["core_entity"] = "Synthetic ambiguous project"
        spec["raw"] = "Synthetic ambiguous project"
        spec["birth_date"] = ""
        spec["birth_dates"] = []
        inv_id = f"{SYNTHETIC_INV_PREFIX}enterprise-ambiguous-text"
        _, requests = self._run_enterprises(spec, inv_id, [])

        self.assertEqual(len(requests), 1)
        query = parse_qs(urlsplit(requests[0][0]).query)
        self.assertEqual(query.get("q"), ["Synthetic ambiguous project"])
        for person_filter in (
            "nom_personne", "prenoms_personne", "date_naissance_personne_min",
            "date_naissance_personne_max", "type_personne",
        ):
            self.assertNotIn(person_filter, query)

    def test_organization_target_uses_only_company_query_and_never_person_attribution(self):
        inv_id = f"{SYNTHETIC_INV_PREFIX}enterprise-organization"
        spec = self._business_spec(kind="organization")
        _, requests = self._run_enterprises(spec, inv_id, [self._enterprise()])

        self.assertEqual(len(requests), 1)
        query = parse_qs(urlsplit(requests[0][0]).query)
        self.assertIn(SYNTHETIC_COMPANY, query.get("q", [""])[0])
        for person_filter in (
            "nom_personne", "prenoms_personne", "date_naissance_personne_min",
            "date_naissance_personne_max", "type_personne",
        ):
            self.assertNotIn(person_filter, query)
        relation_types = {edge.get("relation_type") for edge in self._edges(inv_id)}
        self.assertNotIn("AFFILIATED_WITH", relation_types)


if __name__ == "__main__":
    unittest.main()
