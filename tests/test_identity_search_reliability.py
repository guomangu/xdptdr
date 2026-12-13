#!/usr/bin/env python3
"""Synthetic regression tests for identity search parsing, provenance and API state."""

import importlib
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

HUB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub"))
if HUB_DIR not in sys.path:
    sys.path.insert(0, HUB_DIR)

import investigation_service
import taxonomy


SYNTHETIC_TARGET = "Aster Example née le 23/04/1991 ingénieure Nantes"
SYNTHETIC_URL = "https://directory.example.invalid/profile/aster-e"
SYNTHETIC_EMAIL = "aster.example@contact.invalid"
SYNTHETIC_PHONE_RAW = "+1 (202) 555-0143"
SYNTHETIC_PHONE_NORM = "+12025550143"
SYNTHETIC_SNIPPET = (
    "Contact : aster.example@contact.invalid ; téléphone : +1 (202) 555-0143. "
    "Équipe fictive Nova Atelier."
)


class TestSyntheticIdentityParsingAndPlan(unittest.TestCase):
    def test_complete_birth_date_is_one_qualifier_not_day_month_keywords(self):
        spec = taxonomy.parse_target_spec(SYNTHETIC_TARGET)

        self.assertEqual(spec["kind"], "person")
        self.assertEqual(spec["core_entity"], "aster example")
        self.assertEqual(spec["birth_date"], "1991-04-23")
        self.assertEqual(spec["birth_dates"], ["1991-04-23"])
        self.assertEqual(spec["birth_date_raws"], ["23/04/1991"])
        self.assertNotIn("23", spec["tokens"])
        self.assertNotIn("04", spec["tokens"])
        self.assertNotIn("1991", spec["years"])

    def test_impossible_calendar_date_is_not_treated_as_a_birth_date(self):
        spec = taxonomy.parse_target_spec(
            "Aster Example née le 31/02/1991 ingénieure Nantes"
        )

        self.assertNotEqual(spec.get("birth_date"), "1991-02-31")
        self.assertNotIn("31/02/1991", spec.get("birth_dates", []))
        self.assertNotIn("31/02/1991", spec.get("birth_date_raws", []))

    def test_general_person_plan_includes_contact_and_employment_queries(self):
        queries = investigation_service.build_osint_queries(SYNTHETIC_TARGET, preset="general")
        normalized = [taxonomy.normalize_text(query) for query in queries]

        self.assertGreaterEqual(len(queries), 3)
        self.assertTrue(all("aster" in query and "example" in query for query in normalized))
        self.assertTrue(
            any(any(word in query for word in ("contact", "email", "mail", "phone", "telephone", "tel"))
                for query in normalized),
            f"no contact-focused query found: {queries!r}",
        )
        self.assertTrue(
            any(any(word in query for word in ("employ", "work", "company", "entreprise", "profession", "job"))
                for query in normalized),
            f"no employment-focused query found: {queries!r}",
        )

    def test_general_dob_queries_preserve_user_anchors_in_targeted_searches(self):
        target = "Aster Example née le 23/04/1991 développeur web Colmar 68000"
        queries = investigation_service.build_osint_queries(target, preset="general")
        normalized = [
            taxonomy.normalize_text(query)
            for query in queries
        ]

        self.assertGreaterEqual(len(queries), 3)
        self.assertLessEqual(len(queries), 6, "the DOB-bound plan must remain bounded")
        self.assertLessEqual(max(map(len, queries)), 512, "query clauses must stay reasonably short")
        for query in queries:
            query_norm = taxonomy.normalize_text(query)
            self.assertIn("aster example", query_norm)
            self.assertIn("1991-04-23", query)
            self.assertIn("23/04/1991", query)
            self.assertNotIn("nee", query_norm.split())
            self.assertNotIn("le", query_norm.split())

        contact_query = next(
            (
                query for query in normalized
                if any(term in query for term in ("contact", "email", "phone", "telephone"))
            ),
            None,
        )
        employment_query = next(
            (
                query for query in normalized
                if any(
                    term in query
                    for term in ("employment", "work", "company", "profession", "job")
                )
            ),
            None,
        )
        self.assertIsNotNone(contact_query, f"no contact-focused query found: {queries!r}")
        self.assertIsNotNone(employment_query, f"no employment-focused query found: {queries!r}")
        for query in (contact_query, employment_query):
            with self.subTest(query_type="targeted"):
                self.assertIn("developpeur web", query)
                self.assertIn("colmar", query)
                self.assertIn("68000", query)

    def test_dob_only_person_plan_stays_stable_and_ignores_birth_label_words(self):
        target = "Aster Example née le 23/04/1991"
        queries = investigation_service.build_osint_queries(target, preset="general")

        self.assertEqual(
            queries,
            [
                '"aster example" ("1991-04-23" OR "23/04/1991" OR "23/4/1991" OR '
                '"23-04-1991" OR "23-4-1991" OR "23.04.1991" OR "23.4.1991" OR '
                '"23 April 1991" OR "April 23, 1991" OR "23 avril 1991")',
                '"aster example" ("1991-04-23" OR "23/04/1991" OR "23/4/1991" OR '
                '"23-04-1991" OR "23-4-1991" OR "23.04.1991" OR "23.4.1991" OR '
                '"23 April 1991" OR "April 23, 1991" OR "23 avril 1991") '
                '(contact OR email OR phone OR telephone OR address)',
                '"aster example" ("1991-04-23" OR "23/04/1991" OR "23/4/1991" OR '
                '"23-04-1991" OR "23-4-1991" OR "23.04.1991" OR "23.4.1991" OR '
                '"23 April 1991" OR "April 23, 1991" OR "23 avril 1991") '
                '(employment OR work OR company OR profession OR job)',
            ],
        )
        normalized_words = {
            word
            for query in queries
            for word in taxonomy.normalize_text(query).split()
        }
        self.assertNotIn("nee", normalized_words)
        self.assertNotIn("le", normalized_words)


class TestSyntheticBirthDateScoring(unittest.TestCase):
    def _classify(self, source_snippet):
        return taxonomy.classify_and_tag(
            title="Aster Example — Nova Atelier (fictional)",
            url=SYNTHETIC_URL,
            snippet=source_snippet,
            source="searxng",
            target=SYNTHETIC_TARGET,
        )

    def test_exact_name_without_birth_date_stays_below_direct_threshold(self):
        result = self._classify("Ingénieure à Nantes. Équipe fictive Nova Atelier.")

        self.assertLess(result["anchor_score"], 0.85)

    def test_concordant_birth_date_can_reach_direct_threshold(self):
        for source_date in (
            "23/04/1991",
            "23.04.1991",
            "23-04-1991",
            "1991-04-23",
            "23 avril 1991",
        ):
            with self.subTest(source_date=source_date):
                result = self._classify(
                    f"Née le {source_date}. Ingénieure à Nantes. Équipe fictive Nova Atelier."
                )

                self.assertGreaterEqual(result["anchor_score"], 0.85)

    def test_exact_date_without_birth_label_does_not_reach_direct_threshold(self):
        result = self._classify(
            "23/04/1991. Ingénieure à Nantes. Équipe fictive Nova Atelier."
        )

        self.assertLess(result["anchor_score"], 0.85)

    def test_birth_label_with_concordant_date_can_reach_direct_threshold(self):
        for birth_reference in ("Née le 23/04/1991", "Date of birth: 1991-04-23"):
            with self.subTest(birth_reference=birth_reference):
                result = self._classify(
                    f"{birth_reference}. Ingénieure à Nantes. Équipe fictive Nova Atelier."
                )

                self.assertGreaterEqual(result["anchor_score"], 0.85)


class TestSyntheticIdentityExtraction(unittest.TestCase):
    def test_contacts_are_normalized_and_retain_result_provenance(self):
        result = {
            "title": "Aster Example — Nova Atelier (fictional)",
            "url": SYNTHETIC_URL,
            "content": SYNTHETIC_SNIPPET,
            "engine": "synthetic-engine",
            "engines": ["synthetic-engine"],
        }

        extracted = investigation_service.extract_entities([result])
        contacts = extracted["contacts"]
        email = next(item for item in contacts if item["entity_type"] == "type:email")
        phone = next(item for item in contacts if item["entity_type"] == "type:phone")

        self.assertEqual(email["value_norm"], SYNTHETIC_EMAIL)
        self.assertEqual(phone["value_norm"], SYNTHETIC_PHONE_NORM)
        for item in (email, phone):
            self.assertEqual(item["source_url"], SYNTHETIC_URL)
            self.assertEqual(item["engine"], "synthetic-engine")
            self.assertEqual(item["source"], "searxng")
            self.assertIn("Aster Example", item["title"])
            self.assertTrue(item["snippet_ctx"])


class _TemporaryVaultCase(unittest.TestCase):
    """Use a disposable SQLite directory; never read or write project runtime data."""

    def setUp(self):
        self._previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self._temporary_data_dir = tempfile.TemporaryDirectory(prefix="xdptdr-synthetic-")
        os.environ["HUB_DATA_DIR"] = self._temporary_data_dir.name

        self.vault_schema = importlib.import_module("vault_schema")
        self.vault_storage = importlib.import_module("vault_storage")
        self.vault_entities = importlib.import_module("vault_entities")
        self.vault = importlib.import_module("vault")
        for module in (self.vault_schema, self.vault_storage, self.vault_entities, self.vault):
            importlib.reload(module)
        self.vault.init_db()

    def tearDown(self):
        self._temporary_data_dir.cleanup()
        if self._previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self._previous_data_dir
        for module in (self.vault_schema, self.vault_storage, self.vault_entities, self.vault):
            importlib.reload(module)


class TestSyntheticContactProvenanceStorage(_TemporaryVaultCase):
    def test_each_contact_round_trips_with_source_and_is_idempotent(self):
        inv_id = "synthetic-contact-case"
        finding = {
            "source": "searxng",
            "title": "Aster Example — Nova Atelier (fictional)",
            "value": SYNTHETIC_URL,
            "url": SYNTHETIC_URL,
            "snippet": SYNTHETIC_SNIPPET,
            "engine": "synthetic-engine",
        }
        self.vault.store_findings(inv_id, SYNTHETIC_TARGET, [finding])
        facts = [
            {
                "entity_type": "type:email",
                "value_raw": SYNTHETIC_EMAIL,
                "value_norm": SYNTHETIC_EMAIL,
                "source_url": SYNTHETIC_URL,
                "engine": "synthetic-engine",
                "source": "searxng",
                "title": finding["title"],
                "snippet_ctx": SYNTHETIC_SNIPPET,
                "confidence": 0.6,
            },
            {
                "entity_type": "type:phone",
                "value_raw": SYNTHETIC_PHONE_RAW,
                "value_norm": SYNTHETIC_PHONE_NORM,
                "source_url": SYNTHETIC_URL,
                "engine": "synthetic-engine",
                "source": "searxng",
                "title": finding["title"],
                "snippet_ctx": SYNTHETIC_SNIPPET,
                "confidence": 0.6,
            },
        ]

        first_write = self.vault_entities.store_identity_contact_facts(inv_id, facts)
        second_write = self.vault_entities.store_identity_contact_facts(inv_id, facts)
        stored = self.vault_entities.get_identity_contact_facts(inv_id)

        self.assertEqual(first_write["stored"], 2)
        self.assertEqual(second_write["stored"], 2)
        self.assertEqual(len(stored), 2)
        by_type = {item["entity_type"]: item for item in stored}
        self.assertEqual(by_type["type:email"]["value_norm"], SYNTHETIC_EMAIL)
        self.assertEqual(by_type["type:phone"]["value_norm"], SYNTHETIC_PHONE_NORM)
        for item in stored:
            self.assertEqual(item["source_url"], SYNTHETIC_URL)
            self.assertEqual(item["engine"], "synthetic-engine")
            self.assertEqual(item["source_title"], finding["title"])
            self.assertEqual(item["source_snippet"], SYNTHETIC_SNIPPET)
        self.assertEqual(self.vault_entities.get_identity_contact_facts("another-synthetic-case"), [])

    def test_contact_without_a_matching_source_finding_is_skipped(self):
        result = self.vault_entities.store_identity_contact_facts(
            "synthetic-empty-case",
            [{
                "entity_type": "type:email",
                "value_raw": SYNTHETIC_EMAIL,
                "value_norm": SYNTHETIC_EMAIL,
                "source_url": SYNTHETIC_URL,
                "engine": "synthetic-engine",
            }],
        )

        self.assertEqual(result["stored"], 0)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(self.vault_entities.get_identity_contact_facts("synthetic-empty-case"), [])

    def test_contact_without_source_url_is_skipped(self):
        result = self.vault_entities.store_identity_contact_facts(
            "synthetic-missing-url-case",
            [{
                "entity_type": "type:email",
                "value_raw": SYNTHETIC_EMAIL,
                "value_norm": SYNTHETIC_EMAIL,
                "engine": "synthetic-engine",
            }],
        )

        self.assertEqual(result["stored"], 0)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(self.vault_entities.get_identity_contact_facts("synthetic-missing-url-case"), [])


class TestSyntheticSearchOutcome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = importlib.import_module("app")

    def _run_search_with_stub(self, search_stub):
        with patch.object(self.app, "expand_target_with_terms", side_effect=lambda target, inv_id="": target), \
             patch.object(self.app, "searxng_search", side_effect=search_stub):
            return self.app.run_unified_searxng(SYNTHETIC_TARGET, preset="general")

    def test_no_result_is_distinct_from_degraded_engine(self):
        no_result = self._run_search_with_stub(
            lambda *args, **kwargs: {"ok": True, "results": [], "unresponsive_engines": []}
        )
        degraded = self._run_search_with_stub(
            lambda *args, **kwargs: {
                "ok": True,
                "results": [],
                "unresponsive_engines": [["synthetic-engine", "suspended"]],
            }
        )

        self.assertEqual(no_result["search_status"], "no_results")
        self.assertEqual(degraded["search_status"], "degraded")
        self.assertIn("synthetic-engine", str(degraded["engine_status"]))

    def test_partial_name_candidate_is_kept_but_marked_ambiguous(self):
        candidate = {
            "title": "Aster — équipe Nova Atelier (fictional)",
            "url": SYNTHETIC_URL,
            "content": "Contact : contact@contact.invalid. Équipe fictive Nova Atelier.",
            "engine": "synthetic-engine",
            "engines": ["synthetic-engine"],
        }
        response = self._run_search_with_stub(
            lambda *args, **kwargs: {"ok": True, "results": [candidate], "unresponsive_engines": []}
        )

        self.assertEqual(response["search_status"], "results")
        self.assertEqual(len(response["results"]), 1)
        self.assertEqual(response["results"][0]["identity_match"], "ambiguous")
        self.assertEqual(response["identity_status"], "ambiguous")

    def test_full_name_candidate_is_marked_name_match(self):
        candidate = {
            "title": "Aster Example — Nova Atelier (fictional)",
            "url": SYNTHETIC_URL,
            "content": "Aster Example, ingénieure à Nantes.",
            "engine": "synthetic-engine",
            "engines": ["synthetic-engine"],
        }
        response = self._run_search_with_stub(
            lambda *args, **kwargs: {"ok": True, "results": [candidate], "unresponsive_engines": []}
        )

        self.assertEqual(len(response["results"]), 1)
        self.assertEqual(response["results"][0]["identity_match"], "name_match")

    def test_candidate_without_name_tokens_is_kept_as_unanchored(self):
        candidate = {
            "title": "Nova Atelier — équipe fictive",
            "url": "https://directory.example.invalid/profile/nova-team",
            "content": "Annuaire fictif de l'équipe de Nantes.",
            "engine": "synthetic-engine",
            "engines": ["synthetic-engine"],
        }
        response = self._run_search_with_stub(
            lambda *args, **kwargs: {"ok": True, "results": [candidate], "unresponsive_engines": []}
        )

        self.assertEqual(len(response["results"]), 1)
        self.assertEqual(response["results"][0]["identity_match"], "unanchored")

    def test_email_local_part_alone_does_not_promote_identity_match(self):
        candidate = {
            "title": "Fiche de contact fictive",
            "url": "https://directory.example.invalid/profile/contact-record",
            "content": "Contact : aster.example@contact.invalid.",
            "engine": "synthetic-engine",
            "engines": ["synthetic-engine"],
        }
        response = self._run_search_with_stub(
            lambda *args, **kwargs: {"ok": True, "results": [candidate], "unresponsive_engines": []}
        )

        self.assertEqual(len(response["results"]), 1)
        identity_match = response["results"][0]["identity_match"]
        self.assertNotIn(identity_match, ("name_match", "candidate_match"))
        self.assertIn(identity_match, ("unanchored", "ambiguous"))

    def test_name_collision_filter_drops_single_token_and_near_homonyms(self):
        spec = taxonomy.parse_target_spec(SYNTHETIC_TARGET)
        full_name = {
            "title": "Aster Example — Nova Atelier (fictional)",
            "url": SYNTHETIC_URL,
            "content": "Aster Example, ingénieure à Nantes.",
        }
        reversed_name = {
            "title": "Example, Aster — profil fictif",
            "url": "https://directory.example.invalid/profile/example-aster",
            "content": "Aster Example",
        }
        contact_only = {
            "title": "Profil de contact fictif",
            "url": "https://directory.example.invalid/contact/aster",
            "content": SYNTHETIC_EMAIL,
        }
        false_positives = [
            {
                "title": "Aster — équipe Nova Atelier (fictional)",
                "url": "https://directory.example.invalid/profile/aster-only",
                "content": "Aster est un prénom courant.",
            },
            {
                "title": "Example — profil fictif",
                "url": "https://directory.example.invalid/profile/example-only",
                "content": "Aucun autre renseignement.",
            },
            {
                "title": "Asteria Exampleton — profil fictif",
                "url": "https://directory.example.invalid/profile/asteria-exampleton",
                "content": "Ce profil concerne une autre personne fictive.",
            },
        ]

        kept, dropped = taxonomy.filter_name_collisions(
            [full_name, reversed_name, contact_only, *false_positives], spec
        )

        # An email local-part cannot establish the full name. The legacy filter
        # drops this contact result because its URL path contains only "aster".
        self.assertEqual(dropped, 3)
        self.assertEqual(kept, [full_name, reversed_name, false_positives[2]])

    def test_keep_ambiguous_ignores_domain_tokens_and_near_homonyms(self):
        spec = taxonomy.parse_target_spec(SYNTHETIC_TARGET)
        near_homonym_on_generic_domain = {
            "title": "Asteria Exampleton — profil fictif",
            "url": "https://directory.example.invalid/profile/asteria-exampleton",
            "content": "Ce profil concerne une autre personne fictive.",
        }

        kept, dropped = taxonomy.filter_name_collisions(
            [near_homonym_on_generic_domain], spec, keep_ambiguous=True
        )

        self.assertEqual(dropped, 0)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["identity_match"], "unanchored")

    def test_search_outcome_helper_distinguishes_not_run_no_results_and_degraded(self):
        summarize = investigation_service.summarize_search_outcome

        self.assertEqual(summarize(0, 0, [], []), "not_run")
        self.assertEqual(summarize(0, 2, [], []), "no_results")
        self.assertEqual(summarize(1, 2, [], []), "results")
        self.assertEqual(summarize(0, 2, [], [["synthetic-engine", "suspended"]]), "degraded")


class TestSyntheticEnrichmentSummary(unittest.TestCase):
    def setUp(self):
        self.summarize = investigation_service.summarize_enrichment_status

    def test_pending_tasks_are_deduplicated_and_described(self):
        result = self.summarize(
            ["synthetic-github", "synthetic-deep-source", "synthetic-github"],
            [],
            [],
            False,
        )

        self.assertEqual(result["enrichment_status"], "pending")
        self.assertTrue(result["enrichment_incomplete"])
        self.assertEqual(
            result["pending_enrichments"],
            ["synthetic-github", "synthetic-deep-source"],
        )
        self.assertEqual(
            result["incomplete_enrichments"],
            [
                {"name": "synthetic-github", "status": "pending"},
                {"name": "synthetic-deep-source", "status": "pending"},
            ],
        )

    def test_empty_active_set_is_complete(self):
        result = self.summarize([], [], [], False)

        self.assertEqual(result["enrichment_status"], "complete")
        self.assertIs(result["enrichment_incomplete"], False)
        self.assertEqual(result["pending_enrichments"], [])
        self.assertEqual(result["incomplete_enrichments"], [])

    def test_local_error_is_preserved_with_remaining_pending_tasks(self):
        error = "synthetic-enricher: synthetic task failure"
        result = self.summarize(
            ["synthetic-github", "synthetic-deep-source"],
            [error],
            [],
            False,
        )

        self.assertEqual(result["enrichment_status"], "degraded")
        self.assertTrue(result["enrichment_incomplete"])
        self.assertEqual(result["pending_enrichments"], ["synthetic-github", "synthetic-deep-source"])
        self.assertEqual(
            result["incomplete_enrichments"],
            [
                error,
                {"name": "synthetic-github", "status": "pending"},
                {"name": "synthetic-deep-source", "status": "pending"},
            ],
        )

    def test_upstream_degradation_is_preserved(self):
        upstream_issue = {
            "engine": "synthetic-engine",
            "status": "degraded",
            "reason": "synthetic upstream fixture",
        }
        result = self.summarize([], [], [upstream_issue], True)

        self.assertEqual(result["enrichment_status"], "degraded")
        self.assertTrue(result["enrichment_incomplete"])
        self.assertEqual(result["incomplete_enrichments"], [upstream_issue])


if __name__ == "__main__":
    unittest.main()
