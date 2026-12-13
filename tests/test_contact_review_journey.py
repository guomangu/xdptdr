"""Synthetic regression tests for source-linked human review of contact candidates."""

import importlib
import io
import json
import os
import sys
import tempfile
import unittest


HUB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub"))
if HUB_DIR not in sys.path:
    sys.path.insert(0, HUB_DIR)

SYNTHETIC_TARGET = "Aster Example"
SYNTHETIC_URL = "https://directory.example.invalid/profile/aster-example"
SYNTHETIC_ENGINE = "synthetic-engine"
SYNTHETIC_EMAIL = "aster.review.94721@contact.invalid"
SYNTHETIC_PHONE_RAW = "+1 (202) 555-0143"
SYNTHETIC_PHONE_NORM = "+12025550143"
SYNTHETIC_SNIPPET = (
    "Contact : aster.review.94721@contact.invalid ; téléphone : +1 (202) 555-0143. "
    "Fiche entièrement fictive."
)


class ContactReviewTestBase(unittest.TestCase):
    def setUp(self):
        self._previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self._temporary_data_dir = tempfile.TemporaryDirectory(prefix="xdptdr-contact-review-")
        os.environ["HUB_DATA_DIR"] = self._temporary_data_dir.name

        import vault_schema
        import vault_storage
        import vault_entities
        import vault
        import app
        for module in (vault_schema, vault_storage, vault_entities, vault, app):
            importlib.reload(module)

        self.vault = vault
        self.vault_entities = vault_entities
        self.app = app
        self.vault.init_db()

    def tearDown(self):
        self._temporary_data_dir.cleanup()
        if self._previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self._previous_data_dir

    def _store_source_finding(self, inv_id):
        self.vault.store_findings(inv_id, SYNTHETIC_TARGET, [{
            "source": "searxng",
            "title": "Aster Example — annuaire fictif",
            "value": SYNTHETIC_URL,
            "url": SYNTHETIC_URL,
            "snippet": SYNTHETIC_SNIPPET,
            "engine": SYNTHETIC_ENGINE,
        }])
        findings = self.vault.search_vault(query="", inv_id=inv_id, limit=20)["findings"]
        return next(item for item in findings if item.get("url") == SYNTHETIC_URL)

    def _candidate(self, entity_type="type:email", **overrides):
        if entity_type == "type:phone":
            value_raw, value_norm = SYNTHETIC_PHONE_RAW, SYNTHETIC_PHONE_NORM
        else:
            value_raw, value_norm = SYNTHETIC_EMAIL, SYNTHETIC_EMAIL
        candidate = {
            "entity_type": entity_type,
            "value_raw": value_raw,
            "value_norm": value_norm,
            "identity_match": "ambiguous",
            "source_url": SYNTHETIC_URL,
            "engine": SYNTHETIC_ENGINE,
            "source": "searxng",
            "title": "Aster — fiche de contact fictive",
            "snippet_ctx": SYNTHETIC_SNIPPET,
        }
        candidate.update(overrides)
        return candidate

    def _make_handler(self, path, body=None):
        sent = {}
        app = self.app
        raw_body = json.dumps(body or {}).encode("utf-8") if body is not None else b""
        origin = f"http://localhost:{app.HUB_PORT}"

        class FakeHandler(app.HubHandler):
            def _send_json(self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handler = FakeHandler.__new__(FakeHandler)
        handler.path = path
        handler.headers = {
            "Host": f"localhost:{app.HUB_PORT}",
            "Origin": origin,
            "Content-Type": "application/json",
            "Content-Length": str(len(raw_body)),
        }
        handler.rfile = io.BytesIO(raw_body)
        handler.client_address = ("127.0.0.1", 49152)
        sent["handler"] = handler
        return sent


class TestContactReviewStorage(ContactReviewTestBase):
    def test_candidate_requires_exact_source_url_engine_and_investigation(self):
        source = self._store_source_finding("synthetic-review-one")
        exact = self.vault.store_identity_contact_candidates(
            "synthetic-review-one", [self._candidate(finding_id=source["id"])]
        )
        wrong_url = self.vault.store_identity_contact_candidates(
            "synthetic-review-one",
            [self._candidate(source_url="https://directory.example.invalid/other")],
        )
        wrong_engine = self.vault.store_identity_contact_candidates(
            "synthetic-review-one", [self._candidate(engine="other-synthetic-engine")]
        )
        cross_investigation = self.vault.store_identity_contact_candidates(
            "synthetic-review-two", [self._candidate()]
        )

        self.assertEqual(len(exact), 1)
        self.assertEqual(exact[0]["finding_id"], source["id"])
        self.assertEqual(exact[0]["review_status"], "pending")
        self.assertEqual(exact[0]["source_url"], SYNTHETIC_URL)
        self.assertEqual(exact[0]["engine"], SYNTHETIC_ENGINE)
        self.assertEqual(wrong_url, [])
        self.assertEqual(wrong_engine, [])
        self.assertEqual(cross_investigation, [])

    def test_ambiguous_candidates_stay_pending_without_entity_promotion(self):
        inv_id = "synthetic-review-pending"
        self._store_source_finding(inv_id)
        stored = self.vault.store_identity_contact_candidates(
            inv_id,
            [self._candidate("type:email"), self._candidate("type:phone")],
        )

        visible = self.vault.get_identity_contact_candidates(inv_id)
        self.assertEqual(len(stored), 2)
        self.assertEqual(len(visible), 2)
        self.assertEqual({item["identity_match"] for item in visible}, {"ambiguous"})
        self.assertEqual({item["review_status"] for item in visible}, {"pending"})
        for item in visible:
            self.assertEqual(item["source_url"], SYNTHETIC_URL)
            self.assertEqual(item["engine"], SYNTHETIC_ENGINE)
            self.assertTrue(item["snippet_ctx"])

        self.assertEqual(self.vault.get_extracted_entities(inv_id), [])
        self.assertEqual(self.vault_entities.get_identity_contact_facts(inv_id), [])
        self.assertEqual(self.vault.list_pivot_queue(inv_id), [])
        self.assertEqual(self.vault.search_terms(SYNTHETIC_EMAIL), [])
        self.assertEqual(self.vault.get_identity_contact_candidates("another-synthetic-review"), [])

    def test_review_decisions_change_only_the_selected_candidate_and_persist(self):
        inv_id = "synthetic-review-decisions"
        source = self._store_source_finding(inv_id)
        stored = self.vault.store_identity_contact_candidates(
            inv_id,
            [self._candidate("type:email"), self._candidate("type:phone")],
        )
        by_type = {item["entity_type"]: item for item in stored}

        validated = self.vault.set_identity_contact_review(
            inv_id, by_type["type:email"]["candidate_id"], "validated"
        )
        rejected = self.vault.set_identity_contact_review(
            inv_id, by_type["type:phone"]["candidate_id"], "rejected"
        )
        resumed = self.vault.get_identity_contact_candidates(inv_id)
        resumed_by_type = {item["entity_type"]: item for item in resumed}

        self.assertEqual(validated["review_status"], "validated")
        self.assertEqual(rejected["review_status"], "rejected")
        self.assertEqual(resumed_by_type["type:email"]["review_status"], "validated")
        self.assertEqual(resumed_by_type["type:phone"]["review_status"], "rejected")
        source_after_review = next(
            item for item in self.vault.search_vault(query="", inv_id=inv_id, limit=20)["findings"]
            if item.get("url") == SYNTHETIC_URL
        )
        self.assertEqual(source_after_review["id"], source["id"])
        self.assertEqual(source_after_review["triage_state"], "untriaged")
        self.assertEqual(self.vault.get_extracted_entities(inv_id), [])
        self.assertEqual(self.vault.list_pivot_queue(inv_id), [])
        self.assertEqual(self.vault.search_terms(SYNTHETIC_EMAIL), [])


class TestContactReviewApi(ContactReviewTestBase):
    def _get(self, path):
        sent = self._make_handler(path)
        sent["handler"].do_GET()
        return sent

    def _post(self, body):
        sent = self._make_handler("/api/contact-reviews", body)
        sent["handler"].do_POST()
        return sent

    def test_get_post_decisions_resume_and_reject_invalid_or_cross_scope(self):
        inv_id = "synthetic-api-review"
        source = self._store_source_finding(inv_id)
        stored = self.vault.store_identity_contact_candidates(
            inv_id,
            [self._candidate("type:email"), self._candidate("type:phone")],
        )
        by_type = {item["entity_type"]: item for item in stored}

        initial = self._get(f"/api/contact-reviews?inv_id={inv_id}")
        self.assertEqual(initial["status"], 200)
        self.assertTrue(initial["payload"]["ok"])
        self.assertEqual(initial["payload"]["inv_id"], inv_id)
        self.assertEqual({item["review_status"] for item in initial["payload"]["contacts"]}, {"pending"})

        validated = self._post({
            "inv_id": inv_id,
            "candidate_id": by_type["type:email"]["candidate_id"],
            "decision": "validated",
        })
        rejected = self._post({
            "inv_id": inv_id,
            "candidate_id": by_type["type:phone"]["candidate_id"],
            "decision": "rejected",
        })
        self.assertEqual(validated["status"], 200)
        self.assertEqual(validated["payload"]["review_status"], "validated")
        self.assertEqual(rejected["status"], 200)
        self.assertEqual(rejected["payload"]["review_status"], "rejected")

        resumed = self._get(f"/api/contact-reviews?inv_id={inv_id}")
        self.assertEqual(resumed["status"], 200)
        resumed_by_type = {item["entity_type"]: item for item in resumed["payload"]["contacts"]}
        self.assertEqual(resumed_by_type["type:email"]["review_status"], "validated")
        self.assertEqual(resumed_by_type["type:phone"]["review_status"], "rejected")

        missing_inv = self._get("/api/contact-reviews")
        invalid_decision = self._post({
            "inv_id": inv_id,
            "candidate_id": by_type["type:email"]["candidate_id"],
            "decision": "pending",
        })
        unknown_candidate = self._post({
            "inv_id": inv_id,
            "candidate_id": 987654321,
            "decision": "validated",
        })
        cross_investigation = self._post({
            "inv_id": "other-synthetic-investigation",
            "candidate_id": by_type["type:email"]["candidate_id"],
            "decision": "rejected",
        })

        self.assertEqual(missing_inv["status"], 400)
        self.assertEqual(invalid_decision["status"], 400)
        self.assertEqual(unknown_candidate["status"], 404)
        self.assertEqual(cross_investigation["status"], 404)
        source_after_review = next(
            item for item in self.vault.search_vault(query="", inv_id=inv_id, limit=20)["findings"]
            if item.get("url") == SYNTHETIC_URL
        )
        self.assertEqual(source_after_review["id"], source["id"])
        self.assertEqual(source_after_review["triage_state"], "untriaged")


if __name__ == "__main__":
    unittest.main()
