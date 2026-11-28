#!/usr/bin/env python3
"""
Suite de tests unitaires Spec 06 (`tests/test_entropy_and_axes.py`, 100 % unittest stdlib) :
  1. Compilateur d'Entropie : stratification (Unique, Rare, Commun, Caractéristique), R_Q et Raw Dump multi-lignes
  2. Profilage Probabiliste Hiérarchique : Profil -> Sous-Profil -> Sous-Sous-Profil, Chance %, Soft Clustering & Hypothesis Collapse
  3. Taxonomie étendue : art:*, era:*, vitality:*, char:*
  4. Pivot d'axes dynamique : profiles, identity, art, time, rarity, evidence + cache LRU
  5. Migrations SQLite idempotentes, Portrait Auto-Assemblé, confirmation d'hypothèse & outils MCP (osint_parse_entropy, osint_get_portrait)
"""

import importlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

import taxonomy
import tree_engine


class TestEntropyAndAxes(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import app
        importlib.reload(vault)
        importlib.reload(app)
        self.vault = vault
        self.app = app
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    # 1. Stratification d'entropie + Raw Dump multi-lignes + R_Q
    def test_entropy_stratification_and_raw_dump_parser(self):
        spec = taxonomy.parse_target_spec("guillaume anguenot 1998 developpeur web colmar mail@domaine.fr -stage site:github.com")
        tt = spec["tiered_tokens"]
        self.assertIn("mail@domaine.fr", [x["value"] for x in tt["unique"]])
        self.assertIn("guillaume anguenot", [x["value"] for x in tt["rare"]])
        self.assertIn("1998", [x["value"] for x in tt["rare"]])
        self.assertIn("developpeur web", [x["value"] for x in tt["common"]])
        self.assertIn("colmar", [x["value"] for x in tt["common"]])
        self.assertIn("-stage", [x["value"] for x in tt["characteristics"]])
        self.assertIn("site:github.com", [x["value"] for x in tt["characteristics"]])
        self.assertEqual(spec["resolvability"]["mode"], "chirurgical")
        self.assertGreaterEqual(spec["resolvability"]["score"], 0.85)

        # Régime Exploration (uniquement Infos Communes)
        spec_exp = taxonomy.parse_target_spec("developpeur web colmar")
        self.assertEqual(spec_exp["resolvability"]["mode"], "exploration")
        self.assertLess(spec_exp["resolvability"]["score"], 0.55)
        self.assertNotIn("spiderfoot", spec_exp["execution_plan"]["connectors_to_run"])

        # Raw Dump multi-lignes (> 12 mots)
        raw_bio = """
        Bonjour, je recherche des informations sur Jean Dupont qui travaille comme ingenieur devops
        a Lyon depuis 2021. Son adresse connue est jean.dupont@acme-tech.fr et son pseudo est @jdupont69.
        Il a aussi publie des projets open-source avant 2024.
        """
        spec_dump = taxonomy.parse_target_spec(raw_bio)
        self.assertTrue(spec_dump["is_raw_dump"])
        self.assertEqual(spec_dump["kind"], "person")
        self.assertEqual(spec_dump["core_entity"], "jean dupont")
        self.assertIn("jean.dupont@acme-tech.fr", spec_dump["emails"])
        self.assertIn("jdupont69", spec_dump["usernames"])
        self.assertIn("lyon", spec_dump["locations"])
        self.assertEqual(spec_dump["resolvability"]["mode"], "chirurgical")

    # 2. Profilage Probabiliste Hiérarchique + Soft Clustering + Hypothesis Collapse
    def test_probabilistic_profiles_soft_clustering_and_collapse(self):
        target = "guillaume anguenot 1998 developpeur web colmar"
        findings = [
            {"id": "g_col1", "source": "searxng", "title": "Guillaume Anguenot - Développeur Web Colmar", "url": "https://fr.linkedin.com/in/guillaume-anguenot", "value": "guillaume anguenot", "snippet": "Développeur web né en 1998 basé à Colmar, Python Docker"},
            {"id": "g_col2", "source": "github-api", "title": "GitHub Guillaume Anguenot (Colmar)", "url": "https://github.com/guomangu", "value": "guomangu", "snippet": "Développeur web 1998 à Colmar, projets open source"},
            {"id": "g_par1", "source": "searxng", "title": "Guillaume Anguenot - Développeur Java Paris", "url": "https://github.com/ganguenot-paris", "value": "ganguenot-paris", "snippet": "Ingénieur Java à Paris depuis 2015"},
            {"id": "g_par2", "source": "searxng", "title": "Guillaume Anguenot - Tech Lead Paris", "url": "https://gitlab.com/ganguenot-paris", "value": "ganguenot-paris", "snippet": "Développeur backend à Paris"},
            {"id": "g_amb", "source": "searxng", "title": "Guillaume Anguenot - StackOverflow", "url": "https://stackoverflow.com/users/999/guillaume", "value": "guillaume", "snippet": "Développeur Python et API REST"},
            {"id": "g_mus1", "source": "searxng", "title": "Guillaume Anguenot - SoundCloud", "url": "https://soundcloud.com/guillaume-mix", "value": "guillaume-mix", "snippet": "Musicien compositeur studio album"},
            {"id": "g_mus2", "source": "searxng", "title": "Guillaume Anguenot - Bandcamp", "url": "https://bandcamp.com/guillaume-mix", "value": "guillaume-mix", "snippet": "Musique électronique et mix"},
        ]

        built = tree_engine.build_recursive_tree(findings, [], target=target, root_axis="profiles")
        root = built["profiles"]["root"]
        self.assertIsNotNone(root)
        # Doit créer 2 Sous-Profils : Développeur / Code et Création / Musique
        sub_labels = [c["label"] for c in root["children"]]
        self.assertTrue(any("Développeur" in l for l in sub_labels))
        self.assertTrue(any("Création" in l for l in sub_labels))

        # Le sous-profil Développeur doit avoir 2 Sous-Sous-Profils : Colmar (~1998) et Paris
        dev_node = next(c for c in root["children"] if "Développeur" in c["label"])
        ss_labels = [c["label"] for c in dev_node["children"]]
        self.assertTrue(any("Colmar" in l for l in ss_labels))
        self.assertTrue(any("Paris" in l for l in ss_labels))

        col_node = next(c for c in dev_node["children"] if "Colmar" in c["label"])
        par_node = next(c for c in dev_node["children"] if "Paris" in c["label"])
        # Colmar doit avoir une chance cible nettement supérieure à Paris
        self.assertGreater(col_node["chance_pct"], par_node["chance_pct"])

        # L'élément ambigu `g_amb` (sans ville) doit rester au niveau parent avec des hypothèses ouvertes
        by_id = {x["id"]: x for x in built["enriched"]}
        self.assertEqual(by_id["g_amb"]["primary_profile_path"], dev_node["profile_path"])
        self.assertGreaterEqual(len(by_id["g_amb"]["profile_hypotheses"]), 2)

        # Hypothesis Collapse : ajout d'un lien technique fort (ex: SHARES_SSH_KEY) entre g_amb et g_col2
        rels = [{"src_finding_id": "g_amb", "relation_type": "SHARES_SSH_KEY", "dst_finding_id": "g_col2"}]
        built2 = tree_engine.build_recursive_tree(findings, rels, target=target, root_axis="profiles")
        by_id2 = {x["id"]: x for x in built2["enriched"]}
        self.assertIn("Colmar", by_id2["g_amb"]["primary_profile_path"])

    # 3. Classification art:*, era:*, vitality:*, char:*
    def test_art_era_vitality_and_characteristics_classification(self):
        self.assertEqual(taxonomy.detect_art_domain(url="https://github.com/user"), "art:ingenierie_code")
        self.assertEqual(taxonomy.detect_art_domain(url="https://soundcloud.com/artist"), "art:creation_son_image")
        self.assertEqual(taxonomy.detect_art_domain(url="https://pappers.fr/entreprise/acme"), "art:business_juridique")
        self.assertEqual(taxonomy.detect_art_domain(url="https://orcid.org/0000-0001-2345-6789"), "art:science_academique")

        now_ref = datetime(2026, 6, 1, tzinfo=timezone.utc)
        era_cur, vit_cur, _ = taxonomy.detect_temporal_tags(updated_at_ext="2026-05-01T10:00:00Z", now_dt=now_ref)
        self.assertEqual(era_cur, "era:courant")
        self.assertEqual(vit_cur, "vitality:actif_recent")

        era_old, vit_clos, _ = taxonomy.detect_temporal_tags(created_at_ext="2015-01-01T00:00:00Z", closed_at_ext="2018-01-01T00:00:00Z", source="wayback", now_dt=now_ref)
        self.assertEqual(era_old, "era:archive_ancienne")
        self.assertEqual(vit_clos, "vitality:clos_archive")

        chars_tls = taxonomy.detect_characteristics(url="https://exemple.fr", source="crtsh", data_type="type:tls_cert")
        self.assertIn("char:tiers_officiel", chars_tls)
        self.assertIn("char:immuable", chars_tls)
        self.assertIn("char:contient_cle_unique", chars_tls)

    # 4. Pivot d'axes dynamique (6 axes) & cohérence des compteurs
    def test_multi_axis_tree_pivot_consistency(self):
        findings = [
            {"id": "a1", "source": "github-api", "title": "GitHub Dev", "url": "https://github.com/u1", "value": "u1", "created_at_ext": "2026-02-01T10:00:00Z"},
            {"id": "a2", "source": "crtsh", "title": "Cert TLS", "url": "https://api.exemple.fr", "value": "api.exemple.fr", "created_at_ext": "2025-05-01T10:00:00Z"},
            {"id": "a3", "source": "searxng", "title": "SoundCloud Mix", "url": "https://soundcloud.com/u1", "value": "u1", "created_at_ext": "2020-03-01T10:00:00Z"},
        ]
        for axis in ("profiles", "identity", "art", "time", "rarity", "evidence"):
            res = tree_engine.build_recursive_tree(findings, [], target="u1", root_axis=axis)
            self.assertEqual(res["root_axis"], axis)
            self.assertEqual(res["stats"]["total_findings"], 3)
            total_in_roots = sum(r["total_leaves"] for r in res["tree"])
            self.assertEqual(total_in_roots, 3, f"Total leaves mismatch on axis={axis}")

    # 5. Migrations SQLite, Portrait Auto-Assemblé, Confirmation d'hypothèse & MCP
    def test_vault_migrations_portrait_confirm_and_mcp_tools(self):
        self.vault.init_db()  # idempotent
        inv_id = "inv_spec06"
        self.vault.store_findings(inv_id, "Guillaume Anguenot 1998 developpeur web colmar", [
            {"source": "github-api", "title": "GitHub Guillaume Colmar", "url": "https://github.com/guomangu", "value": "guomangu", "snippet": "Développeur web 1998 Colmar", "created_at_ext": "2022-03-01T10:00:00Z"},
            {"source": "github-commits", "title": "Email commit", "url": "https://github.com/guomangu", "value": "g.anguenot@exemple.fr", "snippet": "Développeur Colmar", "created_at_ext": "2024-06-01T10:00:00Z"},
            {"source": "searxng", "title": "StackOverflow Guillaume", "url": "https://stackoverflow.com/u/1", "value": "guillaume", "snippet": "Développeur Python"},
            {"source": "searxng", "title": "Guillaume Paris", "url": "https://gitlab.com/g-paris", "value": "g-paris", "snippet": "Développeur Java Paris"},
        ])
        self.vault.reclassify_investigation(inv_id=inv_id)

        profs = self.vault.get_vault_profiles(inv_id=inv_id)
        self.assertTrue(profs["ok"])
        self.assertIsNotNone(profs["dominant_profile"])

        portrait = self.vault.build_investigation_portrait(inv_id=inv_id)
        self.assertTrue(portrait["ok"])
        self.assertIn("g.anguenot@exemple.fr", portrait["unique_keys"]["emails"])
        self.assertGreaterEqual(len(portrait["art_distribution"]), 1)

        # Confirmation d'hypothèse
        so_row = self.vault.search_vault(query="StackOverflow", inv_id=inv_id)["findings"][0]
        c_res = self.vault.confirm_profile_hypothesis(inv_id, so_row["id"], "Guillaume Anguenot · Développeur / Code · Colmar", action="confirm")
        self.assertTrue(c_res["ok"])

        # Outils MCP osint_parse_entropy & osint_get_portrait
        mcp_ent = self.app.dispatch_mcp({
            "jsonrpc": "2.0", "id": 101, "method": "tools/call",
            "params": {"name": "osint_parse_entropy", "arguments": {"query": "guillaume anguenot 1998 colmar"}},
        })
        self.assertFalse(mcp_ent["result"]["isError"])
        ent_data = json.loads(mcp_ent["result"]["content"][0]["text"])
        self.assertIn("resolvability", ent_data)
        self.assertIn("tiered_tokens", ent_data)

        mcp_port = self.app.dispatch_mcp({
            "jsonrpc": "2.0", "id": 102, "method": "tools/call",
            "params": {"name": "osint_get_portrait", "arguments": {"inv_id": inv_id}},
        })
        self.assertFalse(mcp_port["result"]["isError"])
        port_data = json.loads(mcp_port["result"]["content"][0]["text"])
        self.assertEqual(port_data["inv_id"], inv_id)
        self.assertIn("dominant_profile", port_data)


if __name__ == "__main__":
    unittest.main()
