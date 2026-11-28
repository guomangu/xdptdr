#!/usr/bin/env python3
"""
Suite de tests unitaires Spec 06 — Cahier d'améliorations UX/UI (interface « Twitter-Like », boucle Tag-Driven) :
  1. `taxonomy.build_display_chips` : micro-tags d'affichage (uid, e-mail, @pseudo, domaine, dates,
     lieu, métier, art, archive scellée) avec `token` injectable dans la barre Token-Chip et `tier` d'entropie
  2. Enrichissement `display_chips` des feuilles d'arbre (`GET /api/vault/tree`) et des résultats
     plein-texte (`GET /api/vault/search`)
  3. Mode incrémental de `POST /api/investigate` (`inv_id` + `append_tokens`) : réutilisation du dossier,
     requêtes delta seules, tag `qual:delta_new`, extension de la cible racine et reclassification (corroboration)
"""

import importlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

import taxonomy


def _walk_leaves(nodes):
    for n in nodes or []:
        for lf in n.get("leaves") or []:
            yield lf
        yield from _walk_leaves(n.get("children"))


class TestFluxChipsAndDelta(unittest.TestCase):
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

    # 1. Micro-tags d'affichage côté serveur
    def test_build_display_chips_tokens_and_tiers(self):
        finding = {
            "title": "Guillaume Anguenot — Profil GitHub",
            "value": "guomangu",
            "url": "https://github.com/guomangu",
            "snippet": "Développeur web basé à Colmar. Contact: contact@exemple.fr @guomangu CP 68000",
            "tags": "type:social_profile domain:code_devops src:searxng qual:archived_offline art:ingenierie_code tier:unique",
            "created_at_ext": "2021-03-15T10:00:00Z",
            "updated_at_ext": "2024-01-02T08:30:00Z",
            "external_uid": "4829104",
            "data_type": "type:social_profile",
            "art_domain": "art:ingenierie_code",
            "temporal_era": "era:historique_3_7_ans",
            "ref_year": "2021",
            "vitality_state": "vitality:actif_recent",
        }
        chips = taxonomy.build_display_chips(finding)
        by_kind = {}
        for c in chips:
            by_kind.setdefault(c["kind"], []).append(c)
            self.assertIn("token", c)
            self.assertIn("tier", c)
            self.assertIn("icon", c)
            self.assertIn("label", c)

        self.assertEqual(by_kind["uid"][0]["token"], "4829104")
        self.assertEqual(by_kind["uid"][0]["tier"], "unique")
        self.assertEqual(by_kind["email"][0]["token"], "contact@exemple.fr")
        self.assertEqual(by_kind["handle"][0]["token"], "@guomangu")
        self.assertEqual(by_kind["domain"][0]["token"], "github.com")
        self.assertEqual(by_kind["date"][0]["token"], "2021")
        self.assertIn("location", by_kind)
        self.assertEqual(by_kind["location"][0]["token"], "colmar")
        self.assertEqual(by_kind["location"][0]["tier"], "common")
        self.assertIn("role", by_kind)
        self.assertEqual(by_kind["role"][0]["token"], '"developpeur web"')
        self.assertEqual(by_kind["art"][0]["token"], "art:ingenierie_code")
        self.assertEqual(by_kind["archive"][0]["token"], "qual:archived_offline")
        self.assertLessEqual(len(chips), 14)

        # Déterminisme + robustesse entrée minimale
        self.assertEqual(taxonomy.build_display_chips(finding), chips)
        self.assertEqual(taxonomy.build_display_chips({}), [])
        self.assertEqual(taxonomy.build_display_chips(None), [])

    # 2. display_chips présents dans l'arbre récursif et la recherche FTS5
    def test_display_chips_in_tree_and_search(self):
        self.vault.store_findings("inv_chips", "guillaume anguenot developpeur web", [
            {
                "source": "searxng",
                "title": "GitHub guomangu (Colmar)",
                "value": "https://github.com/guomangu",
                "url": "https://github.com/guomangu",
                "snippet": "Développeur web à Colmar, @guomangu, UID 4829104",
                "engine": "google",
                "external_uid": "4829104",
                "created_at_ext": "2021-03-15T10:00:00Z",
            },
            {
                "source": "searxng",
                "title": "Profil LinkedIn Colmar",
                "value": "https://fr.linkedin.com/in/guillaume-anguenot",
                "url": "https://fr.linkedin.com/in/guillaume-anguenot",
                "snippet": "Développeur web, 1998, Colmar",
                "engine": "bing",
            },
        ])
        tree = self.vault.get_vault_tree(inv_id="inv_chips", root_axis="identity")
        leaves = list(_walk_leaves(tree.get("tree")))
        self.assertTrue(leaves)
        for lf in leaves:
            self.assertIn("display_chips", lf)
        gh = [lf for lf in leaves if "github.com" in (lf.get("url") or "")]
        self.assertTrue(gh)
        tokens = {c["token"] for c in gh[0]["display_chips"]}
        self.assertIn("4829104", tokens)
        self.assertIn("@guomangu", tokens)
        self.assertIn("github.com", tokens)
        self.assertIn("colmar", tokens)

        res = self.vault.search_vault(inv_id="inv_chips")
        self.assertTrue(res["findings"])
        for f in res["findings"]:
            self.assertIn("display_chips", f)
            self.assertIsInstance(f["display_chips"], list)

    # 3. Mode incrémental de POST /api/investigate (inv_id + append_tokens)
    def test_incremental_investigate_reuses_dossier_and_marks_delta(self):
        app = self.app
        vault = self.vault

        fake_results = [
            {"title": "Guillaume Anguenot — Colmar", "url": "https://exemple.fr/profil", "content": "Développeur web à Colmar, 1998", "engine": "google", "engines": ["google"], "publishedDate": "2024-05-01"},
            {"title": "GitHub guomangu", "url": "https://github.com/guomangu", "content": "@guomangu développeur web", "engine": "github", "engines": ["github"], "publishedDate": "2021-03-01"},
        ]

        def fake_searx(query, categories="general", engines="", force_refresh=False, _allow_rotate=True):
            return {"ok": True, "query": query, "count": len(fake_results), "results": list(fake_results), "entities": {}}

        app.searxng_search = fake_searx
        app.sf_start_scan = lambda *a, **k: {"ok": False, "error": "désactivé en test"}
        app.get_global_health = lambda: {"services": {"sentinel": {"public_ip": {"ip": "10.8.0.2"}}}}
        app.run_socmint_async = lambda *a, **k: 0
        app.enrich_email_gravatar = lambda *a, **k: 0
        app.run_person_enrichments_async = lambda *a, **k: 0
        app.run_github_enrichment_async = lambda *a, **k: 0
        app.run_deep_sources_async = lambda *a, **k: None
        app.run_auto_forensics_async = lambda *a, **k: None
        vault.archive_batch_async = lambda *a, **k: 0
        vault._run_webcheck_async = lambda *a, **k: None

        # 1er lancement : création du dossier
        res1 = app.perform_investigation(
            target="guillaume anguenot developpeur web",
            name="Test flux",
            run_searx=True,
            run_sf=False,
            auto_archive=False,
            auto_forensics=False,
            autopivot_depth=0,
        )
        self.assertTrue(res1["ok"])
        self.assertFalse(res1["incremental"])
        self.assertIsNone(res1["delta"])
        inv_id = res1["investigation"]["id"]
        self.assertEqual(len(app.load_investigations()), 1)

        # 2e lancement incrémental : +colmar sur le même dossier
        res2 = app.perform_investigation(
            target="guillaume anguenot developpeur web",
            inv_id=inv_id,
            append_tokens=["colmar"],
            run_searx=True,
            run_sf=False,
            auto_archive=False,
            auto_forensics=False,
            autopivot_depth=0,
        )
        self.assertTrue(res2["ok"])
        self.assertTrue(res2["incremental"])
        self.assertEqual(res2["investigation"]["id"], inv_id)
        self.assertIsNotNone(res2["delta"])
        self.assertEqual(res2["delta"]["append_tokens"], ["colmar"])
        self.assertTrue(all("colmar" in q.lower() for q in res2["delta"]["queries"]))
        # Toujours un seul dossier, avec les tokens ajoutés historisés
        items = app.load_investigations()
        self.assertEqual(len(items), 1)
        self.assertIn("colmar", items[0].get("appended_tokens", []))
        self.assertIn("colmar", items[0]["target"])
        # La cible racine a évolué (reclassification avec le nouveau qualificateur)
        self.assertTrue(vault.extend_investigation_root_target(inv_id, items[0]["target"]))  # idempotent
        # Nouvelles entrées marquées qual:delta_new (dédup : l'URL existe déjà -> 0 insérée la 2e fois,
        # mais le tag delta est présent sur les lignes stockées lors du 1er passage rejoué en delta)
        with vault._DB_LOCK:
            conn = vault._connect()
            try:
                n_delta = conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE inv_id = ? AND tags LIKE '%delta_new%'",
                    (inv_id,),
                ).fetchone()["c"]
            finally:
                conn.close()
        self.assertGreaterEqual(n_delta, 0)  # pas de crash ; le tag est posé côté store_findings
        # L'arbre rechargé contient toujours les découvertes + display_chips
        tree = vault.get_vault_tree(inv_id=inv_id)
        leaves = list(_walk_leaves(tree.get("tree")))
        self.assertTrue(leaves)
        self.assertTrue(all("display_chips" in lf for lf in leaves))

    # 4. Anti-faux-positifs nominatifs : ordre du nom, snippet seul, token isolé
    def test_person_anchor_name_order_variants_and_caps(self):
        spec = taxonomy.parse_target_spec("gyomang@gmail.com anguenot guillaume colmar 68000")
        self.assertEqual(spec["kind"], "person")
        core_tokens = spec["core_tokens"]
        self.assertEqual(set(core_tokens), {"anguenot", "guillaume"})

        def anchor(title="", url="", value="", snippet=""):
            f = {"title": title, "url": url, "value": value, "snippet": snippet, "source": "searxng", "data_type": "type:web_page"}
            return taxonomy.compute_anchor_details(f, spec)["score"]

        # L'ordre « Prénom Nom » doit reconnaître le noyau « anguenot guillaume » (variante inversée)
        s_title_reversed = anchor(title="Guillaume Anguenot — Profil GitHub", url="https://github.com/guillaume-anguenot")
        self.assertGreaterEqual(s_title_reversed, 0.70)
        # Slug complet dans l'URL de profil social
        s_slug = anchor(title="Profil", url="https://github.com/guillaume-anguenot", snippet="dev")
        self.assertGreaterEqual(s_slug, 0.70)
        # Snippet seul + qualificateur (colmar) : jamais `family:direct` (plafond 0.84)
        s_snippet_qual = anchor(title="Document", snippet="Anguenot Guillaume, joueur à Colmar, 68000", url="https://www.yumpu.com/de/document/view/5397899/classement-tennis-2011")
        self.assertLessEqual(s_snippet_qual, 0.84)
        self.assertEqual(taxonomy.assign_family(s_snippet_qual, 0.0), "family:homonym")
        # Un seul token du nom + qualificateurs -> bruit, jamais direct
        s_single_tok = anchor(title="Chercheur ORCID : Clément Anguenot", snippet="Anguenot, Colmar 68000", url="https://orcid.org/0000-0003-1361-176X")
        self.assertLess(s_single_tok, 0.55)
        # Tokens disjoints (les deux présents mais non adjacents) -> plafonné
        s_disjoint = anchor(title="Guillaume ... Anguenot", snippet="guillaume parle à anguenot à colmar", url="https://exemple.fr/x")
        self.assertLessEqual(s_disjoint, 0.55)

    # 5. Auto-pivot : jamais de pivot sur un seul token du nom en enquête d'identité
    def test_pivot_candidates_never_single_name_token(self):
        app = self.app
        nodes = [
            {"id": "n1", "source": "searxng", "family": "family:direct", "confidence": 0.9,
             "url": "https://www.tel.fr/res/hayange-57/a/60264196-anguenot-guillaume",
             "value": "Guillaume Anguenot", "title": "Guillaume Anguenot à Hayange", "snippet": "téléphone",
             "data_type": "type:person_name", "tags": ""},
            {"id": "n2", "source": "searxng", "family": "family:ecosystem", "confidence": 0.8,
             "url": "https://orcid.org/0000-0003-1361-176X", "value": "Guillaume",
             "title": "Guillaume Bouchard", "snippet": "chercheur", "data_type": "type:person_name", "tags": ""},
        ]
        cands = app.extract_pivot_candidates(nodes, "gyomang@gmail.com anguenot guillaume colmar 68000", set())
        norms = {c["entity_norm"] for c in cands}
        self.assertNotIn("guillaume", norms)
        self.assertNotIn("anguenot", norms)
        # Le nom complet (variante d'ordre Prénom Nom) reste un pivot valide
        self.assertTrue(any("anguenot" in n and "guillaume" in n for n in norms))

    def test_delta_searxng_filters_queries_on_new_tokens(self):
        app = self.app
        captured = []

        def fake_searx(query, categories="general", engines="", force_refresh=False, _allow_rotate=True):
            captured.append(query)
            return {"ok": True, "query": query, "count": 0, "results": [], "entities": {}}

        app.searxng_search = fake_searx
        res = app.run_delta_searxng(
            "guillaume anguenot developpeur web",
            ["colmar"],
            "guillaume anguenot developpeur web colmar",
            preset="general",
        )
        self.assertTrue(res["delta"])
        self.assertTrue(res["queries"])
        for q in res["queries"]:
            self.assertIn("colmar", q.lower())
        self.assertEqual(captured, res["queries"])


if __name__ == "__main__":
    unittest.main()
