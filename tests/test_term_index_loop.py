#!/usr/bin/env python3
"""
Suite de tests unitaires Spec 06 — Boucle d'auto-enrichissement des termes (index `term_index`) :
  1. Normalisation « 68 000 » -> 68000, département via préfixe CP (68000 -> Haut-Rhin)
  2. Co-occurrences apprises : CP <-> ville <-> département (depuis une requête OU un contenu ingéré)
  3. term_index persistant : learn/get/search, preuve +1 (y compris confirmation utilisateur)
  4. Expansion des requêtes (68000 -> « 68000 colmar haut-rhin ») et enrichissement des libellés de chips
  5. Regroupement « Organiser par : » des termes du dossier (Colmar avant Mulhouse, zones ensuite)
"""

import importlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))

import taxonomy


class TestTermIndexLoop(unittest.TestCase):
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

    # 1. Nombres espacés + département statique
    def test_spaced_postal_and_department_prefix(self):
        spec = taxonomy.parse_target_spec("recherche 68 000")
        self.assertIn("68000", spec["postal_codes"])
        self.assertEqual(taxonomy.postal_to_department("68000"), "Haut-Rhin")
        self.assertEqual(taxonomy.postal_to_department("75001"), "Paris")
        self.assertEqual(taxonomy.postal_to_department("20000"), "Corse")
        self.assertEqual(taxonomy.postal_to_department("99999"), "")
        self.assertEqual(taxonomy.collapse_spaced_numbers("budget 1 000 000 €"), "budget 1000000 €")

    # 2. Co-occurrences extraites d'un texte (sans auto-lien)
    def test_extract_term_cooccurrences(self):
        pairs = taxonomy.extract_term_cooccurrences("Habite à Colmar (Haut-Rhin), CP 68 000")
        by = {(p["term"], p["expansion"]) for p in pairs}
        self.assertIn(("68000", "colmar"), by)
        self.assertIn(("68000", "haut-rhin"), by)
        self.assertIn(("colmar", "haut-rhin"), by)
        for p in pairs:
            self.assertNotEqual(p["term"], p["expansion"])
        self.assertEqual(taxonomy.extract_term_cooccurrences(""), [])

    # 3. Apprentissage persistant + preuves
    def test_learn_get_search_terms_and_evidence(self):
        vault = self.vault
        self.assertIsNone(vault.get_term("68000"))
        self.assertTrue(vault.learn_term("68000", kind="postal_code", label="CP 68000 — Colmar (Haut-Rhin)", expansions=["colmar", "haut-rhin"], source="query"))
        vault.learn_term("68000", kind="postal_code", label="CP 68000 — Colmar (Haut-Rhin)", expansions=["colmar"], source="user_confirm")
        row = vault.get_term("68000")
        self.assertIsNotNone(row)
        self.assertEqual(row["evidence"], 2)
        self.assertEqual(set(row["expansions"]), {"colmar", "haut-rhin"})
        self.assertEqual(row["label"], "CP 68000 — Colmar (Haut-Rhin)")
        terms = vault.search_terms("68")
        self.assertTrue(any(t["term"] == "68000" for t in terms))
        # Indice statique CP -> département même sans apprentissage
        terms2 = vault.search_terms("67000")
        self.assertEqual(terms2[0]["term"], "67000")
        self.assertIn("bas-rhin", terms2[0]["expansions"])
        # Autocomplétion villes connues
        terms3 = vault.search_terms("col")
        self.assertTrue(any(t["term"] == "colmar" for t in terms3))

    # 4. Boucle complète : ingestion apprend, la requête s'auto-élargit, les chips s'enrichissent
    def test_full_loop_ingest_query_expansion_and_chips(self):
        vault = self.vault
        app = self.app
        vault.store_findings("inv_loop", "guillaume anguenot", [
            {"source": "searxng", "title": "Profil à Colmar (Haut-Rhin)", "value": "https://exemple.fr/p1",
             "url": "https://exemple.fr/p1", "snippet": "Développeur à Colmar, CP 68 000, Haut-Rhin", "engine": "google"},
            {"source": "searxng", "title": "Autre à Mulhouse", "value": "https://exemple.fr/p2",
             "url": "https://exemple.fr/p2", "snippet": "Mulhouse 68100", "engine": "bing"},
        ])
        # Ingestion -> apprentissage CP 68000 -> colmar
        row = vault.get_term("68000")
        self.assertIsNotNone(row)
        self.assertIn("colmar", row["expansions"])
        self.assertIn("haut-rhin", row["expansions"])
        # La cible « 68 000 » s'auto-élargit avec les expansions apprises
        expanded = app.expand_target_with_terms("68 000")
        self.assertIn("68 000", expanded)  # cible d'origine préservée
        self.assertIn("colmar", expanded)    # expansion apprise ajoutée
        self.assertIn("haut-rhin", expanded)
        # Requête SearXNG élargie (boucle auto-enrichissante)
        captured = []
        app.searxng_search = lambda q, **k: captured.append(q) or {"ok": True, "query": q, "count": 0, "results": [], "entities": {}}
        app.run_unified_searxng("68 000")
        self.assertTrue(any("colmar" in q for q in captured))
        # Chips enrichis : le libellé CP porte la ville apprise
        res = vault.search_vault(inv_id="inv_loop")
        chips = {}
        for f in res["findings"]:
            for c in f.get("display_chips", []):
                chips.setdefault(c["kind"], []).append(c)
        postal_labels = [c["label"] for c in chips.get("postal", [])]
        self.assertTrue(any("Colmar" in l and "Haut-Rhin" in l for l in postal_labels), postal_labels)

    # 5. « Organiser par : » — termes du dossier regroupés, triés par fréquence (Colmar avant Mulhouse)
    def test_terms_for_inv_grouped_and_sorted(self):
        vault = self.vault
        vault.store_findings("inv_grp", "guillaume anguenot colmar", [
            {"source": "searxng", "title": "Colmar Colmar Colmar", "value": "", "url": "https://a.fr", "snippet": "Colmar, 68000 Colmar", "engine": "g"},
            {"source": "searxng", "title": "Mulhouse", "value": "", "url": "https://b.fr", "snippet": "Mulhouse 68100", "engine": "b"},
        ])
        res = vault.get_terms_for_inv("inv_grp")
        self.assertTrue(res["ok"])
        locs = res["groups"].get("location", [])
        terms = [t["term"] for t in locs]
        self.assertIn("colmar", terms)
        self.assertIn("mulhouse", terms)
        # Colmar (3 occurrences) avant Mulhouse (1)
        self.assertLess(terms.index("colmar"), terms.index("mulhouse"))
        colmar = next(t for t in locs if t["term"] == "colmar")
        self.assertIn("haut-rhin", colmar["expansions"])
        cps = res["groups"].get("postal_code", [])
        self.assertTrue(any(t["term"] == "68000" for t in cps))
        cp68 = next(t for t in cps if t["term"] == "68000")
        self.assertIn("Haut-Rhin", cp68["label"])
        self.assertGreaterEqual(res["total_terms"], 3)

    # 6. Stats du coffre incluent l'index des termes
    def test_vault_stats_include_terms(self):
        self.vault.learn_term("colmar", kind="location", label="Colmar — Haut-Rhin", expansions=["haut-rhin"], source="test")
        stats = self.vault.get_vault_stats()
        self.assertGreaterEqual(stats["terms"], 1)
        self.assertGreaterEqual(stats["term_evidence"], 1)


class TestNamePhraseSearch(unittest.TestCase):
    """Recherche par PHRASE complète du nom : jamais « Guillaume » OU « Anguenot » seuls."""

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

    def test_queries_always_quote_full_name_phrase(self):
        app = self.app
        for target in ("anguenot guillaume", "gyomang@gmail.com anguenot guillaume colmar 68000"):
            raw = app.build_osint_queries(target)
            fixed = app.sanitize_person_queries(raw, target)
            spec = taxonomy.parse_target_spec(target)
            core_q = f'"{spec["core_entity"]}"'
            for q in fixed:
                # la phrase complète citée est toujours présente
                self.assertIn(core_q, q)
                # aucun token isolé du nom hors de la phrase citée
                q_wo_phrase = q.replace(core_q, " ")
                qn = taxonomy.normalize_text(q_wo_phrase)
                for tok in spec["core_tokens"]:
                    if len(tok) >= 3:
                        self.assertNotIn(f" {tok} ", f" {qn} ", f"token isolé '{tok}' dans : {q}")

    def test_excluded_terms_propagate_to_queries(self):
        app = self.app
        qs = app.build_osint_queries("anguenot guillaume -colmar -tennis")
        self.assertTrue(any("-colmar" in q and "-tennis" in q for q in qs))
        spec = taxonomy.parse_target_spec("anguenot guillaume -colmar")
        self.assertIn("colmar", spec["exclusions"])

    def test_filter_name_collisions_drops_single_token_hits(self):
        spec = taxonomy.parse_target_spec("anguenot guillaume colmar")
        results = [
            {"title": "Guillaume Bouchard (ORCID)", "content": "chercheur Guillaume à Paris", "url": "https://orcid.org/x"},
            {"title": "Salomé Anguenot", "content": "Salomé Anguenot, ORCID", "url": "https://orcid.org/y"},
            {"title": "Classement tennis 2011", "content": "Anguenot Guillaume joueur", "url": "https://yumpu.com/z"},
            {"title": "GitHub guomangu", "content": "projets open source", "url": "https://github.com/guomangu"},
            {"title": "Profil LinkedIn", "content": "Guillaume Anguenot, Colmar", "url": "https://fr.linkedin.com/in/guillaume-anguenot"},
        ]
        kept, dropped = taxonomy.filter_name_collisions(results, spec)
        titles = [r["title"] for r in kept]
        self.assertEqual(dropped, 2)
        self.assertNotIn("Guillaume Bouchard (ORCID)", titles)
        self.assertNotIn("Salomé Anguenot", titles)
        self.assertIn("Classement tennis 2011", titles)      # phrase « anguenot guillaume » présente
        self.assertIn("GitHub guomangu", titles)             # aucun token du nom -> conservé (pseudo)
        self.assertIn("Profil LinkedIn", titles)             # phrase + slug d'URL

    def test_run_unified_searxng_filters_collisions(self):
        app = self.app
        app.searxng_search = lambda q, **k: {"ok": True, "query": q, "count": 2, "results": [
            {"title": "Guillaume seul", "url": "https://a.fr", "content": "Guillaume à Lyon"},
            {"title": "Anguenot Guillaume - profil", "url": "https://b.fr", "content": "Anguenot Guillaume, Colmar"},
        ], "entities": {}}
        res = app.run_unified_searxng("anguenot guillaume colmar")
        self.assertEqual(res["dropped_name_collisions"], 0)
        self.assertEqual(res["count"], 2)
        by_title = {item["title"]: item for item in res["results"]}
        self.assertEqual(
            by_title["Guillaume seul"]["identity_match"], "ambiguous"
        )
        self.assertEqual(
            by_title["Anguenot Guillaume - profil"]["identity_match"], "name_match"
        )


class TestValidatedTagsOrdering(unittest.TestCase):
    """L'ordre des résultats = quantité d'informations validées combinées, corroborée par les sources."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import app
        import tree_engine
        importlib.reload(vault)
        importlib.reload(app)
        self.vault = vault
        self.app = app
        self.tree_engine = tree_engine
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_validated_count_drives_confidence_and_order(self):
        vault = self.vault
        target = "guillaume anguenot colmar 1998"
        vault.store_findings("inv_val", target, [
            # A : nom complet + 2 qualificateurs (colmar, 1998), vu par 2 sources distinctes
            {"source": "searxng", "title": "Guillaume Anguenot — Colmar, né en 1998", "value": "https://a.fr/p",
             "url": "https://a.fr/p", "snippet": "Guillaume Anguenot, Colmar, 1998", "engine": "google"},
            {"source": "autopivot-searxng", "title": "Profil Guillaume Anguenot Colmar 1998", "value": "https://a.fr/p",
             "url": "https://a.fr/p", "snippet": "Colmar 1998", "engine": "bing"},
            # B : nom complet seul, une source, aucun qualificateur
            {"source": "searxng", "title": "Guillaume Anguenot", "value": "https://b.fr/p",
             "url": "https://b.fr/p", "snippet": "profil", "engine": "google"},
        ])
        vault.reclassify_investigation(inv_id="inv_val")
        tree = vault.get_vault_tree(inv_id="inv_val", root_axis="identity")

        def leaves(nodes):
            for n in nodes or []:
                for lf in n.get("leaves") or []:
                    yield lf
                yield from leaves(n.get("children"))

        lvs = list(leaves(tree["tree"]))
        by_url = {lf["url"]: lf for lf in lvs}
        a = by_url["https://a.fr/p"]
        b = by_url["https://b.fr/p"]
        # A a plus de tags validés (2 qualificateurs + corroboration 2 sources) que B (0 + 1 source)
        self.assertGreater(a["validated_count"], b["validated_count"])
        self.assertGreaterEqual(a["validated_count"], 3)
        # et donc une confiance supérieure -> A classé avant B
        self.assertGreaterEqual(a["confidence"], b["confidence"])
        self.assertEqual(lvs[0]["url"], "https://a.fr/p")
        # persistance : la colonne validated_count est relue par la recherche plein-texte
        res = vault.search_vault(inv_id="inv_val")
        row_a = next(f for f in res["findings"] if f["url"] == "https://a.fr/p")
        self.assertGreaterEqual(row_a["validated_count"], 3)


class TestReliabilityChain(unittest.TestCase):
    """Chaîne de fiabilité quantifiée : tags (source) -> sources (profil) -> profils (résultats)."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        os.environ["HUB_DATA_DIR"] = self._tmpdir.name
        import vault
        import app
        import tree_engine
        importlib.reload(vault)
        importlib.reload(app)
        self.vault = vault
        self.app = app
        self.tree_engine = tree_engine
        self.vault.init_db()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _seed(self):
        self.vault.store_findings("inv_rel", "guillaume anguenot colmar 1998", [
            {"source": "searxng", "title": "Guillaume Anguenot — Colmar 1998", "value": "https://a.fr/p",
             "url": "https://a.fr/p", "snippet": "Guillaume Anguenot, Colmar, 1998, développeur web", "engine": "google"},
            {"source": "autopivot-searxng", "title": "Profil Guillaume Anguenot (Colmar)", "value": "https://a.fr/p",
             "url": "https://a.fr/p", "snippet": "Colmar 1998", "engine": "bing"},
            {"source": "searxng", "title": "Homonyme Guillaume Anguenot", "value": "https://b.fr/p",
             "url": "https://b.fr/p", "snippet": "profil sans qualificateur", "engine": "google"},
        ])
        self.vault.reclassify_investigation(inv_id="inv_rel")

    def test_leaves_carry_quantified_tags_and_validated(self):
        self._seed()
        tree = self.vault.get_vault_tree(inv_id="inv_rel", root_axis="identity")

        def leaves(nodes):
            for n in nodes or []:
                for lf in n.get("leaves") or []:
                    yield lf
                yield from leaves(n.get("children"))

        lvs = list(leaves(tree["tree"]))
        self.assertTrue(all("tags_count" in lf for lf in lvs))
        self.assertTrue(all("validated_count" in lf for lf in lvs))
        a = next(lf for lf in lvs if lf["url"] == "https://a.fr/p")
        self.assertGreater(a["tags_count"], 0)
        self.assertGreaterEqual(a["validated_count"], 2)

    def test_cluster_and_profile_reliability_and_stats(self):
        self._seed()
        tree = self.vault.get_vault_tree(inv_id="inv_rel", root_axis="identity")

        def nodes_of(nodes):
            for n in nodes or []:
                yield n
                yield from nodes_of(n.get("children"))

        id_nodes = [n for n in nodes_of(tree["tree"]) if n.get("node_type") == "identity"]
        self.assertTrue(id_nodes)
        for n in id_nodes:
            rel = n.get("reliability") or {}
            self.assertIn("reliability_pct", rel)
            self.assertIn("sources_count", rel)
            self.assertIn("validated_sum", rel)
        # le cluster de la cible directe est plus fiable que l'homonyme
        rels = sorted(((n.get("reliability") or {}).get("reliability_pct", 0), n.get("label")) for n in id_nodes)
        self.assertGreater(rels[-1][0], rels[0][0])

        stats_rel = tree["stats"].get("reliability") or {}
        self.assertEqual(stats_rel["sources_total"], 3)
        self.assertGreaterEqual(stats_rel["sources_corroborated"], 1)
        self.assertGreater(stats_rel["validated_sum"], 0)
        self.assertGreater(stats_rel["reliability_pct"], 0)

        # axe profiles : le profil racine porte aussi sa fiabilité
        tree_p = self.vault.get_vault_tree(inv_id="inv_rel", root_axis="profiles")
        prof_root = (tree_p.get("profiles") or {}).get("root")
        self.assertIsNotNone(prof_root)
        self.assertIn("reliability", prof_root)
        self.assertGreater(prof_root["reliability"]["reliability_pct"], 0)

    def test_portrait_exposes_reliability(self):
        self._seed()
        portrait = self.vault.build_investigation_portrait(inv_id="inv_rel")
        self.assertIn("reliability", portrait)
        self.assertEqual(portrait["reliability"]["sources_total"], 3)
        self.assertGreater(portrait["reliability"]["reliability_pct"], 0)


class TestNamePairingLearning(unittest.TestCase):
    """Boucle nom+prénom : « guillaume anguenot » apprend guillaume ↔ anguenot (kind=name),
    et chaque clic « Rechercher » rattache les termes appris au dossier (Organiser par : Noms)."""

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

    def test_learn_name_pairing_person(self):
        vault = self.vault
        n = vault.learn_name_pairing("guillaume anguenot colmar 68000")
        self.assertEqual(n, 2)
        g = vault.get_term("guillaume")
        a = vault.get_term("anguenot")
        self.assertEqual(g["kind"], "name")
        self.assertEqual(g["label"], "Nom complet : guillaume anguenot")
        self.assertEqual(g["expansions"], ["anguenot"])
        self.assertEqual(a["expansions"], ["guillaume"])
        # co-occurrences CP <-> ville apprises en parallèle (boucle termes classique)
        vault.learn_cooccurrences_from_text("guillaume anguenot colmar 68000", source="query")
        self.assertIn("colmar", vault.get_term("68000")["expansions"])

    def test_learn_name_pairing_ignores_non_person(self):
        vault = self.vault
        self.assertEqual(vault.learn_name_pairing("68 000 colmar"), 0)
        self.assertEqual(vault.learn_name_pairing("guillaume"), 0)
        self.assertEqual(vault.learn_name_pairing(""), 0)
        self.assertIsNone(vault.get_term("guillaume"))

    def test_investigation_learns_pairing_and_groups_terms_by_inv(self):
        vault = self.vault
        app = self.app
        app.searxng_search = lambda q, **k: {"ok": True, "query": q, "count": 0, "results": [], "entities": {}}
        app.sf_start_scan = lambda *a, **k: {"ok": False, "error": "désactivé en test"}
        app.get_global_health = lambda: {"services": {"sentinel": {"interfaces": [], "killswitch": {"active": False}, "public_ip": {"ip": "Inconnue"}}}}
        app.run_socmint_async = lambda *a, **k: 0
        app.enrich_email_gravatar = lambda *a, **k: 0
        app.run_person_enrichments_async = lambda *a, **k: 0
        app.run_github_enrichment_async = lambda *a, **k: 0
        app.run_deep_sources_async = lambda *a, **k: None
        app.run_auto_forensics_async = lambda *a, **k: None
        vault.archive_batch_async = lambda *a, **k: 0
        vault._run_webcheck_async = lambda *a, **k: None
        res = app.perform_investigation(
            "guillaume anguenot colmar 68 000",
            run_searx=False, run_sf=False, auto_archive=False, auto_forensics=False, autopivot_depth=0,
        )
        self.assertTrue(res["ok"])
        inv_id = res["investigation"]["id"]
        g = vault.get_term("guillaume")
        self.assertEqual(g["kind"], "name")
        self.assertEqual(g["expansions"], ["anguenot"])
        self.assertEqual(g["inv_id"], inv_id)
        groups = vault.get_terms_for_inv(inv_id=inv_id)["groups"]
        self.assertIn("name", groups)
        name_terms = {t["term"] for t in groups["name"]}
        self.assertIn("guillaume", name_terms)
        self.assertIn("anguenot", name_terms)
        labels = {t["term"]: t["label"] for t in groups["name"]}
        self.assertEqual(labels["guillaume"], "Nom complet : guillaume anguenot")
        # autocomplete retrouve le token appris
        sugg = vault.search_terms("angu")
        self.assertIn("anguenot", [t["term"] for t in sugg])


if __name__ == "__main__":
    unittest.main()
