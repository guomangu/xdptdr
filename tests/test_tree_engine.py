#!/usr/bin/env python3
"""Tests unitaires P2/Arbre Récursif — containers/hub/tree_engine.py (Python stdlib uniquement)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))
import tree_engine


class TestTreeEngine(unittest.TestCase):
    def test_jaro_winkler_and_first_token_lock(self):
        self.assertGreater(tree_engine.jaro_winkler_similarity("guillaume", "guilaume"), 0.92)
        # Initiale autorisée : J. Dupont <-> Jean Dupont
        self.assertTrue(tree_engine.names_compatible_jaro_winkler("J. Dupont", "Jean Dupont"))
        # First-Token Lock : Pierre Martin != Paul Martin
        self.assertFalse(tree_engine.names_compatible_jaro_winkler("Pierre Martin", "Paul Martin"))

    def test_dsu_blocks_conflicts_with_and_factual_contradictions(self):
        # Deux homonymes portant le même nom mais nés en 1974 vs 1998 -> ne doivent JAMAIS fusionner
        items = [
            {"id": "h1", "source": "searxng", "title": "Jean Dupont (né en 1974) — Lyon", "value": "https://a.fr/1", "url": "https://a.fr/1", "snippet": "Directeur à Lyon", "confidence": 0.74, "anchor_score": 0.74, "family": "family:homonym"},
            {"id": "h2", "source": "searxng", "title": "Jean Dupont (né en 1998) — Colmar", "value": "https://a.fr/2", "url": "https://a.fr/2", "snippet": "Développeur à Colmar", "confidence": 0.74, "anchor_score": 0.74, "family": "family:homonym"},
        ]
        # Même avec une relation explicite faible ou même site, la contradiction factuelle isole les clusters
        clusters = tree_engine.resolve_identity_clusters(items, [], family_key="family:homonym")
        self.assertEqual(len(clusters), 2)

        # Conflit explicite CONFLICTS_WITH
        items2 = [
            {"id": "c1", "source": "searxng", "title": "Jean Dupont", "value": "https://x.fr/1", "url": "https://x.fr/1", "snippet": "Profil A", "confidence": 0.75, "anchor_score": 0.75, "family": "family:homonym"},
            {"id": "c2", "source": "searxng", "title": "Jean Dupont", "value": "https://x.fr/2", "url": "https://x.fr/2", "snippet": "Profil B", "confidence": 0.75, "anchor_score": 0.75, "family": "family:homonym"},
        ]
        rels = [{"src_finding_id": "c1", "dst_finding_id": "c2", "relation_type": "CONFLICTS_WITH"}]
        clusters2 = tree_engine.resolve_identity_clusters(items2, rels, family_key="family:homonym")
        self.assertEqual(len(clusters2), 2)

    def test_bfs_shares_avatar_promotes_to_ecosystem(self):
        findings = [
            {"id": "f_anchor", "source": "searxng", "title": "Site officiel exemple.fr", "url": "https://exemple.fr/", "value": "https://exemple.fr/", "snippet": "Officiel"},
            {"id": "f_alias", "source": "socmint-maigret", "title": "Profil Forum : shadow99", "url": "https://forum-xyz.org/u/shadow99", "value": "shadow99", "snippet": "Pseudo inconnu"},
        ]
        relations = [{"src_finding_id": "f_anchor", "dst_finding_id": "f_alias", "relation_type": "SHARES_AVATAR"}]
        built = tree_engine.build_recursive_tree(findings, relations, target="exemple.fr")
        by_id = {x["id"]: x for x in built["enriched"]}
        self.assertEqual(by_id["f_anchor"]["family"], "family:direct")
        self.assertEqual(by_id["f_alias"]["family"], "family:ecosystem")
        self.assertGreaterEqual(by_id["f_alias"]["graph_score"], 0.80)

    def test_entropy_and_lru_cache_invalidation(self):
        h_bal = tree_engine.normalized_shannon_entropy([5, 5], 10)
        h_skew = tree_engine.normalized_shannon_entropy([9, 1], 10)
        self.assertAlmostEqual(h_bal, 1.0, places=5)
        self.assertLess(h_skew, 0.5)

        tree_engine.invalidate_tree_cache()
        tree_engine.put_cached_tree(("k1",), {"ok": True})
        self.assertIsNotNone(tree_engine.get_cached_tree(("k1",)))
        tree_engine.invalidate_tree_cache()
        self.assertIsNone(tree_engine.get_cached_tree(("k1",)))


if __name__ == "__main__":
    unittest.main()
