#!/usr/bin/env python3
"""Tests unitaires P1/Taxonomie — containers/hub/taxonomy.py (Python stdlib uniquement)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "containers", "hub")))
import taxonomy


class TestTaxonomy(unittest.TestCase):
    def test_multiterm_person_parsing(self):
        spec = taxonomy.parse_target_spec("guillaume anguenot 1998 developpeur web colmar")
        self.assertEqual(spec["kind"], "person")
        self.assertEqual(spec["core_entity"], "guillaume anguenot")
        self.assertEqual(spec["sf_target"], '"guillaume anguenot"')
        self.assertIn("1998", spec["years"])
        self.assertIn("developpeur web", spec["roles"])
        self.assertIn("colmar", spec["locations"])
        self.assertEqual(len(spec["qualifiers"]), 3)

    def test_generate_identity_variants(self):
        spec = taxonomy.parse_target_spec("guillaume anguenot 1998 developpeur web colmar")
        variants = taxonomy.generate_identity_variants(spec, max_variants=8)
        self.assertEqual(len(variants), 8)
        usernames = [v["username"] for v in variants]
        self.assertIn("guillaume.anguenot", usernames)
        self.assertIn("guillaumeanguenot", usernames)
        self.assertIn("ganguenot", usernames)
        self.assertIn("guillaume.anguenot98", usernames)
        self.assertTrue(all(v["requires_corroboration"] for v in variants))

    def test_variants_disabled_when_explicit_handle_provided(self):
        spec = taxonomy.parse_target_spec("guillaume anguenot @ganguenot")
        self.assertEqual(taxonomy.generate_identity_variants(spec), [])

    def test_anchor_score_direct_vs_homonym_vs_noise(self):
        spec = taxonomy.parse_target_spec("guillaume anguenot 1998 developpeur web colmar")
        direct = taxonomy.classify_and_tag(
            title="Guillaume Anguenot — Développeur Web à Colmar (1998)",
            url="https://fr.linkedin.com/in/guillaume-anguenot",
            snippet="Développeur web Colmar 1998",
            target_spec=spec,
        )
        homonym = taxonomy.classify_and_tag(
            title="Guillaume Anguenot — Assistant comptable",
            url="https://fr.linkedin.com/in/guillaume-anguenot-autre",
            snippet="Comptabilité Paris",
            target_spec=spec,
        )
        noise = taxonomy.classify_and_tag(
            title="Offre Développeur Web Colmar",
            url="https://indeed.fr/job/123",
            snippet="Recrute développeur web à Colmar depuis 1998",
            target_spec=spec,
        )
        self.assertEqual(direct["family"], "family:direct")
        self.assertGreater(direct["anchor_score"], 0.94)
        self.assertEqual(homonym["family"], "family:homonym")
        self.assertEqual(noise["family"], "family:noise")

    def test_derived_variant_guardrail(self):
        spec = taxonomy.parse_target_spec("guillaume anguenot")
        cl = taxonomy.classify_and_tag(
            title="Profil GitHub : guillaume anguenot",
            url="https://github.com/ganguenot",
            snippet="Compte trouvé",
            custom_tags=["qual:derived_variant"],
            target_spec=spec,
        )
        self.assertLessEqual(cl["anchor_score"], 0.74)
        self.assertEqual(cl["family"], "family:homonym")


if __name__ == "__main__":
    unittest.main()
