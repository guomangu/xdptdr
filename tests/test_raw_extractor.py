"""Tests unitaires Lot 2 : extraction profonde sur textes bruts (raw_extractor.py)."""

import sys
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import raw_extractor  # noqa: E402


class TestRawExtractor(unittest.TestCase):
    def test_extract_clean_text_strips_noisy_tags(self):
        html = """
        <html>
          <head><script>var secret_noise = 123;</script><style>.x{color:red}</style></head>
          <body>
            <header><nav><a href="/">Accueil Menu</a></nav></header>
            <main>
              <h1>Profil de Alice Martin</h1>
              <p>Fondatrice de &laquo; Studio Lumiere &raquo;.</p>
            </main>
            <aside>Publicite inutile</aside>
            <form><input name="q" value="ignored"></form>
            <footer>Copyright 2026 Mentions legales</footer>
          </body>
        </html>
        """
        clean = raw_extractor.extract_clean_text(html)
        self.assertIn("Profil de Alice Martin", clean)
        self.assertIn("Studio Lumiere", clean)
        self.assertNotIn("secret_noise", clean)
        self.assertNotIn("Accueil Menu", clean)
        self.assertNotIn("Publicite inutile", clean)
        self.assertNotIn("Copyright 2026", clean)

    def test_structured_entities_validation_luhn_iban_rna_gps_address(self):
        # SIREN valide Luhn : 552081317 (EDF), SIRET valide Luhn : 73282932000074 (parent SIREN 732829320)
        # SIREN invalide Luhn : 552081318
        # IBAN valide mod97 : FR7630006000011234567890189
        # IBAN invalide : FR7630006000011234567890180
        text = """
        Societe immatriculee RCS 552081317 et faux SIREN 552081318.
        Etablissement SIRET 732 829 320 00074.
        Association declaree RNA W751234567.
        Compte IBAN FR76 3000 6000 0112 3456 7890 189 (invalide: FR7630006000011234567890180).
        Cle PGP fingerprint: 0x0123456789ABCDEF0123456789ABCDEF01234567.
        Cle SSH: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
        Position GPS: 48.856614, 2.352222
        Siege social: 12 rue de la Paix 75002 Paris.
        Suivi analytics UA-12345678-1 et G-ABCD1234EF.
        Profil https://example.org/profile.php?id=987654321 et orcid.org/0000-0002-1825-0097.
        """
        ents = raw_extractor.extract_structured_entities(text)
        by_type = {}
        for e in ents:
            by_type.setdefault(e["entity_type"], []).append(e["value_raw"])

        self.assertIn("552081317", by_type.get("type:siren", []))
        self.assertIn("732829320", by_type.get("type:siren", []))
        self.assertNotIn("552081318", by_type.get("type:siren", []))
        self.assertIn("73282932000074", by_type.get("type:siret", []))
        self.assertIn("W751234567", by_type.get("type:rna", []))
        self.assertIn("FR7630006000011234567890189", by_type.get("type:iban", []))
        self.assertNotIn("FR7630006000011234567890180", by_type.get("type:iban", []))
        self.assertTrue(any("0123456789ABCDEF" in v for v in by_type.get("type:pgp_key", [])))
        self.assertTrue(any(v.startswith("ssh-ed25519") for v in by_type.get("type:ssh_key", [])))
        self.assertIn("48.856614,2.352222", by_type.get("type:gps_coord", []))
        self.assertTrue(any("12 rue de la Paix 75002 Paris" in v for v in by_type.get("type:postal_address", [])))
        self.assertIn("UA-12345678-1", by_type.get("type:analytics_id", []))
        self.assertIn("G-ABCD1234EF", by_type.get("type:analytics_id", []))
        self.assertIn("987654321", by_type.get("type:external_uid", []))

    def test_context_score_promotes_near_keyword_and_keeps_far_passive(self):
        filler = " ".join(f"motbanal{i}" for i in range(170))
        doc = (
            "Jean Dupont dirige l'atelier Horizon Numerique a Lyon. "
            + filler
            + " Plus loin on mentionne le projet Satellite Boreal sans rapport direct."
        )
        res = raw_extractor.extract_all_from_document(doc, core_entity="Jean Dupont", is_html=False)
        by_norm = {e["value_norm"]: e for e in res["entities"]}

        near_ent = by_norm.get("horizon numerique")
        far_ent = by_norm.get("satellite boreal")
        self.assertIsNotNone(near_ent)
        self.assertIsNotNone(far_ent)
        self.assertEqual(near_ent["context_score"], 1.00)
        self.assertEqual(near_ent["promoted_to_pivot"], 1)
        self.assertEqual(far_ent["context_score"], 0.20)
        self.assertEqual(far_ent["promoted_to_pivot"], 0)


if __name__ == "__main__":
    unittest.main()
