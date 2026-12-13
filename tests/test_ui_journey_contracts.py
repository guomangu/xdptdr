"""Static UI journey/accessibility contracts when browser automation is unavailable."""

from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"

SYNTHETIC_CONTACTS = (
    {
        "identity_match": "name_match",
        "source": "searxng",
        "source_url": "https://directory.example.invalid/profile/aster-example",
        "engine": "synthetic-engine",
        "title": "Aster Example — annuaire fictif",
        "snippet_ctx": "Fiche de test fictive.",
    },
    {
        "identity_match": "ambiguous",
        "source": "searxng",
        "source_url": "https://directory.example.invalid/profile/aster-only",
        "engine": "synthetic-engine",
        "title": "Aster — annuaire fictif",
        "snippet_ctx": "Nom partiel dans une fiche fictive.",
    },
)


class _IdCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.by_id = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        element_id = attributes.get("id")
        if element_id:
            self.by_id[element_id] = (tag, attributes)


class TestUIJourneyContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index_html = (HUB_DIR / "index.html").read_text(encoding="utf-8")
        cls.js_files = sorted((HUB_DIR / "static" / "js").glob("*.js"))
        cls.css_files = sorted((HUB_DIR / "static" / "css").glob("*.css"))
        cls.js = "\n".join(path.read_text(encoding="utf-8") for path in cls.js_files)
        cls.css = "\n".join(path.read_text(encoding="utf-8") for path in cls.css_files)
        parser = _IdCollector()
        parser.feed(cls.index_html)
        cls.elements = parser.by_id

    def test_synthetic_confirmed_and_ambiguous_contact_fixtures_are_safe(self):
        self.assertEqual([item["identity_match"] for item in SYNTHETIC_CONTACTS], ["name_match", "ambiguous"])
        for item in SYNTHETIC_CONTACTS:
            self.assertTrue(item["source_url"].startswith("https://directory.example.invalid/"))
            self.assertEqual(item["source"], "searxng")
            self.assertEqual(item["engine"], "synthetic-engine")

    def test_search_input_toggles_and_submit_support_accessible_keyboard_use(self):
        self.assertIn("flux-input", self.elements)
        _, search_input = self.elements["flux-input"]
        self.assertTrue(search_input.get("aria-label", "").strip())
        self.assertIn("Enter", search_input.get("onkeydown", "") + self.js)
        self.assertIn("ArrowDown", search_input.get("onkeydown", "") + self.js)
        self.assertIn("fluxInputEnter", self.js)

        for toggle_id, controlled_id in (
            ("btn-toggle-meta-fields", "inv-search-meta-fields"),
            ("btn-toggle-engines", "engine-drawer"),
        ):
            self.assertIn(toggle_id, self.elements)
            _, toggle = self.elements[toggle_id]
            self.assertEqual(toggle.get("aria-controls"), controlled_id)
            self.assertIn(toggle.get("aria-expanded"), ("true", "false"))
        self.assertIn("btn-flux-complete", self.elements)

    def test_search_status_and_contacts_expose_live_identity_provenance(self):
        self.assertIn("search-outcome-summary", self.elements)
        _, status = self.elements["search-outcome-summary"]
        self.assertEqual(status.get("role"), "status")
        self.assertEqual(status.get("aria-live"), "polite")

        self.assertIn("search-contact-results", self.elements)
        for contract in (
            "identity_match",
            "name_match",
            "ambiguous",
            "search_status",
            "engine_status",
            "enrichment_status",
            "identity_status",
            "source_url",
            "source",
            "engine",
            "title",
            "snippet_ctx",
        ):
            self.assertIn(contract, self.js)

    def test_triage_validate_reject_and_source_citation_are_connected(self):
        self.assertIn("triageValidate", self.js)
        self.assertIn("triageReject", self.js)
        self.assertIn("triage_set", self.js)
        self.assertIn("validated", self.js)
        self.assertIn("rejected", self.js)
        self.assertIn("sourceUrl", self.js)
        self.assertIn("citation", self.js)
        self.assertRegex(self.js, re.compile(r"aria-label[^\n]{0,120}(?:valider|refuser|triage)", re.IGNORECASE))

    def test_partial_dossier_deletion_announces_retained_data_accessibly(self):
        self.assertIn("toast", self.elements)
        _, toast = self.elements["toast"]
        self.assertEqual(toast.get("role"), "status")
        self.assertEqual(toast.get("aria-live"), "polite")
        self.assertEqual(toast.get("aria-atomic"), "true")

        delete_script = (HUB_DIR / "static" / "js" / "03-dossiers-tools.js").read_text(encoding="utf-8")
        self.assertIn("res.complete === false || res.partial === true", delete_script)
        self.assertIn("toast(partialDossierDeleteNotice(res), 10000)", delete_script)
        self.assertIn("Dossier supprimé localement, mais la purge est partielle", delete_script)
        self.assertIn("retained_external_archives", delete_script)
        self.assertIn("retained_shared_snapshots", delete_script)
        self.assertIn("Dossier supprimé.", delete_script)

    def test_closed_drawer_is_inert_and_delete_focuses_visible_heading(self):
        drawer = self.elements["drawer"][1]
        self.assertIn("inert", drawer)
        self.assertIn("removeAttribute('inert')", self.js)
        self.assertIn("setAttribute('inert', '')", self.js)
        self.assertIn('id="dossiers-title" tabindex="-1"', self.js)
        self.assertIn("focusDossierDeleteResult()", self.js)
        self.assertIn("document.getElementById('toast')", self.js)

    def test_operations_module_loads_after_dossiers_before_runtime_handlers(self):
        scripts = re.findall(r'<script\s+src="/static/js/([^"]+)"', self.index_html)
        self.assertLess(scripts.index("03-dossiers-tools.js"), scripts.index("03c-operations-tools.js"))
        self.assertLess(scripts.index("03c-operations-tools.js"), scripts.index("03b-quick-tools.js"))
        self.assertLess(scripts.index("03b-quick-tools.js"), scripts.index("11-events-init.js"))
        operations = (HUB_DIR / "static" / "js" / "03c-operations-tools.js").read_text(encoding="utf-8")
        self.assertIn("function renderToolsCards()", operations)
        self.assertIn("async function archiveOneUrl(", operations)
        self.assertIn("async function triggerAutoPivot(", operations)
        self.assertIn("async function runWebCheck(", operations)

    def test_save_resume_and_stop_controls_have_existing_actions(self):
        self.assertIn("btn-save-dossier", self.elements)
        self.assertIn("btn-stop-live-scan", self.elements)
        self.assertIn("saveDossierNow", self.js)
        self.assertIn("/api/investigations/save-now", self.js)
        self.assertIn("reattachInvestigation", self.js)
        self.assertIn("/api/investigate/status", self.js)
        self.assertIn("stopLiveScan", self.js)
        self.assertIn("/api/spiderfoot/stop", self.js)

    def test_mobile_focus_and_reduced_motion_contracts_are_present(self):
        self.assertRegex(self.index_html, r'<meta\s+name="viewport"\s+content="width=device-width')
        self.assertRegex(
            self.css,
            r"@media\s*\(max-width:\s*\d+px\)[\s\S]{0,400}\.triage-grid[\s\S]{0,120}grid-template-columns:\s*1fr",
        )
        self.assertIn(":focus-visible", self.css)
        self.assertRegex(self.css, r"@media\s*\(prefers-reduced-motion:\s*reduce\)")
        self.assertRegex(self.css, r"prefers-reduced-motion:[\s\S]{0,500}(?:animation|transition|scroll-behavior)")

    def test_mobile_dossier_actions_are_constrained_and_remain_visible(self):
        layout_css = (HUB_DIR / "static" / "css" / "02-layout.css").read_text(encoding="utf-8")
        mobile_rules = re.search(r"@media\s*\(max-width:\s*767px\)\s*\{([\s\S]*?)\n\s*\}", layout_css)
        self.assertIsNotNone(mobile_rules)
        rules = mobile_rules.group(1)
        self.assertRegex(rules, r"\.dossier-card[^{}]*\{[^}]*min-width:\s*0[^}]*max-width:\s*100%")
        self.assertRegex(rules, r"\.dossier-head\s*\{[^}]*flex-direction:\s*column")
        self.assertRegex(rules, r"\.dossier-actions\s*\{[^}]*width:\s*100%[^}]*flex-wrap:\s*wrap")
        self.assertRegex(rules, r"\.dossier-actions\s*\{[^}]*min-width:\s*0")
        self.assertRegex(rules, r"\.dossier-actions\s*>\s*button\s*\{[^}]*min-height:\s*44px")
        self.assertNotRegex(rules, r"\.dossier-actions\s*\{[^}]*display:\s*none")


if __name__ == "__main__":
    unittest.main()
