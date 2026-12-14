"""Deterministic Node smoke test for the source-backed contact review renderer."""

import os
from pathlib import Path
import shutil
import subprocess
import unittest


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
CORE_PATH = HUB_DIR / "static" / "js" / "01-core.js"
RENDERER_PATH = HUB_DIR / "static" / "js" / "07a-investigation-outcome.js"

NODE_HARNESS = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const elements = new Map([
  ['search-contact-results', {hidden: true}],
  ['search-contact-list', {innerHTML: ''}],
  ['search-contact-heading', {textContent: ''}],
  ['search-contact-help', {textContent: ''}],
]);
const document = {getElementById: id => elements.get(id) || null};
const window = {
  location: {href: 'http://localhost:8090/app/page'},
  addEventListener() {},
};
const context = {document, window, URL};
vm.createContext(context);
const coreSource = fs.readFileSync(process.env.CORE_SCRIPT_PATH, 'utf8');
vm.runInContext(coreSource + '\nglobalThis.__testSafeHttpUrl = safeHttpUrl; globalThis.__testHubState = HubState;', context);
context.__testHubState.invId = 'synthetic-review-inv';

const rendererSource = fs.readFileSync(process.env.CONTACT_RENDERER_PATH, 'utf8');
vm.runInContext(rendererSource + '\nglobalThis.__testRenderContactCandidates = renderContactCandidates;', context);

const allowedUrls = [
  ['https://directory.example.invalid/profile/aster-example', 'https://directory.example.invalid/profile/aster-example'],
  ['http://directory.example.invalid/search?q=aster', 'http://directory.example.invalid/search?q=aster'],
  ['/api/vault/tree', 'http://localhost:8090/api/vault/tree'],
  ['./api/vault/tree', 'http://localhost:8090/app/api/vault/tree'],
  ['../api/vault/tree', 'http://localhost:8090/api/vault/tree'],
];
for (const [input, expected] of allowedUrls) {
  assert.equal(context.__testSafeHttpUrl(input), expected, `expected safe URL: ${input}`);
}

const rejectedUrls = [
  'javascript:alert(1)',
  '  JaVaScRiPt:alert(1)',
  'data:text/html,<script>alert(1)</script>',
  'https://user:password@directory.example.invalid/profile',
  'http://[',
  '',
  '   ',
];
for (const input of rejectedUrls) {
  assert.equal(context.__testSafeHttpUrl(input), '', `expected unsafe URL to be rejected: ${input}`);
}

function renderCandidate(sourceUrl) {
  context.__testRenderContactCandidates([{
    candidate_id: 41,
    entity_type: 'type:email',
    value_raw: 'aster.review@contact.invalid',
    value_norm: 'aster.review@contact.invalid',
    identity_match: 'ambiguous',
    review_status: 'pending',
    source_url: sourceUrl,
    engine: 'searxng',
    source: 'searxng',
    title: 'Aster Example — annuaire fictif',
    snippet_ctx: 'Fiche synthétique de revue, sans personne réelle.',
  }], false);
  return elements.get('search-contact-list').innerHTML;
}

const section = elements.get('search-contact-results');
const html = renderCandidate('https://directory.example.invalid/profile/aster-example');
assert.equal(section.hidden, false);
assert.match(html, /Association ambiguë/);
assert.match(html, /href="https:\/\/directory\.example\.invalid\/profile\/aster-example"/);
assert.match(html, /Provenance :/);
assert.match(html, /searxng/);
assert.match(html, /Aster Example/);
assert.match(html, /Fiche synthétique de revue/);
assert.match(html, /data-candidate-id="41"/);
assert.match(html, /data-review-decision="validated"/);
assert.match(html, /data-review-decision="rejected"/);
assert.match(html, /aria-label="Confirmer ce contact/);
assert.match(html, /aria-label="Refuser ce contact/);
assert.match(html, /role="status" aria-live="polite"/);
const reviewButtons = html.match(/<button[^>]*data-action="review-contact"[^>]*>/g) || [];
assert.equal(reviewButtons.length, 2);
assert.ok(reviewButtons.every(button => !/\bdisabled\b/.test(button)));

for (const unsafeSourceUrl of ['javascript:alert(1)', 'data:text/html,<script>alert(1)</script>']) {
  const unsafeHtml = renderCandidate(unsafeSourceUrl);
  assert.doesNotMatch(unsafeHtml, /\bhref=/i, `renderer must not create an active link for ${unsafeSourceUrl}`);
  assert.match(unsafeHtml, /lien non ouvrable/);
}
process.stdout.write('contact renderer runtime contract OK\n');
"""


@unittest.skipUnless(shutil.which("node"), "Node.js is required for this renderer smoke test")
class TestContactRendererRuntime(unittest.TestCase):
    def test_synthetic_candidate_renders_provenance_status_and_review_controls(self):
        env = {
            "PATH": os.environ.get("PATH", ""),
            "CORE_SCRIPT_PATH": str(CORE_PATH),
            "CONTACT_RENDERER_PATH": str(RENDERER_PATH),
        }
        result = subprocess.run(
            ["node", "-e", NODE_HARNESS],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=env,
        )

        self.assertEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self.assertIn("contact renderer runtime contract OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
