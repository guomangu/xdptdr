"""Synthetic regression tests for osint-stack.sh build input fingerprints."""

from pathlib import Path
import re
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
STACK_SCRIPT = REPO_ROOT / "osint-stack.sh"


def _fingerprint_function():
    source = STACK_SCRIPT.read_text(encoding="utf-8")
    match = re.search(
        r"(?ms)^build_context_fingerprint\(\) \{\n.*?^\}",
        source,
    )
    if not match:
        raise AssertionError("could not extract build_context_fingerprint()")
    return match.group(0)


class BuildContextFingerprintTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="synthetic-build-context-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.context = self.root / "context"
        self.context.mkdir()
        (self.context / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        (self.context / "nested").mkdir()
        (self.context / "nested" / "payload.txt").write_text("alpha\n", encoding="utf-8")
        (self.context / "Dockerfile").chmod(0o644)
        (self.context / "nested").chmod(0o755)
        (self.context / "nested" / "payload.txt").chmod(0o644)

    def _fingerprint(self):
        function = _fingerprint_function()
        completed = subprocess.run(
            ["bash", "-c", function + '\nbuild_context_fingerprint "$1"', "fingerprint-test", str(self.context)],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        value = completed.stdout.strip()
        self.assertRegex(value, r"^[0-9a-f]{64}$")
        return value

    def test_hash_is_repeatable_for_unchanged_tree(self):
        self.assertEqual(self._fingerprint(), self._fingerprint())

    def test_content_changes_invalidate_hash(self):
        before = self._fingerprint()
        (self.context / "nested" / "payload.txt").write_text("beta\n", encoding="utf-8")
        self.assertNotEqual(before, self._fingerprint())

    def test_file_mode_changes_invalidate_hash(self):
        path = self.context / "nested" / "payload.txt"
        before = self._fingerprint()
        path.chmod(0o600)
        self.assertNotEqual(before, self._fingerprint())

    def test_directory_mode_changes_invalidate_hash(self):
        path = self.context / "nested"
        before = self._fingerprint()
        path.chmod(0o700)
        self.assertNotEqual(before, self._fingerprint())

    def test_symlink_target_changes_invalidate_hash(self):
        (self.context / "target-a").write_text("synthetic A\n", encoding="utf-8")
        (self.context / "target-b").write_text("synthetic B\n", encoding="utf-8")
        link = self.context / "current"
        link.symlink_to("target-a")
        before = self._fingerprint()
        link.unlink()
        link.symlink_to("target-b")
        self.assertNotEqual(before, self._fingerprint())


if __name__ == "__main__":
    unittest.main()
