"""Synthetic host-side readiness tests; never invoke Podman or Compose."""

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
HELPER_PATH = REPO_ROOT / "stack_readiness.sh"
STACK_PATH = REPO_ROOT / "osint-stack.sh"


class HubReadinessHelperTests(unittest.TestCase):
    def _run_helper(self, shell_body, *, env=None):
        command = f"source {shlex.quote(str(HELPER_PATH))}\n{shell_body}"
        child_env = os.environ.copy()
        for name in (
            "HUB_READY_TIMEOUT_SECONDS",
            "HUB_READY_POLL_INTERVAL_SECONDS",
            "HUB_PORT",
            "READINESS_CALL_LOG",
        ):
            child_env.pop(name, None)
        child_env.update(env or {})
        return subprocess.run(
            ["bash", "-c", command],
            cwd=REPO_ROOT,
            env=child_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )

    def test_wait_retries_until_loopback_hub_is_ready_without_leaking_probe_output(self):
        with tempfile.TemporaryDirectory(prefix="stack-ready-") as temp_dir:
            call_log = Path(temp_dir) / "calls.log"
            result = self._run_helper(
                """
                SECONDS=0
                curl() {
                  printf '%s\\n' "$*" >> "$READINESS_CALL_LOG"
                  local call_lines=()
                  mapfile -t call_lines < "$READINESS_CALL_LOG"
                  printf '%s\\n' 'SYNTHETIC_RESPONSE_SECRET' >&2
                  printf '%s\\n' 'SYNTHETIC_CURL_DIAGNOSTIC' >&2
                  if (( ${#call_lines[@]} < 3 )); then return 7; fi
                  printf '200'
                  return 0
                }
                sleep() { SECONDS=$((SECONDS + 1)); }
                wait_for_hub_ready 8090
                """,
                env={
                    "HUB_READY_TIMEOUT_SECONDS": "5",
                    "HUB_READY_POLL_INTERVAL_SECONDS": "1",
                    "READINESS_CALL_LOG": str(call_log),
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("SYNTHETIC_RESPONSE_SECRET", result.stdout + result.stderr)
            self.assertNotIn("SYNTHETIC_CURL_DIAGNOSTIC", result.stdout + result.stderr)
            calls = call_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 3, calls)
            self.assertTrue(all("http://127.0.0.1:8090/" in line for line in calls), calls)
            self.assertTrue(all(any(option in line for option in ("--output /dev/null", "-o /dev/null", "--output=/dev/null")) for line in calls), calls)
            self.assertFalse(any("http://" in line and "127.0.0.1" not in line for line in calls), calls)
            for call in calls:
                match = re.search(r"--max-time\s+(\d+)", call)
                self.assertIsNotNone(match, call)
                self.assertGreaterEqual(int(match.group(1)), 1, call)
                self.assertLessEqual(int(match.group(1)), 5, call)

    def test_timeout_is_bounded_actionable_and_keeps_probe_details_private(self):
        with tempfile.TemporaryDirectory(prefix="stack-ready-timeout-") as temp_dir:
            call_log = Path(temp_dir) / "calls.log"
            result = self._run_helper(
                """
                SECONDS=0
                curl() {
                  printf '%s\\n' "$*" >> "$READINESS_CALL_LOG"
                  printf '%s\\n' 'SYNTHETIC_RESPONSE_SECRET' >&2
                  printf '%s\\n' 'SYNTHETIC_CURL_DIAGNOSTIC' >&2
                  return 7
                }
                sleep() { SECONDS=$((SECONDS + 1)); }
                wait_for_hub_ready 8090
                """,
                env={
                    "HUB_READY_TIMEOUT_SECONDS": "3",
                    "HUB_READY_POLL_INTERVAL_SECONDS": "1",
                    "READINESS_CALL_LOG": str(call_log),
                },
            )
            self.assertNotEqual(result.returncode, 0)
            output = result.stdout + result.stderr
            self.assertIn("127.0.0.1:8090", output)
            self.assertIn("./osint-stack.sh status", output)
            self.assertIn("./osint-stack.sh logs osint-hub", output)
            self.assertRegex(output, r"(?i)conteneurs? restent (?:démarrés|actifs)")
            self.assertRegex(output, r"(?i)(3|trois).*(s|sec|seconde)")
            self.assertNotIn("SYNTHETIC_RESPONSE_SECRET", output)
            self.assertNotIn("SYNTHETIC_CURL_DIAGNOSTIC", output)
            calls = call_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(calls), 3, calls)
            for call in calls:
                match = re.search(r"--max-time\s+(\d+)", call)
                self.assertIsNotNone(match, call)
                self.assertGreaterEqual(int(match.group(1)), 1, call)
                self.assertLessEqual(int(match.group(1)), 3, call)

    def test_invalid_timeout_interval_and_port_are_rejected(self):
        cases = (
            ({"HUB_READY_TIMEOUT_SECONDS": "0"}, "timeout below minimum"),
            ({"HUB_READY_TIMEOUT_SECONDS": "901"}, "timeout above maximum"),
            ({"HUB_READY_TIMEOUT_SECONDS": "1.5"}, "non-integer timeout"),
            ({"HUB_READY_POLL_INTERVAL_SECONDS": "0"}, "poll interval below minimum"),
            ({"HUB_READY_POLL_INTERVAL_SECONDS": "11"}, "poll interval above maximum"),
            ({"HUB_PORT": "8090;touch /tmp/not-allowed"}, "non-numeric host port"),
            ({"HUB_PORT": "65536"}, "host port above maximum"),
        )
        for overrides, label in cases:
            with self.subTest(config=label):
                env = {
                    "HUB_READY_TIMEOUT_SECONDS": "120",
                    "HUB_READY_POLL_INTERVAL_SECONDS": "2",
                    "HUB_PORT": "8090",
                    **overrides,
                }
                result = self._run_helper("validate_hub_ready_config", env=env)
                self.assertNotEqual(result.returncode, 0, (label, result.stdout, result.stderr))


class StackStartupOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = STACK_PATH.read_text(encoding="utf-8")

    def _function_body(self, name):
        definitions = list(re.finditer(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)\(\)\s*\{", self.script))
        for index, match in enumerate(definitions):
            if match.group(1) != name:
                continue
            end = definitions[index + 1].start() if index + 1 < len(definitions) else len(self.script)
            return self.script[match.start():end]
        self.fail(f"shell function {name} not found")

    def test_up_and_update_wait_before_printing_urls(self):
        for name in ("cmd_up", "cmd_update"):
            with self.subTest(command=name):
                body = self._function_body(name)
                start_index = body.find("up -d")
                ready_index = body.find("wait_for_hub_ready")
                urls_index = body.find("print_urls")
                self.assertGreaterEqual(start_index, 0, body)
                self.assertGreater(ready_index, start_index, body)
                self.assertGreater(urls_index, ready_index, body)
                after_wait = body[ready_index:]
                self.assertNotRegex(after_wait, r'(?m)^\s*cmd_down\b')
                self.assertNotIn('"${COMPOSE_CMD[@]}" down', after_wait)

    def test_restart_reuses_up_readiness_path(self):
        self.assertRegex(self._function_body("cmd_restart"), r"(?m)^\s*cmd_up\s*$")


if __name__ == "__main__":
    unittest.main()
