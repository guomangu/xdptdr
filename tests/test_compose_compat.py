"""Synthetic Compose-provider and readiness-contract checks; never start services."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_COMPAT = REPO_ROOT / "compose_compat.sh"
COMPOSE_FILE = REPO_ROOT / "compose.yml"
SHELL_HARNESS = r"""
source "$COMPAT_HELPER_PATH"
if select_compose_cmd true /synthetic/compose.yml; then
  printf 'RESULT=selected\n'
  printf 'COMMAND=%s\n' "${COMPOSE_CMD[*]}"
else
  printf 'RESULT=rejected\n'
  printf 'ERROR=%s\n' "$COMPOSE_ERROR"
fi
"""


def _service_blocks(text):
    blocks = {}
    current_name = None
    current_lines = []
    for line in text.splitlines():
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)
        if match:
            if current_name is not None:
                blocks[current_name] = "\n".join(current_lines)
            current_name = match.group(1)
            current_lines = []
        elif current_name is not None:
            current_lines.append(line)
    if current_name is not None:
        blocks[current_name] = "\n".join(current_lines)
    return blocks


def _depends_on_conditions(block):
    lines = block.splitlines()
    conditions = {}
    inside = False
    current_service = None
    for line in lines:
        if re.fullmatch(r"    depends_on:\s*", line):
            inside = True
            current_service = None
            continue
        if inside and line.strip() and not line.startswith("      "):
            break
        if not inside:
            continue
        service_match = re.fullmatch(r"      ([A-Za-z0-9_-]+):\s*", line)
        if service_match:
            current_service = service_match.group(1)
            continue
        condition_match = re.fullmatch(r"        condition:\s*([A-Za-z0-9_-]+)\s*", line)
        if condition_match and current_service:
            conditions[current_service] = condition_match.group(1)
    return conditions


def _healthcheck_test(block):
    match = re.search(r"(?ms)^    healthcheck:\n(?P<body>(?:^ {6,}.*(?:\n|$))*)", block)
    if not match:
        return ""
    test_match = re.search(r"(?m)^      test:\s*(.+?)\s*$", match.group("body"))
    return test_match.group(1) if test_match else ""


class ComposeProviderCompatibilityTests(unittest.TestCase):
    def _run_selection(
        self,
        *,
        podman_version="podman version 5.8.0",
        standalone_output="podman-compose version 1.6.0",
        plugin_output="Docker Compose version v2.4.0",
        standalone=True,
        plugin=True,
    ):
        with tempfile.TemporaryDirectory(prefix="synthetic-compose-compat-") as temp_dir:
            root = Path(temp_dir)
            fake_bin = root / "bin"
            fake_bin.mkdir(mode=0o700)
            call_log = root / "probe-calls.log"
            podman = fake_bin / "podman"
            podman.write_text(
                "#!/bin/sh\n"
                "printf 'podman %s\\n' \"$*\" >> \"$SYNTHETIC_COMPOSE_CALL_LOG\"\n"
                "case \"$*\" in\n"
                " '--version') printf '%s\\n' \"$SYNTHETIC_PODMAN_VERSION\" ;;\n"
                " 'compose version')\n"
                "   [ \"$SYNTHETIC_PLUGIN_AVAILABLE\" = true ] || exit 1\n"
                "   printf '%s\\n' \"$SYNTHETIC_PLUGIN_OUTPUT\" ;;\n"
                " *) printf '%s\\n' 'unexpected synthetic podman invocation' >&2; exit 97 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            podman.chmod(0o700)
            if standalone:
                provider = fake_bin / "podman-compose"
                provider.write_text(
                    "#!/bin/sh\n"
                    "printf 'podman-compose %s\\n' \"$*\" >> \"$SYNTHETIC_COMPOSE_CALL_LOG\"\n"
                    "if [ \"$1\" = '--version' ]; then printf '%s\\n' \"$SYNTHETIC_STANDALONE_OUTPUT\"; exit 0; fi\n"
                    "printf '%s\\n' 'unexpected synthetic compose invocation' >&2; exit 97\n",
                    encoding="utf-8",
                )
                provider.chmod(0o700)

            env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "COMPAT_HELPER_PATH": str(COMPOSE_COMPAT),
                "SYNTHETIC_COMPOSE_CALL_LOG": str(call_log),
                "SYNTHETIC_PODMAN_VERSION": podman_version,
                "SYNTHETIC_STANDALONE_OUTPUT": standalone_output,
                "SYNTHETIC_PLUGIN_OUTPUT": plugin_output,
                "SYNTHETIC_PLUGIN_AVAILABLE": "true" if plugin else "false",
            }
            completed = subprocess.run(
                ["/bin/bash", "-c", SHELL_HARNESS],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env=env,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
            calls = call_log.read_text(encoding="utf-8").splitlines() if call_log.exists() else []
            self.assertTrue(all(" up" not in call and " build" not in call for call in calls), calls)
            self.assertTrue(
                all(call in ("podman --version", "podman compose version", "podman-compose --version") for call in calls),
                calls,
            )
            return output, calls

    def test_minimum_podman_and_standalone_provider_are_accepted(self):
        output, calls = self._run_selection(
            podman_version="podman version 4.6.0",
            standalone_output="podman-compose version 1.3.0",
            plugin=False,
        )
        self.assertEqual(output["RESULT"], "selected")
        self.assertEqual(output["COMMAND"], "podman-compose -f /synthetic/compose.yml")
        self.assertIn("podman-compose --version", calls)

    def test_too_old_standalone_falls_back_to_minimum_docker_compose_plugin(self):
        output, calls = self._run_selection(
            podman_version="podman version 5.8.0",
            standalone_output="podman-compose version 1.2.9",
            plugin_output="Docker Compose version v2.0.0",
        )
        self.assertEqual(output["RESULT"], "selected")
        self.assertEqual(output["COMMAND"], "podman compose -f /synthetic/compose.yml")
        self.assertIn("podman-compose --version", calls)
        self.assertIn("podman compose version", calls)

    def test_old_podman_and_unparseable_provider_versions_are_rejected(self):
        old_podman, _ = self._run_selection(
            podman_version="podman version 4.5.9",
            standalone_output="podman-compose version 1.6.0",
            plugin=True,
        )
        self.assertEqual(old_podman["RESULT"], "rejected")
        self.assertIn("Podman >= 4.6.0", old_podman["ERROR"])

        invalid, _ = self._run_selection(
            podman_version="podman version 5.8.0",
            standalone_output="podman-compose version unknown",
            plugin_output="Docker Compose version unknown",
        )
        self.assertEqual(invalid["RESULT"], "rejected")
        self.assertIn("Aucun provider Compose compatible", invalid["ERROR"])


class ComposeReadinessContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = COMPOSE_FILE.read_text(encoding="utf-8")
        cls.services = _service_blocks(cls.text)

    def test_archivebox_requires_tls_certificate_validation(self):
        archivebox = self.services.get("archivebox")
        self.assertIsNotNone(archivebox, "ArchiveBox service is missing from compose.yml")
        self.assertRegex(
            archivebox,
            r"(?m)^      - CHECK_SSL_VALIDITY=True\s*$",
            "ArchiveBox must explicitly validate TLS certificates in Compose",
        )
        self.assertNotRegex(archivebox, r"(?m)^      - CHECK_SSL_VALIDITY=False\s*$")

    def test_shared_network_services_wait_for_healthy_sentinel_and_specific_peers(self):
        for name, block in self.services.items():
            if 'network_mode: "service:sentinel-dvpn"' not in block:
                continue
            with self.subTest(service=name):
                dependencies = _depends_on_conditions(block)
                self.assertEqual(dependencies.get("sentinel-dvpn"), "service_healthy", dependencies)
                if name == "spiderfoot":
                    self.assertEqual(dependencies.get("searxng"), "service_healthy", dependencies)
                if name == "darkweb":
                    self.assertEqual(dependencies.get("osint-tor"), "service_healthy", dependencies)

    def test_sentinel_hub_workers_and_tor_have_targeted_healthchecks(self):
        health_sources = {
            "sentinel-dvpn": ("containers/sentinel/Containerfile", "3845"),
            "spiderfoot": ("containers/spiderfoot/Containerfile", "5001"),
            "searxng": ("compose.yml", "8080"),
            "archivebox": ("compose.yml", "8000"),
            "osint-hub": ("containers/hub/Containerfile", "8090"),
            "socmint-worker": ("containers/socmint/Containerfile", "8091"),
            "headless-renderer": ("containers/renderer/Containerfile", "8092"),
            "doc-forensics": ("containers/forensics/Containerfile", "8093"),
            "osint-tor": ("containers/tor/Containerfile", "9050"),
            "darkweb": ("containers/darkweb/Containerfile", "8094"),
            "netrecon": ("containers/netrecon/Containerfile", "8095"),
        }
        for name, (source, port) in health_sources.items():
            with self.subTest(service=name):
                if source == "compose.yml":
                    definition = self.services.get(name, "")
                    command = _healthcheck_test(definition)
                    self.assertTrue(command, f"{name} compose healthcheck test is missing")
                    self.assertIn(port, command, f"{name} healthcheck should target its local service: {command}")
                else:
                    containerfile = (REPO_ROOT / source).read_text(encoding="utf-8")
                    self.assertRegex(containerfile, r"(?m)^HEALTHCHECK\b")
                    self.assertIn("127.0.0.1", containerfile)
                    self.assertIn(port, containerfile, f"{name} healthcheck should target local port {port}")


if __name__ == "__main__":
    unittest.main()
