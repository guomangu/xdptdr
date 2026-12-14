#!/usr/bin/env python3
"""Run the reviewed synthetic CI allowlist with loopback and temp-DB guards."""

import os
from pathlib import Path
import sys
import tempfile
import unittest

from ci_network_guard import loopback_network_only, temporary_sqlite_only


REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_ROOT = Path(__file__).resolve().parent
SAFE_MODULES = (
    "test_ci_network_guard",
    "test_compose_compat",
    "test_apikeys_configuration",
    "test_control_job_cancellation",
    "test_contact_render_runtime",
    "test_contact_review_journey",
    "test_drawer_focus_runtime",
    "test_build_context_fingerprint",
    "test_build_input_pins",
    "test_identity_search_reliability",
    "test_identity_provider_attribution",
    "test_api_research_scope",
    "test_keyless_cache_security",
    "test_mobile_overflow_runtime",
    "test_modular_ui",
    "test_phase4_storage_security",
    "test_cycle11_archive_verification",
    "test_cycle17_archivebox_proxy",
    "test_phase5_mcp_security",
    "test_error_privacy_contracts",
    "test_phase5_startup_migration",
    "test_cycle9_retention_privacy",
    "test_stack_readiness",
    "test_sentinel_node_pricing",
    "test_ui_journey_contracts",
)


def main():
    sys.path.insert(0, str(TEST_ROOT))
    with tempfile.TemporaryDirectory(prefix="xdptdr-ci-") as temp_dir:
        temp_root = Path(temp_dir).resolve()
        tmp_root = temp_root / "tmp"
        tmp_root.mkdir()
        isolated_data = temp_root / "hub-data"
        isolated_data.mkdir(mode=0o700)

        previous_data_dir = os.environ.get("HUB_DATA_DIR")
        previous_tmpdir = os.environ.get("TMPDIR")
        previous_tempdir = tempfile.tempdir
        previous_proxies = {
            name: os.environ.pop(name)
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
            if name in os.environ
        }
        os.environ["HUB_DATA_DIR"] = str(isolated_data)
        os.environ["TMPDIR"] = str(tmp_root)
        tempfile.tempdir = str(tmp_root)

        try:
            with temporary_sqlite_only(temp_root), loopback_network_only():
                # Import tests only after the guards are installed: module
                # import-time probes must obey the same network/data policy.
                loader = unittest.TestLoader()
                suite = unittest.TestSuite()
                for module_name in SAFE_MODULES:
                    suite.addTests(loader.loadTestsFromName(module_name))
                result = unittest.TextTestRunner(verbosity=2).run(suite)
        finally:
            if previous_data_dir is None:
                os.environ.pop("HUB_DATA_DIR", None)
            else:
                os.environ["HUB_DATA_DIR"] = previous_data_dir
            if previous_tmpdir is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = previous_tmpdir
            tempfile.tempdir = previous_tempdir
            os.environ.update(previous_proxies)

    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
