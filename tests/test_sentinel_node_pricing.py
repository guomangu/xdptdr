"""Synthetic, offline tests for Sentinel's free-node listing contract."""

import importlib
import json
from pathlib import Path
import sys
import unittest
from unittest import mock


SENTINEL_DIR = Path(__file__).resolve().parent.parent / "containers" / "sentinel"
if str(SENTINEL_DIR) not in sys.path:
    sys.path.insert(0, str(SENTINEL_DIR))

webui = importlib.import_module("webui")


def node(address, gigabyte_prices=None, hourly_prices=None, *, include_prices=True):
    """Return a synthetic dvpncli item; deliberately uses no real endpoints."""
    value = {
        "address": address,
        "remote_addrs": ["vpn.synthetic.invalid:1194"],
    }
    if include_prices:
        if gigabyte_prices is not None:
            value["gigabyte_prices"] = gigabyte_prices
        if hourly_prices is not None:
            value["hourly_prices"] = hourly_prices
    return {"node": value}


def price(value, denom="udvpn"):
    return {"base_value": value, "denom": denom}


class SentinelNodePricingTests(unittest.TestCase):
    def setUp(self):
        self.run_cmd = mock.patch.object(webui, "run_cmd")
        self.mock_run_cmd = self.run_cmd.start()
        self.addCleanup(self.run_cmd.stop)

    @staticmethod
    def page(items):
        return {"ok": True, "code": 0, "stdout": json.dumps({"items": items}), "stderr": ""}

    @staticmethod
    def error(message="synthetic page error"):
        return {"ok": False, "code": 1, "stdout": "", "stderr": message}

    def use_pages(self, by_offset):
        calls = []

        def fake_run_cmd(args, timeout=15):
            args = list(args)
            calls.append(args)
            self.assertIn("--page.limit", args)
            limit = int(args[args.index("--page.limit") + 1])
            offset = int(args[args.index("--page.offset") + 1]) if "--page.offset" in args else 0
            self.assertEqual(limit, 10, "Sentinel queries must use bounded pages of ten")
            return by_offset.get(offset, self.page([]))

        self.mock_run_cmd.side_effect = fake_run_cmd
        return calls

    @staticmethod
    def offsets(calls):
        return [
            int(args[args.index("--page.offset") + 1]) if "--page.offset" in args else 0
            for args in calls
        ]

    def test_explicit_zero_gigabyte_price_is_listed_as_free(self):
        calls = self.use_pages({0: self.page([node("free-gb.synthetic.invalid", [price("0.00")], [])])})

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertIn("free-gb.synthetic.invalid", result["output"])
        self.assertEqual(self.offsets(calls), [0])

    def test_explicit_zero_hourly_price_is_listed_as_free(self):
        self.use_pages({0: self.page([node("free-hour.synthetic.invalid", [], [price("0")])])})

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertIn("free-hour.synthetic.invalid", result["output"])

    def test_paid_hourly_only_node_is_not_mistaken_for_free(self):
        self.use_pages({0: self.page([node("paid-hour.synthetic.invalid", [], [price("0.25")])])})

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "no_verified_free_nodes")
        self.assertNotIn("paid-hour.synthetic.invalid", result["output"])

    def test_missing_or_unreadable_prices_are_unknown_not_free(self):
        self.use_pages({
            0: self.page([
                node("missing-price.synthetic.invalid", include_prices=False),
                node("empty-prices.synthetic.invalid", [], []),
                node("missing-hourly-schedule.synthetic.invalid", [price("0")], None),
                node("missing-gigabyte-schedule.synthetic.invalid", None, [price("0")]),
                node("invalid-price.synthetic.invalid", [price("not-a-number")], []),
                node("missing-value.synthetic.invalid", [{"denom": "udvpn"}], []),
            ])
        })

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "no_verified_free_nodes")
        for address in (
            "missing-price.synthetic.invalid",
            "empty-prices.synthetic.invalid",
            "missing-hourly-schedule.synthetic.invalid",
            "missing-gigabyte-schedule.synthetic.invalid",
            "invalid-price.synthetic.invalid",
            "missing-value.synthetic.invalid",
        ):
            self.assertNotIn(address, result["output"])

    def test_all_gigabyte_and_hourly_prices_must_be_zero(self):
        self.use_pages({
            0: self.page([
                node("paid-hourly-plus-free-gb.synthetic.invalid", [price("0")], [price("0.1")]),
                node("paid-gb-plus-free-hour.synthetic.invalid", [price("0.1")], [price("0")]),
                node("fully-zero.synthetic.invalid", [price("0")], [price("0.00")]),
            ])
        })

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertIn("fully-zero.synthetic.invalid", result["output"])
        self.assertNotIn("paid-hourly-plus-free-gb.synthetic.invalid", result["output"])
        self.assertNotIn("paid-gb-plus-free-hour.synthetic.invalid", result["output"])

    def test_paginates_in_pages_of_ten_to_find_free_node_after_first_page(self):
        paid = [node(f"paid-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        calls = self.use_pages({
            0: self.page(paid),
            10: self.page([node("later-free.synthetic.invalid", [price("0")], [])]),
        })

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertIn("later-free.synthetic.invalid", result["output"])
        self.assertEqual(self.offsets(calls), [0, 10])
        self.assertEqual(len(calls), 2)

    def test_no_verified_free_node_never_discloses_paid_or_unknown_nodes(self):
        paid_pages = {
            offset: self.page([
                node(f"paid-{offset + i:03d}.synthetic.invalid", [price("1")], [])
                for i in range(10)
            ])
            for offset in range(0, 100, 10)
        }
        paid_pages[90] = self.page([
            node(f"paid-{i:03d}.synthetic.invalid", [price("1")], [])
            for i in range(90, 99)
        ] + [node("unknown-final.synthetic.invalid", include_prices=False)])
        calls = self.use_pages(paid_pages)

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "no_verified_free_nodes")
        for address in ("paid-000.synthetic.invalid", "paid-099.synthetic.invalid", "unknown-final.synthetic.invalid"):
            self.assertNotIn(address, result["output"])
        self.assertEqual(self.offsets(calls), list(range(0, 100, 10)))
        self.assertLessEqual(max(self.offsets(calls)), 90)

    def test_page_error_fails_closed_without_any_node_rows(self):
        raw_error = "synthetic failure for node.synthetic.invalid with token synthetic-secret-marker"
        calls = self.use_pages({
            0: self.page([node("paid-first.synthetic.invalid", [price("1")], []) for _ in range(10)]),
            10: self.error(raw_error),
        })

        result = webui.query_nodes(free_only=True)

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "command_failed")
        self.assertNotIn("paid-first.synthetic.invalid", result["output"])
        self.assertNotIn("node.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])
        self.assertEqual(self.offsets(calls), [0, 10])

    def test_non_json_stdout_is_reported_without_echoing_raw_output(self):
        raw_output = "synthetic CLI log: node.synthetic.invalid token=synthetic-secret-marker"
        self.use_pages({
            0: {"ok": True, "code": 0, "stdout": raw_output, "stderr": ""},
        })

        result = webui.query_nodes(free_only=True)

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "json_missing")
        self.assertNotIn("node.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])

    def test_info_log_prefix_without_json_is_reported_without_echoing_log(self):
        raw_output = "[INFO] RPC response omitted JSON for node.synthetic.invalid token=synthetic-secret-marker"
        self.use_pages({
            0: {"ok": True, "code": 0, "stdout": raw_output, "stderr": ""},
        })

        result = webui.query_nodes(free_only=True)

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "json_missing")
        self.assertNotIn("[INFO]", result["output"])
        self.assertNotIn("node.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])

    def test_malformed_page_json_fails_closed_without_node_rows(self):
        raw_output = '{"items": ["node.synthetic.invalid", "synthetic-secret-marker"'
        calls = self.use_pages({
            0: {"ok": True, "code": 0, "stdout": raw_output, "stderr": ""},
        })

        result = webui.query_nodes(free_only=True)

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "json_invalid")
        self.assertNotIn("node.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])
        self.assertEqual(self.offsets(calls), [0])

    def test_unexpected_json_schema_fails_closed_without_echoing_raw_output(self):
        raw_output = json.dumps({
            "nodes": [{"address": "node.synthetic.invalid"}],
            "token": "synthetic-secret-marker",
        })
        self.use_pages({
            0: {"ok": True, "code": 0, "stdout": raw_output, "stderr": ""},
        })

        result = webui.query_nodes(free_only=True)

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "schema_invalid")
        self.assertNotIn("node.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])

    def test_scan_is_bounded_to_one_hundred_nodes(self):
        pages = {
            offset: self.page([
                node(f"paid-{offset + i:03d}.synthetic.invalid", [price("1")], [])
                for i in range(10)
            ])
            for offset in range(0, 100, 10)
        }
        calls = self.use_pages(pages)

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "no_verified_free_nodes")
        self.assertEqual(self.offsets(calls), list(range(0, 100, 10)))
        self.assertEqual(len(calls), 10)
        self.assertTrue(all(int(a[a.index("--page.limit") + 1]) == 10 for a in calls))

    def test_free_only_false_lists_gigabyte_and_hourly_prices_without_free_filter(self):
        calls = self.use_pages({
            0: self.page([
                node("paid-all-prices.synthetic.invalid", [price("2.5")], [price("0.75")]),
                node("unknown-prices-visible.synthetic.invalid", include_prices=False),
            ])
        })

        result = webui.query_nodes(free_only=False)

        self.assertTrue(result["ok"])
        self.assertIn("paid-all-prices.synthetic.invalid", result["output"])
        self.assertIn("2.5", result["output"])
        self.assertIn("0.75", result["output"])
        self.assertIn("GB", result["output"])
        self.assertTrue(any(label in result["output"].lower() for label in ("/h", "hour", "heure")))
        self.assertIn("unknown-prices-visible.synthetic.invalid", result["output"])
        self.assertEqual(self.offsets(calls), [0])


if __name__ == "__main__":
    unittest.main()
