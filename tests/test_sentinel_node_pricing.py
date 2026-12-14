"""Synthetic, offline tests for Sentinel's REST free-node listing contract."""

import base64
import importlib
import gzip
import io
import json
from email.message import Message
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request
from unittest import mock


SENTINEL_DIR = Path(__file__).resolve().parent.parent / "containers" / "sentinel"
if str(SENTINEL_DIR) not in sys.path:
    sys.path.insert(0, str(SENTINEL_DIR))

webui = importlib.import_module("webui")


DOCUMENTED_LCD_HOSTS = (
    "lcd.sentinel.co",
    "api-sentinel.busurnode.com",
    "api.sentinel.validatus.com",
    "sentinel-rest.publicnode.com",
    "sentinel-api.polkachu.com",
    "api.sentineldao.com",
)


class FakeResponse(io.BytesIO):
    """Minimal urllib response carrying only synthetic fixture data."""

    def __init__(self, payload, *, url=None, content_type="application/json", status=200):
        if isinstance(payload, (dict, list)):
            body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = bytes(payload)
        super().__init__(body)
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self._url = url

    def geturl(self):
        return self._url


class FakeOpener:
    """Deterministic opener fake; it never creates a socket."""

    def __init__(self):
        self.calls = []
        self.responses = []

    def open(self, request, timeout=0):
        self.calls.append((request, timeout))
        if not self.responses:
            raise AssertionError("Unexpected HTTP attempt with no queued fixture")
        response = self.responses.pop(0)
        if callable(response):
            response = response(request, timeout)
        if isinstance(response, BaseException):
            # HTTPError is also a file-like response and warns if its body is
            # left open. query_nodes deliberately does not inspect error
            # bodies, so close the synthetic response before raising it.
            if isinstance(response, HTTPError):
                response.close()
            raise response
        if isinstance(response, FakeResponse):
            # Normal fixtures inherit the requested URL including pagination
            # parameters. An explicitly supplied URL remains available to
            # model a redirect destination in isolation.
            if response._url is None:
                response._url = request.full_url
            return response
        return FakeResponse(response, url=request.full_url)


def node(address, gigabyte_prices=None, hourly_prices=None, *, include_prices=True):
    """Return a synthetic direct REST node; never wraps it in a CLI `node` key."""
    value = {
        "address": address,
        "remote_addrs": ["vpn.synthetic.invalid:1194"],
    }
    if include_prices:
        if gigabyte_prices is not None:
            value["gigabyte_prices"] = gigabyte_prices
        if hourly_prices is not None:
            value["hourly_prices"] = hourly_prices
    return value


def price(value, denom="udvpn"):
    return {"base_value": str(value), "denom": denom, "quote_value": str(value)}


def gateway_error_envelope():
    return {
        "cloudflare_error": True,
        "error_code": 524,
        "error_category": "origin",
        "error_name": "synthetic origin timeout",
        "ray_id": "synthetic-gateway-ray-id",
        "retryable": True,
    }


class SentinelNodePricingTests(unittest.TestCase):
    def setUp(self):
        self.fake_opener = FakeOpener()
        self.opener_patch = mock.patch.object(webui, "DIRECT_OPENER", self.fake_opener)
        self.opener_patch.start()
        self.addCleanup(self.opener_patch.stop)

    @staticmethod
    def page(nodes, *, next_key="", total=None, include_next_key=True, include_total=True):
        pagination = {}
        if include_total:
            pagination["total"] = str(total if total is not None else len(nodes))
        if include_next_key:
            pagination["next_key"] = next_key
        return {"nodes": nodes, "pagination": pagination}

    def full_free_pages(
        self, prefix, *, total=200, first_page=0, include_next_keys=True, include_total=True
    ):
        pages = []
        for page_index in range(first_page, first_page + 10):
            items = [
                node(
                    f"{prefix}-{page_index * 10 + item_index:03d}.synthetic.invalid",
                    [price("0")],
                    [price("0")],
                )
                for item_index in range(10)
            ]
            next_key = f"synthetic-{prefix}-page-{page_index + 1}" if include_next_keys else ""
            pages.append(self.page(
                items,
                next_key=next_key,
                total=total,
                include_total=include_total,
            ))
        return pages

    def assert_cursor_error(self, result, *, status):
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], status)
        self.assertEqual(result["error"], "Curseur invalide ou expiré." if status == "invalid_cursor" else "Impossible de lire la liste des nœuds Sentinel.")
        self.assertEqual(result.get("output"), result["error"])
        if status == "invalid_cursor":
            self.assertNotIn("error_kind", result)
        for field in (
            "nodes_checked",
            "verified_free_node_count",
            "unknown_price_count",
            "truncated",
            "next_cursor",
        ):
            self.assertNotIn(field, result)

    def assert_page_error(self, result, *, error_kind, sensitive_values=()):
        self.assertEqual(set(result), {"ok", "status", "error_kind", "error", "output"})
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], error_kind)
        self.assertEqual(result["error"], "Impossible de lire la liste des nœuds Sentinel.")
        self.assertEqual(result.get("output"), result["error"])
        for field in (
            "nodes_checked",
            "verified_free_node_count",
            "unknown_price_count",
            "truncated",
            "next_cursor",
            "nodes",
            "address",
            "remote_addrs",
        ):
            self.assertNotIn(field, result)
        encoded_result = json.dumps(result)
        for value in sensitive_values:
            self.assertNotIn(value, encoded_result)

    @staticmethod
    def http_error(status=503, marker="synthetic HTTP body with node.secret.invalid"):
        def make_error(request, _timeout):
            headers = Message()
            headers["Content-Type"] = "text/plain"
            return HTTPError(request.full_url, status, "synthetic failure", headers, io.BytesIO(marker.encode()))
        return make_error

    def use_responses(self, *responses):
        self.fake_opener.responses = list(responses)
        return self.fake_opener.calls

    @staticmethod
    def request_info(call):
        request, timeout = call
        parsed = urlsplit(request.full_url if hasattr(request, "full_url") else str(request))
        return parsed, parse_qs(parsed.query, keep_blank_values=True), timeout

    def assert_bounded_request(self, call, *, limit=10):
        parsed, query, timeout = self.request_info(call)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.path, "/sentinel/node/v3/nodes")
        self.assertEqual(query.get("status"), ["1"])
        self.assertEqual(query.get("pagination.limit"), [str(limit)])
        self.assertNotIn("pagination.count_total", query)
        self.assertLessEqual(timeout, 10)
        return parsed, query

    def test_explicit_zero_gigabyte_price_is_listed_as_free(self):
        calls = self.use_responses(self.page([
            node("free-gb.synthetic.invalid", [price("0.00")], [])
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertIn("free-gb.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 1)
        _, query = self.assert_bounded_request(calls[0])
        self.assertEqual(query.get("pagination.offset"), ["0"])

    def test_explicit_zero_hourly_price_is_listed_as_free(self):
        self.use_responses(self.page([
            node("free-hour.synthetic.invalid", [], [price("0")])
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertIn("free-hour.synthetic.invalid", result["output"])

    def test_paid_hourly_only_node_is_not_mistaken_for_free(self):
        self.use_responses(self.page([
            node("paid-hour.synthetic.invalid", [], [price("0.25")])
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "no_verified_free_nodes")
        self.assertNotIn("paid-hour.synthetic.invalid", result["output"])

    def test_missing_or_unreadable_prices_are_unknown_not_free(self):
        self.use_responses(self.page([
            node("missing-price.synthetic.invalid", include_prices=False),
            node("empty-prices.synthetic.invalid", [], []),
            node("missing-hourly-schedule.synthetic.invalid", [price("0")], None),
            node("missing-gigabyte-schedule.synthetic.invalid", None, [price("0")]),
            node("invalid-price.synthetic.invalid", [price("not-a-number")], []),
            node("missing-value.synthetic.invalid", [{"denom": "udvpn", "quote_value": "0"}], []),
            node("missing-denom.synthetic.invalid", [{"base_value": "0", "quote_value": "0"}], []),
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "no_verified_free_nodes")
        for address in (
            "missing-price.synthetic.invalid",
            "empty-prices.synthetic.invalid",
            "missing-hourly-schedule.synthetic.invalid",
            "missing-gigabyte-schedule.synthetic.invalid",
            "invalid-price.synthetic.invalid",
            "missing-value.synthetic.invalid",
            "missing-denom.synthetic.invalid",
        ):
            self.assertNotIn(address, result["output"])

    def test_all_gigabyte_and_hourly_prices_must_be_zero(self):
        self.use_responses(self.page([
            node("paid-hourly-plus-free-gb.synthetic.invalid", [price("0")], [price("0.1")]),
            node("paid-gb-plus-free-hour.synthetic.invalid", [price("0.1")], [price("0")]),
            node("fully-zero.synthetic.invalid", [price("0")], [price("0.00")]),
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertEqual(result["verified_free_node_count"], 1)
        self.assertIn("fully-zero.synthetic.invalid", result["output"])
        self.assertNotIn("paid-hourly-plus-free-gb.synthetic.invalid", result["output"])
        self.assertNotIn("paid-gb-plus-free-hour.synthetic.invalid", result["output"])

    def test_every_price_entry_in_both_schedules_must_be_zero(self):
        self.use_responses(self.page([
            node(
                "paid-second-gigabyte-price.synthetic.invalid",
                [price("0"), price("0.25")],
                [price("0"), price("0")],
            ),
            node(
                "paid-second-hourly-price.synthetic.invalid",
                [price("0"), price("0")],
                [price("0"), price("0.01")],
            ),
            node(
                "all-zero-multiple-prices.synthetic.invalid",
                [price("0"), price("0.00")],
                [price("0"), price("0.000")],
            ),
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertIn("all-zero-multiple-prices.synthetic.invalid", result["output"])
        self.assertNotIn("paid-second-gigabyte-price.synthetic.invalid", result["output"])
        self.assertNotIn("paid-second-hourly-price.synthetic.invalid", result["output"])

    def test_extreme_finite_price_is_unknown_not_free(self):
        address = "extreme-price.synthetic.invalid"
        self.use_responses(self.page([
            node(address, [price("1e999999999999")], [price("0")]),
        ]))

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "no_verified_free_nodes")
        self.assertEqual(result["nodes_checked"], 1)
        self.assertEqual(result["verified_free_node_count"], 0)
        self.assertEqual(result["unknown_price_count"], 1)
        self.assertNotIn(address, result["output"])
        self.assertNotIn("1e999999999999", result["output"])

    def test_uses_rest_nodes_directly_and_continues_with_next_key(self):
        paid = [node(f"paid-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        cursor = "synthetic-cursor-do-not-log"
        calls = self.use_responses(
            self.page(paid, next_key=cursor, total=11),
            self.page([node("later-free.synthetic.invalid", [price("0")], [])], total=11),
        )

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertIn("later-free.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 2)
        _, first_query = self.assert_bounded_request(calls[0])
        self.assertEqual(first_query.get("pagination.offset"), ["0"])
        _, second_query = self.assert_bounded_request(calls[1])
        self.assertEqual(second_query.get("pagination.key"), [cursor])
        self.assertNotIn("pagination.offset", second_query)

    def test_ten_nodes_with_next_key_and_zero_total_are_accepted(self):
        paid = [node(f"zero-total-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        calls = self.use_responses(
            self.page(paid, next_key="synthetic-zero-total-key", total=0),
            self.page([node("zero-total-later-free.synthetic.invalid", [price("0")], [])], total="malformed"),
        )

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertEqual(result["nodes_checked"], 11)
        self.assertIn("zero-total-later-free.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 2)
        _, second_query = self.assert_bounded_request(calls[1])
        self.assertEqual(second_query.get("pagination.key"), ["synthetic-zero-total-key"])
        self.assertNotIn("pagination.offset", second_query)

    def test_expected_nodes_and_pagination_schema_succeeds(self):
        calls = self.use_responses({
            "nodes": [node("direct-rest-node.synthetic.invalid", [price("0")], [price("0")])],
            "pagination": {"next_key": "", "total": "1"},
        })

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertEqual(result["verified_free_node_count"], 1)
        self.assertIn("direct-rest-node.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 1)

    def test_known_gateway_json_envelope_maps_to_redacted_upstream_error(self):
        raw_body = "synthetic gateway raw response body"
        private_values = (
            "synthetic-gateway-ray-id",
            "synthetic origin timeout",
            "origin-private.synthetic.invalid",
            "synthetic-gateway-cursor",
            raw_body,
            "524",
        )
        payloads = [gateway_error_envelope()]
        payloads[0].update({
            "origin": "origin-private.synthetic.invalid",
            "next_cursor": "synthetic-gateway-cursor",
            "debug": raw_body,
        })
        payloads.extend(
            {"error": f"synthetic arbitrary provider error {index}"}
            for index in range(len(DOCUMENTED_LCD_HOSTS) - 1)
        )
        calls = self.use_responses(*(FakeResponse(payload) for payload in payloads))

        result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="upstream_error",
            sensitive_values=private_values,
        )
        self.assertEqual(len(calls), len(DOCUMENTED_LCD_HOSTS))

    def test_generic_error_or_error_code_alone_remains_schema_invalid(self):
        private_values = (
            "synthetic arbitrary error marker",
            "synthetic error-code-only marker",
            "synthetic-private-address.invalid",
            "synthetic-private-cursor",
        )
        payload_cases = (
            {"error": private_values[0], "address": private_values[2], "next_cursor": private_values[3]},
            {"error_code": 524, "debug": private_values[1], "address": private_values[2]},
            {
                "cloudflare_error": 1,
                "error_code": 524,
                "error_category": "origin",
                "error_name": "synthetic malformed marker",
            },
            {
                "cloudflare_error": True,
                "error_code": "524\nsynthetic-control",
                "error_category": "origin",
                "error_name": "synthetic malformed marker",
            },
            {
                "cloudflare_error": True,
                "error_code": 524,
                "error_category": "origin",
                "ray_id": "synthetic-control\nray",
            },
        )
        for payload in payload_cases:
            with self.subTest(payload_keys=tuple(sorted(payload))):
                self.fake_opener.calls.clear()
                responses = [FakeResponse(payload)]
                responses.extend(
                    self.http_error(403, "synthetic provider unavailable")
                    for _ in range(len(DOCUMENTED_LCD_HOSTS) - 1)
                )
                calls = self.use_responses(*responses)

                result = webui.query_nodes(free_only=True)

                self.assert_page_error(
                    result,
                    error_kind="schema_invalid",
                    sensitive_values=private_values + ("synthetic provider unavailable",),
                )
                self.assertEqual(len(calls), len(DOCUMENTED_LCD_HOSTS))

    def test_valid_provider_response_after_gateway_envelope_returns_success(self):
        raw_body = "synthetic gateway raw response body"
        envelope = gateway_error_envelope()
        envelope["debug"] = raw_body
        calls = self.use_responses(
            FakeResponse(envelope),
            self.page([node("valid-fallback.synthetic.invalid", [price("0")], [price("0")])]),
        )

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertIn("valid-fallback.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic-gateway-ray-id", result["output"])
        self.assertNotIn("synthetic origin timeout", result["output"])
        self.assertNotIn(raw_body, result["output"])
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in calls],
            list(DOCUMENTED_LCD_HOSTS[:2]),
        )

    def test_uses_offset_when_next_key_is_absent(self):
        paid = [node(f"paid-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        calls = self.use_responses(
            self.page(paid, total="malformed-total", include_next_key=False),
            self.page([node("later-free.synthetic.invalid", [price("0")], [])], total=-1),
        )

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertEqual(len(calls), 2)
        _, first_query = self.assert_bounded_request(calls[0])
        self.assertEqual(first_query.get("pagination.offset"), ["0"])
        _, second_query = self.assert_bounded_request(calls[1])
        self.assertEqual(second_query.get("pagination.offset"), ["10"])
        self.assertNotIn("pagination.key", second_query)

    def test_scan_is_bounded_to_one_hundred_nodes(self):
        pages = []
        for page_index in range(10):
            items = [
                node(f"paid-{page_index * 10 + i:03d}.synthetic.invalid", [price("1")], [])
                for i in range(10)
            ]
            next_key = f"synthetic-cursor-{page_index + 1}" if page_index < 9 else "synthetic-cursor-over-limit"
            pages.append(self.page(items, next_key=next_key, total="1000"))
        calls = self.use_responses(*pages)

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "no_verified_free_nodes")
        self.assertEqual(result["nodes_checked"], 100)
        self.assertEqual(len(calls), 10)
        for call in calls:
            _, query = self.assert_bounded_request(call)
            self.assertEqual(query.get("pagination.limit"), ["10"])
        self.assertEqual(self.fake_opener.responses, [])

    def test_initial_scan_cursor_is_opaque_and_only_returned_at_the_cap(self):
        calls = self.use_responses(*self.full_free_pages("cap", total=200))

        result = webui.query_nodes(free_only=True, cursor="")

        self.assertEqual(result["status"], "free_found")
        self.assertEqual(result["verified_free_node_count"], 100)
        self.assertEqual(result["nodes_checked"], 100)
        self.assertTrue(result["truncated"])
        cursor = result.get("next_cursor")
        self.assertIsInstance(cursor, str)
        self.assertRegex(cursor, r"^[A-Za-z0-9_-]+$")
        self.assertLessEqual(len(cursor), 8192)
        self.assertNotIn("lcd.sentinel.co", cursor)
        self.assertNotIn("synthetic-cap-page-10", cursor)
        self.assertNotIn("cap-000.synthetic.invalid", cursor)
        self.assertEqual(len(calls), 10)
        for call in calls:
            _, query = self.assert_bounded_request(call)
            self.assertEqual(query.get("pagination.limit"), ["10"])
        summary = result["output"].split("\n\n", 1)[0]
        metadata = {
            name: result[name]
            for name in ("verified_free_node_count", "nodes_checked", "truncated", "next_cursor")
        }
        self.assertNotIn("cap-000.synthetic.invalid", summary)
        self.assertNotIn("vpn.synthetic.invalid", summary)
        self.assertNotIn("cap-000.synthetic.invalid", json.dumps(metadata))
        self.assertNotIn("vpn.synthetic.invalid", json.dumps(metadata))

    def test_catalogue_end_and_empty_cursor_have_no_next_cursor(self):
        calls = self.use_responses(self.page([
            node("catalogue-end.synthetic.invalid", [price("0")], [price("0")])
        ], total=1))

        result = webui.query_nodes(free_only=True, cursor="")

        self.assertEqual(result["status"], "free_found")
        self.assertFalse(result["truncated"])
        self.assertNotIn("next_cursor", result)
        self.assertEqual(len(calls), 1)
        _, query = self.assert_bounded_request(calls[0])
        self.assertEqual(query.get("pagination.offset"), ["0"])
        self.assertNotIn("pagination.key", query)

    def test_cursor_continuation_uses_page_key_on_same_pinned_provider_and_caps_each_call(self):
        initial_pages = self.full_free_pages("pinned", total=0)
        calls = self.use_responses(self.http_error(503, "synthetic first provider failure"), *initial_pages)

        first_result = webui.query_nodes(free_only=True)

        self.assertEqual(first_result["nodes_checked"], 100)
        cursor = first_result["next_cursor"]
        with webui._NODE_CURSOR_LOCK:
            self.assertNotIn("total", webui._NODE_CURSOR_STATES[cursor])
        self.assertEqual(len(calls), 11)  # One failed origin, then ten pinned pages.
        pinned_host = self.request_info(calls[1])[0].hostname
        self.assertEqual(pinned_host, DOCUMENTED_LCD_HOSTS[1])
        _, initial_query = self.assert_bounded_request(calls[1])
        self.assertEqual(initial_query.get("pagination.offset"), ["0"])

        continuation_pages = self.full_free_pages(
            "continuation", first_page=10, include_total=False
        )
        continuation_pages[0]["pagination"]["total"] = "synthetic-malformed-total"
        self.fake_opener.responses.extend(continuation_pages)
        continuation_start = len(calls)
        second_result = webui.query_nodes(free_only=True, cursor=cursor)
        continuation_calls = calls[continuation_start:]

        self.assertEqual(second_result["verified_free_node_count"], 100)
        self.assertEqual(second_result["nodes_checked"], 100)
        self.assertTrue(second_result["truncated"])
        self.assertNotEqual(second_result["next_cursor"], cursor)
        self.assertEqual(len(continuation_calls), 10)
        self.assertTrue(all(self.request_info(call)[0].hostname == pinned_host for call in continuation_calls))
        _, first_continuation_query = self.assert_bounded_request(continuation_calls[0])
        self.assertEqual(first_continuation_query.get("pagination.key"), ["synthetic-pinned-page-10"])
        self.assertNotIn("pagination.offset", first_continuation_query)
        for call in continuation_calls:
            _, query = self.assert_bounded_request(call)
            self.assertEqual(query.get("pagination.limit"), ["10"])

        calls_before_replay = len(calls)
        replay = webui.query_nodes(free_only=True, cursor=cursor)
        self.assert_cursor_error(replay, status="invalid_cursor")
        self.assertNotIn(cursor, json.dumps(replay))
        self.assertEqual(len(calls), calls_before_replay)

    def test_full_hundredth_page_without_next_key_or_total_fails_closed(self):
        first_pages = self.full_free_pages(
            "no-final-key",
            include_next_keys=False,
            include_total=False,
        )
        calls = self.use_responses(*first_pages)

        result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="schema_invalid",
            sensitive_values=(
                "no-final-key-000.synthetic.invalid",
                "no-final-key-099.synthetic.invalid",
            ),
        )
        self.assertEqual(len(calls), 10)
        self.assertNotIn("no-final-key-000.synthetic.invalid", json.dumps(result))
        self.assertNotIn("no-final-key-099.synthetic.invalid", json.dumps(result))

    def test_error_during_cursor_continuation_has_no_partial_counts_or_cursor(self):
        initial_calls = self.use_responses(*self.full_free_pages("continue-error", total=0))
        initial = webui.query_nodes(free_only=True)
        self.assertTrue(initial["truncated"])
        cursor = initial["next_cursor"]
        self.fake_opener.responses.extend([
            self.page(
                [node(f"continuation-partial-{index}.synthetic.invalid", [price("0")], [price("0")]) for index in range(10)],
                next_key="synthetic-continuation-partial-key",
                total="malformed-total",
            ),
            self.http_error(503, "synthetic continuation failure marker"),
        ])
        start = len(initial_calls)

        failed = webui.query_nodes(free_only=True, cursor=cursor)

        self.assert_page_error(
            failed,
            error_kind="command_failed",
            sensitive_values=(
                cursor,
                "synthetic-continuation-partial-key",
                "continuation-partial-0.synthetic.invalid",
                "synthetic continuation failure marker",
            ),
        )
        continuation_calls = initial_calls[start:]
        self.assertEqual(len(continuation_calls), 2)
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in continuation_calls],
            [DOCUMENTED_LCD_HOSTS[0], DOCUMENTED_LCD_HOSTS[0]],
        )

    def test_cursor_length_limit_includes_exactly_8192_url_safe_characters(self):
        cursor = "A" * 8192
        calls = self.use_responses(*self.full_free_pages("cursor-boundary", total=101))

        with mock.patch.object(webui.secrets, "token_urlsafe", return_value=cursor):
            initial = webui.query_nodes(free_only=True)

        self.assertEqual(initial.get("next_cursor"), cursor)
        self.assertEqual(len(cursor), 8192)
        self.fake_opener.responses.append(self.page([
            node("cursor-boundary-last.synthetic.invalid", [price("0")], [price("0")])
        ], total=101))

        continued = webui.query_nodes(free_only=True, cursor=cursor)

        self.assertEqual(continued["status"], "free_found")
        self.assertEqual(continued["nodes_checked"], 1)
        self.assertNotIn("next_cursor", continued)
        _, query = self.assert_bounded_request(calls[-1])
        self.assertEqual(query.get("pagination.key"), ["synthetic-cursor-boundary-page-10"])

    def test_repeated_lcd_next_key_fails_without_cursor_or_count_metadata(self):
        first_page = [node(f"loop-first-{index}.synthetic.invalid", [price("0")], [price("0")]) for index in range(10)]
        second_page = [node(f"loop-second-{index}.synthetic.invalid", [price("0")], [price("0")]) for index in range(10)]
        calls = self.use_responses(
            self.page(first_page, next_key="synthetic-loop-key", total=30),
            self.page(second_page, next_key="synthetic-loop-key", total=30),
        )

        result = webui.query_nodes(free_only=True)

        self.assert_cursor_error(result, status="page_error")
        self.assertEqual(len(calls), 2)
        self.assertNotIn("synthetic-loop-key", json.dumps(result))
        self.assertNotIn("loop-first-0.synthetic.invalid", json.dumps(result))

    def test_malformed_unknown_and_free_only_false_cursors_are_rejected_without_fetch(self):
        invalid_cursors = (
            "unknown-synthetic-cursor",
            "x" * 8193,
            "synthetic-control\ncursor",
        )
        for cursor in invalid_cursors:
            with self.subTest(cursor_length=len(cursor)):
                result = webui.query_nodes(free_only=True, cursor=cursor)
                self.assert_cursor_error(result, status="invalid_cursor")
                self.assertNotIn(cursor, json.dumps(result))
                self.assertEqual(self.fake_opener.calls, [])

        with self.subTest(free_only_false=True):
            cursor = "synthetic-free-false-cursor"
            result = webui.query_nodes(free_only=False, cursor=cursor)
            self.assert_cursor_error(result, status="invalid_cursor")
            self.assertNotIn(cursor, json.dumps(result))
            self.assertEqual(self.fake_opener.calls, [])

    def test_provider_mismatch_and_error_after_partial_page_have_no_cursor_metadata(self):
        calls = self.use_responses(*self.full_free_pages("provider-state", total=200))
        first = webui.query_nodes(free_only=True)
        cursor = first["next_cursor"]
        self.fake_opener.responses.clear()

        with mock.patch.object(
            webui,
            "_query_nodes_page",
            return_value=([], None, 1000, None, "https://api.sentinel.validatus.com"),
        ):
            mismatched = webui.query_nodes(free_only=True, cursor=cursor)
        self.assert_cursor_error(mismatched, status="page_error")
        self.fake_opener.calls.clear()

        node_page = [node(f"partial-{index}.synthetic.invalid", [price("0")], [price("0")]) for index in range(10)]
        failing_calls = self.use_responses(
            self.page(node_page, next_key="synthetic-partial-cursor", total=20),
            self.http_error(503, "partial page synthetic secret"),
        )
        failed = webui.query_nodes(free_only=True)
        self.assert_cursor_error(failed, status="page_error")
        self.assertEqual(len(failing_calls), 2)
        for private_value in (
            "synthetic-partial-cursor",
            "partial-0.synthetic.invalid",
            "vpn.synthetic.invalid:1194",
            "partial page synthetic secret",
        ):
            self.assertNotIn(private_value, json.dumps(failed))

    def test_page_error_fails_closed_without_any_node_rows_or_raw_errors(self):
        raw_error = "synthetic node.secret.invalid token=synthetic-secret-marker"
        first_page = self.page([node(
            "paid-first.synthetic.invalid", [price("1")], []
        ) for _ in range(10)], next_key="synthetic-cursor-1", total=100)
        calls = self.use_responses(
            first_page,
            self.http_error(503, raw_error),
        )

        result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="command_failed",
            sensitive_values=("paid-first.synthetic.invalid", "node.secret.invalid", "synthetic-secret-marker"),
        )
        self.assertNotIn("paid-first.synthetic.invalid", result["output"])
        self.assertNotIn("node.secret.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in calls],
            [DOCUMENTED_LCD_HOSTS[0], DOCUMENTED_LCD_HOSTS[0]],
        )

    def test_partial_page_errors_preserve_only_the_whitelisted_error_kind(self):
        raw_body = "synthetic private raw response body"
        page_cases = (
            ("command_failed", self.http_error(503, raw_body)),
            ("json_missing", FakeResponse(raw_body, content_type="text/plain")),
            ("json_invalid", FakeResponse("{synthetic invalid json private marker", content_type="application/json")),
            ("schema_invalid", {"nodes": "synthetic-private-address", "pagination": {"next_key": "synthetic-private-cursor"}}),
        )
        partial_nodes = [
            node(
                f"partial-error-{index}.synthetic.invalid",
                [price("0")],
                [price("0")],
            )
            for index in range(10)
        ]
        first_page = self.page(partial_nodes, next_key="synthetic-partial-page-key", total=20)
        sensitive_values = (
            raw_body,
            "synthetic invalid json private marker",
            "synthetic-private-address",
            "synthetic-private-cursor",
            "synthetic-partial-page-key",
            "partial-error-0.synthetic.invalid",
            "vpn.synthetic.invalid:1194",
        )

        for error_kind, failed_page in page_cases:
            with self.subTest(error_kind=error_kind):
                calls = self.use_responses(first_page, failed_page)
                calls_before = len(calls)

                result = webui.query_nodes(free_only=True)

                self.assert_page_error(result, error_kind=error_kind, sensitive_values=sensitive_values)
                self.assertEqual(len(calls) - calls_before, 2)
                self.assertEqual(
                    [self.request_info(call)[0].hostname for call in calls[calls_before:]],
                    [DOCUMENTED_LCD_HOSTS[0], DOCUMENTED_LCD_HOSTS[0]],
                )

    def test_unexpected_internal_exception_maps_to_redacted_internal_error(self):
        page_key = "synthetic-internal-exception-cursor"
        partial_nodes = [
            node("internal-first-page-address.synthetic.invalid", [price("0")], [price("0")])
            for _ in range(10)
        ]
        first_page = (
            partial_nodes,
            page_key,
            20,
            None,
            webui.SENTINEL_LCD_BASE_URLS[0],
        )
        with mock.patch.object(
            webui,
            "_query_nodes_page",
            side_effect=(first_page, RuntimeError("synthetic exception details")),
        ) as query_page:
            result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="internal_error",
            sensitive_values=(
                page_key,
                "synthetic exception details",
                "internal-first-page-address.synthetic.invalid",
                "vpn.synthetic.invalid:1194",
            ),
        )
        self.assertEqual(query_page.call_count, 2)
        self.assertEqual(self.fake_opener.calls, [])

    def test_page_zero_fallback_provider_is_pinned_for_next_page(self):
        paid = [node(f"paid-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        cursor = "synthetic-cursor-pinned"
        calls = self.use_responses(
            self.http_error(403, "synthetic-secret-marker"),
            self.page(paid, next_key=cursor, total=11),
            self.page([node("later-free.synthetic.invalid", [price("0")], [])], total=11),
        )

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertIn("later-free.synthetic.invalid", result["output"])
        hosts = [self.request_info(call)[0].hostname for call in calls]
        self.assertEqual(hosts, [DOCUMENTED_LCD_HOSTS[0], DOCUMENTED_LCD_HOSTS[1], DOCUMENTED_LCD_HOSTS[1]])
        _, second_page_query = self.assert_bounded_request(calls[2])
        self.assertEqual(second_page_query.get("pagination.key"), [cursor])
        self.assertNotIn("synthetic-secret-marker", result["output"])

    def test_pinned_provider_failure_fails_closed_without_trying_a_third_host(self):
        paid = [node(f"paid-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        calls = self.use_responses(
            self.http_error(403, "synthetic-secret-marker"),
            self.page(paid, next_key="synthetic-cursor-pinned", total=20),
            self.http_error(503, "synthetic page two failure"),
        )

        result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="command_failed",
            sensitive_values=("paid-00.synthetic.invalid", "synthetic-secret-marker", "synthetic page two failure"),
        )
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in calls],
            [DOCUMENTED_LCD_HOSTS[0], DOCUMENTED_LCD_HOSTS[1], DOCUMENTED_LCD_HOSTS[1]],
        )
        self.assertNotIn("paid-00.synthetic.invalid", result["output"])
        self.assertNotIn("synthetic page two failure", result["output"])

    def test_http_failure_fails_over_to_next_documented_provider(self):
        calls = self.use_responses(
            self.http_error(403, "synthetic-secret-marker"),
            self.page([node("free-fallback.synthetic.invalid", [price("0")], [])]),
        )

        result = webui.query_nodes(free_only=True)

        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "free_found")
        self.assertIn("free-fallback.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 2)
        self.assertEqual([self.request_info(call)[0].hostname for call in calls], list(DOCUMENTED_LCD_HOSTS[:2]))
        self.assertNotIn("synthetic-secret-marker", result["output"])

    def test_http_403_is_classified_as_redacted_command_failure(self):
        marker = "synthetic 403 private response body"
        calls = self.use_responses(*(
            self.http_error(403, marker) for _ in DOCUMENTED_LCD_HOSTS
        ))

        result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="command_failed",
            sensitive_values=(marker,),
        )
        self.assertEqual(len(calls), len(DOCUMENTED_LCD_HOSTS))
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in calls],
            list(DOCUMENTED_LCD_HOSTS),
        )

    def test_invalid_schema_fails_over_without_echoing_bad_payload(self):
        calls = self.use_responses(
            {"unexpected": "synthetic-secret-marker"},
            self.page([node("free-after-schema-fallback.synthetic.invalid", [price("0")], [])]),
        )

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertEqual(len(calls), 2)
        self.assertEqual([self.request_info(call)[0].hostname for call in calls], list(DOCUMENTED_LCD_HOSTS[:2]))
        self.assertNotIn("synthetic-secret-marker", result["output"])

    def test_page_with_more_nodes_than_requested_is_rejected_then_fails_over(self):
        excessive = [node(f"over-limit-{index:02d}.synthetic.invalid", [price("0")], []) for index in range(11)]
        calls = self.use_responses(
            self.page(excessive, next_key="synthetic-over-limit-cursor", total=11),
            self.page([node("valid-fallback.synthetic.invalid", [price("0")], [])]),
        )

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "free_found")
        self.assertEqual(result["nodes_checked"], 1)
        self.assertIn("valid-fallback.synthetic.invalid", result["output"])
        for index in range(11):
            self.assertNotIn(f"over-limit-{index:02d}.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in calls],
            list(DOCUMENTED_LCD_HOSTS[:2]),
        )

    def test_only_documented_hosts_are_used_when_all_providers_fail(self):
        calls = self.use_responses(*(self.http_error(503) for _ in DOCUMENTED_LCD_HOSTS))

        result = webui.query_nodes(free_only=True)

        self.assertEqual(result["status"], "page_error")
        requested_hosts = [self.request_info(call)[0].hostname for call in calls]
        self.assertEqual(requested_hosts, list(DOCUMENTED_LCD_HOSTS))
        self.assertNotIn("lcd.sentinel.co", result["output"])
        self.assertNotIn("api-sentinel.busurnode.com", result["output"])
        self.assertNotIn("node.secret.invalid", result["output"])

    def test_malformed_json_fails_over_and_all_malformed_pages_fail_closed(self):
        calls = self.use_responses(*(FakeResponse("{invalid-json", content_type="application/json") for _ in DOCUMENTED_LCD_HOSTS))

        result = webui.query_nodes(free_only=True)

        self.assert_page_error(
            result,
            error_kind="json_invalid",
            sensitive_values=("invalid-json",),
        )
        self.assertEqual(len(calls), len(DOCUMENTED_LCD_HOSTS))
        self.assertNotIn("invalid-json", result["output"])

    def test_redirect_handler_rejects_untrusted_host_scheme_and_changed_query(self):
        handler = webui._SentinelLCDRedirectHandler()
        request = Request(
            "https://lcd.sentinel.co/sentinel/node/v3/nodes?status=1&pagination.limit=1&pagination.offset=0"
        )
        headers = Message()
        allowed = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            headers,
            "https://fullapi-sentinel.busurnode.com/sentinel/node/v3/nodes?status=1&pagination.limit=1&pagination.offset=0",
        )
        self.assertIsNotNone(allowed)
        for target in (
            "https://untrusted.invalid/sentinel/node/v3/nodes?status=1&pagination.limit=1&pagination.offset=0",
            "http://api-sentinel.busurnode.com/sentinel/node/v3/nodes?status=1&pagination.limit=1&pagination.offset=0",
            "https://api-sentinel.busurnode.com/sentinel/node/v3/nodes?status=1&pagination.limit=100&pagination.offset=0",
        ):
            with self.subTest(target_class=target.split("/")[2]):
                self.assertIsNone(handler.redirect_request(request, None, 302, "Found", headers, target))

    def test_free_only_false_lists_gigabyte_and_hourly_prices_without_free_filter(self):
        calls = self.use_responses(self.page([
            node("paid-all-prices.synthetic.invalid", [price("2.5")], [price("0.75")]),
            node("unknown-prices-visible.synthetic.invalid", include_prices=False),
        ]))

        result = webui.query_nodes(free_only=False)

        self.assertTrue(result["ok"])
        self.assertIn("paid-all-prices.synthetic.invalid", result["output"])
        self.assertIn("2.5", result["output"])
        self.assertIn("0.75", result["output"])
        self.assertIn("GB", result["output"])
        self.assertTrue(any(label in result["output"].lower() for label in ("/h", "hour", "heure")))
        self.assertIn("unknown-prices-visible.synthetic.invalid", result["output"])
        self.assertEqual(len(calls), 1)
        self.assert_bounded_request(calls[0])


class VPNGateFetchBoundsTests(unittest.TestCase):
    def setUp(self):
        self.process = mock.Mock()
        self.process_patch = mock.patch.object(webui.subprocess, "run", self.process)
        self.process_patch.start()
        self.addCleanup(self.process_patch.stop)

    @staticmethod
    def feed_limits(*, timeout=2.0, compressed=8, decompressed=32, chunk=4):
        return mock.patch.multiple(
            webui,
            VPNGATE_FETCH_TIMEOUT_SECONDS=timeout,
            VPNGATE_MAX_COMPRESSED_BYTES=compressed,
            VPNGATE_MAX_DECOMPRESSED_BYTES=decompressed,
            VPNGATE_READ_CHUNK_BYTES=chunk,
        )

    @staticmethod
    def completed_process(stdout=b"", *, returncode=0):
        return subprocess.CompletedProcess(
            args=["synthetic-vpngate-fetch"],
            returncode=returncode,
            stdout=stdout,
            stderr=None,
        )

    @staticmethod
    def csv_payload():
        return (
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64\n"
            "synthetic,192.0.2.1,1000,10,2000000,Synthetic,ZZ,1,c3ludGhldGlj\n"
        ).encode("ascii")

    def test_subprocess_timeout_is_bounded_generic_and_not_cached(self):
        marker = b"synthetic-private-timeout-output"
        self.process.side_effect = subprocess.TimeoutExpired(
            cmd=["synthetic-child"], timeout=2, output=marker, stderr=marker
        )

        with tempfile.TemporaryDirectory(prefix="vpngate-process-timeout-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            output = io.StringIO()
            with self.feed_limits(), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)), \
                 redirect_stdout(output):
                result = webui.fetch_ranked_free_tunnels()

            self.assertEqual(result, [])
            self.process.assert_called_once()
            command = self.process.call_args.args[0]
            self.assertEqual(command[0:2], [sys.executable, "-c"])
            kwargs = self.process.call_args.kwargs
            self.assertGreater(kwargs["timeout"], 0)
            self.assertLessEqual(kwargs["timeout"], 2.0)
            self.assertLessEqual(float(command[-1]), 2.0)
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertFalse(kwargs["check"])
            self.assertFalse(cache_path.exists())
            self.assertNotIn(marker.decode("ascii"), output.getvalue())
            self.assertNotIn(marker.decode("ascii"), json.dumps(result))

    def test_fetch_subcodes_distinguish_timeout_transport_and_size_limit(self):
        marker = b"private-upstream-body-marker"
        cases = (
            (
                subprocess.TimeoutExpired(
                    cmd=["synthetic-child"], timeout=2, output=marker, stderr=marker
                ),
                "timeout",
            ),
            (self.completed_process(marker, returncode=1), "fetch_failed"),
            (self.completed_process(marker, returncode=2), "size_limit"),
        )
        for result, expected_kind in cases:
            with self.subTest(expected_kind=expected_kind):
                self.process.reset_mock()
                self.process.side_effect = None
                if isinstance(result, BaseException):
                    self.process.side_effect = result
                else:
                    self.process.return_value = result
                with mock.patch.object(webui.time, "monotonic", return_value=0.0):
                    with self.assertRaises(webui.VPNGateFeedError) as caught:
                        webui._fetch_vpngate_payload(deadline=2.0)
                self.assertEqual(caught.exception.kind, expected_kind)
                self.assertEqual(str(caught.exception), "VPN Gate feed unavailable")
                self.assertNotIn(marker.decode("ascii"), str(caught.exception))
                self.process.assert_called_once()

    def test_parser_subcodes_distinguish_invalid_empty_and_ineligible(self):
        header = (
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,"
            "NumVpnSessions,OpenVPN_ConfigData_Base64\n"
        )
        cases = (
            ("synthetic-private-feed-body-marker", "parse_invalid"),
            (header, "catalogue_empty"),
            (
                header
                + "slow-node,192.0.2.9,100,20,100000,Synthetic,ZZ,1,c3ludGhldGlj\n",
                "no_eligible_candidate",
            ),
        )
        for feed_text, expected_kind in cases:
            with self.subTest(expected_kind=expected_kind):
                with tempfile.TemporaryDirectory(prefix="vpngate-parse-kind-") as temp_dir:
                    cache_path = Path(temp_dir) / "cache.csv"
                    with mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)), \
                         mock.patch.object(
                             webui, "_fetch_vpngate_payload",
                             return_value=(b"synthetic-payload", ""),
                         ), \
                         mock.patch.object(
                             webui, "_decode_vpngate_body", return_value=feed_text
                         ):
                        with self.assertRaises(webui.VPNGateFeedError) as caught:
                            webui._fetch_ranked_free_tunnels()
                self.assertEqual(caught.exception.kind, expected_kind)
                self.assertEqual(str(caught.exception), "VPN Gate feed unavailable")
                if expected_kind == "parse_invalid":
                    self.assertFalse(cache_path.exists())
                self.assertNotIn("synthetic-private-feed-body-marker", str(caught.exception))

    def test_decompression_limit_is_classified_as_size_limit(self):
        body = gzip.compress(b"x" * 33)
        with self.feed_limits(compressed=64, decompressed=32, chunk=8), \
             mock.patch.object(webui.time, "monotonic", return_value=0.0):
            with self.assertRaises(webui.VPNGateFeedError) as caught:
                webui._decode_vpngate_body(body, "gzip", 10.0)
        self.assertEqual(caught.exception.kind, "size_limit")
        self.assertEqual(str(caught.exception), "VPN Gate feed unavailable")

    def test_driver_rejects_off_host_redirect_without_following_it(self):
        observed = {}

        class RedirectSimulation:
            def __init__(self, handlers):
                self.handlers = handlers

            def open(self, request, timeout=0):
                redirect_handler = next(
                    (handler for handler in self.handlers if callable(getattr(handler, "redirect_request", None))),
                    None,
                )
                observed["handler_present"] = redirect_handler is not None
                if redirect_handler is not None:
                    observed["redirect_result"] = redirect_handler.redirect_request(
                        request,
                        None,
                        302,
                        "Found",
                        Message(),
                        "https://off-host.synthetic.invalid/feed",
                    )
                raise OSError("synthetic redirect simulation")

        def fake_build_opener(*handlers):
            return RedirectSimulation(handlers)

        output = io.BytesIO()
        stdout = io.TextIOWrapper(output, encoding="utf-8")
        exit_code = 0
        try:
            with mock.patch.object(webui.urllib.request, "build_opener", side_effect=fake_build_opener), \
                 mock.patch.object(
                     webui.urllib.request,
                     "urlopen",
                     side_effect=AssertionError("unexpected direct URL open"),
                 ), \
                 mock.patch.object(
                     sys,
                     "argv",
                     ["synthetic-driver", "https://vpngate.synthetic.invalid/feed", "1024", "64", "2"],
                 ), \
                 mock.patch.object(sys, "stdout", stdout):
                try:
                    exec(compile(webui._VPNGATE_FETCH_DRIVER, "<synthetic-vpngate-driver>", "exec"), {})
                except SystemExit as exc:
                    exit_code = exc.code
        finally:
            stdout.flush()

        self.assertTrue(observed.get("handler_present"))
        self.assertIsNone(observed.get("redirect_result"))
        self.assertEqual(exit_code, 1)
        self.assertEqual(output.getvalue(), b"")

    def test_completed_child_after_global_deadline_is_rejected(self):
        clock = [0.0]

        def late_process(*_args, **_kwargs):
            clock[0] = 2.1
            return self.completed_process(b"\x00" + self.csv_payload())

        self.process.side_effect = late_process
        with tempfile.TemporaryDirectory(prefix="vpngate-late-process-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            with self.feed_limits(), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)), \
                 mock.patch.object(webui.time, "monotonic", side_effect=lambda: clock[0]):
                result = webui.fetch_ranked_free_tunnels()

            self.assertEqual(result, [])
            self.process.assert_called_once()
            self.assertFalse(cache_path.exists())

    def test_nonzero_process_and_raw_overflow_fail_closed_without_retry(self):
        cases = (
            self.completed_process(b"synthetic-private-child-error", returncode=1),
            self.completed_process(b"\x00" + b"x" * 10),
            self.completed_process(b"\x02bad-encoding-flag"),
        )
        for process_result in cases:
            with self.subTest(returncode=process_result.returncode, output_size=len(process_result.stdout)):
                self.process.reset_mock()
                self.process.return_value = process_result
                with tempfile.TemporaryDirectory(prefix="vpngate-process-reject-") as temp_dir:
                    cache_path = Path(temp_dir) / "cache.csv"
                    with self.feed_limits(compressed=8), \
                         mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)):
                        result = webui.fetch_ranked_free_tunnels()

                    self.assertEqual(result, [])
                    self.process.assert_called_once()
                    self.assertFalse(cache_path.exists())
                    self.assertNotIn("synthetic-private-child-error", json.dumps(result))

    def test_gzip_expansion_is_bounded_and_rejected_without_retry(self):
        body = gzip.compress(b"x" * 33)
        self.process.return_value = self.completed_process(b"\x01" + body)

        with tempfile.TemporaryDirectory(prefix="vpngate-gzip-overflow-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            with self.feed_limits(compressed=64, decompressed=32, chunk=8), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)):
                result = webui.fetch_ranked_free_tunnels()

            self.assertEqual(result, [])
            self.process.assert_called_once()
            self.assertFalse(cache_path.exists())

    def test_gzip_decoder_does_not_flush_past_expansion_limit(self):
        class ExpansionBoundedDecoder:
            eof = True
            unused_data = b""
            unconsumed_tail = b""

            def __init__(self):
                self.flush_called = False
                self.decompress_limits = []

            def decompress(self, _pending, max_length):
                self.decompress_limits.append(max_length)
                return b"x" * 32 if _pending else b""

            def flush(self, *_args, **_kwargs):
                self.flush_called = True
                return b"y"

        decoder = ExpansionBoundedDecoder()
        with self.feed_limits(compressed=64, decompressed=32, chunk=64), \
             mock.patch.object(webui.zlib, "decompressobj", return_value=decoder):
            decoded = webui._decode_vpngate_body(b"\x1f\x8bsynthetic", "gzip", 1e100)

        self.assertEqual(len(decoded), 32)
        self.assertEqual(decoder.decompress_limits, [33, 1])
        self.assertFalse(decoder.flush_called)

    def test_gzip_overflow_is_detected_before_extending_decoded_buffer(self):
        class OneByteOverDecoder:
            eof = True
            unused_data = b""
            unconsumed_tail = b""

            def __init__(self):
                self.output_length = 0
                self.flush_called = False

            def decompress(self, _pending, max_length):
                self.output_length = max_length
                return b"x" * max_length

            def flush(self, *_args, **_kwargs):
                self.flush_called = True
                return b""

        class TrackingBuffer:
            instances = []

            def __init__(self):
                self.size = 0
                self.extend_calls = 0
                self.__class__.instances.append(self)

            def __len__(self):
                return self.size

            def extend(self, value):
                self.extend_calls += 1
                self.size += len(value)

        decoder = OneByteOverDecoder()
        TrackingBuffer.instances.clear()
        with self.feed_limits(compressed=64, decompressed=32, chunk=64), \
             mock.patch.object(webui.zlib, "decompressobj", return_value=decoder), \
             mock.patch.object(webui, "bytearray", TrackingBuffer, create=True):
            with self.assertRaises(webui.VPNGateFeedError):
                webui._decode_vpngate_body(b"\\x1f\\x8bsynthetic", "gzip", 1e100)

        self.assertEqual(decoder.output_length, 33)
        self.assertEqual(len(TrackingBuffer.instances), 1)
        self.assertEqual(TrackingBuffer.instances[0].extend_calls, 0)
        self.assertFalse(decoder.flush_called)

    def test_oversized_existing_cache_is_not_read(self):
        self.process.return_value = self.completed_process(b"", returncode=1)

        with tempfile.TemporaryDirectory(prefix="vpngate-cache-read-limit-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            oversized_cache = b"c" * 1025
            cache_path.write_bytes(oversized_cache)
            opened_cache_modes = []
            real_open = open

            def tracked_open(path, *args, **kwargs):
                if os.fspath(path) == os.fspath(cache_path):
                    opened_cache_modes.append(args[0] if args else kwargs.get("mode", "r"))
                return real_open(path, *args, **kwargs)

            with self.feed_limits(compressed=2048, decompressed=1024, chunk=128), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)), \
                 mock.patch.object(webui, "open", side_effect=tracked_open, create=True):
                result = webui.fetch_ranked_free_tunnels()

            self.assertEqual(result, [])
            self.process.assert_called_once()
            self.assertEqual(opened_cache_modes, [])
            self.assertEqual(cache_path.read_bytes(), oversized_cache)

    def test_invalid_payload_is_masked_and_never_cached(self):
        marker = "synthetic-private-upstream-detail"
        self.process.return_value = self.completed_process(b"\x00" + marker.encode("ascii"))

        with tempfile.TemporaryDirectory(prefix="vpngate-invalid-feed-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            output = io.StringIO()
            with self.feed_limits(), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)), \
                 redirect_stdout(output):
                result = webui.fetch_ranked_free_tunnels()

            self.assertEqual(result, [])
            self.process.assert_called_once()
            self.assertFalse(cache_path.exists())
            self.assertNotIn(marker, output.getvalue())
            self.assertNotIn(marker, json.dumps(result))

    def test_valid_payload_is_cached_after_full_parse(self):
        self.process.return_value = self.completed_process(b"\x00" + self.csv_payload())

        with tempfile.TemporaryDirectory(prefix="vpngate-valid-feed-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            with self.feed_limits(compressed=1024, decompressed=1024, chunk=64), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)):
                result = webui.fetch_ranked_free_tunnels()

            self.assertEqual(len(result), 1)
            self.process.assert_called_once()
            self.assertTrue(cache_path.is_file())

    def test_timeout_with_previous_tunnel_does_not_retry_or_create_config(self):
        marker = b"synthetic-private-timeout-detail"
        self.process.side_effect = subprocess.TimeoutExpired(
            cmd=["synthetic-child"], timeout=2, output=marker, stderr=marker
        )
        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 7,
            "connected": True,
            "active_tunnel": None,
            "log": [],
        }
        ovpn_attempt = mock.Mock()
        output = io.StringIO()

        with tempfile.TemporaryDirectory(prefix="vpngate-worker-timeout-") as temp_dir:
            cache_path = Path(temp_dir) / "cache.csv"
            with self.feed_limits(), \
                 mock.patch.object(webui, "VPNGATE_CACHE_PATH", str(cache_path)), \
                 mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
                 mock.patch.object(webui, "ACTIVE_TUNNEL", {"ip": "192.0.2.44"}), \
                 mock.patch.object(webui, "disconnect_vpn", return_value={"ok": True}), \
                 mock.patch.object(webui, "_try_ovpn_candidate", ovpn_attempt), \
                 redirect_stdout(output):
                webui._run_autoconnect_worker(max_attempts=1)

            self.process.assert_called_once()
            ovpn_attempt.assert_not_called()
            self.assertFalse(cache_path.exists())
            self.assertEqual(state["attempt"], 0)
            self.assertFalse(state["running"])
            self.assertFalse(state["connected"])
            self.assertNotIn(marker.decode("ascii"), output.getvalue())
            self.assertNotIn(marker.decode("ascii"), json.dumps(state))

    def test_max_attempts_one_tries_at_most_one_candidate(self):
        candidates = [
            {
                "ip": "192.0.2.10",
                "hostname": "first.synthetic.invalid",
                "country": "Synthetic",
                "country_code": "ZZ",
                "speed_mbps": 1.0,
                "ping_ms": 10,
                "perf_score": 1.0,
                "ovpn_b64": "",
            },
            {
                "ip": "192.0.2.11",
                "hostname": "second.synthetic.invalid",
                "country": "Synthetic",
                "country_code": "ZZ",
                "speed_mbps": 1.0,
                "ping_ms": 10,
                "perf_score": 0.5,
                "ovpn_b64": "",
            },
        ]
        fetch = mock.Mock(return_value=candidates)
        ovpn_attempt = mock.Mock(return_value=(False, "synthetic failure"))
        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 7,
            "connected": False,
            "active_tunnel": None,
            "log": [],
        }
        output = io.StringIO()

        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "ACTIVE_TUNNEL", None), \
             mock.patch.object(webui, "disconnect_vpn", return_value={"ok": True}), \
             mock.patch.object(webui, "_fetch_ranked_free_tunnels", fetch), \
             mock.patch.object(webui, "_try_ovpn_candidate", ovpn_attempt), \
             redirect_stdout(output):
            webui._run_autoconnect_worker(max_attempts=1)

        fetch.assert_called_once()
        self.process.assert_not_called()
        self.assertEqual(ovpn_attempt.call_count, 1)
        self.assertEqual(state["attempt"], 1)
        self.assertEqual(state["max_attempts"], 1)
        self.assertFalse(state["running"])
        self.assertFalse(state["connected"])


class VPNGateProfileSanitizerTests(unittest.TestCase):
    CANDIDATE_IP = "8.8.8.8"
    PROFILE_REJECTION_KINDS = {
        "none",
        "base64_invalid",
        "utf8_invalid",
        "candidate_invalid",
        "remote_invalid",
        "remote_candidate_mismatch",
        "directive_rejected",
        "inline_invalid",
        "size_limit",
        "required_fields_missing",
        "configuration_invalid",
        "internal_error",
        "cleanup_failed",
    }

    @classmethod
    def base_profile(cls):
        return (
            "# synthetic-profile-marker\n"
            "client\n"
            "dev tun\n"
            "proto udp\n"
            f"remote {cls.CANDIDATE_IP} 1194\n"
            "nobind\n"
            "persist-key\n"
            "persist-tun\n"
            "remote-cert-tls server\n"
            "<ca>\n"
            "-----BEGIN CERTIFICATE-----\n"
            "Y2E=\n"
            "-----END CERTIFICATE-----\n"
            "</ca>\n"
            "<cert>\n"
            "-----BEGIN CERTIFICATE-----\n"
            "Y2VydA==\n"
            "-----END CERTIFICATE-----\n"
            "</cert>\n"
            "<key>\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "a2V5\n"
            "-----END PRIVATE KEY-----\n"
            "</key>\n"
            "<tls-auth>\n"
            "-----BEGIN OpenVPN Static key V1-----\n"
            + ("0123456789abcdef" * 32)
            + "\n"
            "-----END OpenVPN Static key V1-----\n"
            "</tls-auth>\n"
            "key-direction 1\n"
        )

    @classmethod
    def encode_profile(cls, profile=None):
        if profile is None:
            profile = cls.base_profile()
        if isinstance(profile, str):
            profile = profile.encode("utf-8")
        return base64.b64encode(profile).decode("ascii")

    def sanitize(self, profile=None, candidate_ip=None):
        if profile is None:
            profile = self.base_profile()
        if candidate_ip is None:
            candidate_ip = self.CANDIDATE_IP
        return webui._sanitize_vpngate_profile(
            self.encode_profile(profile), candidate_ip
        )

    def assert_profile_rejected(self, profile, candidate_ip=None, expected_kind=None):
        with self.assertRaises(webui.VPNGateProfileError) as caught:
            self.sanitize(profile, candidate_ip)
        message = str(caught.exception)
        self.assertIn(caught.exception.kind, self.PROFILE_REJECTION_KINDS)
        if expected_kind is not None:
            self.assertEqual(caught.exception.kind, expected_kind)
        self.assertEqual(message, "VPN Gate profile rejected")
        self.assertNotIn("synthetic-profile-marker", message)
        self.assertNotIn("8.8.8.8", message)
        self.assertNotIn("/tmp/", message)

    def test_valid_profile_is_reconstructed_with_only_canonical_directives(self):
        result = self.sanitize()

        self.assertEqual(result["remote_ip"], self.CANDIDATE_IP)
        self.assertEqual(result["remote_port"], 1194)
        self.assertEqual(result["remote_proto"], "udp")
        config = result["config"]
        self.assertIn("client\n", config)
        self.assertIn("dev tun\n", config)
        self.assertIn(f"remote {self.CANDIDATE_IP} 1194\n", config)
        self.assertIn("remote-cert-tls server\n", config)
        self.assertIn("<ca>\n", config)
        self.assertIn("<cert>\n", config)
        self.assertIn("<key>\n", config)
        self.assertIn("<tls-auth>\n", config)
        self.assertIn("key-direction 1\n", config)
        self.assertIn("route-nopull\n", config)
        self.assertIn("redirect-gateway def1\n", config)
        self.assertIn("dhcp-option DNS 1.1.1.1\n", config)
        self.assertNotIn("synthetic-profile-marker", config)

    def test_tcp_client_profile_is_canonicalized(self):
        profile = self.base_profile().replace("proto udp\n", "proto tcp-client\n")

        result = self.sanitize(profile)

        self.assertEqual(result["remote_proto"], "tcp")
        self.assertIn("proto tcp-client\n", result["config"])

    def test_ipv4_tcp_variants_are_canonicalized(self):
        profiles = (
            self.base_profile().replace("proto udp\n", "proto tcp4-client\n"),
            self.base_profile().replace("proto udp\n", "").replace(
                f"remote {self.CANDIDATE_IP} 1194\n",
                f"remote {self.CANDIDATE_IP} 443 tcp4\n",
            ),
        )
        for profile in profiles:
            with self.subTest(profile=profile.splitlines()[3]):
                result = self.sanitize(profile)
                self.assertEqual(result["remote_proto"], "tcp")
                self.assertIn("proto tcp-client\n", result["config"])

    def test_remote_proto_is_used_only_when_no_global_proto_exists(self):
        profile = self.base_profile().replace("proto udp\n", "").replace(
            f"remote {self.CANDIDATE_IP} 1194\n",
            f"remote {self.CANDIDATE_IP} 1194 udp\n",
        )

        result = self.sanitize(profile)

        self.assertEqual(result["remote_proto"], "udp")
        self.assertIn("proto udp\n", result["config"])
        self.assertIn(f"remote {self.CANDIDATE_IP} 1194\n", result["config"])

    def test_remote_host_port_and_proto_forms_normalize_to_explicit_values(self):
        profiles = (
            (
                self.base_profile().replace("proto udp\n", "").replace(
                    f"remote {self.CANDIDATE_IP} 1194\n",
                    f"remote {self.CANDIDATE_IP}\n",
                ),
                "udp",
                1194,
            ),
            (self.base_profile(), "udp", 1194),
            (
                self.base_profile().replace("proto udp\n", "").replace(
                    f"remote {self.CANDIDATE_IP} 1194\n",
                    f"remote {self.CANDIDATE_IP} 443 tcp-client\n",
                ),
                "tcp",
                443,
            ),
        )
        for profile, expected_proto, expected_port in profiles:
            with self.subTest(expected_proto=expected_proto, expected_port=expected_port):
                result = self.sanitize(profile)
                self.assertEqual(result["remote_proto"], expected_proto)
                self.assertEqual(result["remote_port"], expected_port)
                expected_config_proto = "tcp-client" if expected_proto == "tcp" else expected_proto
                self.assertIn(f"proto {expected_config_proto}\n", result["config"])
                self.assertIn(
                    f"remote {self.CANDIDATE_IP} {expected_port}\n",
                    result["config"],
                )

    def test_tls_client_alias_is_canonicalized_and_duplicates_are_rejected(self):
        proto_conflict = self.base_profile().replace(
            f"remote {self.CANDIDATE_IP} 1194\n",
            f"remote {self.CANDIDATE_IP} 1194 tcp-client\n",
        )
        tls_client_only = self.base_profile().replace("client\n", "tls-client\n", 1)
        neither_client_directive = self.base_profile().replace("client\n", "", 1).replace(
            "tls-client\n", "", 1
        )

        self.assert_profile_rejected(proto_conflict)
        self.assert_profile_rejected(neither_client_directive)
        result = self.sanitize(tls_client_only)
        self.assertIn("client\n", result["config"])
        self.assertNotIn("tls-client\n", result["config"])

    def test_executable_and_unrecognized_directives_are_rejected(self):
        directives = (
            "plugin /tmp/synthetic-plugin.so",
            "up /tmp/synthetic-up-marker",
            "down /tmp/synthetic-down-marker",
            "route-up /tmp/synthetic-route-up-marker",
            "route-pre-down /tmp/synthetic-route-down-marker",
            "ipchange /tmp/synthetic-ipchange-marker",
            "tls-verify /tmp/synthetic-tls-verify-marker",
            "auth-user-pass-verify /tmp/synthetic-auth-marker via-file",
            "client-connect /tmp/synthetic-client-connect-marker",
            "client-disconnect /tmp/synthetic-client-disconnect-marker",
            "learn-address /tmp/synthetic-learn-address-marker",
            "script-security 2",
            "management 127.0.0.1 7505",
            "config /tmp/synthetic-included-config",
            "ca /tmp/synthetic-external-ca.pem",
            "key /tmp/synthetic-external-key.pem",
            "setenv opt synthetic-unknown-option",
            "synthetic-unknown-option value",
        )
        for directive in directives:
            with self.subTest(directive=directive.split()[0]):
                profile = self.base_profile().replace(
                    "nobind\n", f"nobind\n{directive}\n"
                )
                self.assert_profile_rejected(
                    profile, expected_kind="directive_rejected"
                )

    def test_remote_must_be_single_public_ipv4_matching_candidate(self):
        invalid_remotes = (
            ("vpn.synthetic.invalid 1194", "remote_invalid"),
            ("127.0.0.1 1194", "remote_invalid"),
            ("10.20.30.40 1194", "remote_invalid"),
            ("169.254.10.20 1194", "remote_invalid"),
            ("192.0.2.44 1194", "remote_invalid"),
            ("1.1.1.1 1194", "remote_candidate_mismatch"),
            ("8.8.8.8 0", "remote_invalid"),
            ("8.8.8.8 65536", "remote_invalid"),
            ("8.8.8.8 1194 remote-random-hostname", "remote_invalid"),
        )
        for remote, expected_kind in invalid_remotes:
            with self.subTest(remote_class=remote.split()[0]):
                profile = self.base_profile().replace(
                    f"remote {self.CANDIDATE_IP} 1194", f"remote {remote}"
                )
                self.assert_profile_rejected(profile, expected_kind=expected_kind)

        self.assert_profile_rejected(
            self.base_profile(),
            candidate_ip="192.168.0.4",
            expected_kind="candidate_invalid",
        )

    def test_duplicate_or_ambiguous_options_and_inline_blocks_are_rejected(self):
        ca_block = (
            "<ca>\n"
            "-----BEGIN CERTIFICATE-----\n"
            "Y2E=\n"
            "-----END CERTIFICATE-----\n"
            "</ca>\n"
        )
        malformed_profiles = (
            self.base_profile() + f"remote {self.CANDIDATE_IP} 443\n",
            self.base_profile().replace("proto udp\n", "proto udp\nproto tcp-client\n"),
            self.base_profile().replace("client\n", "client\ntls-client\n"),
            self.base_profile().replace("nobind\n", "nobind\nnobind\n"),
            self.base_profile() + ca_block,
            self.base_profile().replace("</ca>\n", "</ca>\n</ca>\n", 1),
            self.base_profile().replace("proto udp\n", "proto udp6\n"),
            self.base_profile().replace("remote 8.8.8.8 1194\n", 'remote "8.8.8.8" 1194\n'),
            self.base_profile().replace("nobind\n", "nobind # inline comment\n"),
            self.base_profile().replace("</ca>\n", "</ca>\nup /tmp/inline-marker\n", 1),
            self.base_profile().replace(
                "Y2E=\n", "up /tmp/inline-block-marker\nY2E=\n", 1
            ),
            self.base_profile().replace("<ca>\n", "<connection>\n<ca>\n", 1),
        )
        for profile in malformed_profiles:
            with self.subTest(profile_size=len(profile)):
                self.assert_profile_rejected(profile)

    def test_malformed_base64_and_utf8_errors_are_generic(self):
        cases = (
            ("not-base64*", "base64_invalid"),
            (self.encode_profile(b"\xff\xfe"), "utf8_invalid"),
        )
        for profile_b64, expected_kind in cases:
            with self.subTest(profile_kind=expected_kind):
                with self.assertRaises(webui.VPNGateProfileError) as caught:
                    webui._sanitize_vpngate_profile(profile_b64, self.CANDIDATE_IP)
                self.assertEqual(caught.exception.kind, expected_kind)
                self.assertNotIn(profile_b64, str(caught.exception))
                self.assertNotIn("8.8.8.8", str(caught.exception))

    def test_candidate_remote_directive_inline_and_size_reasons_are_stable(self):
        cases = (
            ("candidate", self.base_profile(), "192.168.0.4", "candidate_invalid"),
            (
                "remote",
                self.base_profile().replace(
                    f"remote {self.CANDIDATE_IP} 1194", "remote vpn.synthetic.invalid 1194"
                ),
                self.CANDIDATE_IP,
                "remote_invalid",
            ),
            (
                "mismatch",
                self.base_profile().replace(
                    f"remote {self.CANDIDATE_IP} 1194", "remote 1.1.1.1 1194"
                ),
                self.CANDIDATE_IP,
                "remote_candidate_mismatch",
            ),
            (
                "unknown-directive",
                self.base_profile().replace(
                    "nobind\n", "nobind\nsynthetic-unknown-option marker\n"
                ),
                self.CANDIDATE_IP,
                "directive_rejected",
            ),
            (
                "executable-directive",
                self.base_profile().replace("nobind\n", "nobind\nplugin synthetic-plugin\n"),
                self.CANDIDATE_IP,
                "directive_rejected",
            ),
            (
                "inline-crypto",
                self.base_profile().replace("Y2E=\n", "%%%\n", 1),
                self.CANDIDATE_IP,
                "inline_invalid",
            ),
            (
                "size-limit",
                self.base_profile() + "#" + "x" * webui.VPNGATE_OVPN_MAX_LINE_BYTES + "\n",
                self.CANDIDATE_IP,
                "size_limit",
            ),
        )
        for label, profile, candidate_ip, expected_kind in cases:
            with self.subTest(label=label):
                self.assert_profile_rejected(
                    profile,
                    candidate_ip=candidate_ip,
                    expected_kind=expected_kind,
                )

    def test_missing_required_fields_and_ambiguous_configuration_are_distinguished(self):
        missing_fields = (
            self.base_profile().replace(
                f"remote {self.CANDIDATE_IP} 1194\n", ""
            ),
            self.base_profile().replace(
                "<ca>\n"
                "-----BEGIN CERTIFICATE-----\n"
                "Y2E=\n"
                "-----END CERTIFICATE-----\n"
                "</ca>\n",
                "",
            ),
        )
        for profile in missing_fields:
            with self.subTest(profile_size=len(profile)):
                self.assert_profile_rejected(
                    profile, expected_kind="required_fields_missing"
                )

        ambiguous_profiles = (
            self.base_profile().replace("proto udp\n", "proto udp\nproto tcp-client\n"),
            self.base_profile().replace("client\n", "client\ntls-client\n", 1),
            self.base_profile().replace(
                "nobind\n", "nobind\nport 1194\n"
            ),
            self.base_profile().replace(
                "<key>\n"
                "-----BEGIN PRIVATE KEY-----\n"
                "a2V5\n"
                "-----END PRIVATE KEY-----\n"
                "</key>\n",
                "",
            ),
        )
        for profile in ambiguous_profiles:
            with self.subTest(profile_size=len(profile)):
                self.assert_profile_rejected(
                    profile, expected_kind="configuration_invalid"
                )

    def test_missing_candidate_fields_are_generic_and_never_start_openvpn(self):
        state = {
            "error_kind": "none",
            "profile_rejection_kind": "none",
        }
        popen = mock.Mock()
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "_remove_vpngate_profile_file", return_value=True), \
             mock.patch.object(webui.subprocess, "Popen", popen):
            ok, error = webui._try_ovpn_candidate({"ip": self.CANDIDATE_IP})

        self.assertFalse(ok)
        self.assertEqual(error, "Profil VPN Gate invalide ou connexion impossible.")
        self.assertEqual(state["error_kind"], "profile_rejected")
        self.assertEqual(state["profile_rejection_kind"], "required_fields_missing")
        self.assertNotIn(self.CANDIDATE_IP, error)
        popen.assert_not_called()

    def test_oversized_profile_is_rejected(self):
        oversized_comments = "#x\n" * (webui.VPNGATE_OVPN_MAX_PROFILE_BYTES // 2)
        oversized_inline = ("QUJD" * 16) + "\n"
        oversized_inline = oversized_inline * (
            webui.VPNGATE_OVPN_MAX_INLINE_BLOCK_BYTES // 64 + 1
        )
        cases = (
            self.base_profile() + oversized_comments,
            self.base_profile().replace(
                "persist-tun\n",
                "persist-tun\n#" + "x" * webui.VPNGATE_OVPN_MAX_LINE_BYTES + "\n",
            ),
            self.base_profile().replace(
                "Y2E=\n",
                oversized_inline,
            ),
        )
        for profile in cases:
            with self.subTest(profile_size=len(profile)):
                self.assert_profile_rejected(profile, expected_kind="size_limit")

    def test_try_candidate_writes_only_the_reconstructed_profile(self):
        raw_profile = self.base_profile()
        expected = self.sanitize(raw_profile)
        encoded = self.encode_profile(raw_profile)
        process = mock.Mock()
        process.poll.return_value = 1
        process.returncode = 1
        process.stdout = io.StringIO("")
        observed = {}

        def capture_profile_at_launch(command, **_kwargs):
            path = command[command.index("--config") + 1]
            observed["path"] = path
            observed["config"] = Path(path).read_text(encoding="utf-8")
            observed["mode"] = Path(path).stat().st_mode & 0o777
            observed["directory_entries"] = sorted(
                entry.name for entry in Path(path).parent.iterdir()
            )
            return process

        popen = mock.Mock(side_effect=capture_profile_at_launch)

        with tempfile.TemporaryDirectory(prefix="vpngate-profile-sanitize-") as temp_dir:
            target = Path(temp_dir) / "profile.ovpn"
            with mock.patch.object(webui, "VPNGATE_OVPN_CONFIG_PATH", str(target)), \
                 mock.patch.object(webui.subprocess, "Popen", popen), \
                 mock.patch.object(webui, "_add_ovpn_rule") as add_rule, \
                 mock.patch.object(webui, "_remove_ovpn_rule"), \
                 mock.patch.object(webui.time, "sleep"):
                ok, _error = webui._try_ovpn_candidate({
                    "ip": self.CANDIDATE_IP,
                    "ovpn_b64": encoded,
                })

            self.assertFalse(ok)
            self.assertEqual(observed["path"], str(target))
            self.assertEqual(observed["config"], expected["config"])
            self.assertEqual(observed["mode"], 0o600)
            self.assertEqual(observed["directory_entries"], ["profile.ovpn"])
            self.assertNotIn("synthetic-profile-marker", observed["config"])
            self.assertFalse(target.exists())
            self.assertEqual(popen.call_count, 1)
            openvpn_command = popen.call_args.args[0]
            self.assertEqual(openvpn_command[0], "openvpn")
            self.assertEqual(openvpn_command[openvpn_command.index("--config") + 1], str(target))
            add_rule.assert_called_once_with(
                self.CANDIDATE_IP, expected["remote_proto"], expected["remote_port"]
            )

    def test_partial_profile_file_is_removed_when_write_fails(self):
        marker = "synthetic-private-write-failure"
        raw_profile = self.base_profile()
        popen = mock.Mock()
        add_rule = mock.Mock()

        with tempfile.TemporaryDirectory(prefix="vpngate-profile-partial-") as temp_dir:
            target = Path(temp_dir) / "profile.ovpn"
            with mock.patch.object(webui, "VPNGATE_OVPN_CONFIG_PATH", str(target)), \
                 mock.patch.object(webui.os, "fsync", side_effect=OSError(marker)), \
                 mock.patch.object(webui.subprocess, "Popen", popen), \
                 mock.patch.object(webui, "_add_ovpn_rule", add_rule), \
                 mock.patch.object(webui, "_remove_ovpn_rule"):
                ok, error = webui._try_ovpn_candidate({
                    "ip": self.CANDIDATE_IP,
                    "ovpn_b64": self.encode_profile(raw_profile),
                })

            self.assertFalse(ok)
            self.assertNotIn(marker, error)
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(temp_dir).iterdir()), [])
            add_rule.assert_not_called()
            popen.assert_not_called()

    def test_stale_profile_is_removed_before_rejecting_new_payload(self):
        marker = "synthetic-stale-profile-private-marker"
        candidate = {
            "ip": self.CANDIDATE_IP,
            "ovpn_b64": self.encode_profile(
                self.base_profile().replace(
                    "nobind\n", f"nobind\nup /tmp/{marker}\n"
                )
            ),
        }
        popen = mock.Mock()

        with tempfile.TemporaryDirectory(prefix="vpngate-profile-stale-") as temp_dir:
            target = Path(temp_dir) / "profile.ovpn"
            target.write_text(marker, encoding="utf-8")
            with mock.patch.object(webui, "VPNGATE_OVPN_CONFIG_PATH", str(target)), \
                 mock.patch.object(webui.subprocess, "Popen", popen):
                ok, error = webui._try_ovpn_candidate(candidate)

            self.assertFalse(ok)
            self.assertNotIn(marker, error)
            self.assertFalse(target.exists())
            popen.assert_not_called()

    def test_firewall_rule_error_is_generic_and_removes_profile(self):
        marker = "synthetic-private-rule-error"
        process = mock.Mock()
        popen = mock.Mock(return_value=process)
        remove_rule = mock.Mock()

        with tempfile.TemporaryDirectory(prefix="vpngate-profile-rule-error-") as temp_dir:
            target = Path(temp_dir) / "profile.ovpn"
            with mock.patch.object(webui, "VPNGATE_OVPN_CONFIG_PATH", str(target)), \
                 mock.patch.object(webui, "VPN_PROC", None), \
                 mock.patch.object(webui, "_add_ovpn_rule", side_effect=RuntimeError(marker)), \
                 mock.patch.object(webui, "_remove_ovpn_rule", remove_rule), \
                 mock.patch.object(webui.subprocess, "Popen", popen):
                ok, error = webui._try_ovpn_candidate({
                    "ip": self.CANDIDATE_IP,
                    "ovpn_b64": self.encode_profile(),
                })

            self.assertFalse(ok)
            self.assertNotIn(marker, error)
            self.assertFalse(target.exists())
            remove_rule.assert_not_called()
            popen.assert_not_called()

    def test_malformed_egress_result_stops_process_and_cleans_profile_and_rule(self):
        marker = "synthetic-private-egress-error"
        malformed_results = (
            None,
            {},
            {"reachable": "true", "ip": marker},
            RuntimeError(marker),
        )
        for result in malformed_results:
            with self.subTest(result_kind=type(result).__name__):
                process = mock.Mock()
                process.poll.return_value = None
                popen = mock.Mock(return_value=process)
                add_rule = mock.Mock()
                remove_rule = mock.Mock()

                with tempfile.TemporaryDirectory(prefix="vpngate-profile-egress-error-") as temp_dir:
                    target = Path(temp_dir) / "profile.ovpn"
                    if isinstance(result, BaseException):
                        get_public_ip = mock.Mock(side_effect=result)
                    else:
                        get_public_ip = mock.Mock(return_value=result)
                    with mock.patch.object(webui, "VPNGATE_OVPN_CONFIG_PATH", str(target)), \
                         mock.patch.object(webui, "VPN_PROC", None), \
                         mock.patch.object(webui, "_add_ovpn_rule", add_rule), \
                         mock.patch.object(webui, "_remove_ovpn_rule", remove_rule), \
                         mock.patch.object(webui, "get_vpn_interfaces", return_value=[
                             {"name": "tun0", "state": "UP"}
                         ]), \
                         mock.patch.object(webui, "get_public_ip", get_public_ip), \
                         mock.patch.object(webui.subprocess, "Popen", popen), \
                         mock.patch.object(webui.time, "sleep"):
                        ok, error = webui._try_ovpn_candidate({
                            "ip": self.CANDIDATE_IP,
                            "ovpn_b64": self.encode_profile(),
                        })

                    self.assertFalse(ok)
                    self.assertNotIn(marker, error)
                    self.assertFalse(target.exists())
                    add_rule.assert_called_once_with(self.CANDIDATE_IP, "udp", 1194)
                    remove_rule.assert_called()
                    process.terminate.assert_called_once()
                    process.wait.assert_called()
                    popen.assert_called_once()
                    self.assertIs(
                        popen.call_args.kwargs["stdout"], subprocess.DEVNULL
                    )
                    self.assertIs(
                        popen.call_args.kwargs["stderr"], subprocess.DEVNULL
                    )

    def test_invalid_profile_never_reaches_openvpn_or_logs_raw_input(self):
        marker = "synthetic-command-payload-private-marker"
        raw_profile = self.base_profile().replace(
            "nobind\n", f"nobind\nup /tmp/{marker}\n"
        )
        candidate = {
            "ip": self.CANDIDATE_IP,
            "hostname": "candidate.synthetic.invalid",
            "country": "Synthetic",
            "country_code": "ZZ",
            "speed_mbps": 1.0,
            "ping_ms": 10,
            "perf_score": 1.0,
            "ovpn_b64": self.encode_profile(raw_profile),
        }
        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 7,
            "connected": False,
            "active_tunnel": None,
            "log": [],
            "profile_rejection_kind": "none",
        }
        output = io.StringIO()
        popen = mock.Mock()
        fetch = mock.Mock(return_value=[candidate])
        attempt = mock.Mock(wraps=webui._try_ovpn_candidate)

        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "ACTIVE_TUNNEL", None), \
             mock.patch.object(webui, "disconnect_vpn", return_value={"ok": True}), \
             mock.patch.object(webui, "_fetch_ranked_free_tunnels", fetch), \
             mock.patch.object(webui, "_try_ovpn_candidate", attempt), \
             mock.patch.object(webui.subprocess, "Popen", popen), \
             redirect_stdout(output):
            webui._run_autoconnect_worker(max_attempts=1)

        self.assertFalse(state["connected"])
        self.assertFalse(state["running"])
        self.assertEqual(state["attempt"], 1)
        self.assertEqual(state["error_kind"], "profile_rejected")
        self.assertEqual(state["profile_rejection_kind"], "directive_rejected")
        serialized = json.dumps(state)
        self.assertNotIn(marker, output.getvalue())
        self.assertNotIn(marker, serialized)
        self.assertNotIn(candidate["ip"], serialized)
        self.assertNotIn(candidate["hostname"], serialized)
        self.assertNotIn(candidate["ovpn_b64"], serialized)
        self.assertNotIn(raw_profile, output.getvalue())
        self.assertNotIn(raw_profile, serialized)
        fetch.assert_called_once()
        attempt.assert_called_once()
        popen.assert_not_called()


class AutoConnectFailureClassificationTests(unittest.TestCase):
    CANDIDATE_IP = "8.8.8.8"
    CANDIDATE_HOST = "candidate.synthetic.invalid"
    PRIVATE_MARKER = "synthetic-private-exception-detail"
    CATALOGUE_FAILURE_KINDS = {
        "none",
        "timeout",
        "fetch_failed",
        "size_limit",
        "parse_invalid",
        "catalogue_empty",
        "no_eligible_candidate",
        "cleanup_failed",
        "internal_error",
    }
    ERROR_KINDS = {
        "none",
        "catalogue_unavailable",
        "catalogue_empty",
        "profile_rejected",
        "profile_cleanup_failed",
        "profile_write_failed",
        "firewall_rule_failed",
        "openvpn_start_failed",
        "openvpn_exited_early",
        "tun_state_check_failed",
        "tun_timeout",
        "egress_verification_failed",
        "cleanup_failed",
        "internal_error",
    }

    @classmethod
    def candidate(cls, *, profile=None):
        if profile is None:
            profile = VPNGateProfileSanitizerTests.base_profile()
        return {
            "ip": cls.CANDIDATE_IP,
            "hostname": cls.CANDIDATE_HOST,
            "country": "Synthetic",
            "country_code": "ZZ",
            "speed_mbps": 1.0,
            "ping_ms": 10,
            "perf_score": 1.0,
            "ovpn_b64": base64.b64encode(profile.encode("utf-8")).decode("ascii"),
        }

    def run_failure_case(self, case):
        raw_profile = VPNGateProfileSanitizerTests.base_profile()
        if case in {"profile_rejected", "profile_rejected_cleanup_failed"}:
            raw_profile = raw_profile.replace(
                "nobind\n", f"nobind\nup /tmp/{self.PRIVATE_MARKER}\n"
            )
        candidate = self.candidate(profile=raw_profile)

        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 7,
            "connected": False,
            "active_tunnel": None,
            "log": [],
            "error_kind": "none",
            "profile_rejection_kind": "none",
        }
        process = mock.Mock()
        process.poll.side_effect = lambda: 1 if process.terminate.called else None
        popen = mock.Mock(return_value=process)
        output = io.StringIO()
        errors = io.StringIO()

        with tempfile.TemporaryDirectory(prefix="sentinel-autoconnect-classify-") as temp_dir:
            config_path = Path(temp_dir) / "profile.ovpn"
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(webui, "AUTOCONNECT_STATE", state))
                stack.enter_context(mock.patch.object(webui, "ACTIVE_TUNNEL", None))
                stack.enter_context(mock.patch.object(webui, "ACTIVE_OVPN_RULE", None))
                stack.enter_context(mock.patch.object(webui, "VPN_PROC", None))
                stack.enter_context(mock.patch.object(webui, "VPNGATE_OVPN_CONFIG_PATH", str(config_path)))
                stack.enter_context(mock.patch.object(webui, "disconnect_vpn", return_value={"ok": True}))
                stack.enter_context(mock.patch.object(
                    webui, "_fetch_ranked_free_tunnels", return_value=[candidate]
                ))
                stack.enter_context(mock.patch.object(webui.subprocess, "Popen", popen))
                stack.enter_context(mock.patch.object(webui.time, "sleep"))
                stack.enter_context(redirect_stdout(output))
                stack.enter_context(redirect_stderr(errors))

                if case == "profile_cleanup_failed":
                    stack.enter_context(mock.patch.object(
                        webui, "_remove_vpngate_profile_file", return_value=False
                    ))
                elif case == "profile_rejected_cleanup_failed":
                    stack.enter_context(mock.patch.object(
                        webui, "_remove_vpngate_profile_file", side_effect=[True, False]
                    ))
                elif case == "profile_write_failed":
                    stack.enter_context(mock.patch.object(
                        webui, "_write_vpngate_profile_file", return_value=False
                    ))
                elif case == "firewall_rule_failed":
                    stack.enter_context(mock.patch.object(
                        webui,
                        "run_cmd",
                        return_value={"ok": False, "code": 1, "stdout": "", "stderr": self.PRIVATE_MARKER},
                    ))
                elif case == "openvpn_start_failed":
                    popen.side_effect = RuntimeError(self.PRIVATE_MARKER)
                    stack.enter_context(mock.patch.object(
                        webui, "run_cmd", return_value={"ok": True, "code": 0, "stdout": "", "stderr": ""}
                    ))
                elif case == "openvpn_exited_early":
                    process.poll.side_effect = None
                    process.poll.return_value = 1
                    stack.enter_context(mock.patch.object(
                        webui, "run_cmd", return_value={"ok": True, "code": 0, "stdout": "", "stderr": ""}
                    ))
                elif case == "tun_state_check_failed":
                    stack.enter_context(mock.patch.object(
                        webui,
                        "get_vpn_interfaces",
                        side_effect=RuntimeError(self.PRIVATE_MARKER),
                    ))
                    stack.enter_context(mock.patch.object(
                        webui, "run_cmd", return_value={"ok": True, "code": 0, "stdout": "", "stderr": ""}
                    ))
                elif case == "tun_timeout":
                    stack.enter_context(mock.patch.object(webui, "get_vpn_interfaces", return_value=[]))
                    stack.enter_context(mock.patch.object(
                        webui, "run_cmd", return_value={"ok": True, "code": 0, "stdout": "", "stderr": ""}
                    ))
                elif case == "profile_cleanup_after_tun":
                    stack.enter_context(mock.patch.object(
                        webui, "_write_vpngate_profile_file", return_value=True
                    ))
                    stack.enter_context(mock.patch.object(
                        webui, "_remove_vpngate_profile_file", side_effect=[True, False, True]
                    ))
                    stack.enter_context(mock.patch.object(
                        webui,
                        "get_vpn_interfaces",
                        return_value=[{"name": "tun0", "state": "UP"}],
                    ))
                    stack.enter_context(mock.patch.object(
                        webui, "run_cmd", return_value={"ok": True, "code": 0, "stdout": "", "stderr": ""}
                    ))
                elif case == "egress_verification_failed":
                    stack.enter_context(mock.patch.object(
                        webui,
                        "get_vpn_interfaces",
                        return_value=[{"name": "tun0", "state": "UP"}],
                    ))
                    stack.enter_context(mock.patch.object(
                        webui,
                        "get_public_ip",
                        side_effect=RuntimeError(self.PRIVATE_MARKER),
                    ))
                    stack.enter_context(mock.patch.object(
                        webui, "run_cmd", return_value={"ok": True, "code": 0, "stdout": "", "stderr": ""}
                    ))
                elif case == "cleanup_failed":
                    stack.enter_context(mock.patch.object(webui, "get_vpn_interfaces", return_value=[]))

                    def fail_rule_removal(command, timeout=15):
                        if len(command) > 1 and command[1] == "-D":
                            return {"ok": False, "code": 1, "stdout": "", "stderr": self.PRIVATE_MARKER}
                        return {"ok": True, "code": 0, "stdout": "", "stderr": ""}

                    stack.enter_context(mock.patch.object(webui, "run_cmd", side_effect=fail_rule_removal))

                webui._run_autoconnect_worker(max_attempts=1)
                if case == "firewall_rule_failed":
                    self.assertIsNone(webui.ACTIVE_OVPN_RULE)
                if case == "cleanup_failed":
                    self.assertEqual(
                        webui.ACTIVE_OVPN_RULE,
                        (self.CANDIDATE_IP, "udp", "1194"),
                    )

        rendered = "\n".join((output.getvalue(), errors.getvalue(), json.dumps(state)))
        self.assertNotIn(self.CANDIDATE_IP, rendered)
        self.assertNotIn(self.CANDIDATE_HOST, rendered)
        self.assertNotIn(self.PRIVATE_MARKER, rendered)
        self.assertNotIn(raw_profile, rendered)
        self.assertNotIn(candidate["ovpn_b64"], rendered)
        self.assertFalse(state["connected"])
        self.assertFalse(state["running"])
        self.assertEqual(state["attempt"], 1)
        self.assertIn(state["error_kind"], self.ERROR_KINDS)
        self.assertIn(
            state["profile_rejection_kind"],
            VPNGateProfileSanitizerTests.PROFILE_REJECTION_KINDS,
        )
        return state, output.getvalue(), popen, process

    def test_catalogue_failures_are_classified_without_details(self):
        for error_kind, fetch_result in (
            ("catalogue_unavailable", RuntimeError(self.PRIVATE_MARKER)),
            ("catalogue_empty", []),
        ):
            with self.subTest(error_kind=error_kind):
                state = {
                    "running": False,
                    "attempt": 0,
                    "max_attempts": 7,
                    "connected": False,
                    "active_tunnel": None,
                    "log": [],
                    "error_kind": "none",
                }
                output = io.StringIO()
                fetch = mock.Mock(side_effect=fetch_result) if isinstance(fetch_result, BaseException) else mock.Mock(return_value=fetch_result)
                with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
                     mock.patch.object(webui, "ACTIVE_TUNNEL", None), \
                     mock.patch.object(webui, "disconnect_vpn", return_value={"ok": True}), \
                     mock.patch.object(webui, "_fetch_ranked_free_tunnels", fetch), \
                     redirect_stdout(output):
                    webui._run_autoconnect_worker(max_attempts=1)

                self.assertEqual(state["error_kind"], error_kind)
                self.assertFalse(state["running"])
                self.assertEqual(state["attempt"], 0)
                serialized = json.dumps(state) + output.getvalue()
                self.assertNotIn(self.PRIVATE_MARKER, serialized)
                self.assertNotIn(self.CANDIDATE_IP, serialized)
                self.assertNotIn(self.CANDIDATE_HOST, serialized)

    def test_catalogue_failure_subcodes_are_allowlisted_and_generic(self):
        error_kinds = {
            "timeout": "catalogue_unavailable",
            "fetch_failed": "catalogue_unavailable",
            "size_limit": "catalogue_unavailable",
            "parse_invalid": "catalogue_unavailable",
            "catalogue_empty": "catalogue_empty",
            "no_eligible_candidate": "catalogue_empty",
            "internal_error": "catalogue_unavailable",
        }
        markers = (
            "https://private-feed.synthetic.invalid/path?secret=marker",
            "upstream-status-403",
            "203.0.113.44",
            "private-host.synthetic.invalid",
            "raw-csv-body-secret-marker",
            "raw-json-body-secret-marker",
        )

        for failure_kind, expected_error in error_kinds.items():
            with self.subTest(failure_kind=failure_kind):
                state = {
                    "running": False,
                    "attempt": 0,
                    "max_attempts": 1,
                    "connected": False,
                    "active_tunnel": None,
                    "log": [],
                    "error_kind": "none",
                    "profile_rejection_kind": "none",
                    "catalogue_failure_kind": "none",
                }
                before = json.loads(json.dumps(state))
                output = io.StringIO()
                errors = io.StringIO()
                if failure_kind == "internal_error":
                    failure = RuntimeError(" ".join(markers))
                else:
                    failure = webui.VPNGateFeedError(kind=failure_kind)
                fetch = mock.Mock(side_effect=failure)
                attempt = mock.Mock()

                with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
                     mock.patch.object(webui, "ACTIVE_TUNNEL", None), \
                     mock.patch.object(webui, "disconnect_vpn", return_value={"ok": True}), \
                     mock.patch.object(webui, "_fetch_ranked_free_tunnels", fetch), \
                     mock.patch.object(webui, "_try_ovpn_candidate", attempt), \
                     redirect_stdout(output), redirect_stderr(errors):
                    webui._run_autoconnect_worker(max_attempts=1)

                self.assertEqual(state["error_kind"], expected_error)
                self.assertEqual(state["catalogue_failure_kind"], failure_kind)
                self.assertFalse(state["running"])
                self.assertFalse(state["connected"])
                self.assertEqual(state["attempt"], 0)
                fetch.assert_called_once()
                attempt.assert_not_called()
                serialized = json.dumps(state, sort_keys=True)
                for marker in markers:
                    self.assertNotIn(marker, serialized)
                    self.assertNotIn(marker, output.getvalue())
                    self.assertNotIn(marker, errors.getvalue())
                self.assertIsNone(state["active_tunnel"])
                forbidden_keys = (
                    "body", "url", "response", "exception", "candidate", "cursor"
                )
                for forbidden_key in forbidden_keys:
                    self.assertNotIn(forbidden_key, state)

    def test_initial_cleanup_failure_sets_only_catalogue_cleanup_enum(self):
        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 1,
            "connected": False,
            "active_tunnel": None,
            "log": [],
            "error_kind": "none",
            "profile_rejection_kind": "none",
            "catalogue_failure_kind": "none",
        }
        marker = "synthetic-private-cleanup-output"
        fetch = mock.Mock()
        output = io.StringIO()
        errors = io.StringIO()
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "ACTIVE_TUNNEL", None), \
             mock.patch.object(
                 webui, "disconnect_vpn",
                 return_value={"ok": False, "output": marker},
             ), \
             mock.patch.object(webui, "_fetch_ranked_free_tunnels", fetch), \
             redirect_stdout(output), redirect_stderr(errors):
            webui._run_autoconnect_worker(max_attempts=1)

        self.assertEqual(state["error_kind"], "cleanup_failed")
        self.assertEqual(state["catalogue_failure_kind"], "cleanup_failed")
        self.assertEqual(state["attempt"], 0)
        fetch.assert_not_called()
        self.assertNotIn(marker, json.dumps(state))
        self.assertNotIn(marker, output.getvalue())
        self.assertNotIn(marker, errors.getvalue())

    def test_initial_cleanup_exception_is_redacted_and_stops_before_fetch(self):
        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 1,
            "connected": False,
            "active_tunnel": None,
            "log": [],
            "error_kind": "none",
            "profile_rejection_kind": "none",
            "catalogue_failure_kind": "none",
        }
        marker = "cleanup-exception-private-detail"
        fetch = mock.Mock()
        output = io.StringIO()
        errors = io.StringIO()
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "ACTIVE_TUNNEL", None), \
             mock.patch.object(
                 webui, "disconnect_vpn", side_effect=RuntimeError(marker)
             ), \
             mock.patch.object(webui, "_fetch_ranked_free_tunnels", fetch), \
             mock.patch.object(webui, "_try_ovpn_candidate") as attempt, \
             redirect_stdout(output), redirect_stderr(errors):
            webui._run_autoconnect_worker(max_attempts=1)

        self.assertEqual(state["error_kind"], "cleanup_failed")
        self.assertEqual(state["catalogue_failure_kind"], "cleanup_failed")
        self.assertEqual(state["attempt"], 0)
        self.assertFalse(state["running"])
        self.assertIsNone(state["active_tunnel"])
        fetch.assert_not_called()
        attempt.assert_not_called()
        self.assertNotIn(marker, json.dumps(state))
        self.assertNotIn(marker, output.getvalue())
        self.assertNotIn(marker, errors.getvalue())

    def test_unknown_catalogue_failure_kind_becomes_internal_error(self):
        markers = (
            "https://private-feed.synthetic.invalid/secret",
            "203.0.113.45",
            "private-host.synthetic.invalid",
            "raw-body-secret-marker",
        )
        state = {"catalogue_failure_kind": "none", "error_kind": "none"}
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state):
            webui._set_catalogue_failure_kind(" ".join(markers))

        self.assertEqual(state["catalogue_failure_kind"], "internal_error")
        for marker in markers:
            self.assertNotIn(marker, json.dumps(state))
        error = webui.VPNGateFeedError(kind=" ".join(markers))
        self.assertEqual(error.kind, "internal_error")
        self.assertEqual(str(error), "VPN Gate feed unavailable")
        for marker in markers:
            self.assertNotIn(marker, str(error))

    def test_catalogue_failure_enum_matches_exact_contract(self):
        expected_kinds = (
            "none",
            "timeout",
            "fetch_failed",
            "size_limit",
            "parse_invalid",
            "catalogue_empty",
            "no_eligible_candidate",
            "cleanup_failed",
            "internal_error",
        )

        self.assertEqual(len(expected_kinds), len(set(expected_kinds)))
        self.assertEqual(
            set(expected_kinds), webui.VPNGATE_CATALOGUE_FAILURE_KINDS
        )
        self.assertEqual(
            len(expected_kinds), len(webui.VPNGATE_CATALOGUE_FAILURE_KINDS)
        )

    def test_candidate_failure_stages_have_stable_generic_classification(self):
        cases = {
            "profile_rejected": "profile_rejected",
            "profile_rejected_cleanup_failed": "cleanup_failed",
            "profile_cleanup_failed": "profile_cleanup_failed",
            "profile_write_failed": "profile_write_failed",
            "firewall_rule_failed": "firewall_rule_failed",
            "openvpn_start_failed": "openvpn_start_failed",
            "openvpn_exited_early": "openvpn_exited_early",
            "tun_state_check_failed": "tun_state_check_failed",
            "tun_timeout": "tun_timeout",
            "profile_cleanup_after_tun": "profile_cleanup_failed",
            "egress_verification_failed": "egress_verification_failed",
            "cleanup_failed": "cleanup_failed",
        }
        for case, expected_kind in cases.items():
            with self.subTest(case=case):
                state, _output, popen, _process = self.run_failure_case(case)
                self.assertEqual(state["error_kind"], expected_kind)
                expected_profile_kind = {
                    "profile_rejected": "directive_rejected",
                    "profile_rejected_cleanup_failed": "cleanup_failed",
                }.get(case, "none")
                self.assertEqual(
                    state["profile_rejection_kind"], expected_profile_kind
                )
                if case in {"profile_rejected", "profile_rejected_cleanup_failed"}:
                    popen.assert_not_called()
                if case == "firewall_rule_failed":
                    popen.assert_not_called()
                if case == "openvpn_start_failed":
                    popen.assert_called_once()

    def test_profile_rejection_subcode_is_whitelisted_in_status_api_only(self):
        state, _output, popen, _process = self.run_failure_case("profile_rejected")
        raw_profile = VPNGateProfileSanitizerTests.base_profile().replace(
            "nobind\n", f"nobind\nup /tmp/{self.PRIVATE_MARKER}\n"
        )
        candidate = self.candidate(profile=raw_profile)
        handler = webui.Handler.__new__(webui.Handler)
        handler.path = "/api/autoconnect/status"
        handler.wfile = io.BytesIO()
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state):
            handler.do_GET()

        body = handler.wfile.getvalue().decode("utf-8")
        payload = json.loads(body)
        self.assertEqual(payload["error_kind"], "profile_rejected")
        self.assertEqual(payload["profile_rejection_kind"], "directive_rejected")
        self.assertNotIn(self.CANDIDATE_IP, body)
        self.assertNotIn(self.CANDIDATE_HOST, body)
        self.assertNotIn(self.PRIVATE_MARKER, body)
        self.assertNotIn("up /tmp/", body)
        self.assertNotIn(raw_profile, body)
        self.assertNotIn(candidate["ovpn_b64"], body)
        self.assertNotIn("profile_rejection_kind", webui.HTML_PAGE)
        popen.assert_not_called()

    def test_autoconnect_status_projects_allowlisted_scalars_without_mutating_state(self):
        markers = {
            "host": "candidate.private-host-marker.synthetic.invalid",
            "ip": "198.51.100.77",
            "public_ip": "public-ip-secret-marker",
            "profile": "raw-profile-secret-marker",
            "remote": "remote-directive-secret-marker",
            "crypto": "inline-private-key-secret-marker",
            "log": "private-autoconnect-log-marker",
        }
        state = {
            "running": False,
            "attempt": 1,
            "max_attempts": 1,
            "connected": False,
            "active_tunnel": {
                "hostname": markers["host"],
                "ip": markers["ip"],
                "public_ip": markers["public_ip"],
                "ovpn_profile": markers["profile"],
                "remote": markers["remote"],
                "crypto": markers["crypto"],
            },
            "error_kind": "profile_rejected",
            "profile_rejection_kind": "directive_rejected",
            "catalogue_failure_kind": "size_limit",
            "log": [markers["log"], markers["host"], markers["ip"]],
        }
        before = json.loads(json.dumps(state))
        captured = []
        handler = webui.Handler.__new__(webui.Handler)
        handler.path = "/api/autoconnect/status"
        handler._send_json = lambda payload, status=200: captured.append((payload, status))
        stdout = io.StringIO()
        stderr = io.StringIO()

        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            handler.do_GET()

        self.assertEqual(len(captured), 1)
        payload, status = captured[0]
        self.assertEqual(status, 200)
        self.assertIsNot(payload, state)
        self.assertEqual(
            set(payload),
            {
                "running",
                "attempt",
                "max_attempts",
                "connected",
                "error_kind",
                "profile_rejection_kind",
                "catalogue_failure_kind",
            },
        )
        self.assertIs(type(payload["running"]), bool)
        self.assertIs(type(payload["connected"]), bool)
        self.assertIs(type(payload["attempt"]), int)
        self.assertIs(type(payload["max_attempts"]), int)
        self.assertGreaterEqual(payload["attempt"], 0)
        self.assertLessEqual(payload["attempt"], payload["max_attempts"])
        self.assertGreaterEqual(payload["max_attempts"], 1)
        self.assertLessEqual(payload["max_attempts"], 15)
        self.assertIn(payload["error_kind"], webui.AUTOCONNECT_ERROR_KINDS)
        self.assertEqual(payload["error_kind"], "profile_rejected")
        self.assertIn(
            payload["profile_rejection_kind"],
            webui.VPNGATE_PROFILE_REJECTION_KINDS,
        )
        self.assertEqual(payload["profile_rejection_kind"], "directive_rejected")
        self.assertIn(
            payload["catalogue_failure_kind"], self.CATALOGUE_FAILURE_KINDS
        )
        self.assertEqual(payload["catalogue_failure_kind"], "size_limit")

        status_json = json.dumps(payload, sort_keys=True)
        for marker in markers.values():
            self.assertNotIn(marker, status_json)
            self.assertNotIn(marker, stdout.getvalue())
            self.assertNotIn(marker, stderr.getvalue())
            self.assertNotIn(marker, webui.HTML_PAGE)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("profile_rejected:", webui.HTML_PAGE)
        self.assertNotIn("profile_rejection_kind", webui.HTML_PAGE)
        self.assertNotIn("catalogue_failure_kind", webui.HTML_PAGE)
        self.assertEqual(state, before)

    def test_api_status_get_projects_autoconnect_and_omits_active_tunnel(self):
        markers = {
            "host": "candidate.private-host-marker.synthetic.invalid",
            "ip": "198.51.100.77",
            "public_ip": "public-ip-secret-marker",
            "profile": "raw-profile-secret-marker",
            "remote": "remote-directive-secret-marker",
            "crypto": "inline-private-key-secret-marker",
            "log": "private-autoconnect-log-marker",
        }
        active_tunnel = {
            "hostname": markers["host"],
            "ip": markers["ip"],
            "public_ip": markers["public_ip"],
            "ovpn_profile": markers["profile"],
            "remote": markers["remote"],
            "crypto": markers["crypto"],
        }
        state = {
            "running": False,
            "attempt": 1,
            "max_attempts": 1,
            "connected": True,
            "active_tunnel": active_tunnel,
            "error_kind": "none",
            "profile_rejection_kind": "none",
            "catalogue_failure_kind": "no_eligible_candidate",
            "log": [markers["log"], markers["host"], markers["ip"]],
        }
        state_before = json.loads(json.dumps(state))
        tunnel_before = json.loads(json.dumps(active_tunnel))
        captured = []
        handler = webui.Handler.__new__(webui.Handler)
        handler.path = "/api/status"
        handler._send_json = lambda payload, status=200: captured.append((payload, status))
        output = io.StringIO()
        errors = io.StringIO()

        with mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "ACTIVE_TUNNEL", active_tunnel), \
             mock.patch.object(webui, "get_vpn_interfaces", return_value=[]), \
             mock.patch.object(webui, "get_killswitch_status", return_value={"active": True}), \
             mock.patch.object(webui, "get_public_ip", return_value={"reachable": False}), \
             mock.patch.object(webui, "get_keys", return_value={"available": False}), \
             redirect_stdout(output), redirect_stderr(errors):
            handler.do_GET()

        self.assertEqual(len(captured), 1)
        payload, status = captured[0]
        self.assertEqual(status, 200)
        self.assertEqual(
            set(payload), {"cli", "interfaces", "killswitch", "public_ip", "keys", "autoconnect"}
        )
        self.assertNotIn("active_tunnel", payload)
        self.assertEqual(
            set(payload["autoconnect"]),
            {
                "running",
                "attempt",
                "max_attempts",
                "connected",
                "error_kind",
                "profile_rejection_kind",
                "catalogue_failure_kind",
            },
        )
        self.assertIs(payload["autoconnect"]["connected"], True)
        self.assertEqual(
            payload["autoconnect"]["catalogue_failure_kind"],
            "no_eligible_candidate",
        )
        serialized = json.dumps(payload, sort_keys=True)
        for marker in markers.values():
            self.assertNotIn(marker, serialized)
            self.assertNotIn(marker, output.getvalue())
            self.assertNotIn(marker, errors.getvalue())
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(state, state_before)
        self.assertEqual(active_tunnel, tunnel_before)

    def test_autoconnect_post_projects_nested_state_and_generic_message(self):
        markers = (
            "candidate.private-host-marker.synthetic.invalid",
            "198.51.100.77",
            "public-ip-secret-marker",
            "raw-profile-secret-marker",
            "remote-directive-secret-marker",
            "inline-private-key-secret-marker",
            "private-autoconnect-log-marker",
        )
        state = {
            "running": True,
            "attempt": 0,
            "max_attempts": 1,
            "connected": False,
            "active_tunnel": {
                "hostname": markers[0],
                "ip": markers[1],
                "public_ip": markers[2],
                "ovpn_profile": markers[3],
                "remote": markers[4],
                "crypto": markers[5],
            },
            "error_kind": "none",
            "profile_rejection_kind": "none",
            "catalogue_failure_kind": "timeout",
            "log": [markers[6], markers[0], markers[1]],
        }
        before = json.loads(json.dumps(state))
        request_body = json.dumps({"country": "", "max_attempts": 1}).encode()
        captured = []
        handler = webui.Handler.__new__(webui.Handler)
        handler.path = "/api/autoconnect"
        handler.headers = {"Content-Length": str(len(request_body))}
        handler.rfile = io.BytesIO(request_body)
        handler._send_json = lambda payload, status=200: captured.append((payload, status))
        stdout = io.StringIO()
        stderr = io.StringIO()
        start = {
            "ok": True,
            "started": True,
            "message": "Connexion automatique lancée (jusqu'à 1 essais).",
            "state": state,
        }

        with mock.patch.object(webui, "start_autoconnect", return_value=start) as mocked_start, \
             redirect_stdout(stdout), redirect_stderr(stderr):
            handler.do_POST()

        mocked_start.assert_called_once_with(country="", max_attempts=1)
        self.assertEqual(len(captured), 1)
        payload, status = captured[0]
        self.assertEqual(status, 200)
        self.assertEqual(set(payload), {"ok", "started", "message", "state"})
        self.assertIs(payload["ok"], True)
        self.assertIs(payload["started"], True)
        self.assertEqual(
            payload["message"],
            "Connexion automatique lancée (jusqu'à 1 essais).",
        )
        self.assertEqual(
            set(payload["state"]),
            {
                "running",
                "attempt",
                "max_attempts",
                "connected",
                "error_kind",
                "profile_rejection_kind",
                "catalogue_failure_kind",
            },
        )
        self.assertIs(type(payload["state"]["running"]), bool)
        self.assertIs(type(payload["state"]["connected"]), bool)
        self.assertIs(type(payload["state"]["attempt"]), int)
        self.assertIs(type(payload["state"]["max_attempts"]), int)
        self.assertIn(payload["state"]["error_kind"], webui.AUTOCONNECT_ERROR_KINDS)
        self.assertIn(
            payload["state"]["profile_rejection_kind"],
            webui.VPNGATE_PROFILE_REJECTION_KINDS,
        )
        self.assertEqual(payload["state"]["catalogue_failure_kind"], "timeout")

        serialized = json.dumps(payload, sort_keys=True)
        for marker in markers:
            self.assertNotIn(marker, serialized)
            self.assertNotIn(marker, stdout.getvalue())
            self.assertNotIn(marker, stderr.getvalue())
            self.assertNotIn(marker, webui.HTML_PAGE)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(state, before)

    def test_unknown_profile_rejection_kind_becomes_generic_enum(self):
        marker = f"{self.CANDIDATE_IP} {self.CANDIDATE_HOST} {self.PRIVATE_MARKER}"
        state = {"profile_rejection_kind": "none"}
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state):
            webui._set_profile_rejection_kind(marker)

        self.assertEqual(state["profile_rejection_kind"], "internal_error")
        self.assertNotIn(marker, json.dumps(state))
        error = webui.VPNGateProfileError(marker)
        self.assertEqual(error.kind, "internal_error")
        self.assertEqual(str(error), "VPN Gate profile rejected")
        self.assertNotIn(marker, str(error))

    def test_unknown_catalogue_failure_subcode_projects_generic_enum(self):
        markers = (
            "https://private-feed.synthetic.invalid/secret",
            "203.0.113.47",
            "private-host.synthetic.invalid",
            "raw-body-secret-marker",
        )
        state = {
            "running": False,
            "attempt": 0,
            "max_attempts": 1,
            "connected": False,
            "active_tunnel": {"ip": markers[1], "hostname": markers[2]},
            "error_kind": "catalogue_unavailable",
            "profile_rejection_kind": "none",
            "catalogue_failure_kind": " ".join(markers),
            "log": list(markers),
        }
        before = json.loads(json.dumps(state))
        projected = webui._project_autoconnect_status(state)

        self.assertEqual(projected["catalogue_failure_kind"], "internal_error")
        self.assertEqual(projected["error_kind"], "internal_error")
        serialized = json.dumps(projected, sort_keys=True)
        for marker in markers:
            self.assertNotIn(marker, serialized)
        self.assertEqual(state, before)

    def test_firewall_rule_add_failure_never_starts_openvpn(self):
        state, _output, popen, _process = self.run_failure_case("firewall_rule_failed")
        self.assertEqual(state["error_kind"], "firewall_rule_failed")
        popen.assert_not_called()

    def test_failed_firewall_rule_removal_retains_active_rule_and_is_classified(self):
        rule = (self.CANDIDATE_IP, "udp", "1194")
        state = {"error_kind": "none"}
        failed = {"ok": False, "code": 1, "stdout": "", "stderr": self.PRIVATE_MARKER}
        output = io.StringIO()
        errors = io.StringIO()
        with mock.patch.object(webui, "ACTIVE_OVPN_RULE", rule), \
             mock.patch.object(webui, "AUTOCONNECT_STATE", state), \
             mock.patch.object(webui, "run_cmd", return_value=failed), \
             redirect_stdout(output), redirect_stderr(errors):
            removed = webui._remove_ovpn_rule()

            self.assertFalse(removed)
            self.assertEqual(webui.ACTIVE_OVPN_RULE, rule)
            self.assertEqual(state["error_kind"], "cleanup_failed")
            self.assertNotIn(self.PRIVATE_MARKER, json.dumps(state))
            self.assertNotIn(self.PRIVATE_MARKER, output.getvalue())
            self.assertNotIn(self.PRIVATE_MARKER, errors.getvalue())

    def test_error_kind_ui_mapping_is_whitelisted_and_accessible(self):
        source = (Path(webui.__file__).resolve().parent / "webui.py").read_text(encoding="utf-8")
        start = source.index("const AUTOCONNECT_ERROR_MESSAGES = Object.freeze({")
        end = source.index("});", start)
        mapping_source = source[start:end]
        mapped_kinds = set(re.findall(r"(?m)^\s*([a-z_]+):\s*['\"]", mapping_source))
        expected = self.ERROR_KINDS
        self.assertEqual(mapped_kinds, expected)
        self.assertEqual(set(webui.AUTOCONNECT_ERROR_KINDS), expected)
        for kind in expected:
            self.assertIn(f"{kind}:", mapping_source)
        self.assertRegex(
            source,
            r'<p id="autoconnect-error" role="status" aria-live="polite"(?: hidden)?>',
        )
        self.assertRegex(
            source,
            r"Object\.prototype\.hasOwnProperty\.call\(AUTOCONNECT_ERROR_MESSAGES,\s*kind\)",
        )
        self.assertIn(": AUTOCONNECT_ERROR_MESSAGES.internal_error;", source)
        self.assertIn("status.textContent = message;", source)

    def test_unknown_error_kind_is_replaced_by_generic_internal_error(self):
        state = {"error_kind": "none"}
        unknown = f"{self.CANDIDATE_IP} {self.CANDIDATE_HOST} {self.PRIVATE_MARKER}"
        with mock.patch.object(webui, "AUTOCONNECT_STATE", state):
            webui._set_autoconnect_error_kind(unknown)

        self.assertEqual(state["error_kind"], "internal_error")
        serialized = json.dumps(state)
        self.assertNotIn(self.CANDIDATE_IP, serialized)
        self.assertNotIn(self.CANDIDATE_HOST, serialized)
        self.assertNotIn(self.PRIVATE_MARKER, serialized)


class BoundedDNSResolutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.resolver = importlib.import_module("dns_resolver")

    @staticmethod
    def groups():
        return {
            "rpc": ("rpc-a.synthetic.invalid", "rpc-b.synthetic.invalid"),
            "vpngate": ("vpn.synthetic.invalid",),
            "lcd": ("lcd.synthetic.invalid",),
        }

    @classmethod
    def empty_groups(cls):
        return {name: [] for name in cls.groups()}

    @staticmethod
    def addrinfo(ip, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

    def test_worker_resolves_only_global_ipv4_and_deduplicates(self):
        by_host = {
            "rpc-a.synthetic.invalid": "8.8.8.8",
            "rpc-b.synthetic.invalid": "8.8.8.8",
            "vpn.synthetic.invalid": "1.1.1.1",
            "lcd.synthetic.invalid": "9.9.9.9",
        }
        calls = []

        def fake_getaddrinfo(host, port, family, socktype):
            calls.append((host, port, family, socktype))
            return self.addrinfo(by_host[host], port)

        with mock.patch.object(self.resolver.socket, "getaddrinfo", side_effect=fake_getaddrinfo):
            result = self.resolver._resolve_groups_in_worker(self.groups(), 443, 128)

        self.assertEqual(result, {
            "rpc": ["8.8.8.8"],
            "vpngate": ["1.1.1.1"],
            "lcd": ["9.9.9.9"],
        })
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(call[1:] == (443, socket.AF_INET, socket.SOCK_STREAM) for call in calls))

    def test_worker_discards_all_groups_if_one_result_is_not_global(self):
        by_host = {
            "rpc-a.synthetic.invalid": "8.8.8.8",
            "rpc-b.synthetic.invalid": "10.20.30.40",
            "vpn.synthetic.invalid": "1.1.1.1",
            "lcd.synthetic.invalid": "9.9.9.9",
        }
        output = io.StringIO()
        errors = io.StringIO()

        def fake_getaddrinfo(host, port, family, socktype):
            return self.addrinfo(by_host[host], port)

        with mock.patch.object(self.resolver.socket, "getaddrinfo", side_effect=fake_getaddrinfo), \
             redirect_stdout(output), redirect_stderr(errors):
            with self.assertRaises(Exception) as caught:
                self.resolver._resolve_groups_in_worker(self.groups(), 443, 128)

        self.assertNotIn("rpc-b.synthetic.invalid", str(caught.exception))
        self.assertNotIn("10.20.30.40", str(caught.exception))
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "")

    def test_worker_lookup_error_is_generic_and_all_or_nothing(self):
        marker = "synthetic-private-dns-error-detail"

        def fake_getaddrinfo(host, port, family, socktype):
            if host == "rpc-b.synthetic.invalid":
                raise OSError(marker)
            return self.addrinfo("8.8.8.8", port)

        with mock.patch.object(self.resolver.socket, "getaddrinfo", side_effect=fake_getaddrinfo):
            with self.assertRaises(Exception) as caught:
                self.resolver._resolve_groups_in_worker(self.groups(), 443, 128)

        self.assertNotIn(marker, str(caught.exception))
        self.assertNotIn("rpc-b.synthetic.invalid", str(caught.exception))

    def test_parser_accepts_only_bounded_well_formed_global_ipv4_output(self):
        groups = self.groups()
        parsed = self.resolver._parse_worker_output(
            b"rpc 8.8.8.8\nvpngate 1.1.1.1\nlcd 9.9.9.9\n",
            groups,
            4,
        )
        self.assertEqual(parsed, {
            "rpc": ["8.8.8.8"],
            "vpngate": ["1.1.1.1"],
            "lcd": ["9.9.9.9"],
        })

        invalid_outputs = (
            b"rpc 10.20.30.40\n",
            b"rpc not-an-ip\n",
            b"other 8.8.8.8\n",
            b"rpc 8.8.8.8\nbroken-line\n",
            b"rpc 8.8.8.8\nrpc 1.1.1.1\n",
        )
        for data in invalid_outputs:
            with self.subTest(data_length=len(data)):
                self.assertIsNone(self.resolver._parse_worker_output(data, groups, 1))

    def test_parent_api_returns_empty_groups_and_hides_nonzero_child_output(self):
        marker = "synthetic-private-dns-error-detail"
        process = mock.Mock()
        process.poll.return_value = 7
        process.wait.return_value = 7
        command = [sys.executable, "-c", "pass"]
        output = io.StringIO()
        errors = io.StringIO()

        with mock.patch.object(self.resolver, "_worker_command", return_value=command), \
             mock.patch.object(self.resolver.subprocess, "Popen", return_value=process) as popen, \
             mock.patch.object(self.resolver, "_read_bounded_output", return_value=f"rpc 8.8.8.8\n{marker}\n".encode()), \
             redirect_stdout(output), redirect_stderr(errors):
            result = self.resolver.resolve_ipv4_host_groups(self.groups(), 443)

        self.assertEqual(result, self.empty_groups())
        process.wait.assert_called()
        self.assertEqual(popen.call_args.kwargs.get("stderr"), subprocess.DEVNULL)
        self.assertNotIn(marker, output.getvalue())
        self.assertNotIn(marker, errors.getvalue())
        self.assertNotIn("8.8.8.8", output.getvalue())
        self.assertNotIn("8.8.8.8", errors.getvalue())

    def test_parent_api_kills_and_waits_for_child_on_timeout(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = -9
        with mock.patch.object(self.resolver, "_worker_command", return_value=[sys.executable, "-c", "pass"]), \
             mock.patch.object(self.resolver.subprocess, "Popen", return_value=process), \
             mock.patch.object(self.resolver, "_read_bounded_output", return_value=None):
            result = self.resolver.resolve_ipv4_host_groups(self.groups(), 443, timeout=0.1)

        self.assertEqual(result, self.empty_groups())
        self.assertTrue(process.kill.called or process.terminate.called)
        process.wait.assert_called()

    def test_parent_api_kills_and_reaps_child_when_bounded_reader_rejects_overflow(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = -9
        with mock.patch.object(self.resolver, "_worker_command", return_value=[sys.executable, "-c", "pass"]), \
             mock.patch.object(self.resolver.subprocess, "Popen", return_value=process), \
             mock.patch.object(self.resolver, "_read_bounded_output", return_value=None) as reader:
            result = self.resolver.resolve_ipv4_host_groups(self.groups(), 443)

        self.assertEqual(result, self.empty_groups())
        self.assertEqual(
            reader.call_args.args[2],
            self.resolver.MAX_DNS_IPS * (self.resolver.MAX_DNS_GROUP_NAME_LENGTH + 1 + 15 + 1),
        )
        self.assertTrue(process.kill.called or process.terminate.called)
        process.wait.assert_called()

    def test_parent_api_kills_child_and_discards_all_groups_on_malformed_private_output(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = -9
        malformed = b"rpc 8.8.8.8\nrpc 127.0.0.1\n"
        output = io.StringIO()
        errors = io.StringIO()
        with mock.patch.object(self.resolver, "_worker_command", return_value=[sys.executable, "-c", "pass"]), \
             mock.patch.object(self.resolver.subprocess, "Popen", return_value=process), \
             mock.patch.object(self.resolver, "_read_bounded_output", return_value=malformed), \
             redirect_stdout(output), redirect_stderr(errors):
            result = self.resolver.resolve_ipv4_host_groups(self.groups(), 443)

        self.assertEqual(result, self.empty_groups())
        self.assertTrue(process.kill.called or process.terminate.called)
        process.wait.assert_called()
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "")

    def test_read_bounded_output_rejects_excess_bytes_before_buffer_growth(self):
        process = mock.Mock()
        process.stdout.fileno.return_value = 123
        process.stdout.close.return_value = None
        process.poll.return_value = None
        process.wait.return_value = -9
        requested_sizes = []

        class FakeSelector:
            def register(self, fileobj, _events):
                self.fileobj = fileobj

            def select(self, _timeout):
                return [(mock.Mock(fileobj=self.fileobj), 1)]

            def close(self):
                return None

        def fake_read(fd, size):
            self.assertEqual(fd, 123)
            requested_sizes.append(size)
            return b"x" * (size)

        with mock.patch.object(self.resolver.selectors, "DefaultSelector", return_value=FakeSelector()), \
             mock.patch.object(self.resolver.os, "set_blocking"), \
             mock.patch.object(self.resolver.os, "read", side_effect=fake_read):
            result = self.resolver._read_bounded_output(process, time.monotonic() + 1, 8)

        self.assertIsNone(result)
        self.assertEqual(requested_sizes, [9])


class SentinelLCDKillSwitchTests(unittest.TestCase):
    def run_killswitch_with_fakes(
        self, *, fail_hosts=(), resolver_result=None, resolver_exception=None
    ):
        rpc_hosts = tuple(webui.SENTINEL_RPC_HOSTS)
        vpngate_hosts = tuple(webui.VPNGATE_HOSTS)
        lcd_hosts = tuple(webui.SENTINEL_LCD_HOSTS)
        hosts = list(dict.fromkeys((*rpc_hosts, *vpngate_hosts, *lcd_hosts)))
        ip_by_host = {host: f"8.8.8.{index}" for index, host in enumerate(hosts, start=1)}
        dns_calls = []
        commands = []
        events = []

        def fake_resolve_ipv4_host_groups(groups, port, **kwargs):
            dns_calls.append((groups, port, kwargs))
            for hosts_for_group in groups.values():
                for host in hosts_for_group:
                    events.append(("dns", host))
            if resolver_exception is not None:
                raise resolver_exception
            if resolver_result is not None:
                return resolver_result
            if set(fail_hosts).intersection(hosts):
                return {group: [] for group in groups}
            return {
                group: sorted({ip_by_host[host] for host in hosts_for_group})
                for group, hosts_for_group in groups.items()
            }

        def fake_run_cmd(args, timeout=15):
            command = list(args)
            commands.append(command)
            events.append(("command", command))
            if command == ["iptables", "-S", "OUTPUT"]:
                return {"ok": True, "stdout": "-P OUTPUT DROP", "stderr": ""}
            return {"ok": True, "code": 0, "stdout": "", "stderr": ""}

        with mock.patch.object(webui, "resolve_ipv4_host_groups", side_effect=fake_resolve_ipv4_host_groups), \
             mock.patch.object(webui, "run_cmd", side_effect=fake_run_cmd):
            result = webui.set_killswitch(True)
        return result, dns_calls, commands, ip_by_host, events

    def test_python_host_classes_are_distinct_and_rpc_addresses_match_rpc_hosts(self):
        rpc_hosts = tuple(webui.SENTINEL_RPC_HOSTS)
        vpngate_hosts = tuple(webui.VPNGATE_HOSTS)
        lcd_hosts = tuple(webui.SENTINEL_LCD_HOSTS)

        self.assertEqual(len(rpc_hosts), len(set(rpc_hosts)))
        self.assertEqual(len(vpngate_hosts), len(set(vpngate_hosts)))
        self.assertEqual(len(lcd_hosts), len(set(lcd_hosts)))
        self.assertTrue(set(rpc_hosts).isdisjoint(vpngate_hosts))
        self.assertTrue(set(rpc_hosts).isdisjoint(lcd_hosts))
        self.assertTrue(set(vpngate_hosts).isdisjoint(lcd_hosts))
        self.assertEqual(webui.RPC_ADDRS, ",".join(f"https://{host}:443" for host in rpc_hosts))

    def test_killswitch_resolves_each_host_class_before_drop_and_scopes_ports(self):
        result, dns_calls, commands, ip_by_host, events = self.run_killswitch_with_fakes()

        self.assertTrue(result["active"])
        self.assertEqual(len(dns_calls), 1)
        groups, port, _kwargs = dns_calls[0]
        self.assertEqual(port, 443)
        rpc_hosts = set(webui.SENTINEL_RPC_HOSTS)
        vpngate_hosts = set(webui.VPNGATE_HOSTS)
        lcd_hosts = set(webui.SENTINEL_LCD_HOSTS)
        self.assertEqual(set(groups), {"rpc", "vpngate", "lcd"})
        self.assertEqual(set(groups["rpc"]), rpc_hosts)
        self.assertEqual(set(groups["vpngate"]), vpngate_hosts)
        self.assertEqual(set(groups["lcd"]), lcd_hosts)

        drop = ["iptables", "-P", "OUTPUT", "DROP"]
        self.assertIn(drop, commands)
        drop_event_index = events.index(("command", drop))
        dns_events_before_drop = [event for event in events[:drop_event_index] if event[0] == "dns"]
        self.assertEqual({event[1] for event in dns_events_before_drop}, rpc_hosts | vpngate_hosts | lcd_hosts)

        def accepted_rules_for(ports):
            return [
                command for command in commands
                if command[:3] == ["iptables", "-A", "OUTPUT"]
                and "--dport" in command
                and command[command.index("--dport") + 1] in ports
            ]

        port_rules = [
            command for command in commands
            if command[:3] == ["iptables", "-A", "OUTPUT"] and "--dport" in command
        ]
        self.assertTrue(all("-d" in command for command in port_rules))
        self.assertEqual(
            {command[command.index("--dport") + 1] for command in port_rules},
            {"26657", "9090", "443"},
        )

        expected_rules = set()
        for host in webui.SENTINEL_RPC_HOSTS:
            for port in (26657, 9090, 443):
                expected_rules.add((ip_by_host[host], str(port)))
        for host in webui.VPNGATE_HOSTS + webui.SENTINEL_LCD_HOSTS:
            expected_rules.add((ip_by_host[host], "443"))
        actual_rules = accepted_rules_for({"26657", "9090", "443"})
        self.assertEqual(
            {(command[command.index("-d") + 1], command[command.index("--dport") + 1]) for command in actual_rules},
            expected_rules,
        )
        self.assertNotIn(["iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "26657", "-j", "ACCEPT"], commands)
        self.assertNotIn(["iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "9090", "-j", "ACCEPT"], commands)
        self.assertNotIn(["iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "443", "-j", "ACCEPT"], commands)
        self.assertNotIn(["iptables", "-P", "OUTPUT", "ACCEPT"], commands)

    def test_dns_failures_create_no_rules_for_unresolved_host_classes(self):
        failed_hosts = {
            webui.SENTINEL_RPC_HOSTS[0],
            webui.VPNGATE_HOSTS[0],
            webui.SENTINEL_LCD_HOSTS[0],
        }
        result, _dns_calls, commands, _ip_by_host, _events = self.run_killswitch_with_fakes(fail_hosts=failed_hosts)

        self.assertTrue(result["active"])
        rules = [command for command in commands if command[:3] == ["iptables", "-A", "OUTPUT"]]
        destination_rules = [command for command in rules if "-d" in command and "--dport" in command]
        self.assertEqual(destination_rules, [])
        self.assertIn(["iptables", "-P", "OUTPUT", "DROP"], commands)

    def test_resolver_exception_still_applies_drop_with_no_destination_rules(self):
        marker = "synthetic-private-dns-error-detail"
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            result, _dns_calls, commands, _ip_by_host, _events = self.run_killswitch_with_fakes(
                resolver_exception=RuntimeError(marker)
            )

        self.assertTrue(result["active"])
        self.assertIn(["iptables", "-P", "OUTPUT", "DROP"], commands)
        destination_rules = [
            command for command in commands
            if command[:3] == ["iptables", "-A", "OUTPUT"]
            and "-d" in command
            and "--dport" in command
        ]
        self.assertEqual(destination_rules, [])
        self.assertNotIn(marker, json.dumps(result))
        self.assertNotIn(marker, output.getvalue())
        self.assertNotIn(marker, errors.getvalue())

    def test_malformed_resolver_result_discards_every_destination_class(self):
        valid = {
            "rpc": ["8.8.8.8"],
            "vpngate": ["1.1.1.1"],
            "lcd": ["9.9.9.9"],
        }
        invalid_addresses = (
            ("rpc", "127.0.0.1"),
            ("vpngate", "2001:4860:4860::8888"),
            ("lcd", "not-an-ip"),
        )
        for group, invalid_address in invalid_addresses:
            with self.subTest(group=group):
                result_map = {name: list(addresses) for name, addresses in valid.items()}
                result_map[group].append(invalid_address)
                result, _dns_calls, commands, _ip_by_host, _events = self.run_killswitch_with_fakes(
                    resolver_result=result_map
                )

                self.assertTrue(result["active"])
                self.assertIn(["iptables", "-P", "OUTPUT", "DROP"], commands)
                destination_rules = [
                    command for command in commands
                    if command[:3] == ["iptables", "-A", "OUTPUT"]
                    and "-d" in command
                    and "--dport" in command
                ]
                self.assertEqual(destination_rules, [])

        over_limit = {
            "rpc": [f"8.8.{third}.{fourth}" for third in range(1, 3) for fourth in range(1, 66)],
            "vpngate": ["1.1.1.1"],
            "lcd": ["9.9.9.9"],
        }
        result, _dns_calls, commands, _ip_by_host, _events = self.run_killswitch_with_fakes(
            resolver_result=over_limit
        )
        self.assertTrue(result["active"])
        self.assertIn(["iptables", "-P", "OUTPUT", "DROP"], commands)
        self.assertFalse(any(
            command[:3] == ["iptables", "-A", "OUTPUT"]
            and "-d" in command and "--dport" in command
            for command in commands
        ))

    def run_killswitch_with_iptables_failure(
        self,
        failure_command,
        *,
        observed_active=True,
        status_query_ok=True,
    ):
        hosts = tuple(dict.fromkeys((*webui.SENTINEL_RPC_HOSTS, *webui.VPNGATE_HOSTS, *webui.SENTINEL_LCD_HOSTS)))
        ip_by_host = {
            host: f"8.8.8.{index}"
            for index, host in enumerate(
                hosts,
                start=1,
            )
        }
        events = []

        def fake_resolve_ipv4_host_groups(groups, port, **kwargs):
            for hosts_for_group in groups.values():
                for host in hosts_for_group:
                    events.append(("dns", host))
            return {
                group: sorted({ip_by_host[host] for host in hosts_for_group})
                for group, hosts_for_group in groups.items()
            }

        def fake_run_cmd(args, timeout=15):
            command = list(args)
            events.append(("command", command))
            if command == failure_command:
                return {"ok": False, "code": 1, "stdout": "", "stderr": "synthetic private failure detail"}
            if command == ["iptables", "-S", "OUTPUT"]:
                if not status_query_ok:
                    return {"ok": False, "stdout": "", "stderr": "synthetic status query detail"}
                policy = "DROP" if observed_active else "ACCEPT"
                return {"ok": True, "stdout": f"-P OUTPUT {policy}", "stderr": ""}
            return {"ok": True, "code": 0, "stdout": "", "stderr": ""}

        with mock.patch.object(webui, "resolve_ipv4_host_groups", side_effect=fake_resolve_ipv4_host_groups), \
             mock.patch.object(webui, "run_cmd", side_effect=fake_run_cmd):
            result = webui.set_killswitch(True)
        return result, events, ip_by_host

    def test_python_killswitch_fails_closed_at_policy_flush_and_allow_rule(self):
        policy = ["iptables", "-P", "OUTPUT", "DROP"]
        flush = ["iptables", "-F", "OUTPUT"]
        first_allow = ["iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]
        status_query = ["iptables", "-S", "OUTPUT"]

        failure_cases = (
            (policy, [policy], False, True, False, True),
            (policy, [policy], True, True, True, True),
            (policy, [policy], False, False, False, False),
            (flush, [policy, flush], True, True, True, True),
            (first_allow, [policy, flush, first_allow], True, True, True, True),
        )
        for failure_command, expected_prefix, observed_active, status_query_ok, expected_active, state_known in failure_cases:
            with self.subTest(failure_command=failure_command, active=expected_active, known=state_known):
                result, events, ip_by_host = self.run_killswitch_with_iptables_failure(
                    failure_command,
                    observed_active=observed_active,
                    status_query_ok=status_query_ok,
                )
                commands = [event[1] for event in events if event[0] == "command"]
                dns_events = [event for event in events if event[0] == "dns"]

                self.assertEqual(commands, [*expected_prefix, status_query])
                self.assertEqual(commands[:-1], expected_prefix)
                self.assertEqual(
                    result,
                    {
                        "ok": False,
                        "active": expected_active,
                        "state_known": state_known,
                        "error": "Impossible d'appliquer le kill switch.",
                    },
                )
                policy_index = events.index(("command", policy))
                self.assertEqual({event[1] for event in events[:policy_index] if event[0] == "dns"}, set(ip_by_host))
                self.assertEqual(len(dns_events), len(ip_by_host))
                self.assertNotIn(["iptables", "-P", "OUTPUT", "ACCEPT"], commands)
                self.assertNotIn("synthetic private failure detail", str(result))
                self.assertNotIn("synthetic status query detail", str(result))
                self.assertTrue(all(host not in str(result) for host in ip_by_host))
                self.assertTrue(all(ip not in str(result) for ip in ip_by_host.values()))

    @staticmethod
    def write_executable(path, content):
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def run_shell_killswitch_with_iptables_failure(self, failure_stage, *, dns_mode="success"):
        script_path = Path(__file__).resolve().parent.parent / "sentinel-entrypoint.sh"
        with tempfile.TemporaryDirectory(prefix="sentinel-killswitch-test-") as temporary_directory:
            root = Path(temporary_directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            home = root / "sentinel-home"
            home.mkdir()
            (home / "config.toml").write_text("# synthetic config\n", encoding="utf-8")
            event_log = root / "events.log"

            self.write_executable(bin_dir / "dvpncli", "#!/bin/sh\nexit 0\n")
            self.write_executable(
                bin_dir / "python3",
                "#!/bin/sh\n"
                'if [ "${1##*/}" = "dns_resolver.py" ]; then printf "dns\\n" >> "$EVENT_LOG"; '
                'case "$DNS_MODE" in '
                'nonzero) printf "rpc 8.8.8.10\\n"; printf "synthetic-private-dns-error\\n" >&2; exit 31 ;; '
                'malformed) printf "rpc 8.8.8.10\\nunknown not-an-ip\\n"; exit 0 ;; '
                'overflow) i=0; while [ "$i" -lt 129 ]; do printf "rpc 8.8.8.10\\n"; i=$((i + 1)); done; exit 0 ;; '
                '*) printf "rpc 8.8.8.10\\nvpngate 8.8.8.10\\nlcd 8.8.8.10\\n"; exit 0 ;; '
                'esac; fi\n'
                'if [ "$1" = "-c" ]; then exit 0; fi\n'
                'printf "webui\\n" >> "$EVENT_LOG"\n'
                "exit 0\n",
            )
            self.write_executable(
                bin_dir / "iptables",
                "#!/bin/sh\n"
                'printf "%s\\n" "$*" >> "$EVENT_LOG"\n'
                'if [ "$FAIL_STAGE" = "policy" ] && [ "$1" = "-P" ]; then exit 31; fi\n'
                'if [ "$FAIL_STAGE" = "flush" ] && [ "$1" = "-F" ]; then exit 32; fi\n'
                'if [ "$FAIL_STAGE" = "allow" ] && [ "$1" = "-A" ]; then exit 33; fi\n'
                "exit 0\n",
            )

            environment = os.environ.copy()
            environment.update({
                "PATH": f"{bin_dir}{os.pathsep}{environment.get('PATH', '')}",
                "EVENT_LOG": str(event_log),
                "FAIL_STAGE": failure_stage,
                "DNS_MODE": dns_mode,
                "SENTINEL_HOME": str(home),
                "KILLSWITCH_ENABLED": "true",
            })
            completed = subprocess.run(
                ["/bin/sh", str(script_path)],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            events = event_log.read_text(encoding="utf-8").splitlines() if event_log.exists() else []
            return completed, events

    def test_shell_entrypoint_aborts_on_policy_flush_and_allow_failures(self):
        for failure_stage, expected_prefix in (
            ("policy", ["dns", "-P OUTPUT DROP"]),
            ("flush", ["dns", "-P OUTPUT DROP", "-F OUTPUT"]),
            ("allow", ["dns", "-P OUTPUT DROP", "-F OUTPUT", "-A OUTPUT -o lo -j ACCEPT"]),
        ):
            with self.subTest(failure_stage=failure_stage):
                completed, events = self.run_shell_killswitch_with_iptables_failure(failure_stage)
                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(events, expected_prefix)
                self.assertNotIn("-P OUTPUT ACCEPT", events)
                self.assertNotIn("webui", events)
                if failure_stage == "policy":
                    self.assertFalse(any(event.startswith(("-F ", "-A ")) for event in events))
                elif failure_stage == "flush":
                    self.assertFalse(any(event.startswith("-A ") for event in events))

    def test_shell_dns_failure_still_sets_drop_and_discards_partial_output(self):
        completed, events = self.run_shell_killswitch_with_iptables_failure(
            "none", dns_mode="nonzero"
        )

        self.assertEqual(completed.returncode, 0)
        self.assertEqual(events[0], "dns")
        self.assertEqual(events[1], "-P OUTPUT DROP")
        self.assertIn("-F OUTPUT", events)
        self.assertIn("-A OUTPUT -o lo -j ACCEPT", events)
        self.assertTrue(any(event == "webui" for event in events))
        self.assertFalse(any("--dport" in event and "-d " in event for event in events))
        self.assertFalse(any(event == "-P OUTPUT ACCEPT" for event in events))
        self.assertNotIn("synthetic-private-dns-error", completed.stdout)
        self.assertNotIn("synthetic-private-dns-error", completed.stderr)
        self.assertNotIn("8.8.8.10", completed.stdout)
        self.assertNotIn("8.8.8.10", completed.stderr)

    def test_shell_dns_nonzero_and_malformed_outputs_fail_closed_before_startup(self):
        for dns_mode in ("nonzero", "malformed", "overflow"):
            with self.subTest(dns_mode=dns_mode):
                completed, events = self.run_shell_killswitch_with_iptables_failure(
                    "allow", dns_mode=dns_mode
                )

                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(
                    events,
                    [
                        "dns",
                        "-P OUTPUT DROP",
                        "-F OUTPUT",
                        "-A OUTPUT -o lo -j ACCEPT",
                    ],
                )
                self.assertNotIn("webui", events)
                self.assertFalse(any("--dport" in event and "-d " in event for event in events))
                self.assertNotIn("-P OUTPUT ACCEPT", events)
                self.assertNotIn("synthetic-private-dns-error", completed.stdout)
                self.assertNotIn("synthetic-private-dns-error", completed.stderr)
                self.assertNotIn("8.8.8.10", completed.stdout)
                self.assertNotIn("8.8.8.10", completed.stderr)

    @staticmethod
    def shell_host_lists(source):
        assignments = dict(re.findall(r'(?m)^([A-Z_]+)="([^"]*)"$', source))
        return {
            "SENTINEL_RPC_HOSTS": tuple(assignments["SENTINEL_RPC_HOSTS"].split()),
            "VPNGATE_HOSTS": tuple(assignments["VPNGATE_HOSTS"].split()),
            "SENTINEL_LCD_HOSTS": tuple(assignments["SENTINEL_LCD_HOSTS"].split()),
        }

    def test_entrypoint_host_lists_match_python_and_dns_runs_before_drop(self):
        script_path = Path(__file__).resolve().parent.parent / "sentinel-entrypoint.sh"
        source = script_path.read_text(encoding="utf-8")
        shell_hosts = self.shell_host_lists(source)
        expected_hosts = {
            "SENTINEL_RPC_HOSTS": tuple(webui.SENTINEL_RPC_HOSTS),
            "VPNGATE_HOSTS": tuple(webui.VPNGATE_HOSTS),
            "SENTINEL_LCD_HOSTS": tuple(webui.SENTINEL_LCD_HOSTS),
        }
        self.assertEqual(shell_hosts, expected_hosts)

        drop_index = source.index("iptables_checked -P OUTPUT DROP")
        before_drop = source[:drop_index]
        self.assertIn("/opt/sentinel-webui/dns_resolver.py --resolve 443 128", before_drop)
        self.assertEqual(before_drop.count("dns_resolver.py --resolve"), 1)
        self.assertIn('RPC_IPS=""', before_drop)
        self.assertIn('VPNGATE_IPS=""', before_drop)
        self.assertIn('LCD_IPS=""', before_drop)
        self.assertNotIn("resolve_ipv4_hosts()", source)
        self.assertNotIn("socket.getaddrinfo", source)

    def test_entrypoint_rules_scope_rpc_ports_and_https_to_their_host_classes(self):
        script_path = Path(__file__).resolve().parent.parent / "sentinel-entrypoint.sh"
        source = script_path.read_text(encoding="utf-8")
        self.assertRegex(
            source,
            r"for ip in \$\{RPC_IPS\}; do\s+"
            r'iptables_checked -A OUTPUT -d "\$\{ip\}" -p tcp --dport 26657 -j ACCEPT \|\| return 1\s+'
            r'iptables_checked -A OUTPUT -d "\$\{ip\}" -p tcp --dport 9090 -j ACCEPT \|\| return 1\s+'
            r'iptables_checked -A OUTPUT -d "\$\{ip\}" -p tcp --dport 443 -j ACCEPT \|\| return 1\s+done',
        )
        self.assertRegex(
            source,
            r"for ip in \$\{VPNGATE_IPS\}; do\s+"
            r'iptables_checked -A OUTPUT -d "\$\{ip\}" -p tcp --dport 443 -j ACCEPT \|\| return 1',
        )
        self.assertRegex(
            source,
            r"for ip in \$\{LCD_IPS\}; do\s+"
            r'iptables_checked -A OUTPUT -d "\$\{ip\}" -p tcp --dport 443 -j ACCEPT \|\| return 1',
        )
        for line in source.splitlines():
            if "iptables_checked -A OUTPUT" in line and "--dport" in line:
                self.assertIn('-d "${ip}"', line)
        port_rule_lines = [
            line for line in source.splitlines()
            if "iptables_checked -A OUTPUT" in line and "--dport" in line
        ]
        self.assertEqual(len(port_rule_lines), 5)
        self.assertNotRegex(source, r"iptables(?:_checked)? -A OUTPUT -p tcp --dport (?:26657|9090|443) -j ACCEPT")
        self.assertNotIn('iptables_checked -A OUTPUT -p tcp --dport 26657 -j ACCEPT', source)
        self.assertNotIn('iptables_checked -A OUTPUT -p tcp --dport 9090 -j ACCEPT', source)
        self.assertNotIn('iptables_checked -A OUTPUT -p tcp --dport 443 -j ACCEPT', source)

    def test_sentinel_http_log_redacts_cursor_value_but_keeps_parameter(self):
        cursor = "synthetic-secret-cursor-token"
        handler = webui.Handler.__new__(webui.Handler)
        handler.address_string = lambda: "127.0.0.1"
        request_line = f'GET /api/nodes?free=1&cursor={cursor} HTTP/1.1'

        with mock.patch("builtins.print") as logged:
            handler.log_message("%s", request_line)

        entry = logged.call_args.args[0]
        self.assertIn("/api/nodes?", entry)
        self.assertIn("cursor=", entry)
        self.assertNotIn(cursor, entry)


if __name__ == "__main__":
    unittest.main()
