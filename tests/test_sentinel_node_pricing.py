"""Synthetic, offline tests for Sentinel's REST free-node listing contract."""

import importlib
import io
import json
from email.message import Message
from pathlib import Path
import socket
import sys
import unittest
from urllib.error import HTTPError, URLError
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


class SentinelNodePricingTests(unittest.TestCase):
    def setUp(self):
        self.fake_opener = FakeOpener()
        self.opener_patch = mock.patch.object(webui, "DIRECT_OPENER", self.fake_opener)
        self.opener_patch.start()
        self.addCleanup(self.opener_patch.stop)

    @staticmethod
    def page(nodes, *, next_key="", total=None, include_next_key=True):
        pagination = {"total": str(total if total is not None else len(nodes))}
        if include_next_key:
            pagination["next_key"] = next_key
        return {"nodes": nodes, "pagination": pagination}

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
        self.assertIn("fully-zero.synthetic.invalid", result["output"])
        self.assertNotIn("paid-hourly-plus-free-gb.synthetic.invalid", result["output"])
        self.assertNotIn("paid-gb-plus-free-hour.synthetic.invalid", result["output"])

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

    def test_uses_offset_when_next_key_is_absent(self):
        paid = [node(f"paid-{i:02d}.synthetic.invalid", [price("1")], []) for i in range(10)]
        calls = self.use_responses(
            self.page(paid, total=11, include_next_key=False),
            self.page([node("later-free.synthetic.invalid", [price("0")], [])], total=11),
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

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "command_failed")
        self.assertNotIn("paid-first.synthetic.invalid", result["output"])
        self.assertNotIn("node.secret.invalid", result["output"])
        self.assertNotIn("synthetic-secret-marker", result["output"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [self.request_info(call)[0].hostname for call in calls],
            [DOCUMENTED_LCD_HOSTS[0], DOCUMENTED_LCD_HOSTS[0]],
        )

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

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "command_failed")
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

        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "page_error")
        self.assertEqual(result["error_kind"], "json_invalid")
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


class SentinelLCDKillSwitchTests(unittest.TestCase):
    def run_killswitch_with_fakes(self, *, fail_lcd_dns=False):
        hosts = list(dict.fromkeys((*webui.RPC_HOSTS, *webui.SENTINEL_LCD_HOSTS)))
        ip_by_host = {host: f"192.0.2.{index}" for index, host in enumerate(hosts, start=1)}
        dns_calls = []
        commands = []

        def fake_getaddrinfo(host, port, family, *args):
            dns_calls.append((host, port, family, args))
            if fail_lcd_dns and host in webui.SENTINEL_LCD_HOSTS:
                raise OSError("synthetic DNS failure")
            return [(family, args[0] if args else socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip_by_host[host], port))]

        def fake_run_cmd(args, timeout=15):
            command = list(args)
            commands.append(command)
            if command == ["iptables", "-S", "OUTPUT"]:
                return {"ok": True, "stdout": "-P OUTPUT DROP", "stderr": ""}
            return {"ok": True, "code": 0, "stdout": "", "stderr": ""}

        with mock.patch.object(webui.socket, "getaddrinfo", side_effect=fake_getaddrinfo), \
             mock.patch.object(webui, "run_cmd", side_effect=fake_run_cmd):
            result = webui.set_killswitch(True)
        return result, dns_calls, commands, ip_by_host

    def test_killswitch_resolves_lcd_hosts_separately_and_allows_only_ip_443(self):
        result, dns_calls, commands, ip_by_host = self.run_killswitch_with_fakes()

        self.assertTrue(result["active"])
        self.assertTrue(set(webui.SENTINEL_LCD_HOSTS).isdisjoint(webui.RPC_HOSTS))
        self.assertTrue(all(host not in webui.RPC_ADDRS for host in webui.SENTINEL_LCD_HOSTS))
        lcd_dns_calls = [call for call in dns_calls if call[0] in webui.SENTINEL_LCD_HOSTS]
        self.assertEqual({call[0] for call in lcd_dns_calls}, set(webui.SENTINEL_LCD_HOSTS))
        for host, port, family, args in lcd_dns_calls:
            self.assertEqual((port, family, args), (443, socket.AF_INET, (socket.SOCK_STREAM,)))

        drop = ["iptables", "-P", "OUTPUT", "DROP"]
        self.assertIn(drop, commands)
        drop_index = commands.index(drop)
        rules = [command for command in commands if command[:3] == ["iptables", "-A", "OUTPUT"]]
        https_rules = [command for command in rules if "--dport" in command and command[command.index("--dport") + 1] == "443"]
        for host in webui.SENTINEL_LCD_HOSTS:
            expected = ["iptables", "-A", "OUTPUT", "-d", ip_by_host[host], "-p", "tcp", "--dport", "443", "-j", "ACCEPT"]
            self.assertIn(expected, commands)
            self.assertGreater(commands.index(expected), drop_index)
        self.assertTrue(https_rules)
        self.assertTrue(all("-d" in command for command in https_rules))
        self.assertNotIn(["iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "443", "-j", "ACCEPT"], commands)
        self.assertNotIn(["iptables", "-P", "OUTPUT", "ACCEPT"], commands)

    def test_lcd_dns_failures_leave_output_policy_drop_without_global_https_allow(self):
        result, _dns_calls, commands, _ip_by_host = self.run_killswitch_with_fakes(fail_lcd_dns=True)

        self.assertTrue(result["active"])
        self.assertIn(["iptables", "-P", "OUTPUT", "DROP"], commands)
        self.assertNotIn(["iptables", "-P", "OUTPUT", "ACCEPT"], commands)
        https_rules = [
            command for command in commands
            if command[:3] == ["iptables", "-A", "OUTPUT"]
            and "--dport" in command and command[command.index("--dport") + 1] == "443"
        ]
        self.assertTrue(https_rules)  # Existing RPC allowlist remains destination-scoped.
        self.assertTrue(all("-d" in command for command in https_rules))
        lcd_ips = {f"192.0.2.{index}" for index, _host in enumerate(
            list(dict.fromkeys((*webui.RPC_HOSTS, *webui.SENTINEL_LCD_HOSTS))), start=1
        ) if _host in webui.SENTINEL_LCD_HOSTS}
        self.assertTrue(all(command[command.index("-d") + 1] not in lcd_ips for command in https_rules))

    def test_entrypoint_resolves_lcd_hosts_before_drop_and_allows_only_destination_ips(self):
        script_path = Path(__file__).resolve().parent.parent / "sentinel-entrypoint.sh"
        source = script_path.read_text(encoding="utf-8")
        drop_index = source.index("iptables -P OUTPUT DROP")
        lcd_list_index = source.index("SENTINEL_LCD_HOSTS=")
        lcd_resolve_index = source.index('LCD_IPS="$(SENTINEL_LCD_HOSTS=')
        before_drop = source[:drop_index]

        self.assertLess(lcd_list_index, lcd_resolve_index)
        self.assertLess(lcd_resolve_index, drop_index)
        self.assertIn("socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)", before_drop)
        for host in webui.SENTINEL_LCD_HOSTS:
            self.assertIn(host, before_drop)
        self.assertIn('iptables -A OUTPUT -d "${ip}" -p tcp --dport 443 -j ACCEPT', source)
        for line in source.splitlines():
            if "iptables -A OUTPUT" in line and "--dport 443" in line:
                self.assertIn("-d", line)
        self.assertNotIn("iptables -A OUTPUT -p tcp --dport 443 -j ACCEPT", source)


if __name__ == "__main__":
    unittest.main()
