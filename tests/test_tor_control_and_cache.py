#!/usr/bin/env python3
"""
LOT 1 — Tests unitaires : contrôleur Tor (SIGNAL NEWNYM, parsing 250 OK,
cooldown 10 s) et cache SQLite WAL keyless (TTL, backoff, rotation sur 403/429).
"""

import asyncio
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
if str(HUB_DIR) not in sys.path:
    sys.path.insert(0, str(HUB_DIR))

import keyless_cache  # noqa: E402
import tor_control  # noqa: E402


class TestTorControlParsing(unittest.TestCase):
    def test_parse_250_ok(self):
        reply = tor_control.parse_control_reply(b"250 OK\r\n250 OK\r\n")
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["codes"], [250, 250])

    def test_parse_auth_failure(self):
        reply = tor_control.parse_control_reply(b"515 Authentication failed\r\n")
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["codes"], [515])

    def test_parse_empty(self):
        self.assertFalse(tor_control.parse_control_reply(b"")["ok"])

    def test_backoff_delay_cap(self):
        for n in (0, 1, 2, 5, 10, 20):
            d = tor_control.make_backoff_delay(n, rand_fn=lambda: 0.0)
            self.assertLessEqual(d, 30.0)
            self.assertGreaterEqual(d, min(2.0 ** n, 30.0))
        self.assertEqual(tor_control.make_backoff_delay(20, rand_fn=lambda: 0.0), 30.0)


class _FakeControlServer:
    """Mini serveur TCP factice qui joue le rôle du ControlPort Tor."""

    def __init__(self, reply=b"250 OK\r\n250 OK\r\n"):
        self.reply = reply
        self.received = []
        self.server = None
        self.port = None

    async def _handle(self, reader, writer):
        data = await reader.read(4096)
        self.received.append(data)
        writer.write(self.reply)
        await writer.drain()
        writer.close()

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()


class TestTorCircuitManager(unittest.TestCase):
    def test_renew_circuit_250_ok_and_commands(self):
        async def run():
            srv = await _FakeControlServer().start()
            try:
                mgr = tor_control.TorCircuitManager(host="127.0.0.1", port=srv.port, cooldown=10.0)
                ok = await mgr.renew_circuit()
                self.assertTrue(ok)
                self.assertEqual(mgr.renew_count, 1)
                self.assertIn(b'AUTHENTICATE ""\r\nSIGNAL NEWNYM\r\nQUIT\r\n', srv.received[0])
            finally:
                await srv.stop()

        asyncio.run(run())

    def test_cooldown_10s_enforced(self):
        async def run():
            srv = await _FakeControlServer().start()
            clock = {"t": 1000.0}
            try:
                mgr = tor_control.TorCircuitManager(
                    host="127.0.0.1", port=srv.port, cooldown=10.0, now_fn=lambda: clock["t"]
                )
                self.assertTrue(await mgr.renew_circuit(wait=False))
                # 2e appel immédiat : cooldown non écoulé -> False sans appeler Tor
                self.assertFalse(await mgr.renew_circuit(wait=False))
                self.assertEqual(len(srv.received), 1)
                # Après 10 s écoulées : nouvelle rotation acceptée
                clock["t"] += 10.0
                self.assertTrue(await mgr.renew_circuit(wait=False))
                self.assertEqual(len(srv.received), 2)
            finally:
                await srv.stop()

        asyncio.run(run())

    def test_cooldown_wait_blocks_until_elapsed(self):
        async def run():
            srv = await _FakeControlServer().start()
            clock = {"t": 0.0}
            slept = []

            async def fake_sleep(d):
                slept.append(d)
                clock["t"] += d

            orig_sleep = asyncio.sleep
            try:
                asyncio.sleep = fake_sleep
                mgr = tor_control.TorCircuitManager(
                    host="127.0.0.1", port=srv.port, cooldown=10.0, now_fn=lambda: clock["t"]
                )
                self.assertTrue(await mgr.renew_circuit(wait=True))
                clock["t"] += 3.0  # 3 s écoulées seulement
                self.assertTrue(await mgr.renew_circuit(wait=True))
                self.assertAlmostEqual(slept[-1], 7.0, places=6)
            finally:
                asyncio.sleep = orig_sleep
                await srv.stop()

        asyncio.run(run())

    def test_rate_limit_handler_renews_on_429(self):
        async def run():
            class FakeTor:
                def __init__(self):
                    self.calls = 0

                async def renew_circuit(self):
                    self.calls += 1
                    return True

            fake = FakeTor()
            handler = tor_control.RateLimitHandler(tor_manager=fake)
            res = await handler.handle_http_status(429)
            self.assertTrue(res)
            self.assertEqual(fake.calls, 1)
            self.assertFalse(await handler.handle_http_status(200))
            self.assertEqual(fake.calls, 1)

        asyncio.run(run())


class TestKeylessCache(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "keyless_cache.db"
        self.clock = {"t": 100_000.0}
        self.cache = keyless_cache.KeylessCache(db_path=self.db_path, now_fn=lambda: self.clock["t"])

    def tearDown(self):
        self._tmp.cleanup()

    def test_wal_journal_mode(self):
        conn = sqlite3.connect(str(self.db_path))
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        conn.close()
        self.assertEqual(mode.lower(), "wal")

    def test_set_get_and_ttl_expiry(self):
        self.cache.set("internetdb", "1.2.3.4", {"ports": [22, 443]}, ttl=3600)
        hit = self.cache.get("internetdb", "1.2.3.4")
        self.assertEqual(hit, {"ports": [22, 443]})
        # Normalisation de la clé (casse/espaces)
        self.assertEqual(self.cache.get("InternetDB", "  1.2.3.4 "), {"ports": [22, 443]})
        # Expiration TTL
        self.clock["t"] += 3601
        self.assertIsNone(self.cache.get("internetdb", "1.2.3.4"))

    def test_default_ttl_per_source(self):
        self.assertEqual(self.cache.ttl_for("crtsh"), 86400)
        self.assertEqual(self.cache.ttl_for("darkweb"), 1800)
        self.assertEqual(self.cache.ttl_for("internetdb"), 3600)
        self.assertEqual(self.cache.ttl_for("inconnu"), 3600)

    def test_delete_expired_and_stats(self):
        self.cache.set("crtsh", "exemple.fr", {"subs": []}, ttl=100)
        self.cache.set("doh", "exemple.fr", {"a": ["1.1.1.1"]}, ttl=100)
        self.clock["t"] += 200
        self.assertEqual(self.cache.delete_expired(), 2)
        stats = self.cache.stats()
        self.assertEqual(stats["total"], 0)

    def test_fetch_with_cache(self):
        calls = {"n": 0}

        def fetcher():
            calls["n"] += 1
            return {"vulns": ["CVE-2024-0001"]}

        r1 = keyless_cache.fetch_with_cache("internetdb", "8.8.8.8", fetcher, cache=self.cache)
        r2 = keyless_cache.fetch_with_cache("internetdb", "8.8.8.8", fetcher, cache=self.cache)
        self.assertFalse(r1["cached"])
        self.assertTrue(r2["cached"])
        self.assertEqual(calls["n"], 1)
        self.assertEqual(r2["payload"], {"vulns": ["CVE-2024-0001"]})


class TestRateLimitQueue(unittest.TestCase):
    def test_backoff_exponential_capped(self):
        q = keyless_cache.RateLimitQueue(rand_fn=lambda: 0.5)
        d0 = q.next_delay("darkweb", "q1")
        d1 = q.next_delay("darkweb", "q1")
        d5 = q.next_delay("darkweb", "q1")
        self.assertAlmostEqual(d0, 1.5, places=6)
        self.assertAlmostEqual(d1, 2.5, places=6)
        self.assertLessEqual(d5, 30.0)
        q.reset("darkweb", "q1")
        self.assertAlmostEqual(q.next_delay("darkweb", "q1"), 1.5, places=6)

    def test_handle_403_triggers_tor_rotation(self):
        async def run():
            class FakeTor:
                def __init__(self):
                    self.renewed = 0

                async def renew_circuit(self):
                    self.renewed += 1
                    return True

            fake = FakeTor()
            q = keyless_cache.RateLimitQueue(tor_manager=fake, rand_fn=lambda: 0.0)
            res = await q.handle_http_status(403, source="ahmia", query_norm="test")
            self.assertTrue(res["rate_limited"])
            self.assertEqual(res["circuit_renewed"], True)
            self.assertEqual(fake.renewed, 1)
            self.assertGreaterEqual(res["delay"], 1.0)
            res_ok = await q.handle_http_status(200, source="ahmia", query_norm="test")
            self.assertFalse(res_ok["rate_limited"])
            self.assertEqual(fake.renewed, 1)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
