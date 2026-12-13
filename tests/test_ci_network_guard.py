"""Unit tests for the CI runner's fail-closed network and database guards."""

import socket
import sqlite3
import tempfile
from pathlib import Path
import unittest

from ci_network_guard import (
    ExternalNetworkBlocked,
    RuntimeDatabaseBlocked,
    assert_loopback_address,
    loopback_network_only,
    temporary_sqlite_only,
)


class TestCiNetworkGuard(unittest.TestCase):
    def test_loopback_addresses_are_allowed(self):
        for destination in ("localhost", "127.0.0.1", ("127.0.0.1", 8090), ("::1", 8090)):
            with self.subTest(destination=destination):
                assert_loopback_address(destination)

    def test_external_ip_and_hostnames_are_rejected_before_resolution(self):
        for destination in ("198.51.100.9", ("example.invalid", 443)):
            with self.subTest(destination=destination):
                with self.assertRaises(ExternalNetworkBlocked):
                    assert_loopback_address(destination)

        with loopback_network_only():
            with self.assertRaises(ExternalNetworkBlocked):
                socket.getaddrinfo("synthetic.example.invalid", 443)
            with self.assertRaises(ExternalNetworkBlocked):
                socket.create_connection(("198.51.100.7", 443), timeout=0.01)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                with self.assertRaises(ExternalNetworkBlocked):
                    sock.connect(("203.0.113.7", 443))
            finally:
                sock.close()

    def test_non_loopback_datagram_is_rejected(self):
        with loopback_network_only():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                with self.assertRaises(ExternalNetworkBlocked):
                    sock.sendto(b"synthetic", ("198.51.100.8", 53))
            finally:
                sock.close()

    def test_only_loopback_listener_bind_is_allowed(self):
        with loopback_network_only():
            local = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                local.bind(("127.0.0.1", 0))
            finally:
                local.close()

            for address in ("0.0.0.0", "203.0.113.5"):
                with self.subTest(address=address):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    try:
                        with self.assertRaises(ExternalNetworkBlocked):
                            sock.bind((address, 0))
                    finally:
                        sock.close()

    def test_sqlite_guard_accepts_only_memory_or_runner_temp_paths(self):
        with tempfile.TemporaryDirectory(prefix="synthetic-ci-guard-") as temp_dir:
            safe_path = Path(temp_dir) / "cache.sqlite3"
            with temporary_sqlite_only(temp_dir):
                conn = sqlite3.connect(safe_path)
                conn.execute("CREATE TABLE smoke (value TEXT)")
                conn.close()
                memory = sqlite3.connect(":memory:")
                memory.close()

                with self.assertRaises(RuntimeDatabaseBlocked):
                    sqlite3.connect(Path(temp_dir).parent / "outside-runtime.sqlite3")


if __name__ == "__main__":
    unittest.main()
