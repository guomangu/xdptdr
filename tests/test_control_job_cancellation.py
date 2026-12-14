"""Synthetic cooperative-cancellation contracts for control-plane jobs."""

import importlib
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit


HUB_DIR = Path(__file__).resolve().parent.parent / "containers" / "hub"
sys.path.insert(0, str(HUB_DIR))


class ControlJobCancellationTests(unittest.TestCase):
    def setUp(self):
        self.previous_data_dir = os.environ.get("HUB_DATA_DIR")
        self.temp = tempfile.TemporaryDirectory(prefix="xdptdr-job-cancel-")
        os.environ["HUB_DATA_DIR"] = self.temp.name
        self.threads = []

        for module_name in (
            "apikeys",
            "agent_audit",
            "keyless_cache",
            "sse_bus",
            "vault",
            "ui_controller",
        ):
            module = importlib.import_module(module_name)
            importlib.reload(module)

        self.apikeys = importlib.import_module("apikeys")
        self.sse_bus = importlib.import_module("sse_bus")
        self.vault = importlib.import_module("vault")
        self.vault.init_db()

        self.control = importlib.import_module("control_service")
        importlib.reload(self.control)
        self.routes = importlib.import_module("routes.control_api_routes")
        importlib.reload(self.routes)
        with self.control._JOBS_LOCK:
            self.control._JOBS.clear()

        token = self.apikeys.issue_agent_token(
            "cycle8-cancellation-test", ["read_only", "analyst"]
        )
        self.assertTrue(token.get("ok"), token.get("error"))
        self.agent_token = token["token"]

    def tearDown(self):
        for event in getattr(self, "release_events", []):
            event.set()
        for thread in self.threads:
            if thread.is_alive():
                thread.join(timeout=3)
        self.temp.cleanup()
        if self.previous_data_dir is None:
            os.environ.pop("HUB_DATA_DIR", None)
        else:
            os.environ["HUB_DATA_DIR"] = self.previous_data_dir

    def launch_async_job(self, body):
        """Capture the real worker thread created by run_job(async=True)."""
        worker_threads = []
        real_thread = threading.Thread

        def capture_thread(*args, **kwargs):
            thread = real_thread(*args, **kwargs)
            worker_threads.append(thread)
            return thread

        with mock.patch.object(self.control.threading, "Thread", side_effect=capture_thread):
            response = self.control.run_job(body)
        self.assertEqual(len(worker_threads), 1)
        thread = worker_threads[0]
        self.threads.append(thread)
        return response, thread

    def connectors(self, *names):
        return [SimpleNamespace(name=name) for name in names]

    def job_get_via_rest(self, job_id):
        sent = {}

        class FakeHandler:
            headers = {"X-Agent-Token": self.agent_token}

            def _send_json(_self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handled = self.routes.handle_get(
            FakeHandler(), urlsplit(f"/api/v1/control/jobs/{job_id}"), {}
        )
        self.assertTrue(handled)
        return sent

    def cancel_via_rest(self, job_id):
        sent = {}

        class FakeHandler:
            headers = {"X-Agent-Token": self.agent_token}

            def _send_json(_self, payload, status=200):
                sent["payload"] = payload
                sent["status"] = status

        handled = self.routes.handle_post(
            FakeHandler(), urlsplit(f"/api/v1/control/jobs/{job_id}/cancel"), {}
        )
        self.assertTrue(handled)
        return sent

    def job_events(self, inv_id):
        return self.sse_bus.BUS.get_since(inv_id, 0)

    def test_cancel_during_blocking_connector_waits_and_ingests_current_results(self):
        connector_entered = threading.Event()
        release_connector = threading.Event()
        ingest_called = threading.Event()
        self.release_events = [release_connector]
        connector_calls = []
        ingested = []
        result = {"connector": "slow", "value": "synthetic@example.test"}

        def run_connector(connector, _entity_type, _query, _options):
            connector_calls.append(connector.name)
            connector_entered.set()
            self.assertTrue(release_connector.wait(timeout=5), "connector release timed out")
            return [result]

        def ingest(results, **_kwargs):
            ingested.extend(results)
            ingest_called.set()
            return {"stored": 1, "ingested": 1}

        with (
            mock.patch.object(
                self.control.connectors_registry,
                "discover_connectors",
                return_value=self.connectors("slow", "must_not_start"),
            ),
            mock.patch.object(
                self.control.connectors_registry,
                "run_connector_sync",
                side_effect=run_connector,
            ),
            mock.patch.object(
                self.control.opsec_router,
                "route_for",
                return_value={"route": "direct", "level": 1},
            ),
            mock.patch.object(
                self.control.connector_result,
                "ingest_connector_results",
                side_effect=ingest,
            ),
        ):
            started, worker = self.launch_async_job({
                "investigation_id": "inv_cancel_blocked",
                "query": "synthetic@example.test",
                "entity_type": "email",
                "connectors": ["slow", "must_not_start"],
                "async": True,
                "max_budget": 5,
            })
            self.assertTrue(started["ok"])
            job_id = started["job_id"]
            self.assertTrue(connector_entered.wait(timeout=5), "connector did not start")

            first = self.cancel_via_rest(job_id)
            self.assertEqual(first["status"], 200)
            self.assertTrue(first["payload"]["ok"])
            self.assertEqual(first["payload"]["status"], "cancel_requested")
            self.assertFalse(first["payload"]["already_requested"])

            during = self.job_get_via_rest(job_id)
            self.assertEqual(during["status"], 200)
            self.assertEqual(during["payload"]["job"]["status"], "cancel_requested")
            self.assertEqual(during["payload"]["job"]["finished_at"], "")
            self.assertEqual(connector_calls, ["slow"])

            repeated = self.cancel_via_rest(job_id)
            self.assertEqual(repeated["payload"]["status"], "cancel_requested")
            self.assertTrue(repeated["payload"]["already_requested"])
            events_while_blocked = self.job_events("inv_cancel_blocked")
            names_while_blocked = [event["event"] for event in events_while_blocked]
            self.assertEqual(names_while_blocked.count("job.cancel_requested"), 1)
            self.assertNotIn("job.cancelled", names_while_blocked)

            release_connector.set()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive(), "job worker did not finish")
            self.assertTrue(ingest_called.is_set())
            self.assertEqual(ingested, [result])
            self.assertEqual(connector_calls, ["slow"])

        terminal = self.control.job_status(job_id)["job"]
        self.assertEqual(terminal["status"], "cancelled")
        self.assertTrue(terminal["finished_at"])
        self.assertEqual(terminal["results_count"], 1)
        self.assertEqual(terminal["stored"], 1)
        self.assertEqual(terminal["ingested"], 1)

        events = self.job_events("inv_cancel_blocked")
        names = [event["event"] for event in events]
        self.assertEqual(names.count("job.cancel_requested"), 1)
        self.assertEqual(names.count("job.cancelled"), 1)
        self.assertLess(names.index("job.cancel_requested"), names.index("job.cancelled"))
        self.assertNotIn("job.failed", names)

        after_terminal = self.cancel_via_rest(job_id)["payload"]
        self.assertEqual(after_terminal["status"], "cancelled")
        self.assertTrue(after_terminal["already_finished"])

    def test_cancel_requested_before_worker_start_is_not_overwritten(self):
        connector_calls = []

        class DeferredThread:
            def __init__(self, target, args=(), daemon=None):
                self.target = target
                self.args = args
                self.daemon = daemon

            def start(self):
                return None

        with (
            mock.patch.object(
                self.control.connectors_registry,
                "discover_connectors",
                return_value=self.connectors("never_start"),
            ),
            mock.patch.object(
                self.control.connectors_registry,
                "run_connector_sync",
                side_effect=lambda *args, **kwargs: connector_calls.append(args[0].name),
            ),
            mock.patch.object(self.control.threading, "Thread", DeferredThread),
        ):
            accepted = self.control.run_job({
                "investigation_id": "inv_cancel_queued",
                "query": "queued synthetic query",
                "entity_type": "email",
                "connectors": ["never_start"],
                "async": True,
            })

        job_id = accepted["job_id"]
        requested = self.control.cancel_job(job_id)
        self.assertEqual(requested["status"], "cancel_requested")
        self.assertEqual(self.control.job_status(job_id)["job"]["status"], "cancel_requested")
        self.assertEqual(self.control.job_status(job_id)["job"]["finished_at"], "")
        before_start = [event["event"] for event in self.job_events("inv_cancel_queued")]
        self.assertEqual(before_start.count("job.cancel_requested"), 1)
        self.assertNotIn("job.cancelled", before_start)

        worker = threading.Thread(target=self.control._run_job, args=(job_id,), daemon=True)
        self.threads.append(worker)
        worker.start()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "queued cancelled job did not finish")
        self.assertEqual(connector_calls, [])
        terminal = self.control.job_status(job_id)["job"]
        self.assertEqual(terminal["status"], "cancelled")
        self.assertTrue(terminal["finished_at"])
        names = [event["event"] for event in self.job_events("inv_cancel_queued")]
        self.assertNotIn("job.started", names)
        self.assertNotIn("connector.started", names)
        self.assertLess(names.index("job.cancel_requested"), names.index("job.cancelled"))

    def test_completed_job_remains_terminal_when_cancel_is_requested(self):
        with (
            mock.patch.object(self.control.connectors_registry, "discover_connectors", return_value=[]),
            mock.patch.object(self.control.connectors_registry, "get_connectors_for", return_value=[]),
            mock.patch.object(
                self.control.connector_result,
                "ingest_connector_results",
                return_value={"stored": 0, "ingested": 0},
            ),
        ):
            completed = self.control.run_job({
                "investigation_id": "inv_already_done",
                "query": "synthetic completed job",
                "entity_type": "email",
                "async": False,
            })

        self.assertEqual(completed["status"], "done")
        response = self.control.cancel_job(completed["job_id"])
        self.assertEqual(response["status"], "done")
        self.assertTrue(response["already_finished"])
        names = [event["event"] for event in self.job_events("inv_already_done")]
        self.assertNotIn("job.cancel_requested", names)
        self.assertNotIn("job.cancelled", names)

    def test_recursive_frontier_stops_after_the_current_pivot_iteration(self):
        pivot_entered = threading.Event()
        release_pivot = threading.Event()
        cancel_requested = threading.Event()
        self.release_events = [release_pivot]
        calls = []
        summaries = []
        begun = []
        finished = []
        results = [{
            "value": "synthetic@example.test",
            "pivot_candidates": [{"type": "phone", "value": "+15550001111"}],
        }]

        def run_pivot(inv_id, entity_type, value, options=None):
            calls.append((entity_type, value))
            pivot_entered.set()
            self.assertTrue(release_pivot.wait(timeout=5), "pivot release timed out")
            return results

        def worker():
            summaries.append(self.control.pivot_engine.expand_recursive(
                "inv_pivot_cancel",
                "email",
                "first@example.test",
                max_depth=3,
                max_budget=10,
                run_fn=run_pivot,
                cancel_check=cancel_requested.is_set,
                begin_operation_fn=lambda etype, value, depth, entropy: begun.append(
                    (etype, value, depth, entropy)
                ) is None,
                finish_operation_fn=lambda etype, value, depth: finished.append(
                    (etype, value, depth)
                ),
                sse_publish=lambda inv, event, data: self.sse_bus.publish(inv, event, data),
            ))

        with (
            mock.patch.object(
                self.control.pivot_engine,
                "should_pivot",
                return_value={"pivot": True, "reasons": {"entropy": 0.9, "fail": ""}},
            ),
            mock.patch.object(self.control.pivot_engine, "mark_executed"),
            mock.patch.object(self.control.pivot_engine.vault, "enqueue_pivot"),
        ):
            thread = threading.Thread(target=worker, daemon=True)
            self.threads.append(thread)
            thread.start()
            self.assertTrue(pivot_entered.wait(timeout=5), "pivot iteration did not start")
            cancel_requested.set()
            release_pivot.set()
            thread.join(timeout=5)

        self.assertFalse(thread.is_alive(), "pivot worker did not finish")
        self.assertEqual(calls, [("email", "first@example.test")])
        self.assertEqual(len(summaries), 1)
        self.assertTrue(summaries[0]["ok"])
        self.assertTrue(summaries[0]["cancel_requested"])
        self.assertEqual(summaries[0]["run"], 1)
        self.assertEqual(summaries[0]["findings"], 1)
        self.assertEqual(len(begun), 1)
        self.assertEqual(len(finished), 1)

    def test_pivot_cancel_before_atomic_begin_gate_never_starts_operation(self):
        begin_gate_entered = threading.Event()
        release_begin_gate = threading.Event()
        pivot_run_called = threading.Event()
        self.release_events = [release_begin_gate]
        summaries = []
        real_expand = self.control.pivot_engine.expand_recursive

        def guarded_expand(*args, **kwargs):
            real_begin = kwargs["begin_operation_fn"]

            def wait_then_begin(etype, value, depth, entropy):
                begin_gate_entered.set()
                self.assertTrue(release_begin_gate.wait(timeout=5), "pivot begin gate timed out")
                return real_begin(etype, value, depth, entropy)

            kwargs["begin_operation_fn"] = wait_then_begin
            return real_expand(*args, **kwargs)

        with (
            mock.patch.object(
                self.control.connectors_registry,
                "get_connectors_for",
                return_value=[],
            ),
            mock.patch.object(
                self.control.connector_result,
                "ingest_connector_results",
                return_value={"stored": 0, "ingested": 0},
            ),
            mock.patch.object(
                self.control.pivot_engine,
                "expand_recursive",
                side_effect=guarded_expand,
            ),
            mock.patch.object(
                self.control.pivot_engine,
                "should_pivot",
                return_value={"pivot": True, "reasons": {"entropy": 0.9, "fail": ""}},
            ),
            mock.patch.object(self.control.pivot_engine, "mark_executed"),
            mock.patch.object(self.control.pivot_engine.vault, "enqueue_pivot"),
            mock.patch.object(
                self.control.pivot_engine,
                "_default_run_entity",
                side_effect=lambda *args, **kwargs: pivot_run_called.set() or [],
            ),
        ):
            accepted, worker = self.launch_async_job({
                "investigation_id": "inv_pivot_cancel_before_gate",
                "query": "first@example.test",
                "entity_type": "email",
                "connectors": [],
                "recursive_depth": 3,
                "async": True,
                "max_budget": 10,
            })
            job_id = accepted["job_id"]
            self.assertTrue(begin_gate_entered.wait(timeout=5), "pivot begin gate was not reached")

            requested = self.control.cancel_job(job_id)
            self.assertEqual(requested["status"], "cancel_requested")
            release_begin_gate.set()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive(), "job with denied pivot gate did not finish")

        self.assertFalse(pivot_run_called.is_set())
        terminal = self.control.job_status(job_id)["job"]
        self.assertEqual(terminal["status"], "cancelled")
        self.assertEqual(terminal["pivots"]["run"], 0)
        self.assertTrue(terminal["pivots"]["cancel_requested"])
        names = [event["event"] for event in self.job_events("inv_pivot_cancel_before_gate")]
        self.assertEqual(names.count("job.cancel_requested"), 1)
        self.assertEqual(names.count("job.cancelled"), 1)
        self.assertNotIn("pivot.progress", names)

    def test_operation_error_during_cancel_finishes_as_error_not_cancelled(self):
        connector_entered = threading.Event()
        release_connector = threading.Event()
        self.release_events = [release_connector]
        connector_calls = []

        def run_connector(connector, _entity_type, _query, _options):
            connector_calls.append(connector.name)
            connector_entered.set()
            self.assertTrue(release_connector.wait(timeout=5), "connector release timed out")
            raise RuntimeError("synthetic exception details must remain private")

        with (
            mock.patch.object(
                self.control.connectors_registry,
                "discover_connectors",
                return_value=self.connectors("slow_failure", "must_not_start"),
            ),
            mock.patch.object(
                self.control.connectors_registry,
                "run_connector_sync",
                side_effect=run_connector,
            ),
            mock.patch.object(
                self.control.opsec_router,
                "route_for",
                return_value={"route": "direct", "level": 1},
            ),
        ):
            accepted, worker = self.launch_async_job({
                "investigation_id": "inv_cancel_error",
                "query": "synthetic failure query",
                "entity_type": "email",
                "connectors": ["slow_failure", "must_not_start"],
                "async": True,
            })
            job_id = accepted["job_id"]
            self.assertTrue(connector_entered.wait(timeout=5), "connector did not start")
            requested = self.control.cancel_job(job_id)
            self.assertEqual(requested["status"], "cancel_requested")
            release_connector.set()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive(), "failed worker did not finish")

        terminal = self.control.job_status(job_id)["job"]
        self.assertEqual(terminal["status"], "error")
        self.assertTrue(terminal["finished_at"])
        self.assertEqual(connector_calls, ["slow_failure"])
        serialized = str(terminal["errors"])
        self.assertNotIn("synthetic exception details", serialized)
        names = [event["event"] for event in self.job_events("inv_cancel_error")]
        self.assertEqual(names.count("job.cancel_requested"), 1)
        self.assertNotIn("job.cancelled", names)
        self.assertEqual(names.count("job.failed"), 1)
        self.assertLess(names.index("job.cancel_requested"), names.index("job.failed"))
        response = self.control.cancel_job(job_id)
        self.assertEqual(response["status"], "error")
        self.assertTrue(response["already_finished"])

    def test_ui_subscribes_to_both_events_on_global_and_investigation_streams(self):
        async_actions = (HUB_DIR / "static" / "js" / "07c-async-actions.js").read_text(
            encoding="utf-8"
        )
        event_router = (HUB_DIR / "static" / "js" / "11-events-init.js").read_text(
            encoding="utf-8"
        )
        for event_name in ("job.cancel_requested", "job.cancelled"):
            self.assertIn(event_name, async_actions)
            self.assertGreaterEqual(event_router.count(event_name), 2)
        self.assertIn("Annulation demandée pour le job", event_router)
        self.assertIn("Une opération déjà démarrée peut encore finir.", event_router)
        self.assertIn("Job ' + jobId + ' annulé.", event_router)


if __name__ == "__main__":
    unittest.main()
