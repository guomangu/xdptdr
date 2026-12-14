"""Bounded, in-memory lifecycle tracking for post-response enrichment workers.

Only opaque job tokens, fixed task names, counters, state enums, and autonomous
monitor-request flags are kept here. No investigation inputs or results belong
in this registry.
"""

import re
import threading
import time
import uuid

ENRICHMENT_JOB_TTL_SECONDS = 1800.0
MAX_ENRICHMENT_JOBS = 128
ENRICHMENT_JOB_STATUSES = frozenset({"pending", "running", "complete", "failed"})
ENRICHMENT_TASK_NAMES = frozenset({
    "archive",
    "deep_sources",
    "forensics",
    "gravatar",
    "person_enrich",
    "socmint",
    "webcheck",
    "github",
})
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


class EnrichmentJobRegistry:
    """Thread-safe bounded lifecycle registry that stores no investigation data."""

    def __init__(
        self,
        *,
        clock=None,
        token_factory=None,
        ttl_seconds=ENRICHMENT_JOB_TTL_SECONDS,
        max_jobs=MAX_ENRICHMENT_JOBS,
    ):
        self._clock = clock or time.monotonic
        self._token_factory = token_factory or (lambda: uuid.uuid4().hex)
        self._ttl_seconds = max(1.0, float(ttl_seconds))
        self._max_jobs = max(1, int(max_jobs))
        self._lock = threading.RLock()
        self._jobs = {}

    @staticmethod
    def _valid_job_id(job_id):
        return isinstance(job_id, str) and _JOB_ID_RE.fullmatch(job_id) is not None

    @staticmethod
    def _task_status(task, sealed):
        if task["running"]:
            return "running"
        if sealed and task["completed"] == task["scheduled"]:
            return "failed" if task["failed"] else "complete"
        if not sealed and task["started"]:
            return "running"
        return "pending"

    @classmethod
    def _status(cls, job):
        tasks = job["tasks"]
        if not job["sealed"]:
            return "running" if any(task["started"] for task in tasks.values()) else "pending"
        if any(task["running"] for task in tasks.values()):
            return "running"
        if any(task["completed"] < task["scheduled"] for task in tasks.values()):
            return "pending"
        if job["failed"] or any(task["failed"] for task in tasks.values()):
            return "failed"
        return "complete"

    def _prune_locked(self, now):
        expired = [
            job_id for job_id, job in self._jobs.items()
            if now - job["updated_at"] >= self._ttl_seconds
            and self._status(job) in {"complete", "failed"}
        ]
        for job_id in expired:
            del self._jobs[job_id]
        return len(expired)

    def prune(self):
        with self._lock:
            return self._prune_locked(self._clock())

    def create(self):
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            if len(self._jobs) >= self._max_jobs:
                terminal = [
                    (job["created_at"], job_id)
                    for job_id, job in self._jobs.items()
                    if self._status(job) in {"complete", "failed"}
                ]
                if terminal:
                    del self._jobs[min(terminal)[1]]
            if len(self._jobs) >= self._max_jobs:
                return None

            job_id = str(self._token_factory() or "")
            if not self._valid_job_id(job_id) or job_id in self._jobs:
                return None
            self._jobs[job_id] = {
                "created_at": now,
                "updated_at": now,
                "sealed": False,
                "failed": False,
                "tasks": {},
                "autonomous_monitors": {
                    "spiderfoot_requested": False,
                    "autopivot_requested": False,
                },
            }
            return job_id

    def register(self, job_id, task_name):
        if not self._valid_job_id(job_id) or not isinstance(task_name, str) or task_name not in ENRICHMENT_TASK_NAMES:
            return False
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            if job is None or job["sealed"]:
                return False
            task = job["tasks"].setdefault(task_name, {
                "scheduled": 0,
                "started": 0,
                "running": 0,
                "completed": 0,
                "failed": 0,
            })
            task["scheduled"] += 1
            job["updated_at"] = self._clock()
            return True

    def start(self, job_id, task_name):
        if not self._valid_job_id(job_id) or not isinstance(task_name, str) or task_name not in ENRICHMENT_TASK_NAMES:
            return False
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            task = job["tasks"].get(task_name) if job else None
            if job is None or job["sealed"] or task is None:
                return False
            if task["started"] >= task["scheduled"]:
                return False
            task["started"] += 1
            task["running"] += 1
            job["updated_at"] = self._clock()
            return True

    def finish(self, job_id, task_name, *, failed=False):
        if not self._valid_job_id(job_id) or not isinstance(task_name, str) or task_name not in ENRICHMENT_TASK_NAMES:
            return False
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            task = job["tasks"].get(task_name) if job else None
            if job is None or task is None or task["running"] <= 0:
                return False
            task["running"] -= 1
            task["completed"] += 1
            if failed:
                task["failed"] += 1
            job["updated_at"] = self._clock()
            return True

    def seal(self, job_id, *, failed=False):
        if not self._valid_job_id(job_id):
            return False
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            if job is None:
                return False
            job["sealed"] = True
            job["failed"] = job["failed"] or bool(failed)
            job["updated_at"] = self._clock()
            return True

    def set_monitors(self, job_id, *, spiderfoot_requested=False, autopivot_requested=False):
        if not self._valid_job_id(job_id):
            return False
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            if job is None:
                return False
            job["autonomous_monitors"] = {
                "spiderfoot_requested": spiderfoot_requested is True,
                "autopivot_requested": autopivot_requested is True,
            }
            job["updated_at"] = self._clock()
            return True

    def register_and_start(self, job_id, task_name):
        """Atomically register and start one app-managed worker invocation."""
        if not self._valid_job_id(job_id) or not isinstance(task_name, str) or task_name not in ENRICHMENT_TASK_NAMES:
            return False
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            if job is None or job["sealed"]:
                return False
            task = job["tasks"].setdefault(task_name, {
                "scheduled": 0,
                "started": 0,
                "running": 0,
                "completed": 0,
                "failed": 0,
            })
            task["scheduled"] += 1
            task["started"] += 1
            task["running"] += 1
            job["updated_at"] = self._clock()
            return True

    def _projection(self, job_id, job):
        status = self._status(job)
        return {
            "enrichment_job_id": job_id,
            "tracked_enrichment_status": status,
            "enrichment_tasks": [
                {
                    "name": name,
                    "status": self._task_status(task, job["sealed"]),
                    "scheduled": task["scheduled"],
                    "completed": task["completed"],
                    "failed": task["failed"],
                }
                for name, task in sorted(job["tasks"].items())
            ],
            "autonomous_monitors": dict(job["autonomous_monitors"]),
        }

    def get(self, job_id):
        if not self._valid_job_id(job_id):
            return None
        with self._lock:
            self._prune_locked(self._clock())
            job = self._jobs.get(job_id)
            return self._projection(job_id, job) if job is not None else None

