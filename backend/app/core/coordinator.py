"""Master-Worker Coordinator and Synchronization Manager (Phase 2).

Synchronization mechanisms demonstrated here:
1. `threading.RLock`:
   Guards the worker registry and master coordinator state so concurrent
   worker-reporting threads and Flask status-polling requests never corrupt
   shared state or observe partial updates (prevents race conditions).
2. `threading.Event`:
   Signals job lifecycle (`active_job_event` / `stop_event`) cleanly without
   busy-waiting or deadlocks.
3. `queue.Queue`:
   Used by processing engines to safely distribute tasks and collect worker
   completion records across threads without shared mutable lists.

Worker lifecycle:
    IDLE -> PROCESSING -> COMPLETED
    IDLE -> PROCESSING -> ERROR
"""

from __future__ import annotations

from datetime import datetime, timezone
import threading
from typing import Any, Dict, List, Optional


class JobConflictError(RuntimeError):
    """Raised when a caller attempts to launch a job while another job is active."""


class MasterCoordinator:
    """Thread-safe coordinator tracking Master state and all worker nodes."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._job_active_event = threading.Event()
        self._master_state: Dict[str, Any] = {
            "node_id": "MASTER-00",
            "role": "MASTER_COORDINATOR",
            "status": "IDLE",
            "active_mode": None,
            "active_dataset": None,
            "total_chunks": 0,
            "completed_chunks": 0,
            "failed_chunks": 0,
            "last_run_id": None,
            "last_updated": datetime.now(timezone.utc).isoformat(),
            "last_error": None,
            "synchronization": {
                "lock": "threading.RLock",
                "task_queue": "queue.Queue",
                "signal": "threading.Event",
            },
        }
        self._workers: Dict[str, Dict[str, Any]] = {}
        self._init_default_workers(4)

    def _init_default_workers(self, count: int) -> None:
        """Pre-register rectangular worker slots so the UI shows IDLE topology immediately."""
        now = datetime.now(timezone.utc).isoformat()
        for idx in range(1, count + 1):
            wid = f"WORKER-{idx:02d}"
            self._workers[wid] = {
                "worker_id": wid,
                "label": f"Worker {idx:02d}",
                "mode": "unassigned",
                "status": "IDLE",
                "pid": None,
                "endpoint": None,
                "tasks_assigned": 0,
                "tasks_completed": 0,
                "records_processed": 0,
                "threats_detected": 0,
                "processing_ms": 0.0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "error": None,
                "updated_at": now,
            }

    def try_acquire_job(self, mode: str, dataset_name: str, total_chunks: int = 0) -> None:
        """Atomically mark a job active; raise JobConflictError if busy."""
        with self._lock:
            if self._job_active_event.is_set():
                raise JobConflictError(
                    f"Another job is already running (mode={self._master_state['active_mode']}). "
                    "Please wait for completion."
                )
            self._job_active_event.set()
            now = datetime.now(timezone.utc).isoformat()
            self._master_state.update(
                {
                    "status": "PROCESSING",
                    "active_mode": mode,
                    "active_dataset": dataset_name,
                    "total_chunks": int(total_chunks),
                    "completed_chunks": 0,
                    "failed_chunks": 0,
                    "last_error": None,
                    "last_updated": now,
                }
            )

    def release_job(self, status: str = "COMPLETED", run_id: Optional[str] = None, error: Optional[str] = None) -> None:
        """Release active job lock/event and record final master state."""
        with self._lock:
            now = datetime.now(timezone.utc).isoformat()
            self._master_state.update(
                {
                    "status": status,
                    "last_run_id": run_id or self._master_state.get("last_run_id"),
                    "last_error": error,
                    "last_updated": now,
                }
            )
            self._job_active_event.clear()

    def is_job_active(self) -> bool:
        """Return True if a processing job or benchmark is currently running."""
        return self._job_active_event.is_set()

    def prepare_workers(self, count: int, mode: str) -> None:
        """Reset worker registry to `count` fresh IDLE slots for the upcoming run."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._workers = {}
            for idx in range(1, max(1, count) + 1):
                wid = f"WORKER-{idx:02d}"
                self._workers[wid] = {
                    "worker_id": wid,
                    "label": f"Worker {idx:02d}",
                    "mode": mode,
                    "status": "IDLE",
                    "pid": None,
                    "endpoint": None,
                    "tasks_assigned": 0,
                    "tasks_completed": 0,
                    "records_processed": 0,
                    "threats_detected": 0,
                    "processing_ms": 0.0,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "error": None,
                    "updated_at": now,
                }
            self._master_state["total_chunks"] = int(count)
            self._master_state["completed_chunks"] = 0
            self._master_state["failed_chunks"] = 0
            self._master_state["last_updated"] = now

    def update_worker(self, worker_id: str, **fields: Any) -> None:
        """Safely update fields for a specific worker under the coordinator lock."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if worker_id not in self._workers:
                idx = len(self._workers) + 1
                self._workers[worker_id] = {
                    "worker_id": worker_id,
                    "label": worker_id.replace("-", " ").title(),
                    "mode": self._master_state.get("active_mode") or "unknown",
                    "status": "IDLE",
                    "pid": None,
                    "endpoint": None,
                    "tasks_assigned": 0,
                    "tasks_completed": 0,
                    "records_processed": 0,
                    "threats_detected": 0,
                    "processing_ms": 0.0,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "error": None,
                    "updated_at": now,
                }
            self._workers[worker_id].update(fields)
            self._workers[worker_id]["updated_at"] = now

            # Recompute completed/failed task counts atomically
            self._master_state["completed_chunks"] = sum(
                1 for w in self._workers.values() if w["status"] == "COMPLETED"
            )
            self._master_state["failed_chunks"] = sum(
                1 for w in self._workers.values() if w["status"] == "ERROR"
            )
            self._master_state["last_updated"] = now

    def snapshot_workers(self) -> Dict[str, Any]:
        """Return a thread-safe snapshot of the Master Coordinator and all workers."""
        with self._lock:
            workers = [dict(w) for w in sorted(self._workers.values(), key=lambda x: x["worker_id"])]
            master = dict(self._master_state)
            master["synchronization"] = dict(self._master_state["synchronization"])
        return {
            "master": master,
            "workers": workers,
            "summary": {
                "total_workers": len(workers),
                "idle": sum(1 for w in workers if w["status"] == "IDLE"),
                "processing": sum(1 for w in workers if w["status"] == "PROCESSING"),
                "completed": sum(1 for w in workers if w["status"] == "COMPLETED"),
                "error": sum(1 for w in workers if w["status"] == "ERROR"),
            },
        }


coordinator = MasterCoordinator()
