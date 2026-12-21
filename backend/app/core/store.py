"""Thread-safe in-memory store for datasets and completed analysis runs.

In Phase 1 this keeps uploaded file metadata and analysis run results so
the Flask REST API can serve System Overview, Log Analysis, and filtering
requests without requiring an external database.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional


class CyberGridStore:
    """Thread-safe registry for datasets and analysis results with JSON persistence."""

    def __init__(self, persist_path: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._persist_path: Optional[Path] = Path(persist_path) if persist_path else None
        self._datasets: Dict[str, Dict[str, Any]] = {}
        self._analyses: Dict[str, Dict[str, Any]] = {}
        self._analysis_order: List[str] = []
        self._benchmarks: Dict[str, Dict[str, Any]] = {}
        self._benchmark_order: List[str] = []
        self._failed_jobs: int = 0
        self._settings: Dict[str, Any] = {
            "default_mode": "sequential",
            "default_workers": 4,
            "rules": {
                "failed_login_threshold": 5,
                "window_minutes": 5,
                "burst_threshold": 15,
                "compromise_after_failures": 3,
            },
        }
        if self._persist_path:
            self._load_from_disk()

    def configure_persistence(self, persist_path: str | Path | None) -> None:
        """Bind a persistence file path and load any previously saved runs."""
        with self._lock:
            self._persist_path = Path(persist_path) if persist_path else None
            if self._persist_path:
                self._load_from_disk()

    def _save_to_disk(self) -> None:
        """Atomically persist analyses, benchmarks, and settings to JSON."""
        if not self._persist_path:
            return
        self._persist_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "analyses": self._analyses,
            "analysis_order": self._analysis_order[-100:],
            "benchmarks": self._benchmarks,
            "benchmark_order": self._benchmark_order[-50:],
            "failed_jobs": self._failed_jobs,
            "settings": self._settings,
        }
        tmp_path = self._persist_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp_path, self._persist_path)

    def _load_from_disk(self) -> None:
        """Load persisted analyses, benchmarks, and settings if present."""
        if not self._persist_path or not self._persist_path.exists():
            return
        try:
            data = json.loads(self._persist_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        analyses = data.get("analyses")
        order = data.get("analysis_order")
        if isinstance(analyses, dict) and isinstance(order, list):
            self._analyses = analyses
            self._analysis_order = [aid for aid in order if aid in analyses]
        benchmarks = data.get("benchmarks")
        b_order = data.get("benchmark_order")
        if isinstance(benchmarks, dict) and isinstance(b_order, list):
            self._benchmarks = benchmarks
            self._benchmark_order = [bid for bid in b_order if bid in benchmarks]
        if isinstance(data.get("failed_jobs"), int):
            self._failed_jobs = data["failed_jobs"]
        if isinstance(data.get("settings"), dict):
            self._settings.update(data["settings"])

    def register_dataset(
        self,
        dataset_id: str,
        filename: str,
        file_path: str | Path,
        size_bytes: int,
        file_format: str,
        is_sample: bool = False,
        preview_stats: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Store dataset metadata and return a public-safe copy."""
        record = {
            "dataset_id": dataset_id,
            "filename": filename,
            "file_path": str(Path(file_path).resolve()),
            "size_bytes": int(size_bytes),
            "file_format": file_format.upper(),
            "is_sample": bool(is_sample),
            "uploaded_at": datetime.now(timezone.utc).isoformat(),
            "preview_stats": preview_stats or {},
        }
        with self._lock:
            self._datasets[dataset_id] = record
        return self._public_dataset(record)

    @staticmethod
    def _public_dataset(record: Dict[str, Any]) -> Dict[str, Any]:
        """Strip server-side absolute path before sending to the frontend."""
        return {k: v for k, v in record.items() if k != "file_path"}

    def list_datasets(self) -> List[Dict[str, Any]]:
        """List all registered datasets, newest first (samples visible too)."""
        with self._lock:
            items = list(self._datasets.values())
        items.sort(key=lambda d: (d["is_sample"], d["uploaded_at"]), reverse=True)
        return [self._public_dataset(item) for item in items]

    def get_dataset(self, dataset_id: str) -> Optional[Dict[str, Any]]:
        """Return full internal dataset record (including file_path)."""
        with self._lock:
            item = self._datasets.get(dataset_id)
            return dict(item) if item else None

    def save_analysis(self, result: Dict[str, Any]) -> None:
        """Persist an analysis result and track chronological run order."""
        analysis_id = result["analysis_id"]
        with self._lock:
            self._analyses[analysis_id] = result
            if analysis_id not in self._analysis_order:
                self._analysis_order.append(analysis_id)
            self._save_to_disk()

    def get_analysis(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a single analysis result by ID."""
        with self._lock:
            return self._analyses.get(analysis_id)

    def get_latest_analysis(self) -> Optional[Dict[str, Any]]:
        """Fetch the most recently completed analysis run, if any."""
        with self._lock:
            if not self._analysis_order:
                return None
            return self._analyses.get(self._analysis_order[-1])

    def list_analyses(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return compact summaries of recent analysis runs (newest first)."""
        with self._lock:
            ids = list(reversed(self._analysis_order[-limit:]))
            summaries = []
            for aid in ids:
                run = self._analyses[aid]
                summaries.append(
                    {
                        "analysis_id": run["analysis_id"],
                        "dataset_id": run["dataset_id"],
                        "filename": run["filename"],
                        "file_format": run["file_format"],
                        "executed_at": run["executed_at"],
                        "mode": run["mode"],
                        "workers_used": run["workers_used"],
                        "total_records": run["summary"]["total_records"],
                        "total_threats": run["summary"]["total_threats"],
                        "execution_time_ms": run["performance"]["execution_time_ms"],
                        "throughput_rps": run["performance"]["throughput_rps"],
                    }
                )
            return summaries

    def save_benchmark(self, benchmark: Dict[str, Any]) -> None:
        """Persist a completed benchmark suite run (Phase 2)."""
        bid = benchmark["benchmark_id"]
        with self._lock:
            self._benchmarks[bid] = benchmark
            if bid not in self._benchmark_order:
                self._benchmark_order.append(bid)
            self._save_to_disk()

    def get_latest_benchmark(self) -> Optional[Dict[str, Any]]:
        """Return the most recent benchmark run, if any."""
        with self._lock:
            if not self._benchmark_order:
                return None
            return self._benchmarks.get(self._benchmark_order[-1])

    def list_benchmarks(self, limit: int = 15) -> List[Dict[str, Any]]:
        """Return compact summaries of recent benchmark suites."""
        with self._lock:
            ids = list(reversed(self._benchmark_order[-limit:]))
            return [
                {
                    "benchmark_id": self._benchmarks[bid]["benchmark_id"],
                    "executed_at": self._benchmarks[bid]["executed_at"],
                    "dataset_id": self._benchmarks[bid]["dataset_id"],
                    "filename": self._benchmarks[bid]["filename"],
                    "dataset_size": self._benchmarks[bid]["dataset_size"],
                    "baseline_time_ms": self._benchmarks[bid]["baseline_time_ms"],
                    "fastest_mode": self._benchmarks[bid]["fastest_mode"],
                    "all_consistent": self._benchmarks[bid]["all_consistent"],
                    "modes_count": len(self._benchmarks[bid]["results"]),
                }
                for bid in ids
            ]

    def get_performance_overview(self) -> Dict[str, Any]:
        """Return latest benchmark details plus recent benchmark history."""
        with self._lock:
            latest = (
                self._benchmarks.get(self._benchmark_order[-1])
                if self._benchmark_order
                else None
            )
            recent_analyses = self.list_analyses(limit=20)
        return {
            "latest_benchmark": latest,
            "benchmark_history": self.list_benchmarks(limit=15),
            "recent_analyses": recent_analyses,
        }

    def record_failed_job(self) -> None:
        """Increment failed job counter safely."""
        with self._lock:
            self._failed_jobs += 1
            self._save_to_disk()

    def get_failed_jobs(self) -> int:
        with self._lock:
            return self._failed_jobs

    def get_settings(self) -> Dict[str, Any]:
        """Return non-sensitive runtime preferences and default rule thresholds."""
        with self._lock:
            return {
                "default_mode": self._settings["default_mode"],
                "default_workers": self._settings["default_workers"],
                "rules": dict(self._settings["rules"]),
            }

    def update_settings(self, new_settings: Dict[str, Any]) -> Dict[str, Any]:
        """Persist validated runtime settings safely."""
        with self._lock:
            if "default_mode" in new_settings:
                self._settings["default_mode"] = str(new_settings["default_mode"])
            if "default_workers" in new_settings:
                self._settings["default_workers"] = int(new_settings["default_workers"])
            if "rules" in new_settings and isinstance(new_settings["rules"], dict):
                self._settings["rules"].update(new_settings["rules"])
            self._save_to_disk()
            return {
                "default_mode": self._settings["default_mode"],
                "default_workers": self._settings["default_workers"],
                "rules": dict(self._settings["rules"]),
            }

    def get_overview_stats(self) -> Dict[str, Any]:
        """Compute live aggregate statistics across all completed runs."""
        with self._lock:
            total_runs = len(self._analysis_order)
            total_logs = sum(
                self._analyses[aid]["summary"]["total_records"]
                for aid in self._analysis_order
            )
            total_threats = sum(
                self._analyses[aid]["summary"]["total_threats"]
                for aid in self._analysis_order
            )
            latest = (
                self._analyses[self._analysis_order[-1]]
                if self._analysis_order
                else None
            )
            dataset_count = len(self._datasets)

        from app.core.coordinator import coordinator

        snap = coordinator.snapshot_workers()
        active_workers = snap["summary"]["processing"] + snap["summary"]["completed"]
        if active_workers == 0 and latest:
            active_workers = int(latest.get("workers_used", 1))

        return {
            "total_runs": total_runs,
            "completed_jobs": total_runs,
            "failed_jobs": self._failed_jobs,
            "total_datasets": dataset_count,
            "total_logs_analyzed": total_logs,
            "total_threats_detected": total_threats,
            "critical_threats": (
                latest["summary"]["severity_breakdown"].get("CRITICAL", 0)
                if latest
                else 0
            ),
            "active_workers": active_workers,
            "max_phase1_workers": 1,
            "current_mode": snap["master"]["active_mode"] or (latest["mode"] if latest else "idle"),
            "processing_status": snap["master"]["status"] if snap["master"]["status"] != "IDLE" else ("COMPLETED" if latest else "IDLE"),
            "latest_analysis": latest,
            "recent_runs": self.list_analyses(limit=10),
        }


store = CyberGridStore()
