"""Multiprocessing parallel log analysis engine (Phase 2 & Optimization).

Optimizations applied:
1. Uses `partition_columns_by_ip` (columnar Python lists + float64 epoch seconds)
   instead of pickling 50,000+ DataFrame row dicts across IPC pipes.
2. Uses a reusable `ProcessPoolExecutor` cache keyed by worker count (with
   thread-safe `RLock` and `atexit` cleanup) so Windows `spawn` process startup
   is amortized across repeated runs while isolating broken pools safely.
3. Non-overlapping `time.perf_counter()` instrumentation for parsing, chunking,
   process pool startup, worker critical-path execution, IPC wait, and aggregation.
"""

from __future__ import annotations

import atexit
from concurrent.futures import ProcessPoolExecutor, as_completed
import os
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional

from app.analysis.aggregator import (
    aggregate_detections,
    analyze_columnar_chunk,
    build_unified_result,
    partition_columns_by_ip,
)
from app.analysis.parser import parse_log_file
from app.analysis.rules import sanitize_rule_config
from app.core.coordinator import MasterCoordinator

_POOL_LOCK = threading.RLock()
_POOL_CACHE: Dict[int, ProcessPoolExecutor] = {}


def _shutdown_pools() -> None:
    with _POOL_LOCK:
        for pool in _POOL_CACHE.values():
            pool.shutdown(wait=False, cancel_futures=True)
        _POOL_CACHE.clear()


atexit.register(_shutdown_pools)


def _get_reusable_pool(workers: int) -> tuple[ProcessPoolExecutor, bool]:
    """Return `(executor, was_reused)` for `workers` processes."""
    with _POOL_LOCK:
        pool = _POOL_CACHE.get(workers)
        if pool is not None:
            return pool, True
        pool = ProcessPoolExecutor(max_workers=workers)
        _POOL_CACHE[workers] = pool
        return pool, False


def _evict_pool(workers: int) -> None:
    with _POOL_LOCK:
        pool = _POOL_CACHE.pop(workers, None)
        if pool is not None:
            pool.shutdown(wait=False, cancel_futures=True)


def _mp_worker_task(
    worker_id: str,
    task_id: str,
    chunk_payload: Dict[str, Any],
    rules: Dict[str, int],
) -> Dict[str, Any]:
    """Top-level pure worker function executed inside an independent OS process."""
    start = time.perf_counter()
    pid = os.getpid()
    records_count = int(chunk_payload.get("record_count", 0))
    try:
        detections = analyze_columnar_chunk(chunk_payload, rules)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return {
            "worker_id": worker_id,
            "label": worker_id.replace("-", " ").title(),
            "task_id": task_id,
            "pid": pid,
            "mode": "multiprocessing",
            "status": "COMPLETED",
            "tasks_assigned": 1,
            "tasks_completed": 1,
            "records_processed": records_count,
            "threats_detected": int(len(detections)),
            "processing_ms": round(elapsed_ms, 3),
            "bytes_sent": 0,
            "bytes_received": 0,
            "error": None,
            "detections": detections,
        }
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return {
            "worker_id": worker_id,
            "label": worker_id.replace("-", " ").title(),
            "task_id": task_id,
            "pid": pid,
            "mode": "multiprocessing",
            "status": "ERROR",
            "tasks_assigned": 1,
            "tasks_completed": 0,
            "records_processed": 0,
            "threats_detected": 0,
            "processing_ms": round(elapsed_ms, 3),
            "bytes_sent": 0,
            "bytes_received": 0,
            "error": str(exc),
            "detections": [],
        }


def analyze_multiprocessing(
    file_path: str | Path,
    dataset_meta: Dict[str, Any],
    *,
    num_workers: int = 4,
    chunk_multiplier: int = 1,
    rule_config: Optional[Dict[str, Any]] = None,
    baseline_time_sec: Optional[float] = None,
    active_coordinator: Optional[MasterCoordinator] = None,
    use_cache: bool = True,
    reuse_pool: bool = True,
) -> Dict[str, Any]:
    """Execute log analysis concurrently across independent worker processes."""
    max_allowed = max(1, os.cpu_count() or 1)
    workers_requested = max(1, min(int(num_workers), max_allowed))
    target_chunks = max(workers_requested, workers_requested * max(1, int(chunk_multiplier)))
    rules = sanitize_rule_config(rule_config)

    total_start = time.perf_counter()

    # Step 1: Parse and normalize input logs (respecting cache setting)
    parse_start = time.perf_counter()
    df, parse_meta = parse_log_file(file_path, use_cache=use_cache)
    parse_elapsed_sec = time.perf_counter() - parse_start

    # Step 2: Partition into compact columnar IP-preserving chunks
    chunk_start = time.perf_counter()
    chunks = partition_columns_by_ip(df, target_chunks, allow_empty=False)
    chunk_elapsed_sec = time.perf_counter() - chunk_start

    if active_coordinator:
        active_coordinator.prepare_workers(workers_requested, mode="multiprocessing")
        for idx in range(workers_requested):
            wid = f"WORKER-{idx + 1:02d}"
            active_coordinator.update_worker(
                wid,
                status="PROCESSING",
                tasks_assigned=0,
                records_processed=0,
                threats_detected=0,
                processing_ms=0.0,
                mode="multiprocessing",
            )

    # Step 3: Dispatch chunks across ProcessPoolExecutor
    dispatch_start = time.perf_counter()
    worker_agg: Dict[str, Dict[str, Any]] = {
        f"WORKER-{idx + 1:02d}": {
            "worker_id": f"WORKER-{idx + 1:02d}",
            "label": f"Worker {idx + 1:02d}",
            "pid": None,
            "mode": "multiprocessing",
            "status": "IDLE",
            "tasks_assigned": 0,
            "tasks_completed": 0,
            "records_processed": 0,
            "threats_detected": 0,
            "processing_ms": 0.0,
            "bytes_sent": 0,
            "bytes_received": 0,
            "error": None,
        }
        for idx in range(workers_requested)
    }
    detection_lists: List[List[Dict[str, Any]]] = []
    failed_workers = 0

    if reuse_pool:
        executor, pool_reused = _get_reusable_pool(workers_requested)
    else:
        executor = ProcessPoolExecutor(max_workers=workers_requested)
        pool_reused = False

    pool_ready_elapsed_sec = time.perf_counter() - dispatch_start
    submit_start = time.perf_counter()

    try:
        future_to_wid = {}
        for idx, chunk_payload in enumerate(chunks):
            w_slot = (idx % workers_requested) + 1
            wid = f"WORKER-{w_slot:02d}"
            task_id = f"TASK-{idx + 1:03d}"
            worker_agg[wid]["tasks_assigned"] += 1
            future = executor.submit(_mp_worker_task, wid, task_id, chunk_payload, rules)
            future_to_wid[future] = wid

        for future in as_completed(future_to_wid):
            wid = future_to_wid[future]
            try:
                report = future.result()
            except Exception as exc:
                if reuse_pool:
                    _evict_pool(workers_requested)
                failed_workers += 1
                worker_agg[wid]["status"] = "ERROR"
                worker_agg[wid]["error"] = f"Worker process failed: {exc}"
                if active_coordinator:
                    coord_fields = {k: v for k, v in worker_agg[wid].items() if k != "worker_id"}
                    active_coordinator.update_worker(wid, **coord_fields)
                continue

            if report["status"] == "ERROR":
                failed_workers += 1
                worker_agg[wid]["status"] = "ERROR"
                worker_agg[wid]["error"] = report["error"]
            else:
                detection_lists.append(report["detections"])
                w_rec = worker_agg[wid]
                w_rec["pid"] = report["pid"]
                w_rec["status"] = "COMPLETED"
                w_rec["tasks_completed"] += 1
                w_rec["records_processed"] += report["records_processed"]
                w_rec["threats_detected"] += report["threats_detected"]
                w_rec["processing_ms"] = round(w_rec["processing_ms"] + report["processing_ms"], 3)

            if active_coordinator:
                coord_fields = {k: v for k, v in worker_agg[wid].items() if k != "worker_id"}
                active_coordinator.update_worker(wid, **coord_fields)
    finally:
        if not reuse_pool:
            executor.shutdown(wait=True)

    workers_wait_sec = time.perf_counter() - submit_start
    total_dispatch_sec = time.perf_counter() - dispatch_start

    worker_reports = sorted(worker_agg.values(), key=lambda w: w["worker_id"])
    max_worker_ms = max((float(w.get("processing_ms", 0.0)) for w in worker_reports), default=0.0)
    detect_elapsed_sec = max_worker_ms / 1000.0
    ipc_overhead_ms = max(0.0, (workers_wait_sec * 1000.0) - max_worker_ms)

    # Step 4: Deterministically aggregate all worker detections
    agg_start = time.perf_counter()
    threats = aggregate_detections(detection_lists)
    agg_elapsed_sec = time.perf_counter() - agg_start

    total_elapsed_sec = time.perf_counter() - total_start

    return build_unified_result(
        dataset_meta=dataset_meta,
        parse_meta=parse_meta,
        df=df,
        threats=threats,
        applied_rules=rules,
        mode="multiprocessing",
        workers_used=workers_requested,
        parse_elapsed_sec=parse_elapsed_sec,
        detect_elapsed_sec=detect_elapsed_sec,
        total_elapsed_sec=total_elapsed_sec,
        worker_reports=worker_reports,
        chunk_count=len(chunks),
        baseline_time_sec=baseline_time_sec,
        worker_unit_label="workers",
        extra_meta={
            "chunk_time_ms": round(chunk_elapsed_sec * 1000.0, 3),
            "process_startup_ms": round(pool_ready_elapsed_sec * 1000.0, 3),
            "worker_execution_ms": round(max_worker_ms, 3),
            "ipc_overhead_ms": round(ipc_overhead_ms, 3),
            "parallel_dispatch_ms": round(total_dispatch_sec * 1000.0, 3),
            "aggregate_time_ms": round(agg_elapsed_sec * 1000.0, 3),
            "pool_reused": pool_reused,
            "cache_hit": parse_meta.get("cache_hit", False),
            "failed_workers": failed_workers,
            "executor": "ProcessPoolExecutor",
        },
    )
