"""Master-side TCP Socket + JSON-RPC distributed execution engine (Phase 2).

How it works:
1. Either connects to user-specified external worker endpoints
   (e.g., `[{"host": "127.0.0.1", "port": 6101, "worker_id": "WORKER-01"}, ...]`)
   OR auto-spawns real independent OS subprocesses running
   `python -m app.distributed.worker_server` on free localhost TCP ports.
2. Verifies worker readiness using TCP RPC `ping`.
3. Partitions parsed logs by `source_ip` into balanced chunks.
4. Enqueues tasks in a thread-safe `queue.Queue` and dispatches concurrent
   `analyze_chunk` RPC calls over real TCP sockets using length-prefixed JSON.
5. Collects responses safely, tracks bytes sent/received and round-trip latency,
   isolates worker failures (`ERROR`), and deterministically aggregates threats.
6. Gracefully sends RPC `shutdown` to any workers it auto-spawned.
"""

from __future__ import annotations

from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from app.analysis.aggregator import (
    aggregate_detections,
    build_unified_result,
    partition_columns_by_ip,
)
from app.analysis.parser import parse_log_file
from app.analysis.rules import sanitize_rule_config
from app.core.coordinator import MasterCoordinator
from app.distributed.rpc import RPCClient, RPCError

BACKEND_ROOT = Path(__file__).resolve().parents[2]


def _pick_free_port(host: str = "127.0.0.1") -> int:
    """Ask the OS for an unused ephemeral localhost TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _wait_for_worker(host: str, port: int, timeout: float = 8.0) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Poll a TCP worker using RPC `ping` until ready or timed out."""
    deadline = time.perf_counter() + timeout
    client = RPCClient(host, port, timeout=2.0)
    while time.perf_counter() < deadline:
        try:
            resp, _sent, _recv = client.call("ping", connect_timeout=1.0)
            return True, resp.get("payload", {})
        except RPCError:
            time.sleep(0.08)
    return False, None


def _spawn_local_workers(count: int, host: str = "127.0.0.1") -> Tuple[List[Dict[str, Any]], List[subprocess.Popen]]:
    """Launch `count` independent `worker_server` subprocesses on localhost."""
    specs: List[Dict[str, Any]] = []
    procs: List[subprocess.Popen] = []

    for idx in range(1, count + 1):
        wid = f"WORKER-{idx:02d}"
        port = _pick_free_port(host)
        cmd = [
            sys.executable,
            "-m",
            "app.distributed.worker_server",
            "--host",
            host,
            "--port",
            str(port),
            "--worker-id",
            wid,
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=str(BACKEND_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        procs.append(proc)
        specs.append({"worker_id": wid, "host": host, "port": port, "pid": proc.pid})

    # Wait for all spawned workers to accept TCP connections and answer `ping`
    for spec in specs:
        ok, ping_payload = _wait_for_worker(spec["host"], spec["port"], timeout=10.0)
        if not ok:
            _shutdown_spawned_workers(specs, procs)
            raise RuntimeError(
                f"Spawned TCP worker {spec['worker_id']} on {spec['host']}:{spec['port']} failed to start."
            )
        if ping_payload and ping_payload.get("pid"):
            spec["pid"] = ping_payload["pid"]

    return specs, procs


def _shutdown_spawned_workers(specs: List[Dict[str, Any]], procs: List[subprocess.Popen]) -> None:
    """Send graceful RPC `shutdown` to auto-spawned workers and reap processes."""
    for spec in specs:
        try:
            client = RPCClient(spec["host"], spec["port"], timeout=1.5)
            client.call("shutdown", connect_timeout=1.0)
        except RPCError:
            pass

    for proc in procs:
        try:
            proc.wait(timeout=2.5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()


def analyze_distributed_sockets(
    file_path: str | Path,
    dataset_meta: Dict[str, Any],
    *,
    num_workers: int = 4,
    worker_endpoints: Optional[List[Dict[str, Any]]] = None,
    rule_config: Optional[Dict[str, Any]] = None,
    baseline_time_sec: Optional[float] = None,
    active_coordinator: Optional[MasterCoordinator] = None,
    rpc_timeout: float = 30.0,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Execute log analysis across independent TCP/RPC worker processes."""
    rules = sanitize_rule_config(rule_config)
    total_start = time.perf_counter()

    # Step 1: Parse and normalize logs on the Master Coordinator
    parse_start = time.perf_counter()
    df, parse_meta = parse_log_file(file_path, use_cache=use_cache)
    parse_elapsed_sec = time.perf_counter() - parse_start

    # Step 2: Acquire workers (external endpoints OR auto-spawned local worker servers)
    spawn_start = time.perf_counter()
    spawned_procs: List[subprocess.Popen] = []
    auto_spawned = False

    if worker_endpoints:
        specs = []
        for idx, ep in enumerate(worker_endpoints, start=1):
            specs.append(
                {
                    "worker_id": str(ep.get("worker_id") or f"WORKER-{idx:02d}"),
                    "host": str(ep.get("host") or "127.0.0.1"),
                    "port": int(ep["port"]),
                    "pid": None,
                }
            )
    else:
        target_count = max(1, min(int(num_workers), 8))
        specs, spawned_procs = _spawn_local_workers(target_count)
        auto_spawned = True

    spawn_elapsed_sec = time.perf_counter() - spawn_start

    try:
        # Step 3: Partition logs into compact columnar IP-preserving chunks
        chunk_start = time.perf_counter()
        chunks = partition_columns_by_ip(df, len(specs), allow_empty=True)
        chunk_elapsed_sec = time.perf_counter() - chunk_start

        if active_coordinator:
            active_coordinator.prepare_workers(len(specs), mode="distributed")
            for spec in specs:
                active_coordinator.update_worker(
                    spec["worker_id"],
                    mode="distributed",
                    status="IDLE",
                    pid=spec.get("pid"),
                    endpoint=f"{spec['host']}:{spec['port']}",
                )

        task_queue: "queue.Queue[Tuple[str, Dict[str, Any], Dict[str, Any]]]" = queue.Queue()
        for idx, (spec, chunk_payload) in enumerate(zip(specs, chunks), start=1):
            task_queue.put((f"TASK-{idx:03d}", spec, chunk_payload))

        # Thread-safe result aggregation structures
        results_lock = threading.RLock()
        worker_reports: List[Dict[str, Any]] = []
        detection_lists: List[List[Dict[str, Any]]] = []
        total_bytes_sent = 0
        total_bytes_recv = 0
        failed_workers = 0

        def _dispatch_one() -> None:
            nonlocal total_bytes_sent, total_bytes_recv, failed_workers
            try:
                task_id, spec, chunk_payload = task_queue.get_nowait()
            except queue.Empty:
                return

            wid = spec["worker_id"]
            endpoint_str = f"{spec['host']}:{spec['port']}"
            if active_coordinator:
                active_coordinator.update_worker(
                    wid,
                    status="PROCESSING",
                    tasks_assigned=1,
                    endpoint=endpoint_str,
                    pid=spec.get("pid"),
                )

            call_start = time.perf_counter()
            client = RPCClient(spec["host"], spec["port"], timeout=rpc_timeout)
            try:
                resp, b_sent, b_recv = client.call(
                    "analyze_chunk",
                    {"chunk": chunk_payload, "rules": rules},
                    task_id=task_id,
                )
                round_trip_ms = (time.perf_counter() - call_start) * 1000.0
                payload = resp.get("payload", {})
                detections = payload.get("detections", [])

                report = {
                    "worker_id": wid,
                    "label": wid.replace("-", " ").title(),
                    "task_id": task_id,
                    "pid": payload.get("pid") or spec.get("pid"),
                    "endpoint": endpoint_str,
                    "mode": "distributed",
                    "status": "COMPLETED",
                    "tasks_assigned": 1,
                    "tasks_completed": 1,
                    "records_processed": int(payload.get("records_processed", chunk_payload.get("record_count", 0))),
                    "threats_detected": int(payload.get("threats_detected", len(detections))),
                    "processing_ms": float(payload.get("processing_ms", 0.0)),
                    "round_trip_ms": round(round_trip_ms, 3),
                    "bytes_sent": b_sent,
                    "bytes_received": b_recv,
                    "error": None,
                }
                with results_lock:
                    total_bytes_sent += b_sent
                    total_bytes_recv += b_recv
                    detection_lists.append(detections)
                    worker_reports.append(report)
            except RPCError as exc:
                round_trip_ms = (time.perf_counter() - call_start) * 1000.0
                report = {
                    "worker_id": wid,
                    "label": wid.replace("-", " ").title(),
                    "task_id": task_id,
                    "pid": spec.get("pid"),
                    "endpoint": endpoint_str,
                    "mode": "distributed",
                    "status": "ERROR",
                    "tasks_assigned": 1,
                    "tasks_completed": 0,
                    "records_processed": 0,
                    "threats_detected": 0,
                    "processing_ms": 0.0,
                    "round_trip_ms": round(round_trip_ms, 3),
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "error": str(exc),
                }
                with results_lock:
                    failed_workers += 1
                    worker_reports.append(report)
            finally:
                if active_coordinator:
                    coord_fields = {k: v for k, v in report.items() if k != "worker_id"}
                    active_coordinator.update_worker(wid, **coord_fields)
                task_queue.task_done()

        # Step 4: Dispatch all TCP RPC tasks concurrently
        detect_start = time.perf_counter()
        threads = [threading.Thread(target=_dispatch_one, daemon=True) for _ in specs]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        detect_elapsed_sec = time.perf_counter() - detect_start

        # Step 5: Aggregate results deterministically
        agg_start = time.perf_counter()
        worker_reports.sort(key=lambda w: w["worker_id"])
        threats = aggregate_detections(detection_lists)
        agg_elapsed_sec = time.perf_counter() - agg_start

        max_worker_ms = max((float(w.get("processing_ms", 0.0)) for w in worker_reports), default=0.0)
        ipc_overhead_ms = max(0.0, (detect_elapsed_sec * 1000.0) - max_worker_ms)
        total_elapsed_sec = time.perf_counter() - total_start

        return build_unified_result(
            dataset_meta=dataset_meta,
            parse_meta=parse_meta,
            df=df,
            threats=threats,
            applied_rules=rules,
            mode="distributed",
            workers_used=len(specs),
            parse_elapsed_sec=parse_elapsed_sec,
            detect_elapsed_sec=max_worker_ms / 1000.0,
            total_elapsed_sec=total_elapsed_sec,
            worker_reports=worker_reports,
            chunk_count=len(chunks),
            baseline_time_sec=baseline_time_sec,
            worker_unit_label="socket workers",
            extra_meta={
                "process_startup_ms": round(spawn_elapsed_sec * 1000.0, 3),
                "spawn_time_ms": round(spawn_elapsed_sec * 1000.0, 3),
                "chunk_time_ms": round(chunk_elapsed_sec * 1000.0, 3),
                "worker_execution_ms": round(max_worker_ms, 3),
                "ipc_overhead_ms": round(ipc_overhead_ms, 3),
                "aggregate_time_ms": round(agg_elapsed_sec * 1000.0, 3),
                "bytes_sent": total_bytes_sent,
                "bytes_received": total_bytes_recv,
                "auto_spawned_workers": auto_spawned,
                "failed_workers": failed_workers,
                "cache_hit": parse_meta.get("cache_hit", False),
                "protocol": "TCP + 4-byte length-prefixed JSON-RPC (columnar)",
            },
        )
    finally:
        if auto_spawned and spawned_procs:
            _shutdown_spawned_workers(specs, spawned_procs)
