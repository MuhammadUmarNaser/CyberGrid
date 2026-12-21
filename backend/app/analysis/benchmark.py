"""Common performance benchmarking engine for CYBERGRID (Phase 2).

Compares all available processing modes on the SAME dataset and SAME rules:
    1. Sequential Baseline (1 process)
    2. Multiprocessing (configurable worker counts, default [2, 4, 6])
    3. Distributed TCP Socket / JSON-RPC (real independent OS worker processes)
    4. MPI via mpi4py / mpiexec (when available in environment)

Formulas:
    Speedup    = T_seq / T_parallel
    Efficiency = (Speedup / Num_Workers_or_Ranks) * 100
    Throughput = Processed_Records / Execution_Time_Seconds

All timings are real wall-clock measurements using `time.perf_counter()`.
Cross-engine detection accuracy is verified via deterministic `result_signature`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from app.analysis.aggregator import compute_result_signature
from app.analysis.sequential import analyze_sequential
from app.core.coordinator import MasterCoordinator
from app.distributed.socket_engine import analyze_distributed_sockets
from app.mpi.mpi_runner import analyze_mpi, check_mpi_availability
from app.workers.mp_engine import analyze_multiprocessing


def _summarize_entry(
    label: str,
    result: Dict[str, Any],
    baseline_time_sec: float,
    baseline_signature: str,
) -> Dict[str, Any]:
    """Build one clean benchmark table row from an engine result."""
    perf = result["performance"]
    exec_sec = max(float(perf["execution_time_sec"]), 1e-6)
    workers = int(result["workers_used"])
    records = int(result["summary"]["total_records"])
    threats = int(result["summary"]["total_threats"])
    signature = result["summary"].get("result_signature") or compute_result_signature(
        result.get("threats", [])
    )

    speedup = baseline_time_sec / exec_sec
    efficiency_pct = (speedup / max(1, workers)) * 100.0
    throughput_rps = records / exec_sec

    return {
        "label": label,
        "mode": result["mode"],
        "worker_unit": result.get("worker_unit", "workers"),
        "workers": workers,
        "records_processed": records,
        "threats_detected": threats,
        "execution_time_sec": round(exec_sec, 6),
        "execution_time_ms": round(exec_sec * 1000.0, 3),
        "parse_time_ms": perf.get("parse_time_ms", 0.0),
        "detection_time_ms": perf.get("detection_time_ms", 0.0),
        "speedup": round(speedup, 3),
        "efficiency_pct": round(efficiency_pct, 2),
        "throughput_rps": round(throughput_rps, 2),
        "result_signature": signature,
        "consistent": signature == baseline_signature,
        "failed_workers": int(perf.get("failed_workers", 0)),
        "note": perf.get("note") or perf.get("baseline_note") or "",
    }


def run_benchmark_suite(
    file_path: str | Path,
    dataset_meta: Dict[str, Any],
    *,
    mp_workers: Optional[List[int]] = None,
    socket_workers: int = 4,
    include_socket: bool = True,
    include_mpi: bool = True,
    mpi_ranks: int = 4,
    rule_config: Optional[Dict[str, Any]] = None,
    active_coordinator: Optional[MasterCoordinator] = None,
) -> Dict[str, Any]:
    """Run fair sequential vs parallel/distributed benchmark suite."""
    mp_list = mp_workers if mp_workers is not None else [2, 4, 6]
    # Deduplicate and sanitize requested multiprocessing worker counts
    mp_list = sorted({max(1, min(int(w), 12)) for w in mp_list})

    rows: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    # 1. Sequential Baseline (always runs first to anchor T_seq)
    seq_result = analyze_sequential(file_path, dataset_meta, rule_config=rule_config)
    baseline_sec = float(seq_result["performance"]["execution_time_sec"])
    baseline_sig = compute_result_signature(seq_result["threats"])
    rows.append(_summarize_entry("Sequential (1)", seq_result, baseline_sec, baseline_sig))

    # 2. Multiprocessing (e.g., 2, 4, 6 independent OS processes)
    for w_count in mp_list:
        mp_res = analyze_multiprocessing(
            file_path,
            dataset_meta,
            num_workers=w_count,
            rule_config=rule_config,
            baseline_time_sec=baseline_sec,
            active_coordinator=active_coordinator,
        )
        rows.append(
            _summarize_entry(f"Multiprocessing ({w_count})", mp_res, baseline_sec, baseline_sig)
        )

    # 3. Distributed TCP Socket / JSON-RPC workers
    if include_socket:
        sock_count = max(1, min(int(socket_workers), 6))
        sock_res = analyze_distributed_sockets(
            file_path,
            dataset_meta,
            num_workers=sock_count,
            rule_config=rule_config,
            baseline_time_sec=baseline_sec,
            active_coordinator=active_coordinator,
        )
        rows.append(
            _summarize_entry(
                f"TCP/RPC ({sock_count})", sock_res, baseline_sec, baseline_sig
            )
        )

    # 4. MPI (only when mpiexec + mpi4py are genuinely available)
    if include_mpi:
        mpi_info = check_mpi_availability()
        if mpi_info["available"]:
            ranks = max(2, min(int(mpi_ranks), 6))
            try:
                mpi_res = analyze_mpi(
                    file_path,
                    dataset_meta,
                    num_ranks=ranks,
                    rule_config=rule_config,
                    baseline_time_sec=baseline_sec,
                    active_coordinator=active_coordinator,
                )
                rows.append(
                    _summarize_entry(f"MPI ({ranks} ranks)", mpi_res, baseline_sec, baseline_sig)
                )
            except Exception as exc:
                skipped.append({"mode": "mpi", "reason": str(exc)})
        else:
            skipped.append(
                {
                    "mode": "mpi",
                    "reason": mpi_info.get("error") or "MPI runtime unavailable.",
                }
            )

    all_consistent = all(row["consistent"] for row in rows)
    fastest = min(rows, key=lambda r: r["execution_time_sec"])

    benchmark_id = f"BMK-{uuid.uuid4().hex[:8].upper()}"
    return {
        "benchmark_id": benchmark_id,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "dataset_id": dataset_meta["dataset_id"],
        "filename": dataset_meta["filename"],
        "dataset_size": int(seq_result["summary"]["total_records"]),
        "rules_applied": seq_result["rules_applied"],
        "baseline_time_ms": round(baseline_sec * 1000.0, 3),
        "baseline_signature": baseline_sig,
        "all_consistent": all_consistent,
        "fastest_mode": fastest["label"],
        "results": rows,
        "skipped": skipped,
        "methodology_note": (
            "All runs analyze the exact same dataset and rule thresholds using "
            "time.perf_counter(). Local workers share physical CPU cores and RAM. "
            "MPI rank counts are explicitly distinguished from worker pool counts. "
            "Multiprocessing, TCP/RPC, and MPI measurements include real IPC/launch overhead."
        ),
        "formulas": {
            "speedup": "Sequential Execution Time / Parallel Execution Time",
            "efficiency": "(Speedup / Number of Workers or Ranks) * 100",
            "throughput": "Processed Records / Execution Time (seconds)",
        },
        "latest_analysis": seq_result,
    }
