"""Safe MPI availability checker and `mpiexec` subprocess runner.

IMPORTANT: Never silently substitute multiprocessing when MPI is unavailable.
If `mpiexec` or `mpi4py` is missing, this module reports the exact reason
and raises `MPIUnavailableError` so the API/UI can inform the user honestly.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Optional

from app.analysis.aggregator import build_unified_result
from app.analysis.parser import parse_log_file
from app.core.coordinator import MasterCoordinator

BACKEND_ROOT = Path(__file__).resolve().parents[2]


class MPIUnavailableError(RuntimeError):
    """Raised when MPI runtime (`mpiexec`) or `mpi4py` is not available."""


def check_mpi_availability() -> Dict[str, Any]:
    """Probe both system `mpiexec` executable and Python `mpi4py` importability."""
    mpiexec_path = shutil.which("mpiexec")
    mpi4py_installed = False
    mpi4py_version: Optional[str] = None
    error: Optional[str] = None

    try:
        import mpi4py  # noqa: F401
        from mpi4py import MPI

        mpi4py_installed = True
        mpi4py_version = f"{mpi4py.__version__} (MPI {'.'.join(str(v) for v in MPI.Get_version())})"
    except Exception as exc:
        error = f"mpi4py import failed: {exc}"

    available = bool(mpiexec_path and mpi4py_installed)
    if not available and error is None:
        if not mpiexec_path:
            error = "mpiexec not found on PATH. Install Microsoft MPI (MS-MPI) on Windows."
        elif not mpi4py_installed:
            error = "mpi4py is not installed in the active Python virtual environment."

    return {
        "available": available,
        "mpiexec_path": mpiexec_path,
        "mpi4py_installed": mpi4py_installed,
        "mpi4py_version": mpi4py_version,
        "error": error,
    }


def analyze_mpi(
    file_path: str | Path,
    dataset_meta: Dict[str, Any],
    *,
    num_ranks: int = 4,
    rule_config: Optional[Dict[str, Any]] = None,
    baseline_time_sec: Optional[float] = None,
    active_coordinator: Optional[MasterCoordinator] = None,
    timeout_sec: float = 120.0,
) -> Dict[str, Any]:
    """Launch `app.mpi.mpi_job` via `mpiexec -n <num_ranks>` and build unified result."""
    status = check_mpi_availability()
    if not status["available"]:
        raise MPIUnavailableError(status["error"] or "MPI runtime is unavailable.")

    ranks = max(2, min(int(num_ranks), 8))
    mpiexec_path = status["mpiexec_path"]

    if active_coordinator:
        active_coordinator.prepare_workers(ranks, mode="mpi")
        for r in range(ranks):
            active_coordinator.update_worker(
                f"WORKER-{r + 1:02d}",
                label=f"MPI Rank {r:02d}",
                status="PROCESSING",
                tasks_assigned=1,
                mode="mpi",
            )

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        output_path = Path(tmp.name)

    try:
        cmd = [
            mpiexec_path,
            "-n",
            str(ranks),
            sys.executable,
            "-m",
            "app.mpi.mpi_job",
            "--input",
            str(Path(file_path).resolve()),
            "--rules",
            json.dumps(rule_config or {}),
            "--output",
            str(output_path),
        ]

        wall_start = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(BACKEND_ROOT),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        wall_elapsed_sec = time.perf_counter() - wall_start

        if proc.returncode != 0:
            err_detail = (proc.stderr or proc.stdout or "Unknown MPI launch error").strip()
            raise RuntimeError(f"MPI execution failed (exit {proc.returncode}): {err_detail[:400]}")

        if not output_path.exists() or output_path.stat().st_size == 0:
            raise RuntimeError("MPI Rank 0 did not produce an output JSON file.")

        mpi_data = json.loads(output_path.read_text(encoding="utf-8"))

        # Load DataFrame on parent purely to construct timeline/top-IP chart summaries
        df, parse_meta = parse_log_file(file_path)

        worker_reports = mpi_data.get("workers", [])
        if active_coordinator:
            for idx, rep in enumerate(worker_reports):
                active_coordinator.update_worker(
                    f"WORKER-{idx + 1:02d}",
                    label=rep.get("label", f"MPI Rank {idx:02d}"),
                    status=rep.get("status", "COMPLETED"),
                    pid=rep.get("pid"),
                    tasks_assigned=1,
                    tasks_completed=1,
                    records_processed=rep.get("records_processed", 0),
                    threats_detected=rep.get("threats_detected", 0),
                    processing_ms=rep.get("processing_ms", 0.0),
                    mode="mpi",
                    error=None,
                )

        return build_unified_result(
            dataset_meta=dataset_meta,
            parse_meta=parse_meta,
            df=df,
            threats=mpi_data.get("threats", []),
            applied_rules=mpi_data.get("rules_applied", {}),
            mode="mpi",
            workers_used=int(mpi_data.get("mpi_size", ranks)),
            parse_elapsed_sec=float(mpi_data.get("parse_elapsed_sec", 0.0)),
            detect_elapsed_sec=float(mpi_data.get("parallel_elapsed_sec", 0.0)),
            total_elapsed_sec=wall_elapsed_sec,
            worker_reports=worker_reports,
            chunk_count=int(mpi_data.get("mpi_size", ranks)),
            baseline_time_sec=baseline_time_sec,
            worker_unit_label="MPI ranks",
            extra_meta={
                "mpi_version": mpi_data.get("mpi_version"),
                "mpi_internal_total_ms": round(float(mpi_data.get("total_elapsed_sec", 0.0)) * 1000.0, 3),
                "mpi_parallel_region_ms": round(float(mpi_data.get("parallel_elapsed_sec", 0.0)) * 1000.0, 3),
                "reduced_stats": mpi_data.get("reduced_stats", {}),
                "primitives_demonstrated": mpi_data.get("primitives_demonstrated", []),
                "p2p_acks": len(mpi_data.get("p2p_acks", [])),
                "note": (
                    "Executed via real mpiexec -n process launch (includes MPI launch overhead). "
                    "Rank count is distinct from OS worker pool count."
                ),
            },
        )
    finally:
        if output_path.exists():
            output_path.unlink(missing_ok=True)
