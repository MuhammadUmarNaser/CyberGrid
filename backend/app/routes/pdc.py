"""Phase 2 REST API routes: Parallel, Distributed TCP/RPC, MPI, Benchmarking, Workers."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.analysis.benchmark import run_benchmark_suite
from app.analysis.parser import LogParseError, parse_log_file
from app.ml.models import run_hybrid_ml
from app.analysis.rules import sanitize_rule_config
from app.analysis.sequential import analyze_sequential
from app.core.coordinator import JobConflictError, coordinator
from app.core.store import store
from app.distributed.socket_engine import analyze_distributed_sockets
from app.mpi.mpi_runner import MPIUnavailableError, analyze_mpi, check_mpi_availability
from app.workers.mp_engine import analyze_multiprocessing

pdc_bp = Blueprint("pdc", __name__, url_prefix="/api")


def _extract_common_params(payload: dict):
    dataset_id = payload.get("dataset_id")
    if not dataset_id:
        return None, None, (jsonify({"error": "Missing required field 'dataset_id'."}), 400)
    dataset = store.get_dataset(dataset_id)
    if not dataset:
        return None, None, (jsonify({"error": f"Dataset '{dataset_id}' not found."}), 404)
    rules = payload.get("rules")
    if rules is not None and not isinstance(rules, dict):
        return None, None, (jsonify({"error": "'rules' must be an object of thresholds."}), 400)
    return dataset, rules, None


def _get_or_measure_baseline_time(dataset: dict, rules: dict | None) -> float:
    """Return existing sequential baseline T_seq for (dataset_id, rules), or measure it now."""
    sanitized = sanitize_rule_config(rules)
    for summary in store.list_analyses(limit=50):
        if summary["dataset_id"] == dataset["dataset_id"] and summary["mode"] == "sequential":
            full = store.get_analysis(summary["analysis_id"])
            if full and full.get("rules_applied") == sanitized:
                return float(full["performance"]["execution_time_sec"])

    # Measure real sequential baseline on identical dataset & rules so Speedup/Efficiency are never N/A.
    seq_res = analyze_sequential(dataset["file_path"], dataset, rule_config=sanitized)
    store.save_analysis(seq_res)
    return float(seq_res["performance"]["execution_time_sec"])


@pdc_bp.post("/analysis/sequential")
def run_sequential_route():
    """Run single-process sequential baseline analysis (Phase 2 alias)."""
    payload = request.get_json(silent=True) or {}
    dataset, rules, err = _extract_common_params(payload)
    if err:
        return err

    try:
        coordinator.try_acquire_job("sequential", dataset["filename"], total_chunks=1)
    except JobConflictError as exc:
        return jsonify({"error": str(exc)}), 409

    try:
        coordinator.prepare_workers(1, mode="sequential")
        coordinator.update_worker("WORKER-01", status="PROCESSING", tasks_assigned=1, mode="sequential")
        result = analyze_sequential(dataset["file_path"], dataset, rule_config=rules)
        coordinator.update_worker(
            "WORKER-01",
            status="COMPLETED",
            tasks_assigned=1,
            tasks_completed=1,
            records_processed=result["summary"]["total_records"],
            threats_detected=result["summary"]["total_threats"],
            processing_ms=result["performance"]["detection_time_ms"],
        )
        store.save_analysis(result)
        coordinator.release_job(status="COMPLETED", run_id=result["analysis_id"])
        return jsonify({"analysis": result}), 200
    except (LogParseError, ValueError) as exc:
        store.record_failed_job()
        coordinator.update_worker("WORKER-01", status="ERROR", error=str(exc))
        coordinator.release_job(status="ERROR", error=str(exc))
        return jsonify({"error": str(exc)}), 400
    except Exception:
        store.record_failed_job()
        coordinator.update_worker("WORKER-01", status="ERROR", error="Sequential execution failed.")
        coordinator.release_job(status="ERROR", error="Sequential execution failed.")
        return jsonify({"error": "Sequential analysis failed due to an internal error."}), 500


@pdc_bp.post("/analysis/parallel")
def run_parallel_route():
    """Run analysis using Python multiprocessing (ProcessPoolExecutor)."""
    payload = request.get_json(silent=True) or {}
    dataset, rules, err = _extract_common_params(payload)
    if err:
        return err

    try:
        num_workers = int(payload.get("workers", 4))
    except (TypeError, ValueError):
        return jsonify({"error": "'workers' must be an integer."}), 400
    if num_workers < 1 or num_workers > 12:
        return jsonify({"error": "'workers' must be between 1 and 12."}), 400

    try:
        coordinator.try_acquire_job("multiprocessing", dataset["filename"], total_chunks=num_workers)
    except JobConflictError as exc:
        return jsonify({"error": str(exc)}), 409

    try:
        baseline_sec = _get_or_measure_baseline_time(dataset, rules)
        result = analyze_multiprocessing(
            dataset["file_path"],
            dataset,
            num_workers=num_workers,
            rule_config=rules,
            baseline_time_sec=baseline_sec,
            active_coordinator=coordinator,
        )
        store.save_analysis(result)
        coordinator.release_job(status="COMPLETED", run_id=result["analysis_id"])
        return jsonify({"analysis": result}), 200
    except (LogParseError, ValueError) as exc:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error=str(exc))
        return jsonify({"error": str(exc)}), 400
    except Exception:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error="Multiprocessing analysis failed.")
        return jsonify({"error": "Multiprocessing analysis failed due to an internal error."}), 500


@pdc_bp.post("/analysis/distributed")
def run_distributed_route():
    """Run analysis across independent TCP socket workers using JSON-RPC."""
    payload = request.get_json(silent=True) or {}
    dataset, rules, err = _extract_common_params(payload)
    if err:
        return err

    try:
        num_workers = int(payload.get("workers", 4))
    except (TypeError, ValueError):
        return jsonify({"error": "'workers' must be an integer."}), 400
    if num_workers < 1 or num_workers > 8:
        return jsonify({"error": "'workers' must be between 1 and 8."}), 400

    endpoints = payload.get("endpoints")
    if endpoints is not None:
        if not isinstance(endpoints, list) or not all(
            isinstance(ep, dict) and "port" in ep for ep in endpoints
        ):
            return jsonify({"error": "'endpoints' must be a list of objects containing 'port'."}), 400

    try:
        coordinator.try_acquire_job("distributed", dataset["filename"], total_chunks=num_workers)
    except JobConflictError as exc:
        return jsonify({"error": str(exc)}), 409

    try:
        baseline_sec = _get_or_measure_baseline_time(dataset, rules)
        result = analyze_distributed_sockets(
            dataset["file_path"],
            dataset,
            num_workers=num_workers,
            worker_endpoints=endpoints,
            rule_config=rules,
            baseline_time_sec=baseline_sec,
            active_coordinator=coordinator,
        )
        store.save_analysis(result)
        coordinator.release_job(status="COMPLETED", run_id=result["analysis_id"])
        return jsonify({"analysis": result}), 200
    except (LogParseError, ValueError) as exc:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error=str(exc))
        return jsonify({"error": str(exc)}), 400
    except Exception:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error="Distributed TCP/RPC analysis failed.")
        return jsonify({"error": "Distributed TCP/RPC analysis failed due to an internal error."}), 500


@pdc_bp.post("/analysis/mpi")
def run_mpi_route():
    """Run real MPI analysis via `mpiexec` and `mpi4py`."""
    payload = request.get_json(silent=True) or {}
    dataset, rules, err = _extract_common_params(payload)
    if err:
        return err

    mpi_status = check_mpi_availability()
    if not mpi_status["available"]:
        return (
            jsonify(
                {
                    "error": mpi_status["error"] or "MPI is unavailable on this host.",
                    "mpi_status": mpi_status,
                }
            ),
            503,
        )

    try:
        num_ranks = int(payload.get("ranks", payload.get("workers", 4)))
    except (TypeError, ValueError):
        return jsonify({"error": "'ranks' must be an integer."}), 400
    if num_ranks < 2 or num_ranks > 8:
        return jsonify({"error": "'ranks' must be between 2 and 8."}), 400

    try:
        coordinator.try_acquire_job("mpi", dataset["filename"], total_chunks=num_ranks)
    except JobConflictError as exc:
        return jsonify({"error": str(exc)}), 409

    try:
        baseline_sec = _get_or_measure_baseline_time(dataset, rules)
        result = analyze_mpi(
            dataset["file_path"],
            dataset,
            num_ranks=num_ranks,
            rule_config=rules,
            baseline_time_sec=baseline_sec,
            active_coordinator=coordinator,
        )
        store.save_analysis(result)
        coordinator.release_job(status="COMPLETED", run_id=result["analysis_id"])
        return jsonify({"analysis": result}), 200
    except MPIUnavailableError as exc:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error=str(exc))
        return jsonify({"error": str(exc)}), 503
    except (LogParseError, ValueError) as exc:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error=str(exc))
        return jsonify({"error": str(exc)}), 400
    except Exception:
        store.record_failed_job()
        coordinator.release_job(status="ERROR", error="MPI execution failed.")
        return jsonify({"error": "MPI execution failed due to an internal error."}), 500


@pdc_bp.post("/benchmark/run")
def run_benchmark_route():
    """Run fair sequential vs multiprocessing vs TCP/RPC vs MPI benchmark suite."""
    payload = request.get_json(silent=True) or {}
    dataset, rules, err = _extract_common_params(payload)
    if err:
        return err

    mp_workers = payload.get("mp_workers", [2, 4, 6])
    if not isinstance(mp_workers, list) or not mp_workers:
        return jsonify({"error": "'mp_workers' must be a non-empty list of integers."}), 400

    try:
        parsed_mp = [int(w) for w in mp_workers]
        socket_workers = int(payload.get("socket_workers", 4))
        mpi_ranks = int(payload.get("mpi_ranks", 4))
    except (TypeError, ValueError):
        return jsonify({"error": "Worker and rank counts must be integers."}), 400

    include_socket = bool(payload.get("include_socket", True))
    include_mpi = bool(payload.get("include_mpi", True))

    try:
        coordinator.try_acquire_job("benchmark", dataset["filename"], total_chunks=len(parsed_mp) + 1)
    except JobConflictError as exc:
        return jsonify({"error": str(exc)}), 409

    try:
        benchmark = run_benchmark_suite(
            dataset["file_path"],
            dataset,
            mp_workers=parsed_mp,
            socket_workers=socket_workers,
            include_socket=include_socket,
            include_mpi=include_mpi,
            mpi_ranks=mpi_ranks,
            rule_config=rules,
            active_coordinator=coordinator,
        )
        # Store baseline analysis as well so Overview stays synchronized
        if benchmark.get("latest_analysis"):
            store.save_analysis(benchmark["latest_analysis"])
        public_benchmark = {k: v for k, v in benchmark.items() if k != "latest_analysis"}
        store.save_benchmark(public_benchmark)
        coordinator.release_job(status="COMPLETED", run_id=public_benchmark["benchmark_id"])
        return jsonify({"benchmark": public_benchmark}), 200
    except (LogParseError, ValueError) as exc:
        coordinator.release_job(status="ERROR", error=str(exc))
        return jsonify({"error": str(exc)}), 400
    except Exception:
        coordinator.release_job(status="ERROR", error="Benchmark suite failed.")
        return jsonify({"error": "Benchmark suite failed due to an internal error."}), 500


@pdc_bp.get("/workers")
def get_workers():
    """Return Master Coordinator topology and worker node metadata."""
    return jsonify(coordinator.snapshot_workers())


@pdc_bp.get("/workers/status")
def get_workers_status():
    """Return live polling snapshot of worker lifecycle states and job activity."""
    snapshot = coordinator.snapshot_workers()
    snapshot["job_active"] = coordinator.is_job_active()
    return jsonify(snapshot)






@pdc_bp.post("/performance/ml-benchmark")
def benchmark_ml_models():
    """Measure real end-to-end hybrid ML model timings on a registered dataset."""
    payload = request.get_json(silent=True) or {}
    dataset_id = payload.get("dataset_id")
    dataset = store.get_dataset(dataset_id) if dataset_id else None
    if not dataset:
        return jsonify({"error": "A valid dataset_id is required."}), 400
    try:
        frame, metadata = parse_log_file(dataset["file_path"])
        result = run_hybrid_ml(frame, contamination=payload.get("contamination", 0.08))
        return jsonify({
            "dataset_id": dataset_id,
            "dataset_name": dataset.get("filename"),
            "parsed_records": int(metadata.get("parsed_records", len(frame))),
            "records_scored": result.get("records_scored", 0),
            "inference_time_ms": result.get("inference_time_ms", 0),
            "model_timings": result.get("model_timings", {}),
            "timing_note": "Measured with time.perf_counter() during this request; Random Forest timing includes its demo-profile training and inference.",
            "model_notice": result.get("notice"),
        })
    except (LogParseError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"ML benchmark failed: {exc}"}), 500


@pdc_bp.get("/performance/resources")
def get_resource_metrics():
    """Return a point-in-time host resource snapshot (not simulated telemetry)."""
    try:
        import psutil
        cpu = psutil.cpu_percent(interval=0.15)
        memory = psutil.virtual_memory()
        process = psutil.Process()
        return jsonify({
            "available": True,
            "captured_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            "cpu_percent": round(float(cpu), 2),
            "memory_percent": round(float(memory.percent), 2),
            "memory_used_mb": round(memory.used / (1024 * 1024), 2),
            "memory_total_mb": round(memory.total / (1024 * 1024), 2),
            "process_rss_mb": round(process.memory_info().rss / (1024 * 1024), 2),
            "process_cpu_percent": round(float(process.cpu_percent(interval=None)), 2),
            "source": "psutil_host_snapshot",
        })
    except ImportError:
        return jsonify({"available": False, "error": "Install psutil to enable host resource monitoring."}), 503


@pdc_bp.get("/performance")
def get_performance():
    """Return latest real benchmark results and historical performance runs."""
    data = store.get_performance_overview()
    data["mpi_status"] = check_mpi_availability()
    return jsonify(data)
