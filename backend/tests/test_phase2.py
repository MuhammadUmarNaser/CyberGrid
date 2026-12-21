"""Automated tests for CYBERGRID Phase 2 — Parallel & Distributed Computing."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import threading
import time

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.analysis.aggregator import (
    compute_result_signature,
    partition_dataframe_by_ip,
)
from app.analysis.benchmark import run_benchmark_suite
from app.analysis.parser import parse_log_file
from app.analysis.sequential import analyze_sequential
from app.core.coordinator import JobConflictError, MasterCoordinator
from app.distributed.protocol import encode_frame, recv_message
from app.distributed.rpc import RPCClient, RPCError
from app.distributed.socket_engine import analyze_distributed_sockets
from app.distributed.worker_server import CyberGridWorkerServer
from app.mpi.mpi_runner import analyze_mpi, check_mpi_availability
from app.workers.mp_engine import analyze_multiprocessing


@pytest.fixture
def sample_csv(tmp_path: Path) -> Path:
    """Create a deterministic multi-IP CSV containing clear attack scenarios."""
    path = tmp_path / "phase2_sample.csv"
    rows = ["timestamp,source_ip,username,event_type,status,service,port,message"]
    attack_ips = ["203.0.113.10", "198.51.100.20", "192.0.2.30", "203.0.113.40"]
    for idx, ip in enumerate(attack_ips):
        for i in range(12):
            sec = i * 5
            rows.append(
                f"2026-12-18T10:{idx:02d}:{sec:02d}Z,{ip},admin,LOGIN_FAILED,FAILED,sshd,22,Failed password for admin"
            )
        rows.append(
            f"2026-12-18T10:{idx:02d}:59Z,{ip},admin,LOGIN_SUCCESS,SUCCESS,sshd,22,Accepted password for admin"
        )
    # Normal traffic across 20 internal IPs
    for i in range(20):
        ip = f"10.10.1.{i + 10}"
        for j in range(5):
            rows.append(
                f"2026-12-18T11:{i:02d}:{j * 10:02d}Z,{ip},user{i},LOGIN_SUCCESS,SUCCESS,web-auth,443,Accepted password"
            )
    path.write_text("\n".join(rows), encoding="utf-8")
    return path


def test_ip_preserving_chunk_division(sample_csv: Path):
    """Chunks keep each source_ip wholly inside one chunk and pad safely for MPI."""
    df, _ = parse_log_file(sample_csv)
    chunks = partition_dataframe_by_ip(df, 4, allow_empty=False)
    assert len(chunks) == 4
    assert sum(len(c) for c in chunks) == len(df)

    # No source IP may appear in more than one chunk
    seen = set()
    for chunk in chunks:
        ips = set(chunk["source_ip"].unique())
        assert seen.isdisjoint(ips)
        seen.update(ips)

    # Pad empty chunks when requested chunks > unique IPs (uneven MPI case)
    padded = partition_dataframe_by_ip(df[df["source_ip"] == "203.0.113.10"], 4, allow_empty=True)
    assert len(padded) == 4
    assert sum(len(c) for c in padded) == 13


def test_tcp_length_prefixed_framing_fragmented():
    """recv_message reassembles JSON frames delivered in tiny fragmented TCP reads."""
    s_client, s_server = socket.socketpair()
    payload = {"request_id": "R1", "action": "ping", "payload": {"msg": "x" * 2048}, "status": "OK"}
    raw = encode_frame(payload)

    def sender():
        # Deliberately fragment into 7-byte chunks to stress framing boundary handling
        for i in range(0, len(raw), 7):
            s_client.sendall(raw[i : i + 7])
            time.sleep(0.001)
        s_client.close()

    t = threading.Thread(target=sender, daemon=True)
    t.start()
    try:
        decoded, total_bytes = recv_message(s_server, timeout=5.0)
        assert decoded == payload
        assert total_bytes == len(raw)
    finally:
        s_server.close()
        t.join(timeout=2.0)


def test_rpc_valid_invalid_and_error_handling():
    """Standalone TCP worker handles ping, analyze_chunk, invalid methods, and bad args."""
    worker = CyberGridWorkerServer(host="127.0.0.1", port=0, worker_id="WORKER-TEST")
    t = threading.Thread(target=worker.serve_forever, daemon=True)
    t.start()
    # Wait briefly for OS to assign ephemeral port
    deadline = time.perf_counter() + 3.0
    while worker.port == 0 and time.perf_counter() < deadline:
        time.sleep(0.02)

    client = RPCClient("127.0.0.1", worker.port, timeout=5.0)
    try:
        pong, b_sent, b_recv = client.call("ping")
        assert pong["status"] == "OK"
        assert pong["payload"]["worker_id"] == "WORKER-TEST"
        assert b_sent > 0 and b_recv > 0

        # Unknown RPC method rejected safely
        with pytest.raises(RPCError, match="Unknown RPC method"):
            client.call("delete_everything")

        # Invalid arguments rejected safely
        with pytest.raises(RPCError, match="records"):
            client.call("analyze_chunk", {"records": "not-a-list"})
    finally:
        client.call("shutdown")
        t.join(timeout=3.0)


def test_coordinator_synchronization_conflict():
    """MasterCoordinator prevents conflicting concurrent jobs cleanly."""
    coord = MasterCoordinator()
    coord.try_acquire_job("multiprocessing", "a.csv", total_chunks=2)
    with pytest.raises(JobConflictError):
        coord.try_acquire_job("distributed", "b.csv", total_chunks=2)
    coord.release_job(status="COMPLETED", run_id="RUN-TEST")
    assert not coord.is_job_active()


def test_sequential_mp_and_socket_consistency(sample_csv: Path):
    """Sequential, Multiprocessing, and TCP/RPC return identical threat detections."""
    meta = {"dataset_id": "DS-CONS", "filename": sample_csv.name}

    seq = analyze_sequential(sample_csv, meta)
    seq_sig = compute_result_signature(seq["threats"])
    seq_time = seq["performance"]["execution_time_sec"]

    mp = analyze_multiprocessing(sample_csv, meta, num_workers=2, baseline_time_sec=seq_time)
    assert compute_result_signature(mp["threats"]) == seq_sig
    assert mp["workers_used"] == 2
    assert len(mp["workers"]) == 2
    assert all(w["status"] == "COMPLETED" and w["pid"] for w in mp["workers"])

    sock = analyze_distributed_sockets(sample_csv, meta, num_workers=2, baseline_time_sec=seq_time)
    assert compute_result_signature(sock["threats"]) == seq_sig
    assert sock["performance"]["bytes_sent"] > 0
    assert sock["performance"]["bytes_received"] > 0
    assert all(w["status"] == "COMPLETED" for w in sock["workers"])


def test_socket_engine_handles_unreachable_worker(sample_csv: Path):
    """Unreachable TCP worker endpoint is recorded as ERROR without crashing master."""
    meta = {"dataset_id": "DS-FAIL", "filename": sample_csv.name}
    # Pick a closed local port safely
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]

    res = analyze_distributed_sockets(
        sample_csv,
        meta,
        worker_endpoints=[{"worker_id": "WORKER-DEAD", "host": "127.0.0.1", "port": closed_port}],
        rpc_timeout=2.0,
    )
    assert res["performance"]["failed_workers"] == 1
    assert res["workers"][0]["status"] == "ERROR"
    assert res["workers"][0]["error"] is not None


def test_benchmark_math_and_consistency(sample_csv: Path):
    """Benchmark suite computes accurate speedup, efficiency, and throughput."""
    meta = {"dataset_id": "DS-BMK", "filename": sample_csv.name}
    bmk = run_benchmark_suite(
        sample_csv,
        meta,
        mp_workers=[2],
        socket_workers=2,
        include_socket=True,
        include_mpi=False,
    )
    assert bmk["all_consistent"] is True
    seq_row = bmk["results"][0]
    assert seq_row["speedup"] == 1.0
    assert seq_row["efficiency_pct"] == 100.0
    for row in bmk["results"]:
        expected_speedup = seq_row["execution_time_sec"] / row["execution_time_sec"]
        assert abs(row["speedup"] - expected_speedup) < 0.02
        expected_eff = (row["speedup"] / row["workers"]) * 100.0
        assert abs(row["efficiency_pct"] - expected_eff) < 0.5
        assert row["throughput_rps"] > 0


def test_mpi_if_available(sample_csv: Path):
    """Run real MPI test when mpiexec + mpi4py are installed; skip honestly otherwise."""
    status = check_mpi_availability()
    if not status["available"]:
        pytest.skip(f"MPI unavailable: {status['error']}")

    meta = {"dataset_id": "DS-MPI", "filename": sample_csv.name}
    seq = analyze_sequential(sample_csv, meta)
    mpi_res = analyze_mpi(
        sample_csv,
        meta,
        num_ranks=2,
        baseline_time_sec=seq["performance"]["execution_time_sec"],
    )
    assert mpi_res["mode"] == "mpi"
    assert mpi_res["workers_used"] == 2
    assert compute_result_signature(mpi_res["threats"]) == compute_result_signature(seq["threats"])
    assert "Scatter" in mpi_res["performance"]["primitives_demonstrated"]
    assert "Gather" in mpi_res["performance"]["primitives_demonstrated"]
    assert "Reduce (SUM, MAX)" in mpi_res["performance"]["primitives_demonstrated"]


def test_flask_phase2_endpoints():
    """Verify all Phase 2 Flask endpoints integrate cleanly without breaking Phase 1."""
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        assert client.get("/api/workers").status_code == 200
        assert client.get("/api/workers/status").status_code == 200
        perf = client.get("/api/performance")
        assert perf.status_code == 200
        assert "mpi_status" in perf.get_json()

        seq_resp = client.post(
            "/api/analysis/sequential",
            json={"dataset_id": "SAMPLE-CSV-01"},
        )
        assert seq_resp.status_code == 200

        mp_resp = client.post(
            "/api/analysis/parallel",
            json={"dataset_id": "SAMPLE-CSV-01", "workers": 2},
        )
        assert mp_resp.status_code == 200
        assert mp_resp.get_json()["analysis"]["mode"] == "multiprocessing"

        bad_workers = client.post(
            "/api/analysis/parallel",
            json={"dataset_id": "SAMPLE-CSV-01", "workers": 99},
        )
        assert bad_workers.status_code == 400
