"""Tests for analysis ID lifecycle, persistence across restarts, and 404 handling."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.core.store import CyberGridStore
from app.mpi.mpi_runner import check_mpi_availability


def test_store_persists_completed_runs_across_restarts(tmp_path: Path):
    """Completed analysis IDs survive backend store re-initialization."""
    persist_file = tmp_path / "history_store.json"
    store1 = CyberGridStore(persist_path=persist_file)
    sample_result = {
        "analysis_id": "RUN-EA0163DD",
        "dataset_id": "SAMPLE-CSV-01",
        "filename": "sample_auth_logs.csv",
        "file_format": "CSV",
        "executed_at": "2026-12-18T17:00:00Z",
        "mode": "distributed",
        "workers_used": 6,
        "summary": {
            "total_records": 2534,
            "failed_attempts": 100,
            "successful_logins": 2400,
            "unique_ips": 50,
            "unique_users": 15,
            "total_threats": 17,
            "severity_breakdown": {"CRITICAL": 11, "HIGH": 5, "MEDIUM": 1, "LOW": 0},
            "threat_event_breakdown": {"BRUTE_FORCE_IP": 6},
            "suspicious_ip_count": 6,
        },
        "performance": {"execution_time_ms": 1200.0, "throughput_rps": 2111.0},
        "threats": [],
    }
    store1.save_analysis(sample_result)

    # Simulate backend restart by loading a fresh CyberGridStore from disk
    store2 = CyberGridStore(persist_path=persist_file)
    loaded = store2.get_analysis("RUN-EA0163DD")
    assert loaded is not None
    assert loaded["analysis_id"] == "RUN-EA0163DD"
    assert store2.list_analyses()[0]["analysis_id"] == "RUN-EA0163DD"


def test_all_modes_return_consistent_retrievable_analysis_ids():
    """Sequential, MP, Distributed TCP/RPC, and MPI IDs are immediately retrievable."""
    app = create_app()
    app.config["TESTING"] = True

    endpoints = [
        ("/api/analysis/sequential", {"dataset_id": "SAMPLE-CSV-01"}),
        ("/api/analysis/parallel", {"dataset_id": "SAMPLE-CSV-01", "workers": 2}),
        ("/api/analysis/distributed", {"dataset_id": "SAMPLE-CSV-01", "workers": 2}),
    ]
    if check_mpi_availability()["available"]:
        endpoints.append(("/api/analysis/mpi", {"dataset_id": "SAMPLE-CSV-01", "ranks": 2}))

    with app.test_client() as client:
        for url, payload in endpoints:
            resp = client.post(url, json=payload)
            assert resp.status_code == 200, f"{url} failed: {resp.get_json()}"
            analysis_id = resp.get_json()["analysis"]["analysis_id"]

            # Must be retrievable from detail, threat-filter, history, and reports
            detail = client.get(f"/api/analyses/{analysis_id}")
            assert detail.status_code == 200
            assert detail.get_json()["analysis"]["analysis_id"] == analysis_id

            threats = client.get(f"/api/analyses/{analysis_id}/threats")
            assert threats.status_code == 200
            assert threats.get_json()["analysis_id"] == analysis_id

            history_ids = [r["analysis_id"] for r in client.get("/api/analyses").get_json()["analyses"]]
            assert analysis_id in history_ids

            report = client.get(f"/api/reports/{analysis_id}")
            assert report.status_code == 200


def test_missing_analysis_id_returns_structured_404():
    """Missing/expired analysis IDs return 404 with ANALYSIS_NOT_FOUND code."""
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as client:
        for path in ("/api/analyses/RUN-MISSING99", "/api/analyses/RUN-MISSING99/threats"):
            resp = client.get(path)
            assert resp.status_code == 404
            body = resp.get_json()
            assert body["code"] == "ANALYSIS_NOT_FOUND"
            assert body["analysis_id"] == "RUN-MISSING99"
            assert "RUN-MISSING99" in body["error"]
