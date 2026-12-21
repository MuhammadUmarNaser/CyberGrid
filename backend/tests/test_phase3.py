"""Automated tests for CYBERGRID Phase 3 — Dashboard Summary, Threat Intel, Reports, Settings."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_dashboard_summary_and_empty_states(client, monkeypatch):
    """Dashboard summary returns live structure and clean empty state when no runs exist."""
    from app.core.store import CyberGridStore
    import app.routes.phase3 as phase3_mod

    fresh_store = CyberGridStore()
    monkeypatch.setattr(phase3_mod, "store", fresh_store)

    resp = client.get("/api/dashboard/summary")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["completed_jobs"] == 0
    assert data["critical_threats"] == 0
    assert "failed_jobs" in data
    assert "engines" in data
    assert "mpi_status" in data

    # Empty threats & reports before any run
    threats_empty = client.get("/api/threats").get_json()
    assert threats_empty["total"] == 0
    assert threats_empty["threats"] == []

    reports_empty = client.get("/api/reports").get_json()
    assert reports_empty["reports"] == []


def test_threats_filtering_sorting_pagination_and_reports_csv(client):
    """Run an analysis, then test /api/threats, /api/reports, and CSV export."""
    run_resp = client.post(
        "/api/analysis/sequential",
        json={"dataset_id": "SAMPLE-CSV-01"},
    )
    assert run_resp.status_code == 200
    analysis_id = run_resp.get_json()["analysis"]["analysis_id"]

    # Paginated & sorted threat retrieval
    t_resp = client.get(
        f"/api/threats?analysis_id={analysis_id}&sort_by=event_count&sort_dir=desc&page=1&page_size=5"
    )
    assert t_resp.status_code == 200
    t_data = t_resp.get_json()
    assert t_data["analysis_id"] == analysis_id
    assert len(t_data["threats"]) <= 5
    counts = [t["event_count"] for t in t_data["threats"]]
    assert counts == sorted(counts, reverse=True)

    # Filter by CRITICAL severity
    crit_resp = client.get(f"/api/threats?analysis_id={analysis_id}&severity=CRITICAL")
    assert crit_resp.status_code == 200
    assert all(t["severity"] == "CRITICAL" for t in crit_resp.get_json()["threats"])

    # Reports listing & detail
    rep_list = client.get("/api/reports").get_json()["reports"]
    assert any(r["analysis_id"] == analysis_id for r in rep_list)

    rep_detail = client.get(f"/api/reports/{analysis_id}")
    assert rep_detail.status_code == 200
    assert rep_detail.get_json()["report"]["analysis_id"] == analysis_id

    # CSV export (combined + separate machine-readable sections + ZIP)
    csv_resp = client.get(f"/api/reports/{analysis_id}/export")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    csv_text = csv_resp.data.decode("utf-8")
    assert "CYBERGRID ANALYSIS REPORT" in csv_text
    assert "Dataset Event Timestamp Min (UTC)" in csv_text
    assert analysis_id in csv_text
    assert "DETECTED SUSPICIOUS RECORDS" in csv_text

    for section in ("metrics", "workers", "threats"):
        sec_resp = client.get(f"/api/reports/{analysis_id}/export?section={section}")
        assert sec_resp.status_code == 200
        assert "text/csv" in sec_resp.content_type

    zip_resp = client.get(f"/api/reports/{analysis_id}/export.zip")
    assert zip_resp.status_code == 200
    assert "application/zip" in zip_resp.content_type


def test_settings_validation_and_persistence(client):
    """Settings endpoint validates inputs and never exposes secrets."""
    get_resp = client.get("/api/settings")
    assert get_resp.status_code == 200
    body = get_resp.get_json()
    assert "SECRET_KEY" not in str(body)
    assert body["app"]["phase"] == 3

    # Valid update
    put_resp = client.put(
        "/api/settings",
        json={
            "default_mode": "multiprocessing",
            "default_workers": 4,
            "rules": {"failed_login_threshold": 6, "window_minutes": 10},
        },
    )
    assert put_resp.status_code == 200
    updated = put_resp.get_json()["settings"]
    assert updated["default_mode"] == "multiprocessing"
    assert updated["default_workers"] == 4
    assert updated["rules"]["failed_login_threshold"] == 6

    # Invalid mode rejected
    bad_mode = client.put("/api/settings", json={"default_mode": "quantum"})
    assert bad_mode.status_code == 400

    # Invalid worker count rejected
    bad_workers = client.put("/api/settings", json={"default_workers": 99})
    assert bad_workers.status_code == 400
