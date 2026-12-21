"""Unit and API integration tests for CYBERGRID Phase 1."""

from __future__ import annotations

import io
from pathlib import Path
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.analysis.parser import LogParseError, parse_log_file
from app.analysis.rules import run_rule_detection
from app.analysis.sequential import analyze_sequential


@pytest.fixture
def client():
    """Provide a Flask test client using the real app factory."""
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def test_parse_csv_and_detect_all_rules(tmp_path: Path):
    """CSV with brute-force + rapid burst + compromise should trigger all 4 rules."""
    csv_file = tmp_path / "attack.csv"
    rows = ["timestamp,source_ip,username,event_type,status,service,port,message"]
    # 16 rapid failed logins within ~2 minutes from one IP
    for i in range(16):
        sec = i * 5
        mm = sec // 60
        ss = sec % 60
        rows.append(
            f"2026-12-18T10:{mm:02d}:{ss:02d}Z,203.0.113.10,admin,LOGIN_FAILED,FAILED,sshd,22,Failed password for admin"
        )
    # Followed by a successful login from the same IP
    rows.append(
        "2026-12-18T10:02:10Z,203.0.113.10,admin,LOGIN_SUCCESS,SUCCESS,sshd,22,Accepted password for admin"
    )
    # Plus benign login from another IP
    rows.append(
        "2026-12-18T10:03:00Z,10.10.1.5,alice,LOGIN_SUCCESS,SUCCESS,web-auth,443,Accepted password for alice"
    )
    csv_file.write_text("\n".join(rows), encoding="utf-8")

    df, meta = parse_log_file(csv_file)
    assert meta["format"] == "CSV"
    assert meta["parsed_records"] == 18
    assert meta["skipped_lines"] == 0
    assert meta["unique_ips"] == 2

    threats, rules = run_rule_detection(df)
    event_types = {t["event_type"] for t in threats}
    assert rules["failed_login_threshold"] == 5
    assert "BRUTE_FORCE_IP" in event_types
    assert "RAPID_AUTH_FAILURE_WINDOW" in event_types
    assert "SUSPICIOUS_LOGIN_FREQUENCY" in event_types
    assert "SUCCESS_AFTER_FAILURES" in event_types
    assert all(t["source_ip"] == "203.0.113.10" for t in threats)


def test_parse_txt_syslog_and_kv(tmp_path: Path):
    """TXT parser handles OpenSSH syslog lines and key=value structured lines."""
    txt_file = tmp_path / "mixed.txt"
    txt_file.write_text(
        "\n".join(
            [
                "# comment line",
                "2026-12-18T11:00:00Z host sshd[101]: Failed password for invalid user root from 198.51.100.22 port 55001",
                "2026-12-18T11:00:10Z host sshd[102]: Accepted password for alice from 10.10.2.8 port 42010",
                "timestamp=2026-12-18T11:00:20Z ip=192.0.2.55 user=bob event=LOGIN_FAILED status=FAILED service=web-auth",
                "unparseable garbage line without ip",
            ]
        ),
        encoding="utf-8",
    )

    df, meta = parse_log_file(txt_file)
    assert meta["format"] == "TXT"
    assert meta["parsed_records"] == 3
    assert meta["skipped_lines"] == 1
    assert set(df["source_ip"]) == {"198.51.100.22", "10.10.2.8", "192.0.2.55"}


def test_parse_invalid_csv_raises(tmp_path: Path):
    """CSV without IP or message columns raises LogParseError."""
    bad = tmp_path / "bad.csv"
    bad.write_text("col_a,col_b\nfoo,bar\n", encoding="utf-8")
    with pytest.raises(LogParseError):
        parse_log_file(bad)


def test_sequential_analysis_metrics(tmp_path: Path):
    """Sequential baseline engine reports positive real timings and throughput."""
    csv_file = tmp_path / "seq.csv"
    csv_file.write_text(
        "\n".join(
            [
                "timestamp,source_ip,username,event_type,status,service",
                "2026-12-18T09:00:00Z,192.0.2.9,root,LOGIN_FAILED,FAILED,sshd",
                "2026-12-18T09:00:05Z,192.0.2.9,root,LOGIN_FAILED,FAILED,sshd",
                "2026-12-18T09:00:10Z,192.0.2.9,root,LOGIN_FAILED,FAILED,sshd",
                "2026-12-18T09:00:15Z,192.0.2.9,root,LOGIN_FAILED,FAILED,sshd",
                "2026-12-18T09:00:20Z,192.0.2.9,root,LOGIN_FAILED,FAILED,sshd",
            ]
        ),
        encoding="utf-8",
    )
    result = analyze_sequential(csv_file, {"dataset_id": "DS-TEST", "filename": "seq.csv"})
    perf = result["performance"]
    assert perf["mode"] == "sequential"
    assert perf["workers"] == 1
    assert perf["execution_time_sec"] > 0
    assert perf["throughput_rps"] > 0
    assert perf["speedup"] == 1.0
    assert result["summary"]["total_threats"] >= 1


def test_api_health_and_system_info(client):
    """Health and system info endpoints return Phase 1 metadata."""
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"

    info = client.get("/api/system/info")
    assert info.status_code == 200
    engines = {e["id"]: e["status"] for e in info.get_json()["engines"]}
    assert engines["sequential"] == "ACTIVE"
    assert engines["multiprocessing"] == "ACTIVE"
    assert engines["socket_rpc"] == "ACTIVE"


def test_api_upload_analyze_and_filter_flow(client):
    """Full REST API lifecycle: upload CSV -> analyze -> filter -> overview."""
    csv_bytes = (
        "timestamp,source_ip,username,event_type,status,service,port,message\n"
        "2026-12-18T12:00:00Z,203.0.113.50,admin,LOGIN_FAILED,FAILED,sshd,22,Failed password\n"
        "2026-12-18T12:00:05Z,203.0.113.50,admin,LOGIN_FAILED,FAILED,sshd,22,Failed password\n"
        "2026-12-18T12:00:10Z,203.0.113.50,admin,LOGIN_FAILED,FAILED,sshd,22,Failed password\n"
        "2026-12-18T12:00:15Z,203.0.113.50,admin,LOGIN_FAILED,FAILED,sshd,22,Failed password\n"
        "2026-12-18T12:00:20Z,203.0.113.50,admin,LOGIN_FAILED,FAILED,sshd,22,Failed password\n"
        "2026-12-18T12:00:25Z,203.0.113.50,admin,LOGIN_SUCCESS,SUCCESS,sshd,22,Accepted password\n"
    ).encode("utf-8")

    upload_resp = client.post(
        "/api/datasets/upload",
        data={"file": (io.BytesIO(csv_bytes), "test_upload.csv")},
        content_type="multipart/form-data",
    )
    assert upload_resp.status_code == 201
    dataset_id = upload_resp.get_json()["dataset"]["dataset_id"]

    analyze_resp = client.post(
        "/api/analyze",
        json={"dataset_id": dataset_id, "mode": "sequential"},
    )
    assert analyze_resp.status_code == 200
    analysis = analyze_resp.get_json()["analysis"]
    analysis_id = analysis["analysis_id"]
    assert analysis["summary"]["total_records"] == 6
    assert analysis["summary"]["total_threats"] >= 2

    filter_resp = client.get(
        f"/api/analyses/{analysis_id}/threats?severity=HIGH&ip=203.0.113.50"
    )
    assert filter_resp.status_code == 200
    assert filter_resp.get_json()["filtered_count"] >= 1

    # Overview reflects real completed run
    overview = client.get("/api/overview").get_json()
    assert overview["total_runs"] >= 1
    assert overview["processing_status"] == "COMPLETED"

    # Reject unsupported file extension
    bad_upload = client.post(
        "/api/datasets/upload",
        data={"file": (io.BytesIO(b"hello"), "notes.exe")},
        content_type="multipart/form-data",
    )
    assert bad_upload.status_code == 400
