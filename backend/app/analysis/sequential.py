"""Sequential baseline log analysis engine (Phase 1 — PDC Module 1).

This module performs single-process, single-threaded log parsing and threat
detection to establish an accurate baseline execution time (T_seq) for
Phase 2 speedup, efficiency, and throughput comparisons:

    Speedup    = T_seq / T_parallel
    Efficiency = (Speedup / Num_Workers) * 100
    Throughput = Records_Processed / Execution_Time_Seconds
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Any, Dict, List
import uuid

import pandas as pd

from app.analysis.aggregator import compute_result_signature
from app.analysis.parser import parse_log_file
from app.analysis.rules import SEVERITY_ORDER, run_rule_detection


def _build_activity_timeline(
    df: pd.DataFrame,
    threats: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Bucket real log records and detections over time for dashboard charts."""
    if df.empty:
        return []

    start_ts = df["timestamp"].min()
    end_ts = df["timestamp"].max()
    span_seconds = max((end_ts - start_ts).total_seconds(), 1.0)

    # Choose readable time granularity based on dataset duration
    if span_seconds <= 3600:
        freq = "5min"
        label_fmt = "%H:%M"
    elif span_seconds <= 86400:
        freq = "1h"
        label_fmt = "%H:%M"
    elif span_seconds <= 86400 * 7:
        freq = "6h"
        label_fmt = "%m-%d %H:00"
    else:
        freq = "1D"
        label_fmt = "%Y-%m-%d"

    working = df[["timestamp", "status"]].copy()
    working["bucket"] = working["timestamp"].dt.floor(freq)
    working["is_failed"] = working["status"].isin(["FAILED", "DENIED"]).astype(int)
    working["is_success"] = (working["status"] == "SUCCESS").astype(int)

    grouped = (
        working.groupby("bucket")
        .agg(
            total_logs=("status", "count"),
            failed_attempts=("is_failed", "sum"),
            successful_logins=("is_success", "sum"),
        )
        .sort_index()
    )

    # Count threats whose start timestamp falls inside each bucket
    threat_buckets: Dict[pd.Timestamp, int] = {}
    for threat in threats:
        t_ts = pd.to_datetime(threat["timestamp_start"], errors="coerce")
        if not pd.isna(t_ts):
            b = t_ts.floor(freq)
            threat_buckets[b] = threat_buckets.get(b, 0) + 1

    timeline: List[Dict[str, Any]] = []
    for bucket_ts, row in grouped.iterrows():
        timeline.append(
            {
                "bucket": bucket_ts.isoformat(),
                "label": bucket_ts.strftime(label_fmt),
                "total_logs": int(row["total_logs"]),
                "failed_attempts": int(row["failed_attempts"]),
                "successful_logins": int(row["successful_logins"]),
                "threats": int(threat_buckets.get(bucket_ts, 0)),
            }
        )
    return timeline


def _build_top_ips(
    df: pd.DataFrame,
    threats: List[Dict[str, Any]],
    limit: int = 10,
) -> List[Dict[str, Any]]:
    """Summarize most suspicious / active source IPs from actual records."""
    threats_by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for threat in threats:
        threats_by_ip.setdefault(threat["source_ip"], []).append(threat)

    ip_stats = (
        df.assign(is_failed=df["status"].isin(["FAILED", "DENIED"]).astype(int))
        .groupby("source_ip")
        .agg(
            total_events=("status", "count"),
            failed_events=("is_failed", "sum"),
            unique_users=("username", "nunique"),
        )
        .reset_index()
    )

    results: List[Dict[str, Any]] = []
    for row in ip_stats.to_dict(orient="records"):
        ip = row["source_ip"]
        ip_threats = threats_by_ip.get(ip, [])
        max_severity = "LOW"
        if ip_threats:
            max_severity = min(
                (t["severity"] for t in ip_threats),
                key=lambda s: SEVERITY_ORDER.get(s, 99),
            )
        results.append(
            {
                "source_ip": ip,
                "total_events": int(row["total_events"]),
                "failed_events": int(row["failed_events"]),
                "unique_users": int(row["unique_users"]),
                "threat_count": len(ip_threats),
                "max_severity": max_severity if ip_threats else "NONE",
            }
        )

    results.sort(
        key=lambda item: (
            -item["threat_count"],
            -item["failed_events"],
            -item["total_events"],
        )
    )
    return results[:limit]


def analyze_sequential(
    file_path: str | Path,
    dataset_meta: Dict[str, Any],
    rule_config: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Execute end-to-end sequential log analysis and collect real timings."""
    total_start = time.perf_counter()

    # Step 1: Parse and normalize records
    parse_start = time.perf_counter()
    df, parse_meta = parse_log_file(file_path)
    parse_elapsed_sec = time.perf_counter() - parse_start

    # Step 2: Run deterministic rule-based detection sequentially
    detect_start = time.perf_counter()
    threats, applied_rules = run_rule_detection(df, rule_config)
    detect_elapsed_sec = time.perf_counter() - detect_start

    # Measure total wall-clock execution time for the processing pipeline
    total_elapsed_sec = max(time.perf_counter() - total_start, 1e-6)
    records_count = int(len(df))
    throughput_rps = records_count / total_elapsed_sec

    # Compute exact breakdowns from normalized records & detections
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    event_type_counts: Dict[str, int] = {}
    for threat in threats:
        sev = threat["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        ev = threat["event_type"]
        event_type_counts[ev] = event_type_counts.get(ev, 0) + 1

    status_counts = {
        str(k): int(v) for k, v in df["status"].value_counts().to_dict().items()
    }
    raw_event_counts = {
        str(k): int(v) for k, v in df["event_type"].value_counts().head(10).to_dict().items()
    }

    timeline = _build_activity_timeline(df, threats)
    top_ips = _build_top_ips(df, threats, limit=10)
    signature = compute_result_signature(threats)

    analysis_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
    return {
        "analysis_id": analysis_id,
        "dataset_id": dataset_meta["dataset_id"],
        "filename": dataset_meta["filename"],
        "file_format": parse_meta["format"],
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "mode": "sequential",
        "detection_method": "rule-based",
        "workers_used": 1,
        "rules_applied": applied_rules,
        "dataset_summary": parse_meta,
        "performance": {
            "mode": "sequential",
            "workers": 1,
            "file_read_ms": parse_meta.get("file_read_ms", 0.0),
            "parse_ms": parse_meta.get("parse_ms", 0.0),
            "normalize_ms": parse_meta.get("normalize_ms", 0.0),
            "parse_time_ms": round(parse_elapsed_sec * 1000.0, 3),
            "detection_time_ms": round(detect_elapsed_sec * 1000.0, 3),
            "execution_time_sec": round(total_elapsed_sec, 6),
            "execution_time_ms": round(total_elapsed_sec * 1000.0, 3),
            "throughput_rps": round(throughput_rps, 2),
            "speedup": 1.0,
            "efficiency_pct": 100.0,
            "result_signature": signature,
            "baseline_note": "Single-process baseline (T_seq) for Phase 2 comparisons.",
        },
        "summary": {
            "total_records": records_count,
            "failed_attempts": int(status_counts.get("FAILED", 0) + status_counts.get("DENIED", 0)),
            "successful_logins": int(status_counts.get("SUCCESS", 0)),
            "unique_ips": parse_meta["unique_ips"],
            "unique_users": parse_meta["unique_users"],
            "total_threats": len(threats),
            "severity_breakdown": severity_counts,
            "threat_event_breakdown": event_type_counts,
            "status_breakdown": status_counts,
            "log_event_breakdown": raw_event_counts,
            "suspicious_ip_count": len({t["source_ip"] for t in threats}),
            "result_signature": signature,
        },
        "timeline": timeline,
        "top_ips": top_ips,
        "threats": threats,
    }
