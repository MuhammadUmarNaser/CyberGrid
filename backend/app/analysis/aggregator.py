"""Chunk partitioning, JSON serialization, and result aggregation for Phase 2.

Why IP-grouped chunking?
Every Phase 1 threat detection rule evaluates records belonging to the same
`source_ip` (sliding windows and consecutive failure->success sequences).
If we sliced rows blindly by index, a single attacker IP's burst could split
across two workers and miss detections!

Instead, `partition_dataframe_by_ip()` uses greedy bin-packing to assign whole
IP groups to the currently lightest chunk. This guarantees:
1. Nearly equal record counts across all workers (load balancing).
2. Zero cross-chunk boundary loss.
3. Exact result consistency across Sequential, Multiprocessing, TCP/RPC, and MPI.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, Iterable, List, Tuple
import uuid

import pandas as pd

from app.analysis.parser import CANONICAL_COLUMNS
from app.analysis.rules import (
    SEVERITY_ORDER,
    _detect_threats_from_columns,
    detect_threats_for_ip_group,
)


def partition_dataframe_by_ip(
    df: pd.DataFrame,
    num_chunks: int,
    allow_empty: bool = False,
) -> List[pd.DataFrame]:
    """Split a canonical DataFrame into balanced IP-preserving chunks.

    Parameters
    ----------
    df : pd.DataFrame
        Normalized, chronologically sorted log records.
    num_chunks : int
        Desired number of worker chunks (e.g., 2, 4, 6, or MPI comm size).
    allow_empty : bool
        If True, always return exactly `num_chunks` chunks (padding empty
        DataFrames when unique IPs < num_chunks). Used by MPI Scatter so every
        rank receives a valid payload even on tiny or uneven datasets.
    """
    target_chunks = max(1, int(num_chunks))
    if df.empty:
        return [df.copy()] * (target_chunks if allow_empty else 1)

    grouped = [(str(ip), group) for ip, group in df.groupby("source_ip", sort=True)]
    if not allow_empty:
        target_chunks = min(target_chunks, len(grouped))

    # Largest IP groups placed first for balanced bin-packing (LPT heuristic).
    grouped.sort(key=lambda item: (-len(item[1]), item[0]))

    buckets: List[List[pd.DataFrame]] = [[] for _ in range(target_chunks)]
    bucket_sizes: List[int] = [0] * target_chunks

    for _ip, group_df in grouped:
        lightest_idx = min(range(target_chunks), key=lambda idx: bucket_sizes[idx])
        buckets[lightest_idx].append(group_df)
        bucket_sizes[lightest_idx] += len(group_df)

    chunks: List[pd.DataFrame] = []
    for frames in buckets:
        if frames:
            chunk = pd.concat(frames, ignore_index=True)
            chunk = chunk.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
            chunks.append(chunk)
        else:
            chunks.append(pd.DataFrame(columns=CANONICAL_COLUMNS))

    return chunks


def serialize_chunk(df: pd.DataFrame) -> List[Dict[str, Any]]:
    """Convert a DataFrame chunk into JSON-safe dicts (fast column zip, no pickle)."""
    if df.empty:
        return []
    ts_list = df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S.%f").tolist()
    ip_list = df["source_ip"].astype(str).tolist()
    user_list = df["username"].astype(str).tolist()
    ev_list = df["event_type"].astype(str).tolist()
    st_list = df["status"].astype(str).tolist()
    svc_list = df["service"].astype(str).tolist()
    port_list = pd.to_numeric(df["port"], errors="coerce").fillna(0).astype(int).tolist()
    msg_list = df["message"].astype(str).tolist()
    raw_list = df["raw_line"].astype(str).tolist() if "raw_line" in df.columns else [""] * len(df)

    return [
        {
            "timestamp": ts,
            "source_ip": ip,
            "username": usr,
            "event_type": ev,
            "status": st,
            "service": svc,
            "port": pt,
            "message": msg,
            "raw_line": raw,
        }
        for ts, ip, usr, ev, st, svc, pt, msg, raw in zip(
            ts_list, ip_list, user_list, ev_list, st_list, svc_list, port_list, msg_list, raw_list
        )
    ]


def deserialize_chunk(records: List[Dict[str, Any]]) -> pd.DataFrame:
    """Reconstruct a canonical DataFrame from JSON-deserialized records."""
    if not records:
        return pd.DataFrame(columns=CANONICAL_COLUMNS)
    df = pd.DataFrame(records)
    for col in CANONICAL_COLUMNS:
        if col not in df.columns:
            df[col] = 0 if col == "port" else ""
    df = df[CANONICAL_COLUMNS].copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    return df


def analyze_chunk_dataframe(
    chunk_df: pd.DataFrame,
    rules: Dict[str, int],
) -> List[Dict[str, Any]]:
    """Run rule-based threat detection on every IP inside a single chunk."""
    if chunk_df.empty:
        return []
    detections: List[Dict[str, Any]] = []
    for source_ip, group_df in chunk_df.groupby("source_ip", sort=True):
        detections.extend(detect_threats_for_ip_group(str(source_ip), group_df, rules))
    return detections


def partition_columns_by_ip(
    df: pd.DataFrame,
    num_chunks: int,
    allow_empty: bool = False,
) -> List[Dict[str, Any]]:
    """Partition a sorted DataFrame into compact IP-grouped columnar payloads.

    Avoids DataFrame.groupby/pd.concat/row-dict serialization overhead:
    1. Extracts columns once into native Python lists.
    2. Groups indices by `source_ip` using `defaultdict(list)` (preserving sort order).
    3. Packs IP groups into `num_chunks` balanced buckets via LPT heuristic.
    """
    target_chunks = max(1, int(num_chunks))
    empty_payload = lambda: {"record_count": 0, "ip_groups": []}
    if df.empty:
        return [empty_payload() for _ in range(target_chunks if allow_empty else 1)]

    if not df["timestamp"].is_monotonic_increasing:
        df = df.sort_values("timestamp", kind="mergesort")

    ts_sec_all: List[float] = (df["timestamp"].astype("int64").to_numpy() / 1e9).tolist()
    ts_iso_all: List[str] = df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S").tolist()
    ips_all: List[str] = df["source_ip"].tolist()
    users_all: List[str] = df["username"].tolist()
    events_all: List[str] = df["event_type"].tolist()
    statuses_all: List[str] = df["status"].tolist()
    services_all: List[str] = df["service"].tolist()
    msgs_all: List[str] = df["message"].tolist()

    ip_indices: Dict[str, List[int]] = defaultdict(list)
    for idx, ip in enumerate(ips_all):
        ip_indices[ip].append(idx)

    grouped = sorted(ip_indices.items(), key=lambda item: (-len(item[1]), item[0]))
    if not allow_empty:
        target_chunks = min(target_chunks, len(grouped))

    buckets: List[List[Tuple[str, List[int]]]] = [[] for _ in range(target_chunks)]
    bucket_sizes: List[int] = [0] * target_chunks

    for ip, idxs in grouped:
        lightest = min(range(target_chunks), key=lambda b: bucket_sizes[b])
        buckets[lightest].append((ip, idxs))
        bucket_sizes[lightest] += len(idxs)

    chunks: List[Dict[str, Any]] = []
    for idx_b, bucket in enumerate(buckets):
        ip_groups = []
        for ip, idxs in bucket:
            ip_groups.append(
                {
                    "ip": ip,
                    "ts_sec": [ts_sec_all[i] for i in idxs],
                    "ts_iso": [ts_iso_all[i] for i in idxs],
                    "users": [users_all[i] for i in idxs],
                    "events": [events_all[i] for i in idxs],
                    "statuses": [statuses_all[i] for i in idxs],
                    "services": [services_all[i] for i in idxs],
                    "msgs": [msgs_all[i] for i in idxs],
                }
            )
        chunks.append({"record_count": bucket_sizes[idx_b], "ip_groups": ip_groups})
    return chunks


def analyze_columnar_chunk(
    chunk_payload: Dict[str, Any],
    rules: Dict[str, int],
) -> List[Dict[str, Any]]:
    """Run rule-based threat detection directly on a columnar IP-grouped chunk."""
    ip_groups = chunk_payload.get("ip_groups") or []
    if not ip_groups:
        return []
    detections: List[Dict[str, Any]] = []
    for grp in ip_groups:
        detections.extend(
            _detect_threats_from_columns(
                source_ip=grp["ip"],
                ts_sec=grp["ts_sec"],
                ts_iso=grp["ts_iso"],
                users=grp["users"],
                events=grp["events"],
                statuses=grp["statuses"],
                services=grp["services"],
                messages=grp["msgs"],
                rules=rules,
            )
        )
    return detections


def aggregate_detections(detection_lists: Iterable[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Merge detections from multiple workers into one deterministically sorted list."""
    merged: List[Dict[str, Any]] = []
    for sublist in detection_lists:
        if sublist:
            merged.extend(sublist)

    merged.sort(
        key=lambda d: (
            SEVERITY_ORDER.get(d["severity"], 99),
            -int(d["event_count"]),
            str(d["source_ip"]),
            str(d["event_type"]),
        )
    )

    for index, detection in enumerate(merged, start=1):
        detection["id"] = f"THR-{index:04d}"
    return merged


def compute_result_signature(threats: List[Dict[str, Any]]) -> str:
    """Compute a deterministic SHA-256 signature for cross-engine consistency checks."""
    canonical = sorted(
        (
            str(t["event_type"]),
            str(t["source_ip"]),
            str(t["severity"]),
            int(t["event_count"]),
        )
        for t in threats
    )
    encoded = json.dumps(canonical, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def build_activity_timeline(
    df: pd.DataFrame,
    threats: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Bucket real log records and detections over time for dashboard charts."""
    if df.empty:
        return []

    start_ts = df["timestamp"].min()
    end_ts = df["timestamp"].max()
    span_seconds = max((end_ts - start_ts).total_seconds(), 1.0)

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


def build_top_ips(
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


def build_unified_result(
    *,
    dataset_meta: Dict[str, Any],
    parse_meta: Dict[str, Any],
    df: pd.DataFrame,
    threats: List[Dict[str, Any]],
    applied_rules: Dict[str, int],
    mode: str,
    workers_used: int,
    parse_elapsed_sec: float,
    detect_elapsed_sec: float,
    total_elapsed_sec: float,
    worker_reports: List[Dict[str, Any]] | None = None,
    chunk_count: int = 1,
    baseline_time_sec: float | None = None,
    extra_meta: Dict[str, Any] | None = None,
    worker_unit_label: str = "workers",
) -> Dict[str, Any]:
    """Assemble the unified analysis JSON schema shared by all four engines."""
    total_sec = max(float(total_elapsed_sec), 1e-6)
    records_count = int(len(df))
    throughput_rps = records_count / total_sec

    if baseline_time_sec is not None and baseline_time_sec > 0:
        speedup = baseline_time_sec / total_sec
        efficiency_pct = (speedup / max(1, workers_used)) * 100.0
    elif mode == "sequential":
        speedup = 1.0
        efficiency_pct = 100.0
    else:
        speedup = None
        efficiency_pct = None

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

    timeline = build_activity_timeline(df, threats)
    top_ips = build_top_ips(df, threats, limit=10)
    signature = compute_result_signature(threats)
    analysis_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"

    performance: Dict[str, Any] = {
        "mode": mode,
        "workers": int(workers_used),
        "worker_unit": worker_unit_label,
        "chunks": int(chunk_count),
        "file_read_ms": parse_meta.get("file_read_ms", 0.0),
        "parse_ms": parse_meta.get("parse_ms", 0.0),
        "normalize_ms": parse_meta.get("normalize_ms", 0.0),
        "parse_time_ms": round(parse_elapsed_sec * 1000.0, 3),
        "detection_time_ms": round(detect_elapsed_sec * 1000.0, 3),
        "execution_time_sec": round(total_sec, 6),
        "execution_time_ms": round(total_sec * 1000.0, 3),
        "throughput_rps": round(throughput_rps, 2),
        "speedup": round(speedup, 3) if speedup is not None else None,
        "efficiency_pct": round(efficiency_pct, 2) if efficiency_pct is not None else None,
        "result_signature": signature,
    }
    if extra_meta:
        performance.update(extra_meta)

    return {
        "analysis_id": analysis_id,
        "dataset_id": dataset_meta["dataset_id"],
        "filename": dataset_meta["filename"],
        "file_format": parse_meta["format"],
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "detection_method": "rule-based",
        "workers_used": int(workers_used),
        "worker_unit": worker_unit_label,
        "rules_applied": applied_rules,
        "dataset_summary": parse_meta,
        "performance": performance,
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
        "workers": worker_reports or [],
        "timeline": timeline,
        "top_ips": top_ips,
        "threats": threats,
    }
