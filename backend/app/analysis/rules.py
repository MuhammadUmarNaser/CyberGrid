"""Transparent rule-based threat detection engine for CYBERGRID.

Performance Design:
- Extracts columns once into plain Python lists and float64 epoch seconds.
- Uses O(n) two-pointer sliding windows on float timestamps (avoiding millions
  of slow `pd.Timestamp - pd.Timestamp > timedelta` object allocations).
- Groups per-username indices via `collections.defaultdict(list)` instead of
  nested `DataFrame.groupby()` calls.
- Preserves 100% identical detection semantics across Sequential,
  Multiprocessing, TCP/RPC, and MPI engines.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List

import numpy as np
import pandas as pd

FAILURE_STATUSES = {"FAILED", "DENIED"}
SUCCESS_STATUSES = {"SUCCESS"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

DEFAULT_RULE_CONFIG: Dict[str, int] = {
    "failed_login_threshold": 5,
    "window_minutes": 5,
    "burst_threshold": 15,
    "compromise_after_failures": 3,
}


def sanitize_rule_config(overrides: Dict[str, Any] | None) -> Dict[str, int]:
    """Validate and clamp user-provided rule thresholds safely."""
    config = dict(DEFAULT_RULE_CONFIG)
    if not overrides:
        return config

    limits = {
        "failed_login_threshold": (2, 1000),
        "window_minutes": (1, 1440),
        "burst_threshold": (3, 5000),
        "compromise_after_failures": (1, 500),
    }
    for key, (min_val, max_val) in limits.items():
        if key in overrides and overrides[key] is not None:
            try:
                value = int(overrides[key])
            except (TypeError, ValueError):
                raise ValueError(f"Rule parameter '{key}' must be an integer.")
            config[key] = max(min_val, min(max_val, value))
    return config


def _classify_count_severity(count: int, threshold: int) -> str:
    """Calibrate severity across LOW / MEDIUM / HIGH / CRITICAL using threshold multiples."""
    if count >= threshold * 4:
        return "CRITICAL"
    if count >= threshold * 2:
        return "HIGH"
    if count >= threshold:
        return "MEDIUM"
    return "LOW"


def _find_peak_window_seconds(
    timestamps_sec: List[float],
    window_sec: float,
) -> tuple[int, int, int]:
    """O(n) two-pointer sliding window on sorted float epoch seconds."""
    best_count = 0
    best_start = 0
    best_end = 0
    left = 0

    for right, current_ts in enumerate(timestamps_sec):
        while current_ts - timestamps_sec[left] > window_sec:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start = left
            best_end = right

    return best_count, best_start, best_end


def _build_samples_from_indices(
    indices: List[int],
    source_ip: str,
    ts_iso: List[str],
    users: List[str],
    events: List[str],
    statuses: List[str],
    services: List[str],
    messages: List[str],
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Build up to `limit` evidence dicts directly from row indices."""
    return [
        {
            "timestamp": ts_iso[idx],
            "source_ip": source_ip,
            "username": users[idx],
            "event_type": events[idx],
            "status": statuses[idx],
            "service": services[idx],
            "message": messages[idx],
        }
        for idx in indices[:limit]
    ]


def detect_threats_for_ip_group(
    source_ip: str,
    group_df: pd.DataFrame,
    rules: Dict[str, int],
) -> List[Dict[str, Any]]:
    """Evaluate all threat detection rules on a single IP's records."""
    if group_df.empty:
        return []

    if not group_df["timestamp"].is_monotonic_increasing:
        group_df = group_df.sort_values("timestamp", kind="mergesort")

    ts_sec_all: List[float] = (group_df["timestamp"].astype("int64").to_numpy() / 1e9).tolist()
    ts_iso_all: List[str] = group_df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S").tolist()
    users_all: List[str] = group_df["username"].tolist()
    events_all: List[str] = group_df["event_type"].tolist()
    statuses_all: List[str] = group_df["status"].tolist()
    services_all: List[str] = group_df["service"].tolist()
    msgs_all: List[str] = group_df["message"].tolist()

    return _detect_threats_from_columns(
        source_ip=source_ip,
        ts_sec=ts_sec_all,
        ts_iso=ts_iso_all,
        users=users_all,
        events=events_all,
        statuses=statuses_all,
        services=services_all,
        messages=msgs_all,
        rules=rules,
    )


def _detect_threats_from_columns(
    *,
    source_ip: str,
    ts_sec: List[float],
    ts_iso: List[str],
    users: List[str],
    events: List[str],
    statuses: List[str],
    services: List[str],
    messages: List[str],
    rules: Dict[str, int],
) -> List[Dict[str, Any]]:
    """Pure-Python per-IP detection engine operating on pre-extracted columns."""
    detections: List[Dict[str, Any]] = []
    n = len(ts_sec)
    if n == 0:
        return detections

    failed_threshold = rules["failed_login_threshold"]
    window_minutes = rules["window_minutes"]
    window_sec = float(window_minutes * 60)
    compromise_window_sec = window_sec * 2.0
    burst_threshold = rules["burst_threshold"]
    compromise_threshold = rules["compromise_after_failures"]

    # Single linear pass to index failed rows & per-user rows
    failed_indices: List[int] = []
    failed_ts: List[float] = []
    user_all_indices: Dict[str, List[int]] = defaultdict(list)
    user_fail_indices: Dict[str, List[int]] = defaultdict(list)

    for idx in range(n):
        usr = users[idx]
        st = statuses[idx]
        user_all_indices[usr].append(idx)
        if st in FAILURE_STATUSES:
            failed_indices.append(idx)
            failed_ts.append(ts_sec[idx])
            user_fail_indices[usr].append(idx)

    # Rule 1: BRUTE_FORCE_IP — per (source_ip, username) within sliding window
    for username in sorted(user_fail_indices.keys()):
        u_idxs = user_fail_indices[username]
        if len(u_idxs) < failed_threshold:
            continue
        u_ts = [ts_sec[i] for i in u_idxs]
        peak_u, u_start, u_end = _find_peak_window_seconds(u_ts, window_sec)
        if peak_u >= failed_threshold:
            slice_idxs = u_idxs[u_start : u_end + 1]
            detections.append(
                {
                    "event_type": "BRUTE_FORCE_IP",
                    "source_ip": source_ip,
                    "severity": _classify_count_severity(peak_u, failed_threshold),
                    "event_count": int(peak_u),
                    "affected_users": [str(username)],
                    "services": sorted({services[i] for i in slice_idxs})[:5],
                    "reason": (
                        f"Targeted failed logins: {peak_u} failed attempts for "
                        f"user '{username}' from {source_ip} within {window_minutes} minute(s) "
                        f"(threshold: {failed_threshold})."
                    ),
                    "timestamp_start": ts_iso[slice_idxs[0]],
                    "timestamp_end": ts_iso[slice_idxs[-1]],
                    "sample_events": _build_samples_from_indices(
                        slice_idxs,
                        source_ip,
                        ts_iso,
                        users,
                        events,
                        statuses,
                        services,
                        messages,
                    ),
                }
            )

    # Rule 2: RAPID_AUTH_FAILURE_WINDOW — across any user from same IP in window
    if len(failed_indices) >= failed_threshold:
        peak_fail, w_start, w_end = _find_peak_window_seconds(failed_ts, window_sec)
        if peak_fail >= failed_threshold:
            slice_idxs = failed_indices[w_start : w_end + 1]
            detections.append(
                {
                    "event_type": "RAPID_AUTH_FAILURE_WINDOW",
                    "source_ip": source_ip,
                    "severity": _classify_count_severity(peak_fail, failed_threshold),
                    "event_count": int(peak_fail),
                    "affected_users": sorted({users[i] for i in slice_idxs})[:10],
                    "services": sorted({services[i] for i in slice_idxs})[:5],
                    "reason": (
                        f"Peak burst of {peak_fail} failed attempts from {source_ip} "
                        f"within a {window_minutes}-minute sliding window "
                        f"(threshold: {failed_threshold})."
                    ),
                    "timestamp_start": ts_iso[slice_idxs[0]],
                    "timestamp_end": ts_iso[slice_idxs[-1]],
                    "sample_events": _build_samples_from_indices(
                        slice_idxs,
                        source_ip,
                        ts_iso,
                        users,
                        events,
                        statuses,
                        services,
                        messages,
                    ),
                }
            )

    # Rule 3: SUSPICIOUS_LOGIN_FREQUENCY — high total attempt volume in window
    if n >= burst_threshold:
        peak_total, b_start, b_end = _find_peak_window_seconds(ts_sec, window_sec)
        if peak_total >= burst_threshold:
            slice_idxs = list(range(b_start, b_end + 1))
            if peak_total >= burst_threshold * 3:
                severity = "CRITICAL"
            elif peak_total >= burst_threshold * 2:
                severity = "HIGH"
            elif peak_total >= int(burst_threshold * 1.2):
                severity = "MEDIUM"
            else:
                severity = "LOW"
            detections.append(
                {
                    "event_type": "SUSPICIOUS_LOGIN_FREQUENCY",
                    "source_ip": source_ip,
                    "severity": severity,
                    "event_count": int(peak_total),
                    "affected_users": sorted({users[i] for i in slice_idxs})[:10],
                    "services": sorted({services[i] for i in slice_idxs})[:5],
                    "reason": (
                        f"Unusual login frequency: {peak_total} total authentication "
                        f"events from {source_ip} in {window_minutes} minute(s) "
                        f"(threshold: {burst_threshold})."
                    ),
                    "timestamp_start": ts_iso[slice_idxs[0]],
                    "timestamp_end": ts_iso[slice_idxs[-1]],
                    "sample_events": _build_samples_from_indices(
                        slice_idxs,
                        source_ip,
                        ts_iso,
                        users,
                        events,
                        statuses,
                        services,
                        messages,
                    ),
                }
            )

    # Rule 4: SUCCESS_AFTER_FAILURES — same (source_ip, username) within 2 * window
    for username in sorted(user_all_indices.keys()):
        u_idxs = user_all_indices[username]
        if len(u_idxs) < compromise_threshold + 1:
            continue

        consecutive_fails: List[int] = []
        best_seq: tuple[int, int, int] | None = None  # (prior_fails, start_pos, success_idx)

        for idx in u_idxs:
            st = statuses[idx]
            cur_t = ts_sec[idx]
            if st in FAILURE_STATUSES:
                while consecutive_fails and (cur_t - ts_sec[consecutive_fails[0]]) > compromise_window_sec:
                    consecutive_fails.pop(0)
                consecutive_fails.append(idx)
            elif st in SUCCESS_STATUSES:
                recent_fails = [
                    fi for fi in consecutive_fails if (cur_t - ts_sec[fi]) <= compromise_window_sec
                ]
                if len(recent_fails) >= compromise_threshold:
                    if best_seq is None or len(recent_fails) > best_seq[0]:
                        best_seq = (len(recent_fails), recent_fails[0], idx)
                consecutive_fails = []

        if best_seq is not None:
            prior_fails, start_idx, success_idx = best_seq
            seq_idxs = [i for i in u_idxs if start_idx <= i <= success_idx]
            severity = "CRITICAL" if prior_fails >= compromise_threshold * 2 else "HIGH"
            detections.append(
                {
                    "event_type": "SUCCESS_AFTER_FAILURES",
                    "source_ip": source_ip,
                    "severity": severity,
                    "event_count": int(prior_fails + 1),
                    "affected_users": [str(username)],
                    "services": sorted({services[i] for i in seq_idxs})[:5],
                    "reason": (
                        f"Successful login for user '{username}' from {source_ip} "
                        f"following {prior_fails} consecutive failed attempts within "
                        f"{window_minutes * 2} minute(s) (threshold: {compromise_threshold})."
                    ),
                    "timestamp_start": ts_iso[seq_idxs[0]],
                    "timestamp_end": ts_iso[seq_idxs[-1]],
                    "sample_events": _build_samples_from_indices(
                        seq_idxs[-5:],
                        source_ip,
                        ts_iso,
                        users,
                        events,
                        statuses,
                        services,
                        messages,
                    ),
                }
            )

    return detections


def run_rule_detection(
    df: pd.DataFrame,
    rule_config: Dict[str, Any] | None = None,
) -> tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Run all rules sequentially using a single-pass column extraction (no groupby overhead)."""
    rules = sanitize_rule_config(rule_config)
    if df.empty:
        return [], rules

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

    all_detections: List[Dict[str, Any]] = []
    for source_ip in sorted(ip_indices.keys()):
        idxs = ip_indices[source_ip]
        all_detections.extend(
            _detect_threats_from_columns(
                source_ip=source_ip,
                ts_sec=[ts_sec_all[i] for i in idxs],
                ts_iso=[ts_iso_all[i] for i in idxs],
                users=[users_all[i] for i in idxs],
                events=[events_all[i] for i in idxs],
                statuses=[statuses_all[i] for i in idxs],
                services=[services_all[i] for i in idxs],
                messages=[msgs_all[i] for i in idxs],
                rules=rules,
            )
        )

    all_detections.sort(
        key=lambda d: (
            SEVERITY_ORDER.get(d["severity"], 99),
            -d["event_count"],
            d["source_ip"],
            d["event_type"],
        )
    )

    for index, detection in enumerate(all_detections, start=1):
        detection["id"] = f"THR-{index:04d}"

    return all_detections, rules
