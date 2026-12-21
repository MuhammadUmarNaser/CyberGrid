"""Feature engineering for host/IP-level authentication behaviour."""
from __future__ import annotations
import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "event_count", "failed_count", "success_count", "denied_count",
    "failure_ratio", "success_ratio", "unique_users", "unique_services",
    "events_per_minute", "hour_span", "night_event_ratio",
]

def build_ip_features(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate canonical parser records into one behavioural row per source IP."""
    if df.empty:
        return pd.DataFrame(columns=["source_ip", *FEATURE_COLUMNS])
    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce")
    work["status"] = work["status"].fillna("INFO").astype(str).str.upper()
    work["source_ip"] = work["source_ip"].fillna("UNKNOWN").astype(str)
    work["username"] = work["username"].fillna("unknown").astype(str)
    work["service"] = work["service"].fillna("unknown").astype(str)
    work["failed"] = work["status"].isin(["FAILED", "DENIED"]).astype(int)
    work["success"] = (work["status"] == "SUCCESS").astype(int)
    work["denied"] = (work["status"] == "DENIED").astype(int)
    work["hour"] = work["timestamp"].dt.hour.fillna(12)
    work["night"] = work["hour"].isin([0,1,2,3,4,5]).astype(int)
    grouped = work.groupby("source_ip", dropna=False).agg(
        event_count=("status","size"),
        failed_count=("failed","sum"),
        success_count=("success","sum"),
        denied_count=("denied","sum"),
        unique_users=("username","nunique"),
        unique_services=("service","nunique"),
        first_seen=("timestamp","min"),
        last_seen=("timestamp","max"),
        night_events=("night","sum"),
    ).reset_index()
    span = (grouped["last_seen"] - grouped["first_seen"]).dt.total_seconds().clip(lower=60)
    grouped["events_per_minute"] = grouped["event_count"] / (span / 60.0)
    grouped["hour_span"] = span / 3600.0
    grouped["failure_ratio"] = grouped["failed_count"] / grouped["event_count"].clip(lower=1)
    grouped["success_ratio"] = grouped["success_count"] / grouped["event_count"].clip(lower=1)
    grouped["night_event_ratio"] = grouped["night_events"] / grouped["event_count"].clip(lower=1)
    grouped[FEATURE_COLUMNS] = grouped[FEATURE_COLUMNS].replace([np.inf, -np.inf], 0).fillna(0)
    return grouped[["source_ip", *FEATURE_COLUMNS]]
