"""Security log parser and normalizer for CSV and TXT files.

Supports:
1. CSV files with flexible column naming (e.g., timestamp/time/date,
   source_ip/src_ip/ip, username/user, event_type/event/action,
   status/outcome/result, service, port, message).
2. TXT files containing:
   - ISO-8601 or classic syslog lines (e.g., OpenSSH auth logs)
   - Key-value structured lines (e.g., timestamp=... ip=... user=... event=...)
   - Pipe/comma-delimited unstructured auth lines with embedded IPv4 addresses

All parsed records are normalized into a canonical pandas DataFrame so
Phase 1 sequential analysis and Phase 2 parallel/distributed workers share
the exact same record schema.
"""

from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

CANONICAL_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "status",
    "service",
    "port",
    "message",
    "raw_line",
]

# Column name aliases for flexible CSV ingestion (all lowercase)
CSV_ALIASES: Dict[str, List[str]] = {
    "timestamp": ["timestamp", "time", "datetime", "date", "event_time", "ts", "created_at"],
    "source_ip": ["source_ip", "src_ip", "ip", "ip_address", "client_ip", "remote_ip", "host_ip"],
    "username": ["username", "user", "account", "login", "principal", "src_user"],
    "event_type": ["event_type", "event", "action", "type", "category", "event_name"],
    "status": ["status", "outcome", "result", "state", "auth_status"],
    "service": ["service", "protocol", "app", "application", "daemon", "source"],
    "port": ["port", "src_port", "source_port", "dst_port"],
    "message": ["message", "msg", "details", "description", "reason", "raw"],
}

# Regex patterns for TXT / syslog log parsing
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<rest>.+)$"
)
SYSLOG_TS_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<rest>.+)$"
)
SYSLOG_BODY_RE = re.compile(
    r"^(?P<host>\S+)\s+(?P<service>[\w\-./]+)(?:\[\d+\])?:\s*(?P<msg>.+)$"
)
KV_PAIR_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')
USER_RE = re.compile(
    r"(?:invalid user|for user|for|user[=:\s]+)\s*([A-Za-z0-9._\-]+)",
    re.IGNORECASE,
)
PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)


class LogParseError(ValueError):
    """Raised when an input log file cannot be parsed into valid records."""


@lru_cache(maxsize=8192)
def _is_valid_ipv4(ip: str) -> bool:
    """Verify an IPv4 string has four octets in the 0-255 range (cached)."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _normalize_event_and_status(
    event_raw: str,
    status_raw: str,
    message: str,
) -> Tuple[str, str]:
    """Map raw event/status strings and message clues into canonical tokens."""
    combined = f"{event_raw} {status_raw} {message}".lower()

    # Determine status
    if any(tok in combined for tok in ("fail", "invalid", "incorrect", "wrong password", "bad password")):
        status = "FAILED"
    elif any(tok in combined for tok in ("denied", "blocked", "reject", "forbidden", "refused")):
        status = "DENIED"
    elif any(tok in combined for tok in ("success", "accepted", "authenticated", "logged in", "opened")):
        status = "SUCCESS"
    else:
        status = status_raw.strip().upper() if status_raw.strip() else "INFO"

    # Determine canonical event type
    ev = event_raw.strip().upper().replace(" ", "_").replace("-", "_")
    if ev in {
        "LOGIN_FAILED",
        "LOGIN_SUCCESS",
        "INVALID_USER",
        "ACCESS_DENIED",
        "LOGOUT",
        "SESSION_OPEN",
        "SESSION_CLOSE",
        "SUDO_AUTH",
        "ACCOUNT_LOCKED",
        "TOKEN_EXPIRED",
        "MFA_FAILED",
    }:
        return ev, status

    if "invalid user" in combined or "unknown user" in combined:
        return "INVALID_USER", "FAILED"
    if "mfa" in combined and "fail" in combined:
        return "MFA_FAILED", "FAILED"
    if "lock" in combined and ("account" in combined or "user" in combined):
        return "ACCOUNT_LOCKED", "DENIED"
    if "sudo" in combined:
        return "SUDO_AUTH", status
    if any(tok in combined for tok in ("failed password", "login fail", "auth fail", "failed login", "authentication failure")):
        return "LOGIN_FAILED", "FAILED"
    if any(tok in combined for tok in ("accepted password", "accepted publickey", "login success", "successful login")):
        return "LOGIN_SUCCESS", "SUCCESS"
    if any(tok in combined for tok in ("access denied", "permission denied", "blocked", "rejected")):
        return "ACCESS_DENIED", "DENIED"
    if "session opened" in combined:
        return "SESSION_OPEN", "SUCCESS"
    if "session closed" in combined or "logout" in combined or "logged out" in combined:
        return "LOGOUT", "INFO"

    if status == "FAILED":
        return "LOGIN_FAILED", status
    if status == "SUCCESS":
        return "LOGIN_SUCCESS", status
    if status == "DENIED":
        return "ACCESS_DENIED", status

    return ev if ev else "AUTH_EVENT", status


def _parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse common timestamp representations into naive UTC datetime objects."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    text = str(value).strip()
    if not text:
        return None

    # Standard pandas parser handles ISO-8601 and most numeric date formats.
    parsed = pd.to_datetime(text, utc=True, errors="coerce")
    if not pd.isna(parsed):
        return parsed.to_pydatetime().replace(tzinfo=None)

    # Classic syslog format lacks year (e.g., "Dec 18 10:15:23").
    try:
        current_year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{current_year} {text}", "%Y %b %d %H:%M:%S")
        return dt
    except ValueError:
        return None


def _find_csv_column(columns: List[str], field: str) -> Optional[str]:
    """Return the first matching CSV column name for a canonical field."""
    lower_map = {col.strip().lower(): col for col in columns}
    for alias in CSV_ALIASES[field]:
        if alias in lower_map:
            return lower_map[alias]
    return None


def _parse_csv(file_path: Path) -> Tuple[pd.DataFrame, int, int, float, float]:
    """Parse a CSV log file into the canonical DataFrame schema using vectorized ops."""
    t_read_start = time.perf_counter()
    try:
        raw_df = pd.read_csv(file_path, dtype=str, keep_default_na=False)
    except Exception as exc:
        raise LogParseError(f"Failed to read CSV file: {exc}") from exc
    file_read_ms = (time.perf_counter() - t_read_start) * 1000.0

    if raw_df.empty:
        raise LogParseError("CSV file contains no log rows.")

    t_parse_start = time.perf_counter()
    cols = list(raw_df.columns)
    ts_col = _find_csv_column(cols, "timestamp")
    ip_col = _find_csv_column(cols, "source_ip")
    user_col = _find_csv_column(cols, "username")
    event_col = _find_csv_column(cols, "event_type")
    status_col = _find_csv_column(cols, "status")
    service_col = _find_csv_column(cols, "service")
    port_col = _find_csv_column(cols, "port")
    msg_col = _find_csv_column(cols, "message")

    if not ip_col and not msg_col:
        raise LogParseError(
            "CSV must include at least an IP column (e.g., source_ip, ip) "
            "or a message column containing IP addresses."
        )

    total_rows = len(raw_df)

    # Vectorized timestamp parsing (orders of magnitude faster than row-by-row pd.to_datetime)
    if ts_col:
        parsed_ts = pd.to_datetime(raw_df[ts_col].str.strip(), utc=True, errors="coerce")
        valid_ts_mask = ~parsed_ts.isna()
        ts_series = parsed_ts.dt.tz_localize(None)
    else:
        valid_ts_mask = pd.Series(True, index=raw_df.index)
        ts_series = pd.Series(pd.Timestamp(datetime.utcnow()), index=raw_df.index)

    # Vectorized IPv4 extraction with fallback to message column if needed
    ip_series = raw_df[ip_col].str.strip() if ip_col else pd.Series("", index=raw_df.index)
    msg_series = raw_df[msg_col].str.strip() if msg_col else pd.Series("", index=raw_df.index)

    valid_ip_mask = ip_series.map(_is_valid_ipv4)
    if not valid_ip_mask.all():
        missing_idx = ip_series.index[~valid_ip_mask]
        for idx in missing_idx:
            match = IPV4_RE.search(f"{ip_series.iat[idx]} {msg_series.iat[idx]}")
            if match and _is_valid_ipv4(match.group(0)):
                ip_series.iat[idx] = match.group(0)
                valid_ip_mask.iat[idx] = True

    keep_mask = valid_ts_mask & valid_ip_mask
    skipped = int((~keep_mask).sum())
    if not keep_mask.any():
        raise LogParseError(
            "No valid log records could be extracted from the CSV file. "
            "Verify timestamp and IP columns."
        )

    kept = raw_df.loc[keep_mask]
    kept_ts = ts_series.loc[keep_mask]
    kept_ip = ip_series.loc[keep_mask]
    kept_msg = msg_series.loc[keep_mask]

    kept_user = (
        kept[user_col].str.strip().replace("", "unknown")
        if user_col
        else pd.Series("unknown", index=kept.index)
    )
    kept_service = (
        kept[service_col].str.strip().replace("", "unknown")
        if service_col
        else pd.Series("unknown", index=kept.index)
    )
    if port_col:
        kept_port = pd.to_numeric(kept[port_col], errors="coerce").fillna(0).astype(int)
    else:
        kept_port = pd.Series(0, index=kept.index, dtype=int)

    # Fast cached event/status normalization
    ev_raw_list = kept[event_col].tolist() if event_col else [""] * len(kept)
    st_raw_list = kept[status_col].tolist() if status_col else [""] * len(kept)
    msg_list = kept_msg.tolist()
    norm_cache: Dict[Tuple[str, str], Tuple[str, str]] = {}
    norm_events: List[str] = []
    norm_statuses: List[str] = []

    for ev_r, st_r, msg_r in zip(ev_raw_list, st_raw_list, msg_list):
        if ev_r and st_r:
            key = (ev_r, st_r)
            cached = norm_cache.get(key)
            if cached is None:
                cached = _normalize_event_and_status(ev_r, st_r, msg_r)
                norm_cache[key] = cached
            norm_events.append(cached[0])
            norm_statuses.append(cached[1])
        else:
            ev_n, st_n = _normalize_event_and_status(ev_r, st_r, msg_r)
            norm_events.append(ev_n)
            norm_statuses.append(st_n)

    if not msg_col:
        final_msgs = [
            f"{ev} ({st}) for user {usr} from {ip}"
            for ev, st, usr, ip in zip(norm_events, norm_statuses, kept_user.tolist(), kept_ip.tolist())
        ]
    else:
        final_msgs = msg_list

    df = pd.DataFrame(
        {
            "timestamp": kept_ts.values,
            "source_ip": kept_ip.values,
            "username": kept_user.values,
            "event_type": norm_events,
            "status": norm_statuses,
            "service": kept_service.values,
            "port": kept_port.values,
            "message": final_msgs,
            "raw_line": "",
        },
        columns=CANONICAL_COLUMNS,
    )
    parse_ms = (time.perf_counter() - t_parse_start) * 1000.0
    return df, total_rows, skipped, file_read_ms, parse_ms


def _parse_txt_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single TXT log line (syslog, ISO log, or key=value format)."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    # Format 1: Key-value log line (e.g., timestamp=... ip=... user=... event=... status=...)
    kv_matches = KV_PAIR_RE.findall(stripped)
    if len(kv_matches) >= 3:
        kv = {k.lower(): (v1 if v1 != "" else v2) for k, v1, v2 in kv_matches}
        ip_raw = kv.get("source_ip") or kv.get("src_ip") or kv.get("ip") or ""
        if _is_valid_ipv4(ip_raw):
            ts = _parse_timestamp(kv.get("timestamp") or kv.get("time") or kv.get("ts"))
            event_raw = kv.get("event_type") or kv.get("event") or kv.get("action") or ""
            status_raw = kv.get("status") or kv.get("outcome") or kv.get("result") or ""
            message = kv.get("message") or kv.get("msg") or stripped
            event_type, status = _normalize_event_and_status(event_raw, status_raw, message)
            try:
                port_val = int(kv.get("port", 0))
            except ValueError:
                port_val = 0
            return {
                "timestamp": ts if ts is not None else datetime.utcnow(),
                "source_ip": ip_raw,
                "username": kv.get("username") or kv.get("user") or "unknown",
                "event_type": event_type,
                "status": status,
                "service": kv.get("service") or kv.get("app") or "unknown",
                "port": port_val,
                "message": message[:250],
                "raw_line": stripped[:300],
            }

    # Format 2: ISO-8601 or classic syslog line
    ts = None
    rest = stripped
    iso_match = ISO_TS_RE.match(stripped)
    if iso_match:
        ts = _parse_timestamp(iso_match.group("ts"))
        rest = iso_match.group("rest")
    else:
        syslog_match = SYSLOG_TS_RE.match(stripped)
        if syslog_match:
            ts = _parse_timestamp(syslog_match.group("ts"))
            rest = syslog_match.group("rest")

    # Extract IPv4 address from remaining line
    ip_candidates = [ip for ip in IPV4_RE.findall(rest) if _is_valid_ipv4(ip)]
    if not ip_candidates:
        return None
    source_ip = ip_candidates[0]

    service = "syslog"
    message = rest
    body_match = SYSLOG_BODY_RE.match(rest)
    if body_match:
        service = body_match.group("service")
        message = body_match.group("msg")

    user_match = USER_RE.search(message)
    username = user_match.group(1) if user_match else "unknown"
    # Avoid capturing common English stopwords after "for"
    if username.lower() in {"from", "invalid", "user", "the", "a"}:
        invalid_retry = re.search(r"invalid user\s+([A-Za-z0-9._\-]+)", message, re.IGNORECASE)
        username = invalid_retry.group(1) if invalid_retry else "unknown"

    port_match = PORT_RE.search(message)
    port_val = int(port_match.group(1)) if port_match else 0

    event_type, status = _normalize_event_and_status("", "", message)

    return {
        "timestamp": ts if ts is not None else datetime.utcnow(),
        "source_ip": source_ip,
        "username": username,
        "event_type": event_type,
        "status": status,
        "service": service,
        "port": port_val,
        "message": message[:250],
        "raw_line": stripped[:300],
    }


def _parse_txt(file_path: Path) -> Tuple[pd.DataFrame, int, int, float, float]:
    """Parse a TXT security log file into the canonical DataFrame schema."""
    t_read_start = time.perf_counter()
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        raise LogParseError(f"Failed to read TXT file: {exc}") from exc
    file_read_ms = (time.perf_counter() - t_read_start) * 1000.0

    t_parse_start = time.perf_counter()
    lines = content.splitlines()
    if not lines:
        raise LogParseError("TXT file is empty.")

    records: List[Dict[str, Any]] = []
    non_empty_lines = 0
    skipped = 0

    for line in lines:
        if not line.strip() or line.strip().startswith("#"):
            continue
        non_empty_lines += 1
        parsed = _parse_txt_line(line)
        if parsed is None:
            skipped += 1
        else:
            records.append(parsed)

    if not records:
        raise LogParseError(
            "No valid log records could be extracted from the TXT file. "
            "Supported formats: ISO/syslog lines with IPv4 addresses or key=value pairs."
        )

    df = pd.DataFrame(records, columns=CANONICAL_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    parse_ms = (time.perf_counter() - t_parse_start) * 1000.0
    return df, non_empty_lines, skipped, file_read_ms, parse_ms


_PARSE_CACHE_LOCK = threading.RLock()
_PARSE_CACHE: Dict[Tuple[str, int, int], Tuple[pd.DataFrame, Dict[str, Any]]] = {}
_MAX_CACHE_ENTRIES = 4


def clear_parse_cache() -> None:
    """Clear the immutable dataset parse cache (used for cold-cache benchmarks)."""
    with _PARSE_CACHE_LOCK:
        _PARSE_CACHE.clear()


def parse_log_file(
    file_path: str | Path,
    *,
    use_cache: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Parse a CSV or TXT security log file and return (DataFrame, metadata).

    When `use_cache=True`, unchanged files (matched by resolved path, mtime,
    and byte size) reuse the normalized DataFrame to avoid redundant disk I/O
    during repeated benchmark runs. Set `use_cache=False` for cold-cache tests.
    """
    path = Path(file_path)
    if not path.exists():
        raise LogParseError(f"File not found: {path.name}")

    stat = path.stat()
    cache_key = (str(path.resolve()), int(stat.st_mtime_ns), int(stat.st_size))
    if use_cache:
        with _PARSE_CACHE_LOCK:
            cached = _PARSE_CACHE.get(cache_key)
            if cached is not None:
                cached_df, cached_meta = cached
                meta_copy = dict(cached_meta)
                meta_copy["cache_hit"] = True
                return cached_df, meta_copy

    ext = path.suffix.lower().lstrip(".")
    start = time.perf_counter()

    if ext == "csv":
        df, total_lines, skipped_lines, file_read_ms, parse_ms = _parse_csv(path)
    elif ext == "txt":
        df, total_lines, skipped_lines, file_read_ms, parse_ms = _parse_txt(path)
    else:
        raise LogParseError(f"Unsupported file format '.{ext}'. Upload CSV or TXT files.")

    # Normalize & sort deterministically for sliding-window threat rules.
    t_norm_start = time.perf_counter()
    df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    normalize_ms = (time.perf_counter() - t_norm_start) * 1000.0
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    metadata: Dict[str, Any] = {
        "format": ext.upper(),
        "total_lines": int(total_lines),
        "parsed_records": int(len(df)),
        "skipped_lines": int(skipped_lines),
        "file_read_ms": round(file_read_ms, 3),
        "parse_ms": round(parse_ms, 3),
        "normalize_ms": round(normalize_ms, 3),
        "parse_time_ms": round(elapsed_ms, 3),
        "cache_hit": False,
        "unique_ips": int(df["source_ip"].nunique()),
        "unique_users": int(df["username"].nunique()),
        "date_range_start": df["timestamp"].min().isoformat(),
        "date_range_end": df["timestamp"].max().isoformat(),
    }

    if use_cache:
        with _PARSE_CACHE_LOCK:
            if len(_PARSE_CACHE) >= _MAX_CACHE_ENTRIES:
                oldest_key = next(iter(_PARSE_CACHE))
                _PARSE_CACHE.pop(oldest_key, None)
            _PARSE_CACHE[cache_key] = (df, metadata)

    return df, dict(metadata)
