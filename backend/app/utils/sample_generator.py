"""Synthetic cybersecurity log generator for CYBERGRID testing and demos.

All external attacker IP addresses use RFC 5737 documentation/test ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) so datasets are safe and
purely synthetic. No real external hosts are referenced or monitored.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random
from typing import Dict, List

INTERNAL_USERS = [
    "alice", "bob", "charlie", "diana", "ethan",
    "fatima", "hassan", "iqra", "omar", "zara",
]
TARGET_USERS = ["admin", "root", "svc_backup", "deploy", "oracle", "postgres", "operator"]
INTERNAL_IPS = [f"10.10.{subnet}.{host}" for subnet in (1, 2, 3) for host in range(10, 40)]
SERVICES = ["sshd", "web-auth", "vpn-gw", "rdp-proxy", "ftp-auth"]

# Attack scenarios using RFC 5737 reserved documentation IP blocks
ATTACK_SCENARIOS = [
    {
        "ip": "203.0.113.45",
        "kind": "brute_force_compromise",
        "target_users": ["admin", "root"],
        "service": "sshd",
        "port": 22,
        "fail_count": 28,
        "followed_by_success": True,
        "offset_minutes": 45,
        "step_seconds": 6,
    },
    {
        "ip": "198.51.100.77",
        "kind": "rapid_spray",
        "target_users": ["admin", "svc_backup", "deploy", "postgres", "oracle"],
        "service": "web-auth",
        "port": 443,
        "fail_count": 42,
        "followed_by_success": False,
        "offset_minutes": 115,
        "step_seconds": 4,
    },
    {
        "ip": "192.0.2.133",
        "kind": "ssh_bruteforce",
        "target_users": ["root", "operator"],
        "service": "sshd",
        "port": 22,
        "fail_count": 19,
        "followed_by_success": False,
        "offset_minutes": 180,
        "step_seconds": 9,
    },
    {
        "ip": "203.0.113.199",
        "kind": "vpn_compromise",
        "target_users": ["diana", "admin"],
        "service": "vpn-gw",
        "port": 1194,
        "fail_count": 9,
        "followed_by_success": True,
        "offset_minutes": 250,
        "step_seconds": 14,
    },
    {
        "ip": "198.51.100.204",
        "kind": "low_and_slow",
        "target_users": ["ftp_svc", "backup", "root"],
        "service": "ftp-auth",
        "port": 21,
        "fail_count": 12,
        "followed_by_success": False,
        "offset_minutes": 310,
        "step_seconds": 90,
    },
    {
        "ip": "192.0.2.88",
        "kind": "rdp_burst",
        "target_users": ["admin", "deploy", "alice"],
        "service": "rdp-proxy",
        "port": 3389,
        "fail_count": 22,
        "followed_by_success": False,
        "offset_minutes": 390,
        "step_seconds": 5,
    },
]


def _generate_events(total_normal: int = 2400, seed: int = 460) -> List[Dict[str, str]]:
    """Build deterministic list of normal + malicious synthetic auth events."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 18, 8, 0, 0, tzinfo=timezone.utc)
    span_seconds = 8 * 3600  # 8-hour monitoring window
    events: List[Dict[str, str]] = []

    # 1. Normal background corporate authentication traffic
    for _ in range(total_normal):
        ts = base_time + timedelta(seconds=rng.randint(0, span_seconds))
        user = rng.choice(INTERNAL_USERS)
        ip = rng.choice(INTERNAL_IPS)
        service = rng.choices(SERVICES, weights=[35, 35, 15, 10, 5])[0]
        port = {"sshd": 22, "web-auth": 443, "vpn-gw": 1194, "rdp-proxy": 3389, "ftp-auth": 21}[service]

        roll = rng.random()
        if roll < 0.78:
            event_type, status = "LOGIN_SUCCESS", "SUCCESS"
            message = f"Accepted password for {user} from {ip} port {port}"
        elif roll < 0.94:
            event_type, status = "LOGOUT", "INFO"
            message = f"Session closed for user {user} from {ip}"
        elif roll < 0.992:
            event_type, status = "SESSION_OPEN", "SUCCESS"
            message = f"Session opened for user {user} from {ip} port {port}"
        else:
            # Rare benign typo (0.8%) spread across 90 IPs & 10 users over 8h -> well below window thresholds
            event_type, status = "LOGIN_FAILED", "FAILED"
            message = f"Failed password for {user} from {ip} port {port}"

        events.append(
            {
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source_ip": ip,
                "username": user,
                "event_type": event_type,
                "status": status,
                "service": service,
                "port": str(port),
                "message": message,
            }
        )

    # 2. Injected synthetic attack scenarios for verifiable rule detection
    for scenario in ATTACK_SCENARIOS:
        start_ts = base_time + timedelta(minutes=scenario["offset_minutes"])
        ip = scenario["ip"]
        service = scenario["service"]
        port = scenario["port"]

        for i in range(scenario["fail_count"]):
            ts = start_ts + timedelta(seconds=i * scenario["step_seconds"] + rng.randint(0, 2))
            user = rng.choice(scenario["target_users"])
            if user in {"ftp_svc", "backup", "oracle", "postgres"}:
                event_type = "INVALID_USER"
                msg = f"Failed password for invalid user {user} from {ip} port {port}"
            else:
                event_type = "LOGIN_FAILED"
                msg = f"Failed password for {user} from {ip} port {port}"

            events.append(
                {
                    "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source_ip": ip,
                    "username": user,
                    "event_type": event_type,
                    "status": "FAILED",
                    "service": service,
                    "port": str(port),
                    "message": msg,
                }
            )

        if scenario["followed_by_success"]:
            comp_ts = start_ts + timedelta(
                seconds=scenario["fail_count"] * scenario["step_seconds"] + 5
            )
            comp_user = scenario["target_users"][0]
            events.append(
                {
                    "timestamp": comp_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source_ip": ip,
                    "username": comp_user,
                    "event_type": "LOGIN_SUCCESS",
                    "status": "SUCCESS",
                    "service": service,
                    "port": str(port),
                    "message": f"Accepted password for {comp_user} from {ip} port {port}",
                }
            )

    events.sort(key=lambda e: e["timestamp"])
    return events


def write_sample_csv(output_path: str | Path, total_normal: int = 2400, seed: int = 460) -> Path:
    """Write synthetic authentication logs to a CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    events = _generate_events(total_normal=total_normal, seed=seed)

    fieldnames = [
        "timestamp",
        "source_ip",
        "username",
        "event_type",
        "status",
        "service",
        "port",
        "message",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)
    return path


def write_sample_txt(output_path: str | Path, total_normal: int = 680, seed: int = 461) -> Path:
    """Write synthetic OpenSSH/syslog-style authentication logs to a TXT file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    events = _generate_events(total_normal=total_normal, seed=seed)

    with path.open("w", encoding="utf-8") as handle:
        handle.write("# CYBERGRID Synthetic Syslog Dataset (RFC 5737 test IP ranges)\n")
        for idx, ev in enumerate(events):
            pid = 1200 + (idx % 900)
            handle.write(
                f"{ev['timestamp']} cg-sensor-01 {ev['service']}[{pid}]: {ev['message']}\n"
            )
    return path


def ensure_default_samples(datasets_dir: str | Path) -> Dict[str, Path]:
    """Generate default sample CSV and TXT datasets if not already present."""
    base = Path(datasets_dir)
    csv_path = base / "sample_auth_logs.csv"
    txt_path = base / "sample_auth_logs.txt"

    if not csv_path.exists():
        write_sample_csv(csv_path, total_normal=2400, seed=460)
    if not txt_path.exists():
        write_sample_txt(txt_path, total_normal=680, seed=461)

    return {"csv": csv_path, "txt": txt_path}


if __name__ == "__main__":
    default_dir = Path(__file__).resolve().parents[2] / "datasets"
    paths = ensure_default_samples(default_dir)
    print(f"Generated CSV sample: {paths['csv']}")
    print(f"Generated TXT sample: {paths['txt']}")
