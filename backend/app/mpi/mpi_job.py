"""Real MPI (mpi4py) distributed log analysis program (Phase 2 — PDC Module 4).

Execute directly using Microsoft MPI or OpenMPI:
    mpiexec -n 4 python -m app.mpi.mpi_job --input datasets/sample_auth_logs.csv --output mpi_out.json

MPI primitives explicitly demonstrated in this module:
1. Initialization (`MPI.COMM_WORLD`, `Get_rank()`, `Get_size()`).
2. Point-to-Point communication (`comm.send` / `comm.recv` with explicit MPI tags):
   Rank 0 sends rule configuration to every worker rank and collects ACK messages.
3. Synchronization (`comm.Barrier()`):
   Aligns all ranks before starting and after finishing the parallel timed region.
4. Collective Scatter (`comm.scatter`):
   Rank 0 partitions log records by `source_ip` (handling uneven sizes safely by
   padding empty chunks when unique IPs < communicator size) and scatters chunks.
5. Collective Gather (`comm.gather`):
   Collects structured worker reports and threat detections back at Rank 0.
6. Collective Reduce (`comm.reduce` with `MPI.SUM` and `MPI.MAX`):
   Aggregates total records processed, total threats detected, and critical-path
   maximum rank execution duration across all MPI ranks.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import time
from typing import Any, Dict, List

from mpi4py import MPI

from app.analysis.aggregator import (
    aggregate_detections,
    analyze_columnar_chunk,
    partition_columns_by_ip,
)
from app.analysis.parser import parse_log_file
from app.analysis.rules import sanitize_rule_config

TAG_CONFIG = 10
TAG_ACK = 11


def run_mpi_analysis(input_path: str, rules_dict: Dict[str, Any] | None, output_path: str) -> None:
    comm = MPI.COMM_WORLD
    rank = comm.Get_rank()
    size = comm.Get_size()
    pid = os.getpid()

    total_start = time.perf_counter()
    parse_elapsed_sec = 0.0
    chunk_elapsed_sec = 0.0
    parse_meta: Dict[str, Any] = {}
    chunks_payload: List[List[Dict[str, Any]]] | None = None
    rules = sanitize_rule_config(rules_dict)

    # ── Phase A: Rank 0 parses dataset & prepares IP-grouped columnar chunks ─
    if rank == 0:
        parse_start = time.perf_counter()
        df, parse_meta = parse_log_file(input_path, use_cache=False)
        parse_elapsed_sec = time.perf_counter() - parse_start

        chunk_start = time.perf_counter()
        chunks_payload = partition_columns_by_ip(df, size, allow_empty=True)
        chunk_elapsed_sec = time.perf_counter() - chunk_start

    # ── Phase B: Point-to-Point communication (send / recv with tags) ────────
    if rank == 0:
        p2p_acks = []
        for dest_rank in range(1, size):
            comm.send({"rules": rules, "source_rank": 0}, dest=dest_rank, tag=TAG_CONFIG)
        for src_rank in range(1, size):
            ack = comm.recv(source=src_rank, tag=TAG_ACK)
            p2p_acks.append(ack)
    else:
        cfg_msg = comm.recv(source=0, tag=TAG_CONFIG)
        rules = sanitize_rule_config(cfg_msg.get("rules"))
        comm.send({"rank": rank, "pid": pid, "ready": True}, dest=0, tag=TAG_ACK)

    # ── Phase C: Barrier synchronization before timed Scatter + Compute ──────
    comm.Barrier()
    parallel_start = time.perf_counter()

    # ── Phase D: Collective Scatter — distribute chunks to every MPI rank ────
    local_chunk: Dict[str, Any] = comm.scatter(chunks_payload, root=0)

    # ── Phase E: Independent local threat detection on each rank ─────────────
    compute_start = time.perf_counter()
    local_detections = analyze_columnar_chunk(local_chunk, rules)
    local_compute_ms = (time.perf_counter() - compute_start) * 1000.0

    local_record_count = int(local_chunk.get("record_count", 0))
    local_threat_count = int(len(local_detections))

    local_report = {
        "worker_id": f"RANK-{rank:02d}",
        "label": f"MPI Rank {rank:02d}",
        "rank": rank,
        "pid": pid,
        "mode": "mpi",
        "status": "COMPLETED",
        "tasks_assigned": 1,
        "tasks_completed": 1,
        "records_processed": local_record_count,
        "threats_detected": local_threat_count,
        "processing_ms": round(local_compute_ms, 3),
        "bytes_sent": 0,
        "bytes_received": 0,
        "error": None,
        "detections": local_detections,
    }

    # ── Phase F: Collective Gather — collect all detections & reports ────────
    gathered_reports = comm.gather(local_report, root=0)

    # ── Phase G: Collective Reduce — aggregate metrics across ranks ──────────
    reduced_total_records = comm.reduce(local_record_count, op=MPI.SUM, root=0)
    reduced_total_threats = comm.reduce(local_threat_count, op=MPI.SUM, root=0)
    reduced_max_compute_ms = comm.reduce(local_compute_ms, op=MPI.MAX, root=0)

    # ── Phase H: Final Barrier synchronization ───────────────────────────────
    comm.Barrier()
    parallel_elapsed_sec = time.perf_counter() - parallel_start
    total_elapsed_sec = time.perf_counter() - total_start

    # Rank 0 writes final unified JSON output file
    if rank == 0 and gathered_reports is not None:
        all_detections = aggregate_detections(
            [rep["detections"] for rep in gathered_reports]
        )
        public_reports = [
            {k: v for k, v in rep.items() if k != "detections"}
            for rep in gathered_reports
        ]
        output = {
            "mpi_size": size,
            "mpi_version": ".".join(str(v) for v in MPI.Get_version()),
            "rules_applied": rules,
            "parse_meta": parse_meta,
            "parse_elapsed_sec": round(parse_elapsed_sec, 6),
            "chunk_elapsed_sec": round(chunk_elapsed_sec, 6),
            "parallel_elapsed_sec": round(parallel_elapsed_sec, 6),
            "total_elapsed_sec": round(total_elapsed_sec, 6),
            "reduced_stats": {
                "total_records": int(reduced_total_records),
                "total_threats": int(reduced_total_threats),
                "max_rank_compute_ms": round(float(reduced_max_compute_ms), 3),
            },
            "p2p_acks": p2p_acks,
            "primitives_demonstrated": [
                "MPI.COMM_WORLD",
                "Point-to-Point send/recv",
                "Barrier",
                "Scatter",
                "Gather",
                "Reduce (SUM, MAX)",
            ],
            "workers": public_reports,
            "threats": all_detections,
        }
        Path(output_path).write_text(json.dumps(output), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="CYBERGRID MPI Distributed Log Analyzer")
    parser.add_argument("--input", required=True, help="Path to CSV or TXT security log file")
    parser.add_argument("--rules", default="{}", help="JSON-encoded rule configuration")
    parser.add_argument("--output", required=True, help="Output JSON path written by Rank 0")
    args = parser.parse_args()

    try:
        rules_dict = json.loads(args.rules) if args.rules else {}
    except json.JSONDecodeError:
        rules_dict = {}

    run_mpi_analysis(args.input, rules_dict, args.output)


if __name__ == "__main__":
    main()
