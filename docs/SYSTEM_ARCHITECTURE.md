# CYBERGRID — System Architecture

## 1. High-Level Overview
CYBERGRID is a modular, two-tier distributed cybersecurity log-analysis platform built for **COMP-460L (Parallel and Distributed Computing Lab)**:

- **Frontend (`frontend/`):** React 18 + Vite + Tailwind CSS + Recharts + Axios command-center SPA communicating with Flask over `/api/*`.
- **Backend (`backend/`):** Python 3.10+/3.11+ Flask REST API coordinating four distinct execution engines over a shared canonical log schema and rule-based detection core.

## 2. Master-Worker Architecture
```text
[ React Command Center ]
           │  HTTP / JSON (Axios, controlled polling)
           ▼
[ Flask REST API ] ──► [ MasterCoordinator (MASTER-00) ]
                             │  RLock + Queue + Event
                             │  LPT IP-Grouped Chunker
         ┌───────────────────┼───────────────────┬───────────────────┐
         ▼                   ▼                   ▼                   ▼
   [ Sequential ]   [ Multiprocessing ]   [ TCP / JSON-RPC ]    [ MPI mpi4py ]
   1 process        ProcessPoolExecutor   worker_server.py      mpiexec -n K
   (T_seq baseline) 2 / 4 / 6 OS procs    4-byte length frame   Scatter/Gather/Reduce
```

## 3. Data Flow & Invariants
1. **Ingestion (`parser.py`):** Accepts `.csv` and `.txt` (ISO/OpenSSH syslog, classic syslog, `key=value`), validates IPv4 addresses, normalizes timestamps, and sorts chronologically.
2. **Partitioning (`aggregator.py`):** Groups records by `source_ip` using Longest Processing Time (LPT) greedy bin-packing so no IP's sliding-window sequence is split across workers.
3. **Detection (`rules.py`):** Executes 4 deterministic, transparent rules (`BRUTE_FORCE_IP`, `RAPID_AUTH_FAILURE_WINDOW`, `SUSPICIOUS_LOGIN_FREQUENCY`, `SUCCESS_AFTER_FAILURES`).
4. **Aggregation & Verification:** Merges worker detections deterministically and computes a SHA-256 `result_signature` to prove cross-engine consistency.
