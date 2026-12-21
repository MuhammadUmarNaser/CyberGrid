# CYBERGRID — Development Log

## Project Information
- **Project**: CYBERGRID — Distributed Cybersecurity Log Analysis and Threat Detection System
- **Course**: Parallel and Distributed Computing Lab (COMP-460L)
- **Environment**: Windows 10/11, Python 3.10.11 (compatible with 3.11+), Node.js v24.15.0, React + Vite + Tailwind CSS

---

## Phase 1 — Foundation and Core Engine (COMPLETED)

### Completed Tasks
1. **Workspace Inspection & Architecture**
   - Inspected empty `CYBERGRID` workspace and verified local runtimes (Python 3.10.11, Node.js v24.15.0, `npm.cmd` 11.12.1).
   - Designed modular frontend/backend architecture cleanly separating Flask routes from analysis logic.

2. **Backend Foundation (`backend/`)**
   - `config.py`: Centralized configuration, file limits (25 MB), allowed extensions (`.csv`, `.txt`), CORS settings, and default rule thresholds. No secrets hardcoded.
   - `requirements.txt`: Minimal Phase 1 dependencies (`Flask`, `flask-cors`, `Werkzeug`, `pandas`, `numpy`, `pytest`). `mpi4py` noted separately for Phase 2.
   - `app/__init__.py`: Flask application factory with CORS, structured JSON error handlers, and automatic startup registration of bundled synthetic sample datasets.
   - `app/core/store.py`: Thread-safe (`threading.RLock`) in-memory registry for datasets and completed analysis runs.

3. **Log Parser & Normalizer (`app/analysis/parser.py`)**
   - Supports flexible CSV column aliasing (case-insensitive mapping to canonical schema).
   - Supports TXT formats: ISO-8601/OpenSSH syslog, classic syslog, and `key=value` structured lines.
   - Validates IPv4 addresses, normalizes timestamps and event/status tokens, tracks skipped lines and parsing duration.

4. **Rule-Based Threat Detection Engine (`app/analysis/rules.py`)**
   - Pure per-IP detection function (`detect_threats_for_ip_group`) designed for seamless Phase 2 worker partitioning across multiprocessing, TCP sockets, and MPI.
   - Implemented 4 transparent, deterministic rules (explicitly non-ML):
     - `BRUTE_FORCE_IP`
     - `RAPID_AUTH_FAILURE_WINDOW` (O(n) two-pointer sliding window)
     - `SUSPICIOUS_LOGIN_FREQUENCY`
     - `SUCCESS_AFTER_FAILURES`
   - Each detection records event type, source IP, severity, count, affected users, services, human-readable reason, time range, and up to 5 sample evidence events.

5. **Sequential Baseline Engine (`app/analysis/sequential.py`)**
   - Single-process deterministic baseline capturing exact `perf_counter()` execution time (`T_seq`), parse time, detection time, and throughput (`records / sec`).
   - Builds real time-bucketed activity timelines and top suspicious IP summaries.

6. **Synthetic Sample Datasets (`app/utils/sample_generator.py`)**
   - Deterministic generator (`seed=460`) using safe RFC 5737 test IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 1918 internal corporate IPs.
   - Bundled `sample_auth_logs.csv` and `sample_auth_logs.txt` containing normal traffic plus 6 injected attack scenarios (brute-force, rapid spray, low-and-slow, RDP burst, SSH & VPN compromise after failures).

7. **REST API (`app/routes/`)**
   - `GET /api/health`
   - `GET /api/system/info`
   - `GET /api/overview`
   - `GET /api/datasets`
   - `POST /api/datasets/upload`
   - `POST /api/datasets/generate-sample`
   - `POST /api/analyze`
   - `GET /api/analyses`, `GET /api/analyses/latest`, `GET /api/analyses/<id>`
   - `GET /api/analyses/<id>/threats` (filter by severity, event type, IP, keyword search)

8. **React Command-Center Frontend (`frontend/`)**
   - Built strictly with the CyberGrid industrial design system: deep black/charcoal grid background, neon lime accent (`#a3ff12`), emerald secondary, amber warning, red critical, monospaced technical typography, sharp rectangular panels, square status indicators, horizontal progress bars (zero circular gauges or circular nodes).
   - Live pages: `OverviewPage` and `LogAnalysisPage`, connected strictly to real Flask API responses.
   - Phase 2 & Phase 3 sidebar items cleanly marked with `P2`/`P3` tags and locked until implemented.

---

## Key Implementation Decisions
- **Per-IP Pure Detection Function**: `detect_threats_for_ip_group()` isolates detection logic per IP so Phase 2 can scatter IP groups or chunks across `multiprocessing`, TCP socket workers, and `mpi4py` ranks without duplicating rule code.
- **Exact Baseline Timing**: `sequential.py` uses `time.perf_counter()` separating parse and detection timings to establish an honest `T_seq` baseline for Phase 2 speedup and efficiency formulas.
- **Python 3.10 Compatibility**: Uses `from __future__ import annotations` and avoids Python 3.11-only stdlib modules so it runs smoothly on the detected Python 3.10.11 interpreter as well as 3.11+.

---

## Verification Results (Phase 1)
- **Backend tests (`pytest`)**: `6 passed in 11.96s` (`test_parse_csv_and_detect_all_rules`, `test_parse_txt_syslog_and_kv`, `test_parse_invalid_csv_raises`, `test_sequential_analysis_metrics`, `test_api_health_and_system_info`, `test_api_upload_analyze_and_filter_flow`).
- **Frontend build (`npm.cmd run build`)**: Built cleanly in `9.28s` (`2061` modules transformed, zero errors; `npm audit`: `0 vulnerabilities`).
- **Sample dataset smoke tests (actual measured values)**:
  - `sample_auth_logs.csv`: `2,534` records (`0` skipped), `17` threats (`11` Critical, `5` High, `1` Medium), `1111.76 ms`, `2,279.26 records/s`.
  - `sample_auth_logs.txt`: `814` records (`0` skipped), `17` threats (`11` Critical, `5` High, `1` Medium), `394.97 ms`, `2,060.91 records/s`.

---

## Remaining Work

### Phase 2 — Parallel and Distributed Computing (COMPLETED)

#### Completed Modules
- **Chunking & Aggregation (`app/analysis/aggregator.py`)**: LPT greedy bin-packing by `source_ip` (zero boundary loss, exact cross-engine consistency), JSON record serialization (no `pickle`), deterministic threat sorting, SHA-256 `result_signature`.
- **Master-Worker Coordinator & Synchronization (`app/core/coordinator.py`)**: `threading.RLock`, `queue.Queue`, `threading.Event` mutual exclusion (`409 Conflict`), lifecycle tracking (`IDLE -> PROCESSING -> COMPLETED / ERROR`).
- **Multiprocessing Engine (`app/workers/mp_engine.py`)**: `ProcessPoolExecutor` with configurable workers (2, 4, 6), real OS PIDs, isolated per-worker error handling, accurate `perf_counter()` timings.
- **TCP Socket Framing & JSON-RPC (`app/distributed/`)**: 4-byte length-prefixed UTF-8 JSON protocol (`protocol.py`), RPC dispatcher/client (`rpc.py`), standalone CLI worker server (`worker_server.py`), and master TCP coordinator (`socket_engine.py`) with auto-spawn or external endpoints, byte counters, latency, and fault isolation.
- **MPI Module (`app/mpi/`)**: Real `mpi4py` + MS-MPI (`mpiexec`) implementation (`mpi_job.py`, `mpi_runner.py`) demonstrating `COMM_WORLD`, point-to-point `send`/`recv`, `Barrier`, `Scatter`, `Gather`, and `Reduce` (`SUM`, `MAX`). Installed prebuilt `mpi4py-4.1.2` wheel in `backend/.venv`.
- **Benchmarking (`app/analysis/benchmark.py`)**: Fair cross-engine runner computing real Speedup, Efficiency, Throughput, and SHA-256 consistency checks.
- **Flask API (`app/routes/pdc.py`)**: Added `/api/analysis/sequential`, `/api/analysis/parallel`, `/api/analysis/distributed`, `/api/analysis/mpi`, `/api/benchmark/run`, `/api/workers`, `/api/workers/status`, `/api/performance` while preserving all Phase 1 routes.
- **React Dashboard**: Unlocked **Distributed Nodes** (`DistributedNodesPage.jsx`) and **Performance** (`PerformancePage.jsx`), added 4-mode selector & worker/rank count to `LogAnalysisPage.jsx`.

#### Verification Results (Phase 2)
- **Automated Tests (`pytest backend/tests -v`)**: `15 passed in 67.18s` (all 6 Phase 1 tests + all 9 Phase 2 tests including real `mpiexec` MPI test!).
- **Frontend Build (`npm.cmd --prefix frontend run build`)**: `built in 7.87s` (`2063` modules, zero errors).
- **20,134-Row Cross-Engine Benchmark (`benchmark_auth_logs_20k.csv`, all 6 modes `CONSISTENT: True`, `SKIPPED: []`)**:
  - Sequential (1): `10,809.50 ms` | `1.000x` | `100.0%` | `1,862.62 r/s` | `41 threats`
  - Multiprocessing (2): `14,246.73 ms` | `0.759x` | `37.94%` | `1,413.24 r/s` | `41 threats`
  - Multiprocessing (4): `12,806.16 ms` | `0.844x` | `21.10%` | `1,572.21 r/s` | `41 threats`
  - Multiprocessing (6): `21,777.53 ms` | `0.496x` | `8.27%` | `924.53 r/s` | `41 threats`
  - TCP/RPC (4): `24,152.11 ms` | `0.448x` | `11.19%` | `833.63 r/s` | `41 threats`
  - MPI (4 ranks): `26,048.29 ms` | `0.415x` | `10.37%` | `772.95 r/s` | `41 threats`
- **Analytical Note**: On this single 12-core laptop, serial CSV parsing (`~9–10s`), Windows process spawning, JSON serialization, TCP loopback, and `mpiexec` launch overhead dominate the compute phase (textbook Amdahl's Law & IPC overhead).

### Phase 3 — Advanced Dashboard, Visualization & Finalization (COMPLETED)

#### Completed Tasks
- **Backend Phase 3 Blueprint (`app/routes/phase3.py`, `app/core/store.py`, `app/routes/pdc.py`)**:
  - Added `/api/dashboard/summary` (live KPIs including critical threats, completed/failed jobs, active mode, worker summary).
  - Added `/api/threats` (filterable, sortable, paginated rule-based detections).
  - Added `/api/reports`, `/api/reports/<id>`, and `/api/reports/<id>/export` (real CSV report generation & download).
  - Added `/api/settings` (`GET` / `PUT` with input validation and zero secret exposure).
- **Frontend Phase 3 Command Center (`frontend/src/`)**:
  - Applied strict CyberGrid design palette (`#080B09`, `#101713`, `#131C16`, `#A3FF12`, `#00B86B`, `#FFB020`, `#FF4545`), collapsible sidebar, live clock & system status bar (`DashboardLayout.jsx`).
  - Built `ThreatIntelligencePage.jsx` (severity summary, rule categories, sortable/paginated table, detail drawer), `ReportsPage.jsx` (report list, preview, CSV export), and `SettingsPage.jsx` (API URL, default mode/workers, rule thresholds, non-sensitive app info).
  - Upgraded `OverviewPage.jsx` (6-card live KPI strip), `PerformancePage.jsx` (added 5th chart: Records Processed Per Worker), and `ThreatTable.jsx` (pagination).
- **Final Documentation (`docs/` & `README.md`)**:
  - Created `SYSTEM_ARCHITECTURE.md`, `API_DOCUMENTATION.md`, `INSTALLATION_GUIDE.md`, `TESTING_GUIDE.md`, and `DEMONSTRATION_GUIDE.md`.
- **Automated Tests (`backend/tests/test_phase1.py`, `test_phase2.py`, `test_phase3.py`) & Build**:
  - `pytest backend/tests -v`: `18 passed in 171.23s` (all Phase 1, Phase 2, and Phase 3 unit & integration tests, including live `mpiexec` MPI execution).
  - Frontend production build (`vite build`): `2066` modules, `built in 16.15s`, zero errors.
