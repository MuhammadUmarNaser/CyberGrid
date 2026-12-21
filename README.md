# CYBERGRID — Distributed Cybersecurity Log Analysis & Threat Detection System yomolopo

**Course:** Parallel and Distributed Computing Lab (COMP-460L)  
**Current Status:** Phase 3 + CyberGrid 2.0 Hybrid ML Extension — University Demonstration Release

CYBERGRID analyzes synthetic security authentication logs (`.csv` and `.txt`), partitions records safely by `source_ip`, executes rule-based threat detection across **four real execution engines** (Sequential, Multiprocessing, TCP/JSON-RPC, MPI via `mpi4py`), and delivers live worker telemetry, 5-chart performance comparisons, threat intelligence, and CSV report exports through a Flask REST API and React command-center dashboard.

> **Important Notes:**
> - The original deterministic rule-based detection and all existing PDC engines are preserved. CyberGrid 2.0 adds a separate hybrid ML analysis endpoint with Isolation Forest, Local Outlier Factor, and Random Forest.
> - All bundled sample/benchmark datasets are synthetic and use RFC 5737 test IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
> - Full documentation suite in `docs/`:
>   - [SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md)
>   - [PDC_CONCEPTS.md](docs/PDC_CONCEPTS.md)
  - [ML_ARCHITECTURE.md](docs/ML_ARCHITECTURE.md)
>   - [API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md)
>   - [INSTALLATION_GUIDE.md](docs/INSTALLATION_GUIDE.md)
>   - [TESTING_GUIDE.md](docs/TESTING_GUIDE.md)
>   - [DEMONSTRATION_GUIDE.md](docs/DEMONSTRATION_GUIDE.md)

---

## Project Structure (Phase 1 + Phase 2)

```text
CYBERGRID/
├── backend/
│   ├── app/
│   │   ├── analysis/
│   │   │   ├── parser.py           # CSV & TXT (syslog / key=value) parser & normalizer
│   │   │   ├── rules.py            # 4 configurable rule-based threat detection rules
│   │   │   ├── sequential.py       # Single-process baseline engine (T_seq)
│   │   │   ├── aggregator.py       # IP-grouped chunker, JSON serializer, SHA-256 consistency sig
│   │   │   └── benchmark.py        # Fair cross-engine benchmarking (Speedup/Efficiency/Throughput)
│   │   ├── core/
│   │   │   ├── store.py            # Thread-safe dataset, analysis, and benchmark registry
│   │   │   └── coordinator.py      # Master-Worker Coordinator (RLock, Queue, Event)
│   │   ├── workers/
│   │   │   └── mp_engine.py        # Parallel ProcessPoolExecutor engine (2, 4, 6 workers)
│   │   ├── distributed/
│   │   │   ├── protocol.py         # 4-byte length-prefixed UTF-8 JSON TCP framing (no pickle)
│   │   │   ├── rpc.py              # JSON-RPC dispatcher & client (timeouts, error safety)
│   │   │   ├── worker_server.py    # Standalone TCP RPC worker server (CLI runnable)
│   │   │   └── socket_engine.py    # Master TCP/RPC coordinator (auto-spawn or external workers)
│   │   ├── mpi/
│   │   │   ├── mpi_job.py          # mpi4py job: send/recv, Barrier, Scatter, Gather, Reduce
│   │   │   └── mpi_runner.py       # MPI availability probe & mpiexec subprocess launcher
│   │   ├── routes/
│   │   │   ├── health.py           # /api/health, /api/system/info
│   │   │   ├── analysis.py         # Upload, datasets, analyze, overview, threat filtering
│   │   │   └── pdc.py              # Phase 2 engines, benchmarking, workers, performance
│   │   └── utils/
│   │       └── sample_generator.py # Deterministic synthetic CSV & TXT log generator
│   ├── datasets/
│   │   ├── sample_auth_logs.csv        # 2,534 synthetic CSV records
│   │   ├── sample_auth_logs.txt        # 814 synthetic TXT syslog records
│   │   └── benchmark_auth_logs_20k.csv # 20,134 synthetic benchmark CSV records
│   ├── tests/
│   │   ├── test_phase1.py          # Phase 1 parser, rules, sequential & API tests
│   │   └── test_phase2.py          # Chunking, framing, RPC, MP, TCP, MPI & benchmark tests
│   ├── app.py
│   ├── config.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/             # StatCard, StatusBadge, ProgressBar, ActivityChart, ThreatTable
│   │   ├── layouts/                # DashboardLayout (Phase 2 tabs unlocked; P3 locked)
│   │   ├── pages/
│   │   │   ├── OverviewPage.jsx
│   │   │   ├── LogAnalysisPage.jsx # 4-mode selector + worker/rank count + rule config
│   │   │   ├── DistributedNodesPage.jsx # Master + rectangular worker cards + live polling
│   │   │   └── PerformancePage.jsx # Benchmark runner, 4 charts, consistency table
│   │   └── services/api.js
│   └── ...
├── docs/
│   ├── DEV_LOG.md
│   └── PDC_CONCEPTS.md
└── README.md
```

---

## CyberGrid 2.0 — Hybrid Machine Learning

The AI Intelligence page is available from the dashboard navigation. It runs three complementary models over IP-level behavioural features:

- **Isolation Forest:** unsupervised anomaly detection fitted to the selected dataset.
- **Local Outlier Factor:** local-density anomaly detection fitted to the selected dataset.
- **Random Forest:** supervised demonstration classifier trained on reproducible synthetic normal/attack feature profiles.

The Random Forest training profiles are synthetic and are **not externally validated ground-truth labels**. Treat its probability as a demonstration signal, not a validated production threat probability. Isolation Forest and LOF scores are dataset-relative; a flagged IP is an investigation lead, not proof of compromise.

New backend files:
- `backend/app/ml/feature_engineering.py`
- `backend/app/ml/models.py`
- `backend/app/routes/ml.py`

New API:
- `GET /api/ml/status`
- `POST /api/ml/analyze` with JSON `{ "dataset_id": "BENCH-CSV-20K", "contamination": 0.08 }`

The original Sequential, Multiprocessing, TCP/JSON-RPC and MPI rule-analysis endpoints remain intact. The ML endpoint is an additional analytics path in this release; the current TCP/RPC and MPI workers still execute the original rule-based pipeline. Do not describe the present release as distributed ML training. The PDC benchmark suite remains available for the existing rule-based engines.

## Windows PowerShell Setup & Run

### 1. Run Backend (Terminal 1)
```powershell
cd "backend"
.\.venv\Scripts\python.exe app.py
```
Starts on `http://127.0.0.1:5000`.

### 2. Run Frontend (Terminal 2)
```powershell
cd "frontend"
npm.cmd run dev
```
Open **`http://localhost:5173`** in your browser.

### 3. MPI Setup on Windows (`mpi4py` + MS-MPI)
1. Install **Microsoft MPI (`msmpisetup.exe`)** so `mpiexec.exe` is on `PATH`.
2. Install the prebuilt `mpi4py` wheel inside `backend\.venv`:
   ```powershell
   .\backend\.venv\Scripts\python.exe -m pip install "mpi4py>=4.0.0" --only-binary=:all:
   ```
3. Verify MPI directly:
   ```powershell
   mpiexec -n 4 .\backend\.venv\Scripts\python.exe -m app.mpi.mpi_job --input .\backend\datasets\sample_auth_logs.csv --output .\mpi_test.json
   ```
*(Note: If MPI is unavailable on a machine, CyberGrid detects it automatically, disables the MPI button in the UI with an explanation, and returns `503` on `/api/analysis/mpi` — it never silently substitutes multiprocessing.)*

### 4. Run Standalone TCP Socket Workers Manually (Optional Demo)
Open separate PowerShell terminals inside `backend`:
```powershell
.\.venv\Scripts\python.exe -m app.distributed.worker_server --host 127.0.0.1 --port 6101 --worker-id WORKER-01
.\.venv\Scripts\python.exe -m app.distributed.worker_server --host 127.0.0.1 --port 6102 --worker-id WORKER-02
```
*(When using the dashboard UI, CYBERGRID can also auto-spawn independent local TCP worker processes automatically on free ports and shut them down gracefully after completion.)*

### 5. Run Automated Tests (Phase 1 + Phase 2)
```powershell
cd "backend"
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Phase 2 REST API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/analysis/sequential` | Sequential single-process baseline (`T_seq`) |
| `POST` | `/api/analysis/parallel` | `ProcessPoolExecutor` multiprocessing (`workers`: 1–12) |
| `POST` | `/api/analysis/distributed` | Independent TCP socket workers + JSON-RPC (`workers` or custom `endpoints`) |
| `POST` | `/api/analysis/mpi` | Real `mpiexec -n <ranks>` execution via `mpi4py` (`503` if unavailable) |
| `POST` | `/api/benchmark/run` | Fair benchmark across Sequential, MP (2/4/6), TCP/RPC, and MPI |
| `GET` | `/api/workers` | Master Coordinator + worker nodes snapshot |
| `GET` | `/api/workers/status` | Live polling worker state & `job_active` flag |
| `GET` | `/api/performance` | Latest benchmark, history, and live `mpi_status` |

---

## Benchmark Formulas

- **Speedup** = `Sequential Execution Time / Parallel Execution Time`
- **Efficiency (%)** = `(Speedup / Number of Workers or Ranks) × 100`
- **Throughput** = `Processed Records / Execution Time (seconds)`

---

## Instructor Live Demonstration Guide

1. **System Health & Architecture:** Open `http://localhost:5173`. Show `API [ONLINE]`, `PHASE 2 / 3`, host CPU count, and `MPI: AVAILABLE` in the sidebar.
2. **Sequential vs Multiprocessing vs TCP/RPC vs MPI:** Go to **Log Analysis**, select `benchmark_auth_logs_20k.csv`, run **Sequential**, then **Multiprocessing (4)**, **TCP / JSON-RPC (4)**, and **MPI (4)**. Point out identical threat counts and SHA-256 consistency.
3. **Live Master-Worker Grid:** Open **Distributed Nodes**. Show the rectangular **Master Coordinator** panel, synchronization primitives (`RLock`, `queue.Queue`, `Event`), and rectangular **Worker 01–04** cards displaying real OS PIDs, endpoints (for TCP/RPC), records processed, duration, and TCP byte counters.
4. **Performance Benchmarking:** Open **Performance**, select `benchmark_auth_logs_20k.csv`, keep `2W / 4W / 6W`, `TCP/RPC (4)`, and `MPI (4)` enabled, and click **RUN BENCHMARK SUITE**. Walk through the 4 comparison charts, the **100% MATCH** consistency badge, and explain why local IPC/spawn overhead affects speedup on a single laptop.
5. **Standalone MPI CLI Demo:** Run `mpiexec -n 4` directly in PowerShell (command above) and inspect the output JSON showing `p2p_acks`, `reduced_stats`, and `primitives_demonstrated`.
6. **Automated Test Verification:** Run `pytest -v` in `backend/` to show framing fragmentation, RPC error handling, unreachable worker handling, cross-engine consistency, MPI, and API tests passing live.

---

## Troubleshooting

- **`mpi4py` fails to import:** Ensure Microsoft MPI runtime (`msmpisetup.exe`) is installed and `mpiexec` is in `PATH`.
- **`npm` blocked in PowerShell:** Use `npm.cmd` instead of `npm`.
- **`409 Conflict` when starting a job:** Another analysis/benchmark job is currently running; wait for completion (`MasterCoordinator` prevents conflicting concurrent jobs).
- **Small dataset shows `Speedup < 1.0`:** Expected on small CSVs (`< 5K` rows) because process spawn, JSON serialization, TCP socket overhead, and MPI startup dominate runtime. Test with `benchmark_auth_logs_20k.csv` for meaningful comparisons.


## CyberGrid 2.0 Performance Monitoring Upgrade

The Performance page now includes animated benchmark charts, historical benchmark time filters, per-worker processing-time visualization, point-in-time host CPU/RAM telemetry, and a measured hybrid-ML timing panel. Chart animation is presentation-only; chart data is obtained from backend measurements.

### Added API endpoints

- `GET /api/performance/resources` — point-in-time CPU and memory values from `psutil` (not a synthetic time series). The browser samples this endpoint every three seconds while the Performance page is open.
- `POST /api/performance/ml-benchmark` — runs the hybrid ML pipeline on a registered dataset and returns measured model timing values. Random Forest timing includes its synthetic demonstration-profile training and inference; it is not a production trained model.

Install the updated dependencies with `python -m pip install -r requirements.txt`.

### Measurement notes and limitations

- CPU/memory history is collected by the open dashboard session. It is not a persisted server-wide telemetry database.
- Historical filters apply to saved benchmark runs returned by the backend.
- Worker timing is displayed only when the worker coordinator has real per-worker timing values.
- MPI remains dependent on a compatible MPI runtime and `mpi4py` installation.
- The ML benchmark measures the existing hybrid ML pipeline. It does not claim that Isolation Forest, LOF, or Random Forest are independently distributed across MPI/TCP workers. Distributed ML model execution is not implemented by this UI/telemetry update.
