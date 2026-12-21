# CYBERGRID — PDC Concepts Technical Reference (COMP-460L)

This document explains exactly how each Parallel and Distributed Computing (PDC) concept is implemented inside CYBERGRID's working Python code.

---

## 1. Master-Worker Architecture
- **File:** `backend/app/core/coordinator.py`
- **Role:** `MASTER-00` receives an analysis request, parses and partitions logs into IP-preserving chunks, initializes worker slots, assigns tasks, tracks lifecycle transitions (`IDLE → PROCESSING → COMPLETED` or `ERROR`), collects results, and aggregates threats.
- **Data Partitioning (`backend/app/analysis/aggregator.py`):** Uses **Longest Processing Time (LPT) greedy bin-packing by `source_ip`**. Every record for a given IP stays inside one worker's chunk so sliding-window rules (`RAPID_AUTH_FAILURE_WINDOW`, `SUSPICIOUS_LOGIN_FREQUENCY`, `SUCCESS_AFTER_FAILURES`) never lose cross-chunk events. This guarantees **100% deterministic result consistency** across all four processing modes.

---

## 2. Parallel Processing (`multiprocessing`)
- **File:** `backend/app/workers/mp_engine.py`
- **Design Choice (`ProcessPoolExecutor` vs raw `multiprocessing.Pool`):**
  - `ProcessPoolExecutor` returns per-task `Future` objects, allowing isolated exception capture per worker without crashing the whole pool.
  - Context-manager cleanup prevents orphaned worker processes on Windows.
  - Windows uses the `spawn` start method; keeping `_mp_worker_task()` at module top level ensures safe pickling across spawned processes.
- **No Shared Mutable Memory:** Workers receive serialized record lists and return structured result dicts containing `worker_id`, real OS `pid`, `records_processed`, `threats_detected`, `processing_ms`, `status`, `error`, and `detections`.

---

## 3. TCP Socket Programming & Message Framing
- **File:** `backend/app/distributed/protocol.py`
- **Why Framing Is Required:** TCP is a **byte stream**, not a message stream. A single `sendall()` can arrive split across multiple `recv()` calls or merged with the next message.
- **Framing Protocol:** `[4-byte big-endian unsigned int: length N][N bytes UTF-8 JSON]` (`struct.Struct("!I")`).
- **Safety:** Strictly JSON serialization (**no Python `pickle`** across the network, avoiding arbitrary code execution risks) plus a 50 MB `MAX_FRAME_BYTES` guard.
- **Standalone Worker Server:** `backend/app/distributed/worker_server.py` binds a real TCP socket (`--host`, `--port`, `--worker-id`) and serves multiple requests concurrently using per-connection daemon threads.

---

## 4. Remote Procedure Call (RPC) Over TCP
- **File:** `backend/app/distributed/rpc.py`
- **Local Function Call vs CYBERGRID RPC Call:**
  | Aspect | Local Function Call | CYBERGRID RPC Call |
  | --- | --- | --- |
  | Address space | Same Python process & memory | Separate OS process (or remote LAN machine) |
  | Arguments | Direct Python object reference | Length-prefixed JSON over TCP |
  | Overhead | Nanoseconds | Serialization + TCP handshake + OS scheduling |
  | Failure modes | Python exceptions only | Connection refused, timeout, truncated frame, unknown method, mismatched `request_id` |
- **Registered Methods:** `ping`, `get_status`, `analyze_chunk`, `shutdown`. Unknown methods and invalid argument types are rejected safely without crashing the worker.

---

## 5. MPI Distributed Execution (`mpi4py`)
- **Files:** `backend/app/mpi/mpi_job.py`, `backend/app/mpi/mpi_runner.py`
- **Primitives Demonstrated:**
  1. `MPI.COMM_WORLD` initialization, `Get_rank()`, `Get_size()`.
  2. **Point-to-Point (`comm.send` / `comm.recv` with tags):** Rank 0 sends rule thresholds (`TAG_CONFIG = 10`) to each worker rank and receives readiness ACKs (`TAG_ACK = 11`).
  3. **Barrier (`comm.Barrier()`):** Synchronizes all ranks before starting and after finishing the timed parallel section.
  4. **Scatter (`comm.scatter`):** Distributes IP-grouped chunks evenly across ranks (pads empty chunks if unique IPs < communicator size so uneven datasets never fail).
  5. **Gather (`comm.gather`):** Collects all per-rank detections and telemetry back at Rank 0.
  6. **Reduce (`comm.reduce`):** Computes global `total_records` (`MPI.SUM`), `total_threats` (`MPI.SUM`), and critical-path `max_rank_compute_ms` (`MPI.MAX`).
- **Honest Fallback Policy:** If `mpiexec` or `mpi4py` is missing on a host, `mpi_runner.py` reports `available: False` and raises `MPIUnavailableError` — it **never** silently substitutes `multiprocessing`.

---

## 6. Synchronization Primitives
- **`threading.RLock`** (`coordinator.py`, `store.py`, `socket_engine.py`, `worker_server.py`): Protects shared worker state dictionaries, dataset/analysis registries, and TCP byte counters against race conditions during concurrent updates and REST status polling.
- **`queue.Queue`** (`socket_engine.py`): Thread-safe task dispatch queue between Master threads without mutating shared lists.
- **`threading.Event`** (`coordinator.py`, `worker_server.py`): Cleanly coordinates active-job mutual exclusion (`409 Conflict` when another job is already executing) and graceful server shutdown loops without busy-waiting or deadlocks.

---

## 7. Performance Evaluation Methodology
- **File:** `backend/app/analysis/benchmark.py`
- **Formulas:**
  - `Speedup = Sequential Execution Time / Parallel Execution Time`
  - `Efficiency (%) = (Speedup / Number of Workers or Ranks) × 100`
  - `Throughput = Processed Records / Execution Time (seconds)`
- **Timing Tool:** `time.perf_counter()` (high-resolution monotonic wall-clock timer).
- **Important Caveats for Single-Laptop Benchmarks:**
  - All local workers share the same physical CPU cores, cache hierarchy, and RAM bandwidth.
  - On small datasets (e.g., 2,500 rows), process-spawn, JSON serialization, TCP socket round-trips, and MPI launch overhead can outweigh compute savings, yielding `Speedup < 1.0`. Larger datasets (`20,000+` rows) amortize overhead better.
  - Worker pool counts (OS processes) and MPI rank counts (communicator size) are reported distinctly.
  - Every engine's output is verified against the Sequential baseline using a deterministic SHA-256 `result_signature` over sorted `(event_type, source_ip, severity, event_count)` tuples.
