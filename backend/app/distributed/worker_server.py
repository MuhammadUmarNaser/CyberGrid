"""Standalone TCP socket RPC worker server for CYBERGRID (Phase 2).

Run independently from a PowerShell terminal (even on a separate LAN machine):
    python -m app.distributed.worker_server --host 127.0.0.1 --port 6101 --worker-id WORKER-01

Supported JSON-RPC actions:
    - ping          : Health & readiness check (returns worker_id, pid, status)
    - get_status    : Snapshot of tasks, records processed, errors, lifecycle state
    - analyze_chunk : Deserialize log records, run rule-based threat detection, return JSON
    - shutdown      : Gracefully stop the worker server loop
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
import socket
import threading
import time
from typing import Any, Dict

from app.analysis.aggregator import (
    analyze_chunk_dataframe,
    analyze_columnar_chunk,
    deserialize_chunk,
)
from app.analysis.rules import sanitize_rule_config
from app.distributed.protocol import ProtocolError, recv_message, send_message
from app.distributed.rpc import RPCDispatcher


class CyberGridWorkerServer:
    """Independent TCP socket worker exposing threat-analysis RPC methods."""

    def __init__(self, host: str, port: int, worker_id: str) -> None:
        self.host = host
        self.port = int(port)
        self.worker_id = worker_id
        self.pid = os.getpid()
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._server_socket: socket.socket | None = None

        self._state: Dict[str, Any] = {
            "worker_id": self.worker_id,
            "pid": self.pid,
            "host": self.host,
            "port": self.port,
            "status": "IDLE",
            "tasks_assigned": 0,
            "tasks_completed": 0,
            "records_processed": 0,
            "threats_detected": 0,
            "processing_ms": 0.0,
            "error": None,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }

        self.dispatcher = RPCDispatcher(worker_id=self.worker_id)
        self.dispatcher.register("ping", self._handle_ping)
        self.dispatcher.register("get_status", self._handle_get_status)
        self.dispatcher.register("analyze_chunk", self._handle_analyze_chunk)
        self.dispatcher.register("shutdown", self._handle_shutdown)

    def _handle_ping(self, _payload: Dict[str, Any], _req: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            return {
                "alive": True,
                "worker_id": self.worker_id,
                "pid": self.pid,
                "status": self._state["status"],
                "endpoint": f"{self.host}:{self.port}",
            }

    def _handle_get_status(self, _payload: Dict[str, Any], _req: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            return dict(self._state)

    def _handle_shutdown(self, _payload: Dict[str, Any], _req: Dict[str, Any]) -> Dict[str, Any]:
        self._stop_event.set()
        return {"stopping": True, "worker_id": self.worker_id}

    def _handle_analyze_chunk(
        self,
        payload: Dict[str, Any],
        request: Dict[str, Any],
    ) -> Dict[str, Any]:
        chunk_payload = payload.get("chunk")
        records = payload.get("records")
        if chunk_payload is None and not isinstance(records, list):
            raise ValueError("'records' must be a list of log record dicts (or 'chunk' columnar object).")
        rules = sanitize_rule_config(payload.get("rules"))
        task_id = request.get("task_id")

        with self._lock:
            self._state["status"] = "PROCESSING"
            self._state["tasks_assigned"] += 1
            self._state["error"] = None

        start = time.perf_counter()
        try:
            if isinstance(chunk_payload, dict):
                rec_count = int(chunk_payload.get("record_count", 0))
                detections = analyze_columnar_chunk(chunk_payload, rules)
            else:
                chunk_df = deserialize_chunk(records)
                rec_count = int(len(chunk_df))
                detections = analyze_chunk_dataframe(chunk_df, rules)
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            with self._lock:
                self._state["status"] = "COMPLETED"
                self._state["tasks_completed"] += 1
                self._state["records_processed"] += rec_count
                self._state["threats_detected"] += len(detections)
                self._state["processing_ms"] = round(elapsed_ms, 3)

            return {
                "worker_id": self.worker_id,
                "task_id": task_id,
                "pid": self.pid,
                "endpoint": f"{self.host}:{self.port}",
                "status": "COMPLETED",
                "records_processed": rec_count,
                "threats_detected": int(len(detections)),
                "processing_ms": round(elapsed_ms, 3),
                "detections": detections,
            }
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            with self._lock:
                self._state["status"] = "ERROR"
                self._state["error"] = str(exc)
                self._state["processing_ms"] = round(elapsed_ms, 3)
            raise

    def _serve_client(self, conn: socket.socket) -> None:
        with conn:
            try:
                request, _ = recv_message(conn, timeout=30.0)
                response = self.dispatcher.dispatch(request)
                send_message(conn, response)
            except (OSError, ProtocolError):
                # Safely drop broken/malformed client connections without crashing worker.
                return

    def serve_forever(self) -> None:
        """Bind TCP socket and accept framed JSON-RPC connections until shutdown."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        self.port = srv.getsockname()[1]
        with self._lock:
            self._state["port"] = self.port
        srv.listen(16)
        srv.settimeout(0.5)
        self._server_socket = srv

        print(
            f"[{self.worker_id}] TCP RPC worker listening on {self.host}:{self.port} (PID {self.pid})",
            flush=True,
        )

        try:
            while not self._stop_event.is_set():
                try:
                    conn, _addr = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                thread = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
                thread.start()
        finally:
            srv.close()
            self._server_socket = None


def main() -> None:
    parser = argparse.ArgumentParser(description="CYBERGRID TCP RPC Worker Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind IP address")
    parser.add_argument("--port", type=int, default=6101, help="TCP port to listen on")
    parser.add_argument("--worker-id", default="WORKER-01", help="Logical worker identifier")
    args = parser.parse_args()

    worker = CyberGridWorkerServer(host=args.host, port=args.port, worker_id=args.worker_id)
    try:
        worker.serve_forever()
    except KeyboardInterrupt:
        print(f"[{args.worker_id}] Shutting down worker server.", flush=True)


if __name__ == "__main__":
    main()
