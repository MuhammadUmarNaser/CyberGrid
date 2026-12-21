"""Simple JSON-RPC mechanism built over length-prefixed TCP sockets.

Local Function Call vs CYBERGRID RPC Call:
- Local call: executes directly in the caller's address space, passing Python
  object references with nanosecond overhead and zero network failure modes.
- RPC call (`RPCClient.call`): serializes method name + params to JSON, frames
  them with a 4-byte length header, transmits over a TCP socket to a separate
  worker process (potentially on another host), validates & executes remotely,
  and deserializes the structured response — handling timeouts, connection
  failures, unknown methods, and request_id correlation explicitly.
"""

from __future__ import annotations

import socket
from typing import Any, Callable, Dict, Tuple
import uuid

from app.distributed.protocol import (
    ProtocolError,
    build_message,
    recv_message,
    send_message,
)


class RPCError(RuntimeError):
    """Raised when a remote RPC invocation fails or returns an error status."""


class RPCDispatcher:
    """Validates and dispatches incoming JSON-RPC method requests on a worker."""

    def __init__(self, worker_id: str) -> None:
        self.worker_id = worker_id
        self._methods: Dict[str, Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = {}

    def register(
        self,
        name: str,
        handler: Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]],
    ) -> None:
        """Register an allowed RPC method name and handler function."""
        self._methods[name] = handler

    def dispatch(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Validate envelope, execute requested RPC method, and build safe response."""
        request_id = str(request.get("request_id") or f"REQ-{uuid.uuid4().hex[:8]}")
        task_id = request.get("task_id")
        action = str(request.get("action") or "").strip()
        payload = request.get("payload")

        if not action:
            return build_message(
                request_id=request_id,
                task_id=task_id,
                worker_id=self.worker_id,
                action="error",
                status="ERROR",
                error="Missing required field 'action' (RPC method name).",
            )

        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            return build_message(
                request_id=request_id,
                task_id=task_id,
                worker_id=self.worker_id,
                action=action,
                status="ERROR",
                error="RPC field 'payload' must be a JSON object.",
            )

        handler = self._methods.get(action)
        if handler is None:
            return build_message(
                request_id=request_id,
                task_id=task_id,
                worker_id=self.worker_id,
                action=action,
                status="ERROR",
                error=f"Unknown RPC method '{action}'. Allowed: {sorted(self._methods.keys())}",
            )

        try:
            result = handler(payload, request)
            return build_message(
                request_id=request_id,
                task_id=task_id,
                worker_id=self.worker_id,
                action=action,
                payload=result,
                status="OK",
            )
        except ValueError as exc:
            return build_message(
                request_id=request_id,
                task_id=task_id,
                worker_id=self.worker_id,
                action=action,
                status="ERROR",
                error=f"Invalid arguments for '{action}': {exc}",
            )
        except Exception as exc:
            return build_message(
                request_id=request_id,
                task_id=task_id,
                worker_id=self.worker_id,
                action=action,
                status="ERROR",
                error=f"RPC execution error in '{action}': {exc}",
            )


class RPCClient:
    """TCP-backed JSON-RPC client used by the Master Coordinator."""

    def __init__(self, host: str, port: int, timeout: float = 30.0) -> None:
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)

    def call(
        self,
        action: str,
        payload: Dict[str, Any] | None = None,
        *,
        task_id: str | None = None,
        request_id: str | None = None,
        connect_timeout: float = 5.0,
    ) -> Tuple[Dict[str, Any], int, int]:
        """Execute a remote RPC call over TCP and return `(response, bytes_sent, bytes_recv)`."""
        req_id = request_id or f"RPC-{uuid.uuid4().hex[:8].upper()}"
        envelope = build_message(
            request_id=req_id,
            task_id=task_id,
            worker_id="MASTER-00",
            action=action,
            payload=payload or {},
            status="REQUEST",
        )

        try:
            with socket.create_connection((self.host, self.port), timeout=connect_timeout) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.settimeout(self.timeout)
                bytes_sent = send_message(sock, envelope)
                response, bytes_recv = recv_message(sock, timeout=self.timeout)
        except socket.timeout as exc:
            raise RPCError(
                f"RPC timeout calling '{action}' on {self.host}:{self.port} after {self.timeout}s"
            ) from exc
        except (OSError, ProtocolError) as exc:
            raise RPCError(
                f"TCP/RPC error calling '{action}' on {self.host}:{self.port}: {exc}"
            ) from exc

        if response.get("request_id") != req_id:
            raise RPCError(
                f"Mismatched RPC request_id (expected {req_id}, got {response.get('request_id')})."
            )
        if response.get("status") != "OK":
            raise RPCError(response.get("error") or f"Remote RPC '{action}' failed.")

        return response, bytes_sent, bytes_recv
