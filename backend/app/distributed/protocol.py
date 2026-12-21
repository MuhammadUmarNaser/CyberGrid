"""Length-prefixed JSON framing protocol for TCP socket communication.

Why framing matters in TCP:
TCP is a byte stream — NOT a message stream. A single `send()` on the master
may arrive split across multiple `recv()` calls, or two back-to-back messages
may arrive merged in one `recv()` buffer.

Protocol format:
    [ 4-byte unsigned big-endian integer: payload length N ] [ N bytes UTF-8 JSON ]

Security note:
Strictly uses JSON serialization — NEVER Python `pickle`, which allows
arbitrary code execution during untrusted deserialization.
"""

from __future__ import annotations

import json
import socket
import struct
from typing import Any, Dict, Tuple

HEADER_STRUCT = struct.Struct("!I")
HEADER_SIZE = HEADER_STRUCT.size
MAX_FRAME_BYTES = 50 * 1024 * 1024  # 50 MB safety cap


class ProtocolError(ValueError):
    """Raised when a TCP frame is malformed, truncated, or exceeds limits."""


def encode_frame(message: Dict[str, Any]) -> bytes:
    """Serialize a dict to length-prefixed UTF-8 JSON bytes."""
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ProtocolError(
            f"Message size ({len(body)} bytes) exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})."
        )
    return HEADER_STRUCT.pack(len(body)) + body


def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """Read exactly `num_bytes` from a TCP socket or raise ProtocolError on EOF."""
    buffer = bytearray()
    while len(buffer) < num_bytes:
        chunk = sock.recv(num_bytes - len(buffer))
        if not chunk:
            raise ProtocolError("Socket closed before full frame was received.")
        buffer.extend(chunk)
    return bytes(buffer)


def send_message(sock: socket.socket, message: Dict[str, Any]) -> int:
    """Send a single framed JSON message over TCP and return total bytes sent."""
    frame = encode_frame(message)
    sock.sendall(frame)
    return len(frame)


def recv_message(sock: socket.socket, timeout: float | None = None) -> Tuple[Dict[str, Any], int]:
    """Receive one framed JSON message and return `(message_dict, total_bytes_read)`."""
    previous_timeout = sock.gettimeout()
    if timeout is not None:
        sock.settimeout(timeout)
    try:
        header = _recv_exact(sock, HEADER_SIZE)
        (payload_len,) = HEADER_STRUCT.unpack(header)
        if payload_len <= 0 or payload_len > MAX_FRAME_BYTES:
            raise ProtocolError(f"Invalid frame payload length: {payload_len}")

        body = _recv_exact(sock, payload_len)
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError(f"Invalid JSON payload: {exc}") from exc

        if not isinstance(decoded, dict):
            raise ProtocolError("Protocol message must be a JSON object.")

        return decoded, HEADER_SIZE + payload_len
    finally:
        if timeout is not None:
            sock.settimeout(previous_timeout)


def build_message(
    *,
    request_id: str,
    action: str,
    worker_id: str = "MASTER-00",
    task_id: str | None = None,
    payload: Dict[str, Any] | None = None,
    status: str = "OK",
    error: str | None = None,
) -> Dict[str, Any]:
    """Construct a standard CYBERGRID JSON protocol envelope."""
    return {
        "request_id": request_id,
        "task_id": task_id,
        "worker_id": worker_id,
        "action": action,
        "payload": payload if payload is not None else {},
        "status": status,
        "error": error,
    }
