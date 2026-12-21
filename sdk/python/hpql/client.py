"""Synchronous Python client for `hpqld`."""

from __future__ import annotations

import json
import socket
import ssl
import threading
from typing import Any

from .protocol import (
    FRAME_HEADER_LEN,
    HANDSHAKE_PREAMBLE,
    MAX_PAYLOAD_LEN,
    OP_AUTH_OK,
    OP_AUTH_REQUEST,
    OP_CLOSE,
    OP_ERROR,
    OP_PING,
    OP_PONG,
    OP_QUERY,
    OP_RESULT_SET,
    READ_CHUNK_SIZE,
    HpqlError,
    decode_header,
    encode_frame,
    encode_json_frame,
    encode_param,
    hydrate_response,
)


class HpqlClient:
    """Thread-safe synchronous `hpqld` client supporting Unix sockets, TLS 1.3, and opt-in TCP."""

    def __init__(
        self,
        sock: socket.socket,
        server_version: str,
        session_id: int,
        database: str,
    ) -> None:
        self._sock = sock
        self._lock = threading.Lock()
        self._closed = False
        self._poisoned = False
        self._next_stream_id = 1
        self.server_version = server_version
        self.session_id = session_id
        self.database = database

    @classmethod
    def connect(
        cls,
        *,
        username: str,
        password: str,
        database: str | None = None,
        socket_path: str | None = None,
        host: str = "127.0.0.1",
        port: int = 7432,
        insecure: bool = False,
        ca_cert_path: str | None = None,
        timeout: float = 5.0,
    ) -> HpqlClient:
        if socket_path:
            sock: socket.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(timeout)
                sock.connect(socket_path)
            except BaseException:
                sock.close()
                raise
        else:
            raw = socket.create_connection((host, port), timeout=timeout)
            try:
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if insecure:
                    sock = raw
                else:
                    ctx = ssl.create_default_context(cafile=ca_cert_path)
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                    sock = ctx.wrap_socket(raw, server_hostname=host)
            except BaseException:
                raw.close()
                raise

        try:
            sock.sendall(HANDSHAKE_PREAMBLE)
            sock.sendall(
                encode_json_frame(
                    0,
                    OP_AUTH_REQUEST,
                    {"username": username, "password": password, "database": database},
                )
            )

            _stream_id, opcode, payload = cls._read_frame(sock)
            if opcode == OP_ERROR:
                err = json.loads(payload.decode("utf-8"))
                raise HpqlError(err.get("code", 500), err.get("message", "auth failed"))
            if opcode != OP_AUTH_OK:
                raise HpqlError(500, f"Unexpected auth opcode: {opcode}")

            ok = json.loads(payload.decode("utf-8"))
        except BaseException:
            sock.close()
            raise

        return cls(
            sock=sock,
            server_version=ok["server_version"],
            session_id=ok["session_id"],
            database=ok["database"],
        )

    def __enter__(self) -> HpqlClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _poison_locked(self) -> None:
        self._poisoned = True
        if not self._closed:
            self._closed = True
            try:
                self._sock.close()
            except OSError:
                pass

    def ping(self) -> None:
        with self._lock:
            if self._closed or self._poisoned:
                raise HpqlError(503, "HPQL connection is closed or poisoned")
            nonce = b"\x01\x02\x03\x04\x05\x06\x07\x08"
            self._poisoned = True
            try:
                self._sock.sendall(encode_frame(0, OP_PING, nonce))
                stream_id, opcode, payload = self._read_frame(self._sock)
                if stream_id != 0 or opcode != OP_PONG or payload != nonce:
                    raise HpqlError(500, "Invalid Pong response")
                self._poisoned = False
            except BaseException:
                self._poison_locked()
                raise

    def query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            if self._closed or self._poisoned:
                raise HpqlError(503, "HPQL connection is closed or poisoned")
            stream_id = self._next_stream_id
            self._next_stream_id = ((self._next_stream_id + 1) & 0xFFFFFFFF) or 1
            encoded = {k: encode_param(v) for k, v in (params or {}).items()}
            frame = encode_json_frame(
                stream_id,
                OP_QUERY,
                {"tx_id": 0, "statement": statement, "params": encoded},
            )

            self._poisoned = True
            try:
                self._sock.sendall(frame)
                resp_stream_id, opcode, payload = self._read_frame(self._sock)
            except BaseException:
                self._poison_locked()
                raise

            if resp_stream_id != stream_id:
                self._poison_locked()
                raise HpqlError(
                    500,
                    f"Stream ID mismatch: expected {stream_id}, got {resp_stream_id}",
                )
            if opcode == OP_ERROR:
                self._poisoned = False
                err = json.loads(payload.decode("utf-8"))
                raise HpqlError(err.get("code", 500), err.get("message", "query failed"), err.get("limit_kind"))
            if opcode != OP_RESULT_SET:
                self._poison_locked()
                raise HpqlError(500, f"Unexpected response opcode: {opcode}")
            self._poisoned = False
            return hydrate_response(payload)

    def search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        """Run one typed SEARCH batch on the current session snapshot."""
        if not table.isascii() or not table.isidentifier() or len(table) > 128:
            raise ValueError("Invalid search table")
        rows = self.query_rows(f"SEARCH `{table}` $request;", {"request": request})
        return rows[0]["result"]

    def estimate_search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        """Estimate scope and page size from one input without scoring."""
        result = self.search(table, dict(request, inputs=request["inputs"][:1], estimate_only=True))
        return dict(result["estimate"], boundary=result["boundary"])

    def query_rows(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        res = self.query(statement, params)
        if res["kind"] != "rows":
            raise HpqlError(500, f"Expected rows result, got {res['kind']}")
        return res["rows"]

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            if not self._poisoned:
                try:
                    self._sock.sendall(encode_frame(0, OP_CLOSE, b""))
                except OSError:
                    pass
            self._closed = True
            self._sock.close()

    @staticmethod
    def _read_exact(sock: socket.socket, n: int) -> bytes:
        chunks = bytearray()
        remaining = n
        while remaining > 0:
            part = sock.recv(min(remaining, READ_CHUNK_SIZE))
            if not part:
                raise HpqlError(500, "Unexpected EOF from hpqld")
            chunks.extend(part)
            remaining -= len(part)
        return bytes(chunks)

    @classmethod
    def _read_frame(cls, sock: socket.socket) -> tuple[int, int, bytes]:
        header = cls._read_exact(sock, FRAME_HEADER_LEN)
        payload_len, stream_id, opcode, _flags = decode_header(header)
        if payload_len > MAX_PAYLOAD_LEN:
            raise HpqlError(
                413, f"HPQL frame payload {payload_len} exceeds limit {MAX_PAYLOAD_LEN}"
            )
        payload = cls._read_exact(sock, payload_len) if payload_len > 0 else b""
        return stream_id, opcode, payload
