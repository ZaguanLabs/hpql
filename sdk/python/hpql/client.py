"""Synchronous Python client for `hpqld`."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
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
    OP_BULK_INSERT,
    OP_CLOSE,
    OP_ERROR,
    OP_HEALTH,
    OP_HEALTH_STATUS,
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
    encode_search_request,
    hydrate_response,
    validate_table_identifier,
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
        self._packed_search = False
        self._next_stream_id = 1
        self.server_version = server_version
        self.session_id = session_id
        self.database = database

    @property
    def is_broken(self) -> bool:
        return self._closed or self._poisoned

    @property
    def supports_packed_search(self) -> bool:
        return self._packed_search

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
        io_timeout: float = 30.0,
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
            sock.settimeout(io_timeout)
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

    def health(self, metrics: bool = False) -> dict[str, Any]:
        """Check server readiness; requesting metrics requires global ADMIN or METRICS."""
        with self._lock:
            if self._closed or self._poisoned:
                raise HpqlError(503, "HPQL connection is closed or poisoned")
            self._poisoned = True
            try:
                self._sock.sendall(
                    encode_frame(0, OP_HEALTH, b"\x01" if metrics else b"")
                )
                stream_id, opcode, payload = self._read_frame(self._sock)
            except BaseException:
                self._poison_locked()
                raise
            if stream_id != 0:
                self._poison_locked()
                raise HpqlError(500, f"Unexpected health stream id: {stream_id}")
            if opcode == OP_ERROR:
                self._poisoned = False
                err = json.loads(payload.decode("utf-8"))
                raise HpqlError(
                    err.get("code", 500),
                    err.get("message", "health failed"),
                    err.get("limit_kind"),
                )
            if opcode != OP_HEALTH_STATUS:
                self._poison_locked()
                raise HpqlError(500, f"Unexpected health opcode: {opcode}")
            self._poisoned = False
            return json.loads(payload.decode("utf-8"))

    def bulk_insert(self, table: str, rows: Sequence[dict[str, Any]]) -> int:
        """Atomically bulk-insert rows into `table` in one transaction (`Opcode::BulkInsert`)."""
        with self._lock:
            if self._closed or self._poisoned:
                raise HpqlError(503, "HPQL connection is closed or poisoned")
            stream_id = self._next_stream_id
            self._next_stream_id = ((self._next_stream_id + 1) & 0xFFFFFFFF) or 1
            encoded_rows = [
                {k: encode_param(v) for k, v in row.items()} for row in rows
            ]
            frame = encode_json_frame(
                stream_id,
                OP_BULK_INSERT,
                {"table": table, "rows": encoded_rows},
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
                raise HpqlError(
                    err.get("code", 500),
                    err.get("message", "bulk insert failed"),
                    err.get("limit_kind"),
                )
            if opcode != OP_RESULT_SET:
                self._poison_locked()
                raise HpqlError(500, f"Unexpected bulk insert opcode: {opcode}")
            self._poisoned = False
            res = hydrate_response(payload)
            return int(res.get("affected", 0)) if res.get("kind") == "rows" else 0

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

    def search(
        self, table: str, request: dict[str, Any], *, packed: bool | None = None
    ) -> dict[str, Any]:
        """Run one typed SEARCH batch on the current session snapshot."""
        ident = validate_table_identifier(table)
        use_packed = self._packed_search if packed is None else packed
        payload = encode_search_request(request, use_packed)
        rows = self.query_rows(f"SEARCH {ident} $request;", {"request": payload})
        result = rows[0]["result"]
        if isinstance(result, dict) and "packed_supported" in result:
            self._packed_search = bool(result["packed_supported"])
        return result

    def estimate_search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        """Estimate scope and page size from one input without scoring."""
        result = self.search(
            table, dict(request, inputs=request["inputs"][:1], estimate_only=True)
        )
        return dict(result["estimate"], boundary=result["boundary"])

    def changes(
        self, table: str, request: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Read one page from the table's ordered change feed (`CHANGES`)."""
        ident = validate_table_identifier(table)
        rows = self.query_rows(f"CHANGES {ident} $request;", {"request": request or {}})
        return rows[0]["result"]

    @contextmanager
    def transaction(self) -> Iterator[HpqlClient]:
        """Execute statements inside an explicit transaction with automatic rollback on error."""
        self.query("BEGIN;")
        try:
            yield self
            self.query("COMMIT;")
        except BaseException:
            if not self.is_broken:
                try:
                    self.query("ROLLBACK;")
                except BaseException:
                    with self._lock:
                        self._poison_locked()
            raise

    @contextmanager
    def savepoint(self, name: str) -> Iterator[HpqlClient]:
        """Execute statements inside a named savepoint, releasing on success or rolling back on error."""
        ident = validate_table_identifier(name)
        self.query(f"SAVEPOINT {ident};")
        try:
            yield self
            self.query(f"RELEASE SAVEPOINT {ident};")
        except BaseException:
            if not self.is_broken:
                try:
                    self.query(f"ROLLBACK TO SAVEPOINT {ident};")
                except BaseException:
                    with self._lock:
                        self._poison_locked()
            raise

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


class HpqlPool:
    """Thread-safe synchronous connection pool for `hpqld`."""

    def __init__(self, *, max_connections: int = 10, **connect_kwargs: Any) -> None:
        self._connect_kwargs = connect_kwargs
        self._max_connections = max(1, max_connections)
        self._cond = threading.Condition()
        self._idle: list[HpqlClient] = []
        self._active = 0
        self._closed = False

    def __enter__(self) -> HpqlPool:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _acquire(self) -> HpqlClient:
        with self._cond:
            while True:
                if self._closed:
                    raise HpqlError(503, "HPQL pool is closed")
                while self._idle:
                    client = self._idle.pop()
                    if client.is_broken:
                        self._active = max(0, self._active - 1)
                        client.close()
                        continue
                    return client
                if self._active < self._max_connections:
                    self._active += 1
                    break
                self._cond.wait()
        try:
            client = HpqlClient.connect(**self._connect_kwargs)
        except BaseException:
            with self._cond:
                self._active = max(0, self._active - 1)
                self._cond.notify()
            raise
        with self._cond:
            if self._closed:
                self._active = max(0, self._active - 1)
                client.close()
                self._cond.notify_all()
                raise HpqlError(503, "HPQL pool is closed")
        return client

    def _release(self, client: HpqlClient, broken: bool = False) -> None:
        with self._cond:
            if self._closed or broken or client.is_broken:
                self._active = max(0, self._active - 1)
                client.close()
            else:
                self._idle.append(client)
            self._cond.notify()

    def _call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        client = self._acquire()
        broken = False
        try:
            return fn(client, *args, **kwargs)
        except BaseException as exc:
            broken = not isinstance(exc, HpqlError) or client.is_broken
            raise
        finally:
            self._release(client, broken)

    def query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._call(HpqlClient.query, statement, params)

    def query_rows(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        return self._call(HpqlClient.query_rows, statement, params)

    def health(self, metrics: bool = False) -> dict[str, Any]:
        return self._call(HpqlClient.health, metrics)

    def bulk_insert(self, table: str, rows: Sequence[dict[str, Any]]) -> int:
        return self._call(HpqlClient.bulk_insert, table, rows)

    def search(
        self, table: str, request: dict[str, Any], *, packed: bool | None = None
    ) -> dict[str, Any]:
        return self._call(HpqlClient.search, table, request, packed=packed)

    def estimate_search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        return self._call(HpqlClient.estimate_search, table, request)

    def changes(
        self, table: str, request: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self._call(HpqlClient.changes, table, request)

    @contextmanager
    def transaction(self) -> Iterator[HpqlClient]:
        client = self._acquire()
        broken = False
        try:
            with client.transaction():
                yield client
        except BaseException:
            broken = client.is_broken
            raise
        finally:
            self._release(client, broken)

    def close(self) -> None:
        with self._cond:
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
            self._active = 0
            self._cond.notify_all()
        for client in idle:
            client.close()
