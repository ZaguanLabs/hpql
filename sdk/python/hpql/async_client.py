"""Asyncio Python client for `hpqld`."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
import json
import ssl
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


class AsyncHpqlClient:
    """Concurrency-safe asyncio `hpqld` client supporting Unix sockets, TLS 1.3, and opt-in TCP."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        server_version: str,
        session_id: int,
        database: str,
        io_timeout: float = 30.0,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._lock = asyncio.Lock()
        self._closed = False
        self._poisoned = False
        self._packed_search = False
        self._io_timeout = io_timeout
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
    async def connect(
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
    ) -> AsyncHpqlClient:
        if socket_path:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(socket_path), timeout=timeout
            )
        else:
            ssl_ctx: ssl.SSLContext | None = None
            if not insecure:
                ssl_ctx = ssl.create_default_context(cafile=ca_cert_path)
                ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host,
                    port,
                    ssl=ssl_ctx,
                    server_hostname=host if ssl_ctx else None,
                ),
                timeout=timeout,
            )

        try:
            writer.write(HANDSHAKE_PREAMBLE)
            writer.write(
                encode_json_frame(
                    0,
                    OP_AUTH_REQUEST,
                    {"username": username, "password": password, "database": database},
                )
            )
            await asyncio.wait_for(writer.drain(), timeout=timeout)

            _stream_id, opcode, payload = await asyncio.wait_for(
                cls._read_frame(reader), timeout=timeout
            )
            if opcode == OP_ERROR:
                err = json.loads(payload.decode("utf-8"))
                raise HpqlError(err.get("code", 500), err.get("message", "auth failed"))
            if opcode != OP_AUTH_OK:
                raise HpqlError(500, f"Unexpected auth opcode: {opcode}")

            ok = json.loads(payload.decode("utf-8"))
        except BaseException:
            writer.close()
            raise

        return cls(
            reader=reader,
            writer=writer,
            server_version=ok["server_version"],
            session_id=ok["session_id"],
            database=ok["database"],
            io_timeout=io_timeout,
        )

    async def __aenter__(self) -> AsyncHpqlClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _poison_locked(self) -> None:
        self._poisoned = True
        if not self._closed:
            self._closed = True
            self._writer.close()

    async def ping(self) -> None:
        async with self._lock:
            if self._closed or self._poisoned:
                raise HpqlError(503, "HPQL connection is closed or poisoned")
            nonce = b"\x01\x02\x03\x04\x05\x06\x07\x08"
            self._poisoned = True
            try:
                self._writer.write(encode_frame(0, OP_PING, nonce))
                await asyncio.wait_for(self._writer.drain(), timeout=self._io_timeout)
                stream_id, opcode, payload = await asyncio.wait_for(
                    self._read_frame(self._reader), timeout=self._io_timeout
                )
                if stream_id != 0 or opcode != OP_PONG or payload != nonce:
                    raise HpqlError(500, "Invalid Pong response")
                self._poisoned = False
            except BaseException:
                self._poison_locked()
                raise

    async def health(self, metrics: bool = False) -> dict[str, Any]:
        """Check server readiness; requesting metrics requires global ADMIN or METRICS."""
        async with self._lock:
            if self._closed or self._poisoned:
                raise HpqlError(503, "HPQL connection is closed or poisoned")
            self._poisoned = True
            try:
                self._writer.write(
                    encode_frame(0, OP_HEALTH, b"\x01" if metrics else b"")
                )
                await asyncio.wait_for(self._writer.drain(), timeout=self._io_timeout)
                stream_id, opcode, payload = await asyncio.wait_for(
                    self._read_frame(self._reader), timeout=self._io_timeout
                )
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

    async def bulk_insert(self, table: str, rows: Sequence[dict[str, Any]]) -> int:
        """Atomically bulk-insert rows into `table` in one transaction (`Opcode::BulkInsert`)."""
        async with self._lock:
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
                self._writer.write(frame)
                await asyncio.wait_for(self._writer.drain(), timeout=self._io_timeout)
                resp_stream_id, opcode, payload = await asyncio.wait_for(
                    self._read_frame(self._reader), timeout=self._io_timeout
                )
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

    async def query(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        async with self._lock:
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
                self._writer.write(frame)
                await asyncio.wait_for(self._writer.drain(), timeout=self._io_timeout)
                resp_stream_id, opcode, payload = await asyncio.wait_for(
                    self._read_frame(self._reader), timeout=self._io_timeout
                )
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

    async def search(
        self, table: str, request: dict[str, Any], *, packed: bool | None = None
    ) -> dict[str, Any]:
        """Run one typed SEARCH batch on the current session snapshot."""
        ident = validate_table_identifier(table)
        use_packed = self._packed_search if packed is None else packed
        payload = encode_search_request(request, use_packed)
        rows = await self.query_rows(f"SEARCH {ident} $request;", {"request": payload})
        result = rows[0]["result"]
        if isinstance(result, dict) and "packed_supported" in result:
            self._packed_search = bool(result["packed_supported"])
        return result

    async def estimate_search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        """Estimate scope and page size from one input without scoring."""
        result = await self.search(
            table, dict(request, inputs=request["inputs"][:1], estimate_only=True)
        )
        return dict(result["estimate"], boundary=result["boundary"])

    async def changes(
        self, table: str, request: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Read one page from the table's ordered change feed (`CHANGES`)."""
        ident = validate_table_identifier(table)
        rows = await self.query_rows(
            f"CHANGES {ident} $request;", {"request": request or {}}
        )
        return rows[0]["result"]

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncHpqlClient]:
        """Execute statements inside an explicit transaction with automatic rollback on error."""
        await self.query("BEGIN;")
        try:
            yield self
            await self.query("COMMIT;")
        except BaseException:
            if not self.is_broken:
                try:
                    await self.query("ROLLBACK;")
                except BaseException:
                    async with self._lock:
                        self._poison_locked()
            raise

    @asynccontextmanager
    async def savepoint(self, name: str) -> AsyncIterator[AsyncHpqlClient]:
        """Execute statements inside a named savepoint, releasing on success or rolling back on error."""
        ident = validate_table_identifier(name)
        await self.query(f"SAVEPOINT {ident};")
        try:
            yield self
            await self.query(f"RELEASE SAVEPOINT {ident};")
        except BaseException:
            if not self.is_broken:
                try:
                    await self.query(f"ROLLBACK TO SAVEPOINT {ident};")
                except BaseException:
                    async with self._lock:
                        self._poison_locked()
            raise

    async def query_rows(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        res = await self.query(statement, params)
        if res["kind"] != "rows":
            raise HpqlError(500, f"Expected rows result, got {res['kind']}")
        return res["rows"]

    async def close(self) -> None:
        async with self._lock:
            if self._closed:
                return
            if not self._poisoned:
                try:
                    self._writer.write(encode_frame(0, OP_CLOSE, b""))
                    await asyncio.wait_for(self._writer.drain(), timeout=1.0)
                except (OSError, asyncio.TimeoutError):
                    pass
            self._closed = True
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except OSError:
                pass

    @staticmethod
    async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
        chunks = bytearray()
        remaining = n
        while remaining > 0:
            part = await reader.readexactly(min(remaining, READ_CHUNK_SIZE))
            chunks.extend(part)
            remaining -= len(part)
        return bytes(chunks)

    @classmethod
    async def _read_frame(cls, reader: asyncio.StreamReader) -> tuple[int, int, bytes]:
        header = await reader.readexactly(FRAME_HEADER_LEN)
        payload_len, stream_id, opcode, _flags = decode_header(header)
        if payload_len > MAX_PAYLOAD_LEN:
            raise HpqlError(
                413, f"HPQL frame payload {payload_len} exceeds limit {MAX_PAYLOAD_LEN}"
            )
        payload = await cls._read_exact(reader, payload_len) if payload_len > 0 else b""
        return stream_id, opcode, payload


class AsyncHpqlPool:
    """Concurrency-safe asyncio connection pool for `hpqld`."""

    def __init__(self, *, max_connections: int = 10, **connect_kwargs: Any) -> None:
        self._connect_kwargs = connect_kwargs
        self._max_connections = max(1, max_connections)
        self._cond = asyncio.Condition()
        self._idle: list[AsyncHpqlClient] = []
        self._active = 0
        self._closed = False

    async def __aenter__(self) -> AsyncHpqlPool:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def _acquire(self) -> AsyncHpqlClient:
        async with self._cond:
            while True:
                if self._closed:
                    raise HpqlError(503, "HPQL pool is closed")
                while self._idle:
                    client = self._idle.pop()
                    if client.is_broken:
                        self._active = max(0, self._active - 1)
                        await client.close()
                        continue
                    return client
                if self._active < self._max_connections:
                    self._active += 1
                    break
                await self._cond.wait()
        try:
            client = await AsyncHpqlClient.connect(**self._connect_kwargs)
        except BaseException:
            async with self._cond:
                self._active = max(0, self._active - 1)
                self._cond.notify()
            raise
        async with self._cond:
            if self._closed:
                self._active = max(0, self._active - 1)
                await client.close()
                self._cond.notify_all()
                raise HpqlError(503, "HPQL pool is closed")
        return client

    async def _release(self, client: AsyncHpqlClient, broken: bool = False) -> None:
        async with self._cond:
            if self._closed or broken or client.is_broken:
                self._active = max(0, self._active - 1)
                await client.close()
            else:
                self._idle.append(client)
            self._cond.notify()

    async def _call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        client = await self._acquire()
        broken = False
        try:
            return await fn(client, *args, **kwargs)
        except BaseException as exc:
            broken = not isinstance(exc, HpqlError) or client.is_broken
            raise
        finally:
            await self._release(client, broken)

    async def query(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return await self._call(AsyncHpqlClient.query, statement, params)

    async def query_rows(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        return await self._call(AsyncHpqlClient.query_rows, statement, params)

    async def health(self, metrics: bool = False) -> dict[str, Any]:
        return await self._call(AsyncHpqlClient.health, metrics)

    async def bulk_insert(self, table: str, rows: Sequence[dict[str, Any]]) -> int:
        return await self._call(AsyncHpqlClient.bulk_insert, table, rows)

    async def search(
        self, table: str, request: dict[str, Any], *, packed: bool | None = None
    ) -> dict[str, Any]:
        return await self._call(AsyncHpqlClient.search, table, request, packed=packed)

    async def estimate_search(
        self, table: str, request: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._call(AsyncHpqlClient.estimate_search, table, request)

    async def changes(
        self, table: str, request: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return await self._call(AsyncHpqlClient.changes, table, request)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncHpqlClient]:
        client = await self._acquire()
        broken = False
        try:
            async with client.transaction():
                yield client
        except BaseException:
            broken = client.is_broken
            raise
        finally:
            await self._release(client, broken)

    async def close(self) -> None:
        async with self._cond:
            self._closed = True
            idle = list(self._idle)
            self._idle.clear()
            self._active = 0
            self._cond.notify_all()
        for client in idle:
            await client.close()
