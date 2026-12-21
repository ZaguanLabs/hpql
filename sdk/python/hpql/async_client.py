"""Asyncio Python client for `hpqld`."""

from __future__ import annotations

import asyncio
import json
import ssl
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
        self._io_timeout = io_timeout
        self._next_stream_id = 1
        self.server_version = server_version
        self.session_id = session_id
        self.database = database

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

    async def search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        """Run one typed SEARCH batch on the current session snapshot."""
        if not table.isascii() or not table.isidentifier() or len(table) > 128:
            raise ValueError("Invalid search table")
        rows = await self.query_rows(f"SEARCH `{table}` $request;", {"request": request})
        return rows[0]["result"]

    async def estimate_search(self, table: str, request: dict[str, Any]) -> dict[str, Any]:
        """Estimate scope and page size from one input without scoring."""
        result = await self.search(table, dict(request, inputs=request["inputs"][:1], estimate_only=True))
        return dict(result["estimate"], boundary=result["boundary"])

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
