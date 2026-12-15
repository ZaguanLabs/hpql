"""Synchronous Python client for `hpqld`."""

from __future__ import annotations

import json
import socket
import ssl
from typing import Any

from .protocol import (
    FRAME_HEADER_LEN,
    HANDSHAKE_PREAMBLE,
    OP_AUTH_OK,
    OP_AUTH_REQUEST,
    OP_CLOSE,
    OP_ERROR,
    OP_PING,
    OP_PONG,
    OP_QUERY,
    OP_RESULT_SET,
    HpqlError,
    decode_header,
    encode_frame,
    encode_json_frame,
    encode_param,
    hydrate_response,
)


class HpqlClient:
    """Synchronous `hpqld` client supporting Unix sockets, TLS 1.3, and opt-in TCP."""

    def __init__(
        self,
        sock: socket.socket,
        server_version: str,
        session_id: int,
        database: str,
    ) -> None:
        self._sock = sock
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
            sock.settimeout(timeout)
            sock.connect(socket_path)
        else:
            raw = socket.create_connection((host, port), timeout=timeout)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if insecure:
                sock = raw
            else:
                ctx = ssl.create_default_context(cafile=ca_cert_path)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                sock = ctx.wrap_socket(raw, server_hostname=host)

        sock.sendall(HANDSHAKE_PREAMBLE)
        sock.sendall(
            encode_json_frame(
                0,
                OP_AUTH_REQUEST,
                {"username": username, "password": password, "database": database},
            )
        )

        opcode, payload = cls._read_frame(sock)
        if opcode == OP_ERROR:
            err = json.loads(payload.decode("utf-8"))
            sock.close()
            raise HpqlError(err.get("code", 500), err.get("message", "auth failed"))
        if opcode != OP_AUTH_OK:
            sock.close()
            raise HpqlError(500, f"Unexpected auth opcode: {opcode}")

        ok = json.loads(payload.decode("utf-8"))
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

    def ping(self) -> None:
        nonce = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        self._sock.sendall(encode_frame(0, OP_PING, nonce))
        opcode, payload = self._read_frame(self._sock)
        if opcode != OP_PONG or payload != nonce:
            raise HpqlError(500, "Invalid Pong response")

    def query(self, statement: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        stream_id = self._next_stream_id
        self._next_stream_id += 1
        encoded = {k: encode_param(v) for k, v in (params or {}).items()}
        self._sock.sendall(
            encode_json_frame(
                stream_id,
                OP_QUERY,
                {"tx_id": 0, "statement": statement, "params": encoded},
            )
        )
        opcode, payload = self._read_frame(self._sock)
        if opcode == OP_ERROR:
            err = json.loads(payload.decode("utf-8"))
            raise HpqlError(err.get("code", 500), err.get("message", "query failed"))
        if opcode != OP_RESULT_SET:
            raise HpqlError(500, f"Unexpected response opcode: {opcode}")
        return hydrate_response(payload)

    def query_rows(
        self, statement: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        res = self.query(statement, params)
        if res["kind"] != "rows":
            raise HpqlError(500, f"Expected rows result, got {res['kind']}")
        return res["rows"]

    def close(self) -> None:
        try:
            self._sock.sendall(encode_frame(0, OP_CLOSE, b""))
        except OSError:
            pass
        self._sock.close()

    @staticmethod
    def _read_exact(sock: socket.socket, n: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < n:
            part = sock.recv(n - len(chunks))
            if not part:
                raise HpqlError(500, "Unexpected EOF from hpqld")
            chunks.extend(part)
        return bytes(chunks)

    @classmethod
    def _read_frame(cls, sock: socket.socket) -> tuple[int, bytes]:
        header = cls._read_exact(sock, FRAME_HEADER_LEN)
        payload_len, _stream_id, opcode, _flags = decode_header(header)
        payload = cls._read_exact(sock, payload_len) if payload_len > 0 else b""
        return opcode, payload
