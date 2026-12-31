"""Offline unit tests for Python SDK framing, codecs, concurrency, and cancellation hardening."""

from __future__ import annotations

import asyncio
from decimal import Decimal
import json
import socket
import struct
import sys
from pathlib import Path
import threading

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hpql.async_client import AsyncHpqlClient, AsyncHpqlPool
from hpql.client import HpqlClient, HpqlPool
from hpql.protocol import (
    FRAME_HEADER_FMT,
    HANDSHAKE_PREAMBLE,
    MAX_PAYLOAD_LEN,
    OP_AUTH_OK,
    OP_AUTH_REQUEST,
    OP_BULK_INSERT,
    OP_HEALTH,
    OP_HEALTH_STATUS,
    OP_QUERY,
    OP_RESULT_SET,
    HpqlError,
    decode_header,
    decode_value,
    encode_frame,
    encode_json_frame,
    encode_param,
    encode_search_request,
)


def test_oversized_frame_rejected_before_allocation() -> None:
    hdr = struct.pack(FRAME_HEADER_FMT, 0xFFFFFFFF, 1, OP_RESULT_SET, 0)
    with pytest.raises(HpqlError, match="exceeds limit"):
        decode_header(hdr)
    with pytest.raises(HpqlError, match="exceeds limit"):
        encode_frame(1, OP_QUERY, b"x" * (MAX_PAYLOAD_LEN + 1))


def test_decimal_and_int_codecs_preserve_precision() -> None:
    assert encode_param(Decimal("-123456789012345678.901234")) == {
        "Str": "-123456789012345678.901234"
    }
    assert decode_value(
        {"Decimal": {"mantissa": -123456789012345678901234, "scale": 6}}
    ) == Decimal("-123456789012345678.901234")
    # Empty list must encode as JSON, not VecF32.
    assert encode_param([]) == {"Json": "[]"}


def test_sync_client_poisons_on_timeout_and_stream_mismatch() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    def handle() -> None:
        conn, _ = srv.accept()
        try:
            assert conn.recv(8) == HANDSHAKE_PREAMBLE
            hdr = conn.recv(10)
            plen, _, opcode, _ = decode_header(hdr)
            assert opcode == OP_AUTH_REQUEST
            conn.recv(plen)
            conn.sendall(
                encode_json_frame(
                    0,
                    OP_AUTH_OK,
                    {"server_version": "test", "session_id": 1, "database": "default"},
                )
            )
            hdr = conn.recv(10)
            plen, stream_id, _, _ = decode_header(hdr)
            conn.recv(plen)
            # Send wrong stream_id to verify client poisons itself.
            conn.sendall(
                encode_json_frame(stream_id + 99, OP_RESULT_SET, {"Message": "WRONG"})
            )
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=handle, daemon=True)
    t.start()

    client = HpqlClient.connect(
        host="127.0.0.1", port=port, insecure=True, username="u", password="p", timeout=2.0
    )
    with pytest.raises(HpqlError, match="Stream ID mismatch"):
        client.query("SELECT 1;")
    with pytest.raises(HpqlError, match="poisoned"):
        client.query("SELECT 2;")
    client.close()
    t.join(timeout=2.0)


def test_async_client_cancellation_poisons_and_concurrent_queries_serialize() -> None:
    async def scenario() -> None:
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                assert await reader.readexactly(8) == HANDSHAKE_PREAMBLE
                hdr = await reader.readexactly(10)
                plen, _, _, _ = decode_header(hdr)
                await reader.readexactly(plen)
                writer.write(
                    encode_json_frame(
                        0,
                        OP_AUTH_OK,
                        {"server_version": "test", "session_id": 1, "database": "default"},
                    )
                )
                await writer.drain()
                while True:
                    hdr = await reader.readexactly(10)
                    plen, stream_id, opcode, _ = decode_header(hdr)
                    payload = await reader.readexactly(plen) if plen else b""
                    if opcode != OP_QUERY:
                        break
                    stmt = json.loads(payload.decode("utf-8"))["statement"]
                    if stmt == "SLOW":
                        await asyncio.sleep(5.0)
                    writer.write(
                        encode_json_frame(stream_id, OP_RESULT_SET, {"Message": stmt})
                    )
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        # 1. Concurrent queries serialize cleanly without swapping responses.
        client = await AsyncHpqlClient.connect(
            host="127.0.0.1", port=port, insecure=True, username="u", password="p"
        )
        r1, r2 = await asyncio.gather(client.query("Q1"), client.query("Q2"))
        assert r1 == {"kind": "message", "text": "Q1"}
        assert r2 == {"kind": "message", "text": "Q2"}
        await client.close()

        # 2. Cancelling a slow query poisons/closes the connection.
        client2 = await AsyncHpqlClient.connect(
            host="127.0.0.1",
            port=port,
            insecure=True,
            username="u",
            password="p",
            io_timeout=0.1,
        )
        with pytest.raises((asyncio.TimeoutError, TimeoutError)):
            await client2.query("SLOW")
        with pytest.raises(HpqlError, match="poisoned"):
            await client2.query("AFTER")
        await client2.close()

        server.close()
        await server.wait_closed()

    asyncio.run(scenario())


def test_packed_search_health_bulk_and_pools() -> None:
    packed = encode_search_request(
        {"column": "emb", "limit": 2, "inputs": [{"id": "a", "vector": [1.0, 0.0]}]},
        packed=True,
    )
    assert "packed_f32_le" in packed
    assert "vector" not in packed["inputs"][0]

    async def scenario() -> None:
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                assert await reader.readexactly(8) == HANDSHAKE_PREAMBLE
                hdr = await reader.readexactly(10)
                plen, _, _, _ = decode_header(hdr)
                await reader.readexactly(plen)
                writer.write(
                    encode_json_frame(
                        0,
                        OP_AUTH_OK,
                        {"server_version": "test", "session_id": 1, "database": "default"},
                    )
                )
                await writer.drain()
                while True:
                    hdr = await reader.readexactly(10)
                    plen, stream_id, opcode, _ = decode_header(hdr)
                    payload = await reader.readexactly(plen) if plen else b""
                    if opcode == OP_HEALTH:
                        want_metrics = payload == b"\x01"
                        body = {"ready": True, "version": "test"}
                        if want_metrics:
                            body["metrics"] = {"uptime_secs": 9}
                        writer.write(encode_json_frame(0, OP_HEALTH_STATUS, body))
                    elif opcode == OP_BULK_INSERT:
                        req = json.loads(payload.decode("utf-8"))
                        writer.write(
                            encode_json_frame(
                                stream_id,
                                OP_RESULT_SET,
                                {
                                    "Rows": {
                                        "columns": [],
                                        "rows": [],
                                        "next_cursor": None,
                                        "affected": len(req["rows"]),
                                    }
                                },
                            )
                        )
                    elif opcode == OP_QUERY:
                        stmt = json.loads(payload.decode("utf-8"))["statement"]
                        writer.write(
                            encode_json_frame(stream_id, OP_RESULT_SET, {"Message": stmt})
                        )
                    else:
                        break
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async with AsyncHpqlPool(
            max_connections=2,
            host="127.0.0.1",
            port=port,
            insecure=True,
            username="u",
            password="p",
        ) as apool:
            h = await apool.health(metrics=True)
            assert h["ready"] is True and h["metrics"]["uptime_secs"] == 9
            assert await apool.bulk_insert("t", [{"id": 1}, {"id": 2}]) == 2
            async with apool.transaction() as tx:
                res = await tx.query("PUT t {id: 3};")
                assert res == {"kind": "message", "text": "PUT t {id: 3};"}
                async with tx.savepoint("sp1"):
                    assert (await tx.query("PUT t {id: 4};"))["text"] == "PUT t {id: 4};"
                with pytest.raises(RuntimeError):
                    async with tx.savepoint("sp2"):
                        raise RuntimeError("boom")
                with pytest.raises(ValueError):
                    async with tx.savepoint("bad;name"):
                        pass

        # Exercise sync pool against the same event-loop mock server from a worker thread.
        def run_sync_pool() -> None:
            with HpqlPool(
                max_connections=2,
                host="127.0.0.1",
                port=port,
                insecure=True,
                username="u",
                password="p",
            ) as spool:
                assert spool.health()["ready"] is True
                assert spool.bulk_insert("t", [{"id": 10}]) == 1
                with spool.transaction() as tx:
                    assert tx.query("PUT t {id: 11};")["text"] == "PUT t {id: 11};"
                    with tx.savepoint("sp_sync"):
                        assert tx.query("PUT t {id: 12};")["text"] == "PUT t {id: 12};"
                    with pytest.raises(RuntimeError):
                        with tx.savepoint("sp_fail"):
                            raise RuntimeError("boom")

        await asyncio.to_thread(run_sync_pool)
        server.close()
        await server.wait_closed()

    asyncio.run(scenario())


def test_python_pools_clean_up_and_evict_on_commit_503() -> None:
    """A 503 on COMMIT must ROLLBACK (or poison & evict if ROLLBACK fails) before pool reuse."""

    async def scenario() -> None:
        conn_counter = 0
        fail_rollback = False
        per_conn_stmts: dict[int, list[str]] = {}

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal conn_counter
            conn_counter += 1
            cid = conn_counter
            per_conn_stmts[cid] = []
            try:
                assert await reader.readexactly(8) == HANDSHAKE_PREAMBLE
                hdr = await reader.readexactly(10)
                plen, _, _, _ = decode_header(hdr)
                await reader.readexactly(plen)
                writer.write(
                    encode_json_frame(
                        0,
                        OP_AUTH_OK,
                        {"server_version": "test", "session_id": cid, "database": "default"},
                    )
                )
                await writer.drain()
                while True:
                    hdr = await reader.readexactly(10)
                    plen, stream_id, opcode, _ = decode_header(hdr)
                    payload = await reader.readexactly(plen) if plen else b""
                    if opcode != OP_QUERY:
                        break
                    stmt = json.loads(payload.decode("utf-8"))["statement"]
                    per_conn_stmts[cid].append(stmt)
                    if stmt == "COMMIT;":
                        writer.write(
                            encode_json_frame(
                                stream_id,
                                0xFF,
                                {"code": 503, "message": "server busy: request queue timed out"},
                            )
                        )
                    elif stmt == "ROLLBACK;" and fail_rollback:
                        writer.write(
                            encode_json_frame(
                                stream_id,
                                0xFF,
                                {"code": 503, "message": "server busy: request queue timed out"},
                            )
                        )
                    else:
                        writer.write(
                            encode_json_frame(stream_id, OP_RESULT_SET, {"Message": stmt})
                        )
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        # 1. Async pool: COMMIT 503 triggers automatic ROLLBACK; next caller reuses clean conn.
        async with AsyncHpqlPool(
            max_connections=1,
            host="127.0.0.1",
            port=port,
            insecure=True,
            username="u",
            password="p",
        ) as apool:
            with pytest.raises(HpqlError) as exc_info:
                async with apool.transaction() as tx:
                    await tx.query("PUT t {id: 1};")
            assert exc_info.value.code == 503
            res = await apool.query("GET t;")
            assert res == {"kind": "message", "text": "GET t;"}
            assert per_conn_stmts[1] == ["BEGIN;", "PUT t {id: 1};", "COMMIT;", "ROLLBACK;", "GET t;"]

        # 2. Async pool: if ROLLBACK also fails, connection is poisoned/evicted so next caller gets fresh conn.
        fail_rollback = True
        before_conns = conn_counter
        async with AsyncHpqlPool(
            max_connections=1,
            host="127.0.0.1",
            port=port,
            insecure=True,
            username="u",
            password="p",
        ) as apool:
            with pytest.raises(HpqlError) as exc_info:
                async with apool.transaction() as tx:
                    await tx.query("PUT t {id: 2};")
            assert exc_info.value.code == 503
            await apool.query("GET t;")
            assert conn_counter == before_conns + 2

        # 3. Sync pool: same cleanup and eviction guarantees.
        fail_rollback = False
        sync_start = conn_counter

        def run_sync() -> None:
            nonlocal fail_rollback
            with HpqlPool(
                max_connections=1,
                host="127.0.0.1",
                port=port,
                insecure=True,
                username="u",
                password="p",
            ) as spool:
                with pytest.raises(HpqlError) as exc_info:
                    with spool.transaction() as tx:
                        tx.query("PUT t {id: 3};")
                assert exc_info.value.code == 503
                spool.query("GET t;")
                assert per_conn_stmts[sync_start + 1] == [
                    "BEGIN;",
                    "PUT t {id: 3};",
                    "COMMIT;",
                    "ROLLBACK;",
                    "GET t;",
                ]

                fail_rollback = True
                with pytest.raises(HpqlError):
                    with spool.transaction() as tx:
                        tx.query("PUT t {id: 4};")
                spool.query("GET t;")
                assert conn_counter == sync_start + 2

        await asyncio.to_thread(run_sync)
        server.close()
        await server.wait_closed()

    asyncio.run(scenario())
