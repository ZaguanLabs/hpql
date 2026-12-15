"""HPQL/1 binary wire protocol framing and typed value codecs."""

from __future__ import annotations

import json
import struct
from typing import Any

HANDSHAKE_PREAMBLE = b"HPQL\x00\x01\x00\x00"
FRAME_HEADER_FMT = "<IIBB"
FRAME_HEADER_LEN = 10

OP_AUTH_REQUEST = 0x01
OP_AUTH_OK = 0x02
OP_PING = 0x03
OP_PONG = 0x04
OP_CLOSE = 0x05
OP_QUERY = 0x13
OP_RESULT_SET = 0x14
OP_ERROR = 0xFF


class HpqlError(RuntimeError):
    """Error returned by `hpqld` or the binary wire protocol."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def encode_frame(stream_id: int, opcode: int, payload: bytes, flags: int = 0) -> bytes:
    return struct.pack(FRAME_HEADER_FMT, len(payload), stream_id, opcode, flags) + payload


def encode_json_frame(stream_id: int, opcode: int, data: Any) -> bytes:
    return encode_frame(stream_id, opcode, json.dumps(data).encode("utf-8"))


def decode_header(header: bytes) -> tuple[int, int, int, int]:
    return struct.unpack(FRAME_HEADER_FMT, header)


def encode_param(val: Any) -> Any:
    if val is None:
        return "Null"
    if isinstance(val, bool):
        return {"Bool": val}
    if isinstance(val, int):
        return {"I64": val}
    if isinstance(val, float):
        return {"F64": val}
    if isinstance(val, str):
        return {"Str": val}
    if isinstance(val, (bytes, bytearray)):
        return {"Bytes": list(val)}
    if isinstance(val, list) and val and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in val):
        return {"VecF32": [float(x) for x in val]}
    return {"Json": json.dumps(val)}


def decode_value(raw: Any) -> Any:
    if raw is None or raw == "Null":
        return None
    if not isinstance(raw, dict):
        return raw
    for tag in ("Bool", "I32", "I64", "F64", "Str", "Uuid", "Timestamp", "Date", "VecF32"):
        if tag in raw:
            return raw[tag]
    if "Bytes" in raw and isinstance(raw["Bytes"], list):
        return bytes(raw["Bytes"])
    if "Json" in raw and isinstance(raw["Json"], str):
        try:
            return json.loads(raw["Json"])
        except json.JSONDecodeError:
            return raw["Json"]
    if "NestedRows" in raw and isinstance(raw["NestedRows"], list):
        return [[decode_value(v) for v in row.get("values", [])] for row in raw["NestedRows"]]
    return raw


def hydrate_response(payload: bytes) -> dict[str, Any]:
    body = json.loads(payload.decode("utf-8"))
    if "Message" in body:
        return {"kind": "message", "text": body["Message"]}
    if "Explain" in body:
        return {"kind": "explain", "text": body["Explain"]}
    if "Rows" in body:
        r = body["Rows"]
        cols: list[str] = r.get("columns", [])
        rows = [
            {col: decode_value(row["values"][i]) for i, col in enumerate(cols)}
            for row in r.get("rows", [])
        ]
        return {
            "kind": "rows",
            "columns": cols,
            "rows": rows,
            "next_cursor": r.get("next_cursor"),
            "affected": r.get("affected", 0),
            "last_insert_id": r.get("last_insert_id"),
        }
    raise HpqlError(500, "Malformed ResultSet payload")
