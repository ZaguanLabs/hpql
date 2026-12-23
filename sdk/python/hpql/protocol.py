"""HPQL/1 binary wire protocol framing and typed value codecs."""

from __future__ import annotations

import base64
from decimal import Decimal
import json
import math
import re
import struct
from typing import Any

HANDSHAKE_PREAMBLE = b"HPQL\x00\x01\x00\x00"
FRAME_HEADER_FMT = "<IIBB"
FRAME_HEADER_LEN = 10
MAX_PAYLOAD_LEN = 16 * 1024 * 1024
READ_CHUNK_SIZE = 64 * 1024

_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1

OP_AUTH_REQUEST = 0x01
OP_AUTH_OK = 0x02
OP_PING = 0x03
OP_PONG = 0x04
OP_CLOSE = 0x05
OP_HEALTH = 0x07
OP_HEALTH_STATUS = 0x08
OP_QUERY = 0x13
OP_RESULT_SET = 0x14
OP_BULK_INSERT = 0x16
OP_ERROR = 0xFF

_TABLE_RE = re.compile(r"^[a-zA-Z_][a-zA-Z_0-9]{0,127}$")


def validate_table_identifier(table: str) -> str:
    if not _TABLE_RE.fullmatch(table):
        raise ValueError("Invalid table name")
    return f"`{table}`"


def encode_search_request(request: dict[str, Any], packed: bool) -> dict[str, Any]:
    inputs = request.get("inputs")
    if not isinstance(inputs, list) or not inputs or len(inputs) > 128:
        return request
    first_vec = inputs[0].get("vector") if isinstance(inputs[0], dict) else None
    dim = len(first_vec) if isinstance(first_vec, (list, tuple)) else 0
    if not packed or dim == 0:
        return request
    if dim * len(inputs) * 4 > MAX_PAYLOAD_LEN:
        raise HpqlError(413, "Vectors exceed HPQL frame limit", "frame")
    flat: list[float] = []
    new_inputs: list[dict[str, Any]] = []
    for item in inputs:
        if not isinstance(item, dict):
            return request
        vec = item.get("vector")
        if not isinstance(vec, (list, tuple)) or len(vec) != dim:
            raise ValueError("Mixed vector dimensions")
        for x in vec:
            fx = float(x)
            if not math.isfinite(fx):
                raise ValueError("Non-finite vector component")
            flat.append(fx)
        stripped = {k: v for k, v in item.items() if k != "vector"}
        new_inputs.append(stripped)
    encoded = dict(request)
    encoded["inputs"] = new_inputs
    encoded["packed_f32_le"] = base64.b64encode(
        struct.pack(f"<{len(flat)}f", *flat)
    ).decode("ascii")
    return encoded


class HpqlError(RuntimeError):
    """Error returned by `hpqld` or the binary wire protocol."""

    def __init__(self, code: int, message: str, limit_kind: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.limit_kind = limit_kind
        if code == 413 and limit_kind is None:
            # Older servers only send the numeric code and a message.
            self.limit_kind = next((kind for kind in ("work", "memory", "frame", "deadline")
                                    if kind in message), "other")


def encode_frame(stream_id: int, opcode: int, payload: bytes, flags: int = 0) -> bytes:
    if len(payload) > MAX_PAYLOAD_LEN:
        raise HpqlError(413, f"HPQL frame payload {len(payload)} exceeds limit {MAX_PAYLOAD_LEN}")
    return struct.pack(FRAME_HEADER_FMT, len(payload), stream_id & 0xFFFFFFFF, opcode, flags) + payload


def encode_json_frame(stream_id: int, opcode: int, data: Any) -> bytes:
    return encode_frame(stream_id, opcode, json.dumps(data).encode("utf-8"))


def decode_header(header: bytes) -> tuple[int, int, int, int]:
    payload_len, stream_id, opcode, flags = struct.unpack(FRAME_HEADER_FMT, header)
    if payload_len > MAX_PAYLOAD_LEN:
        raise HpqlError(413, f"HPQL frame payload {payload_len} exceeds limit {MAX_PAYLOAD_LEN}")
    return payload_len, stream_id, opcode, flags


def _format_decimal(mantissa: int, scale: int) -> Decimal:
    return Decimal(mantissa).scaleb(-scale) if scale > 0 else Decimal(mantissa)


def encode_param(val: Any) -> Any:
    if val is None:
        return "Null"
    if isinstance(val, bool):
        return {"Bool": val}
    if isinstance(val, int):
        if val < _I64_MIN or val > _I64_MAX:
            return {"Str": str(val)}
        return {"I64": val}
    if isinstance(val, Decimal):
        if not val.is_finite():
            raise HpqlError(400, f"Non-finite Decimal parameter is not supported: {val}")
        return {"Str": format(val, "f")}
    if isinstance(val, float):
        if not math.isfinite(val):
            raise HpqlError(400, f"Non-finite float parameter is not supported: {val}")
        return {"F64": val}
    if isinstance(val, str):
        return {"Str": val}
    if isinstance(val, (bytes, bytearray)):
        return {"Bytes": list(val)}
    if (
        isinstance(val, list)
        and val
        and all(
            isinstance(x, (int, float))
            and not isinstance(x, bool)
            and math.isfinite(float(x))
            for x in val
        )
    ):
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
    if "Decimal" in raw and isinstance(raw["Decimal"], dict):
        dec = raw["Decimal"]
        if "mantissa" in dec and "scale" in dec:
            return _format_decimal(int(dec["mantissa"]), int(dec["scale"]))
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
