# HPQL Binary Wire Protocol Specification (v1)

The HPQL wire protocol is a **compact, multiplexed, strictly typed binary protocol** designed to run over:
- **Unix Domain Sockets** (zero TCP overhead, preferred for co-located apps)
- **TLS 1.3 over TCP** (via `rustls`)
- **Plaintext TCP** (explicitly opt-in via server configuration for trusted private networks)

---

## 1. Connection Handshake

Immediately upon connecting, the client sends an 8-byte preamble:

```
+---+---+---+---+---+---+---+---+
| H | P | Q | L | 0 | 1 | 0 | 0 |
+---+---+---+---+---+---+---+---+
  magic ("HPQL")  ver=1   reserved
```

If the version is unsupported, the server responds with an `Error` frame and closes the connection.

---

## 2. Frame Layout

All messages after the preamble use a uniform 10-byte little-endian header:

```
 0               4               8       9       10
+---------------+---------------+-------+-------+------------------+
| payload_len   | stream_id     | type  | flags | payload ...      |
| (u32 LE)      | (u32 LE)      | (u8)  | (u8)  | (payload_len B)  |
+---------------+---------------+-------+-------+------------------+
```

- **`payload_len`:** Byte length of `payload` (max 16 MiB default, configurable).
- **`stream_id`:** Client-assigned non-zero ID allowing many concurrent in-flight requests on a single connection (`0` is reserved for connection-level frames: handshake, auth, ping/pong, close).
- **`type`:** Message opcode (see Section 3).
- **`flags`:** Bitmask (`0x01` = compressed payload, `0x02` = more frames follow for streaming large result sets).

---

## 3. Message Types

### Connection & Auth (`stream_id = 0`)
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0x01` | `AuthRequest` | C -> S | `[user: str][password: str][database: opt_str]` |
| `0x02` | `AuthOk` | S -> C | `[server_version: str][session_id: u64]` |
| `0x03` | `Ping` | Both | `[nonce: u64]` |
| `0x04` | `Pong` | Both | `[nonce: u64]` |
| `0x05` | `Close` | Both | `[code: u16][reason: str]` |

### Queries & Prepared Statements (`stream_id > 0`)
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0x10` | `Prepare` | C -> S | `[query: str]` |
| `0x11` | `Prepared` | S -> C | `[stmt_id: u64][param_count: u16][param_names...]` |
| `0x12` | `Execute` | C -> S | `[stmt_id: u64][tx_id: u64][params: Value[]]` |
| `0x13` | `Query` | C -> S | `[tx_id: u64][query: str][params: Value[]]` |
| `0x14` | `ResultSet` | S -> C | `[schema: ColumnMeta[]][rows: Row[]][next_cursor: opt_bytes][affected: u64]` |
| `0x15` | `ExecOk` | S -> C | `[affected_rows: u64]` |

### Interactive Transactions (`stream_id > 0`)
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0x20` | `TxBegin` | C -> S | `[flags: u8]` (`0` = read-write, `1` = read-only) |
| `0x21` | `TxStarted` | S -> C | `[tx_id: u64]` |
| `0x22` | `TxCommit` | C -> S | `[tx_id: u64]` |
| `0x23` | `TxRollback` | C -> S | `[tx_id: u64]` |
| `0x24` | `TxOk` | S -> C | `[tx_id: u64]` |

### Errors (Any `stream_id`)
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0xFF` | `Error` | S -> C | `[code: u16][sqlstate_like: str][message: str][hint: opt_str]` |

---

## 4. Binary Value Encoding

Every value is prefixed with a 1-byte type tag (all integers/floats little-endian):

| Tag | Type | Encoding |
| :--- | :--- | :--- |
| `0x00` | `Null` | 0 bytes |
| `0x01` | `Bool` | 1 byte (`0` or `1`) |
| `0x02` | `I32` | 4 bytes (`i32 LE`) |
| `0x03` | `I64` | 8 bytes (`i64 LE`) |
| `0x04` | `F64` | 8 bytes (`f64 LE`) |
| `0x05` | `Decimal` | 16 bytes (`i128 LE`) + 1 byte (`scale: u8`) |
| `0x06` | `Str` | `len: u32 LE` + UTF-8 bytes |
| `0x07` | `Bytes` | `len: u32 LE` + raw bytes |
| `0x08` | `Uuid` | 16 raw bytes |
| `0x09` | `Timestamp` | 8 bytes (`i64 LE` UTC microseconds since Unix epoch) |
| `0x0A` | `Date` | 4 bytes (`i32 LE` days since `1970-01-01`) |
| `0x0B` | `Json` | `len: u32 LE` + UTF-8 JSON bytes |
| `0x0C` | `VecF32` | `dim: u32 LE` + `dim * 4` bytes (`f32 LE`) |
| `0x0D` | `NestedRows` | `row_count: u32 LE` + encoded child rows (for nested FK queries!) |

> **Why `0x0D NestedRows` matters:** Multi-level nested relational queries (`GET users { orders { items { ... } } }`) serialize directly as structured trees on the wire—eliminating parent-row duplication and ORM re-hydration overhead.
