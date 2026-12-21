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

- **`payload_len`:** Byte length of `payload`, at most 16 MiB.
- **`stream_id`:** Client-assigned ID echoed by replies. The server processes requests sequentially per connection. Stream zero is reserved for authentication, ping/pong, health and close.
- **`type`:** Message opcode (see Section 3).
- **`flags`:** Reserved. Send zero.

---

## 3. Message Types

### Connection & Auth (`stream_id = 0`)
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0x01` | `AuthRequest` | C -> S | JSON with `username`, `password`, optional `database` and optional `mysql_native` |
| `0x02` | `AuthOk` | S -> C | JSON with `server_version`, `session_id` and `database` |
| `0x03` | `Ping` | Both | `[nonce: u64]` |
| `0x04` | `Pong` | Both | `[nonce: u64]` |
| `0x05` | `Close` | Both | `[code: u16][reason: str]` |
| `0x06` | `MysqlChallenge` | Both | Empty request followed by a raw 20-byte server challenge |
| `0x07` | `Health` | C -> S | Empty for readiness, one byte `0x01` to include global metrics |
| `0x08` | `HealthStatus` | S -> C | JSON containing boolean `ready` and an optional `metrics` object |

`Health` requires authentication, stream zero and flags zero. The server rechecks the current identity and requires global `ADMIN` or `ALL` for metrics. Invalid requests return code 400, unauthenticated requests 401 and insufficient grants 403. Only a valid `HealthStatus` with `ready` true indicates readiness. See [health and shutdown](DEPLOYMENT.md#health-and-shutdown) for the counters. Existing clients can keep using `Ping`. Older daemons may close the connection on an unknown opcode.

Ordinary HPQL clients send AuthRequest immediately after the preamble. The local MySQL bridge instead requests a challenge on stream zero, forwards it to the MySQL client, and sends a single AuthRequest on the same connection. It supplies an empty password and a `mysql_native` object containing `salt` and `scramble` byte arrays. The server verifies the issued challenge and the proof. A failed login closes the connection. Pre-authentication frames are limited to 64 KiB with a 15-second login deadline. In the Rust client, use `Client::begin_mysql_native` and consume the returned handshake with `finish`.

### Queries (`stream_id > 0`)

The native server accepts Query and BulkInsert. Prepare, Prepared, Execute and ExecOk are reserved. The MySQL bridge handles prepared statements locally.
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0x13` | `Query` | C -> S | JSON with `tx_id`, `statement` and `params` |
| `0x14` | `ResultSet` | S -> C | JSON containing `Rows`, `Message` or `Explain` |
| `0x16` | `BulkInsert` | C -> S | JSON with `table` and `rows` |

The server accepts up to 1 MiB and 32,768 tokens per statement, 4,096 bound parameters and 10,000 rows per bulk insert. A JSON request may contain at most 524,288 opening array or object delimiters and commas combined, excluding strings. Foreign key deletion cascades stop at depth 32.

The parser allows 16 nested calls and up to 4,096 combined `AND`, `OR` and arithmetic operators per outer expression. Operator chains have a separate depth budget of 64. HPQL balances chains of `AND` or `OR` at each precedence level and preserves left-to-right short-circuit evaluation. Each arithmetic operator in a chain still consumes one level.

The MySQL bridge supports single command packets up to 8 MiB, SQL text up to 1 MiB, 4,096 placeholders and 256 prepared statements per session. SQL text plus two bytes per placeholder across prepared statements must fit in 1 MiB. SQL translation limits unquoted commas to 16,384, inline subqueries to 64 and their nesting to 16.

### Interactive Transactions (`stream_id > 0`)

Both control frames and query-based transactions share the configured idle and absolute deadlines. A ping resets the idle wait only. A timeout can close the connection without an error frame. Open transactions roll back on disconnect. An already dispatched commit can complete even if its acknowledgement is lost. Consult [transaction error handling](TRANSACTIONS.md#error-handling) before retrying.


| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0x20` | `TxBegin` | C -> S | `[flags: u8]` (`0` = read-write, `1` = read-only) |
| `0x21` | `TxStarted` | S -> C | `[tx_id: u64]` |
| `0x22` | `TxCommit` | C -> S | `[tx_id: u64]` |
| `0x23` | `TxRollback` | C -> S | `[tx_id: u64]` |
| `0x24` | `TxOk` | S -> C | `[tx_id: u64]` |

The transaction ID is an eight-byte little-endian integer in transaction control frames. An empty `TxBegin` payload also selects read-write mode. The ID belongs to one connection. Include it in the JSON `tx_id` field of every `Query` until the matching `TxCommit` or `TxRollback`. A read-only transaction rejects writes and locking reads. `BulkInsert` requires autocommit.

Alternatively, send `BEGIN`, `COMMIT` and `ROLLBACK` as ordinary queries with `tx_id` set to zero throughout. Keep these two modes separate. Transaction state errors and commit conflicts return an `Error` frame with code 409. An incorrect ID leaves the active transaction intact. A failed commit due to a conflict ends it. See [transaction behavior and retries](TRANSACTIONS.md).

### Errors (Any `stream_id`)
| Opcode | Name | Direction | Payload |
| :--- | :--- | :--- | :--- |
| `0xFF` | `Error` | S -> C | `JSON with code, message and optional limit_kind` |

---

Code 410 means a change or history cursor requires a fresh snapshot. See [committed changes](RETRIEVAL.md#committed-changes).

A complete request that exceeds a resource allowance normally gets code 413 on its original stream. For code 413 the optional `limit_kind` is `work`, `memory`, `frame`, `deadline` or `other`. Older servers may omit it. Read clients can retry a smaller page for the first three categories. Oversized mutation results are rejected before commit. An invalid frame length, an admission timeout or an I/O timeout closes the connection. See [resource limits](DEPLOYMENT.md#resource-limits).

## 4. Value Encoding

Version 1 uses JSON in query payloads and responses. For example, an integer parameter is encoded as `{"I64":42}`. Rows contain a `values` array. The following binary tags are reserved for a future codec.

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

## Retrieval payloads

[Retrieval statements](RETRIEVAL.md) use the standard Query opcode, one bound Json request and a Rows reply with one Json field named `result`. The Rust and TypeScript clients start with JSON coordinate arrays. A SEARCH result with `packed_supported: true` enables packed requests on that connection. Clients can keep sending JSON. Servers predating SEARCH do not support either form of that operation.

`packed_f32_le` is a standard base64 string containing consecutive IEEE 754 little-endian f32 coordinates in input order. Supply exactly `inputs.length × indexed dimension × 4` decoded bytes. Omit each input's vector or send an empty array in packed mode. Mixed shapes, non-finite components and malformed encodings fail. The existing 16 MiB frame limit includes JSON escaping and base64 expansion. Split large batches in a transaction to retain one read boundary.

A SEARCH request with `estimate_only: true` and a representative input returns an empty result list and an `estimate` object on the same connection. See [planning a batch](RETRIEVAL.md#planning-a-batch). A lexical specification can set `max_depth` to widen the component lists within a bound. Each input reports `depth_used`, `vector_truncated` and `text_truncated` separately from missing required context.

For grouped, costed SEARCH, `family_limit` enables optional per-family `context`. Count `hits`, `corrections` and `context` against the same per-input budget. The response includes `family_plan`, `fallback_reason`, `family_rows_fetched` and `text_rows_fetched`. See [family expansion](RETRIEVAL.md#family-expansion-and-corrections).
