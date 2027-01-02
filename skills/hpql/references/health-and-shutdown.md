# Health and shutdown

Use the matching CLI and daemon. Supply `HPQL_USER` and `HPQL_PASSWORD` through the monitoring job's protected environment. Basic readiness needs a valid native login. A dedicated account without grants can probe with `HPQL_DATABASE` unset. Keep admin credentials out of that job.

```bash
hpql -S /run/hpqld/hpql.sock health --timeout-secs 5
# Use a login with global METRICS, ADMIN or ALL for this second command.
hpql -S /run/hpqld/hpql.sock health --metrics
```

The first command exits zero on success. Parse the JSON `ready` field. The response can include other fields such as `version`. A false result, rejected login, timeout, invalid reply or unavailable endpoint exits nonzero. Connection and login errors can leave stdout empty. The default five-second deadline covers connection, authentication and the response. Probes share ordinary connection and request slots and can fail under overload. Use the existing socket or TLS listener.

The server checks the current account, live catalog metadata, commit thread and available space. A failed storage publish leaves readiness false until the database reopens. Check storage space, system I/O errors and outstanding writes before restarting. A successful check does not exercise a durable write, verify every encrypted page or verify the application schema. MySQL `COM_PING` checks the existing backend connection with a five-second timeout. Check Gitea separately through the application path.

## Inspect limits and system tables

Use the [native CLI](operations-cli-and-bridge.md) or a [server SDK](server-sdks-and-retrieval.md) and send each statement separately. The `_hpql_` prefix is reserved. The catalog views `_hpql_tables`, `_hpql_columns`, `_hpql_indexes`, `_hpql_triggers`, `_hpql_foreign_keys` and `_hpql_checks` reflect the caller's visible schema in the active database.

```hpql
GET _hpql_tables WHERE table_name = 'orders'
  SELECT table_name, primary_key, foreign_key_count, check_count, trigger_count, ttl_column, row_count;
GET _hpql_columns WHERE table_name = 'orders'
  SELECT ordinal, column_name, type_sql, nullable, pk_ordinal, default_sql, generated_storage, collation;
GET _hpql_indexes WHERE table_name = 'orders'
  SELECT index_name, index_kind, columns, include_columns, where_sql, has_expr_keys;
GET _hpql_foreign_keys WHERE table_name = 'orders'
  SELECT column_name, referenced_table, referenced_column, on_delete, on_update;
GET _hpql_checks WHERE table_name = 'orders'
  SELECT ordinal, constraint_name, expression;
GET _hpql_triggers WHERE table_name = 'orders'
  SELECT trigger_name, timing, event, update_columns, when_expr, body;
GET _hpql_budget
  SELECT budget_active, work_used, pool_bytes_limit, memory_bytes_limit,
         work_units_limit, strict_indexes, sqlite_mode, dialect;
GET _hpql_metrics WHERE metric = 'queries_total' SELECT value;
GET _hpql_live_subscriptions SELECT database, table_name, capacity, lagged_dropped;
GET _hpql_sessions SELECT session_id, username, database, in_transaction, state, current_query, query_elapsed_ms;
```

- **Catalog column schemas:**
  - `SHOW COLUMNS FROM <table>` returns `column`, `type` (including full `enum('a', 'b')` variants), `nullable`, `primary_key`, `auto_increment`, `unique`, `default`, `default_sql`. Use `SHOW CREATE TABLE <table>;` for lossless native DDL and `SHOW TRIGGERS [ON <table>];` to list triggers.
  - `_hpql_tables`: `database`, `table_name`, `column_count`, `index_count`, `vector_index_count`, `fulltext_index_count`, `trigger_count`, `check_count`, `has_ttl`, `ttl_column`, `without_rowid`, `temporary`, `primary_key`, `foreign_key_count`, `row_count`.
  - `_hpql_columns`: `database`, `table_name`, `ordinal`, `column_name`, `col_type` (Rust debug), `nullable`, `primary_key`, `unique`, `auto_increment`, `generated`, `has_default`, `type_sql` (native HPQL type), `pk_ordinal` (1-based PK position or null), `default_sql`, `generated_expr`, `generated_storage` (`VIRTUAL`/`STORED`), `collation` (`NOCASE`/`BINARY`).
  - `_hpql_indexes`: `database`, `table_name`, `index_name`, `index_kind`, `columns`, `unique`, `partial`, `include_columns`, `where_sql`, `has_expr_keys`, `key_exprs` (JSON array when present).
  - `_hpql_triggers`: `database`, `table_name`, `trigger_name`, `timing`, `event`, `update_columns`, `when_expr`, `body`.
  - `_hpql_foreign_keys`: `database`, `table_name`, `column_name`, `referenced_table`, `referenced_column`, `on_delete`, `on_update`.
  - `_hpql_checks`: `database`, `table_name`, `ordinal`, `constraint_name`, `expression`.
  - Temporary (`TEMP`) tables appear in the catalog views while open and drop automatically on close or reopen.
- **Operational views & RBAC:** `_hpql_budget` describes the current request (inactive limits or restricted shared pool size appear as null). `_hpql_metrics` and `_hpql_live_subscriptions` require global `METRICS` or `ADMIN` privilege (subscriptions are also filtered by table visibility). `_hpql_sessions` (and alias `_hpql_processes`) requires global `ADMIN` privilege and exposes `session_id`, `username`, `client_host`, `database`, `in_transaction`, `state`, `current_query` (redacts `IDENTIFIED BY` statements), `connected_at_ms`, `last_active_at_ms`, `query_elapsed_ms`, `queries_executed`.

On 413 inspect the [query plan](language-and-sql.md), reduce the work or result size and check transaction duration. Defaults on hpqld 0.9.4 include the following independent limits.

| Setting | Default | Covers |
| --- | --- | --- |
| `--max-memory-mb` | 256 MiB | redb cache only |
| `--query-pool-mb` / `--max-query-memory-mb` | 256 / 64 MiB | Shared query pool and estimated statement memory including retained transaction state |
| `--search-cache-mb` | 64 MiB | Shared search cache |
| `--max-query-work` | 10,000,000 | Work units per statement |
| `--max-connections` / `--max-concurrent-queries` | 256 / 16 | Sessions and concurrent requests |
| `--transaction-idle-secs` / `--max-transaction-secs` | 300 / 900 | Idle transaction and total lifetime |
| `--min-free-disk-mb` | 256 MiB | Free space threshold for commits |

## Reading the metrics

`--metrics` adds a `metrics` object. Gauges are approximate snapshots. Totals start at zero on each daemon start. Compare rates over time and check `uptime_secs` for restarts. The bridge has its own admission policy and reports accepted and rejected connections in its shutdown log.

| Fields | Interpretation |
| --- | --- |
| `active_connections`, `max_connections`, `accepted_connections`, `rejected_connections` | All native transports, including handshakes, the probe and upstream connections from the bridge. Check application pool sizes when rejections increase. |
| `auth_failures`, `session_timeouts` | Failed login verification or initial database selection, and expired handshake, login, idle, transaction or request body deadlines. |
| `active_transactions`, `oldest_transaction_secs` | Open explicit transactions across daemon sessions and the age of the oldest. Short-lived implicit writes are excluded. |
| `transaction_idle_secs`, `max_transaction_secs`, `transaction_timeouts` | Effective limits and transaction header, body or lifetime timeouts. These timeouts also count toward `session_timeouts`. |
| `min_free_disk_bytes`, `available_disk_bytes`, `disk_rejected_writes` | Threshold, current available bytes and rejected storage requests. An unreadable space measurement appears as null. One commit can contain many rows. |
| `busy_slots`, `max_concurrent_queries`, `admission_timeouts` | Slots cover input through reply, including the probe. The reserved transaction slot can raise usage one above the configured limit. Check lock waits and slow statements when queue timeouts rise. |
| `statements`, `statement_errors`, `resource_limit_errors`, `transaction_conflicts` | Completed query, bulk and transaction frames, including failures. Limit errors and conflicts are subsets of statement errors. Health and ping frames are excluded. |
| `slow_query_ms`, `slow_statements`, `suppressed_slow_logs` | Current threshold, total qualifying statements and warnings skipped by rate limiting. |
| `response_write_errors` | Post-login replies that could not be sent. Check whether a write committed before retrying it. |

## Slow operations

Set `--slow-query-ms` on either process. The daemon uses `HPQL_SLOW_QUERY_MS` (default 250) and measures decoding, planning, execution including lock waits, and successful result encoding. Queueing, network input and response writes are outside this timer. The bridge uses `HPQL_MYSQL_SLOW_QUERY_MS` (default 20) and measures a complete query or prepared execution through its response write. Zero disables the corresponding timer. Warnings omit SQL, parameters, user names and object names. Native logs include the operation, elapsed milliseconds and error code (zero on success). Bridge logs include the numeric command and elapsed milliseconds. Each process limits these warnings to ten per second.

## Stopping the services

Stop application traffic first, then the bridge, then the daemon. Both processes handle SIGINT and SIGTERM. They stop accepting sessions, close idle connections and incomplete requests, and let executing commands finish and send replies. Disconnecting rolls back open transactions. A completed statement inside an open transaction still needs an acknowledged commit to confirm persistence.

Both processes default to a 30-second grace period. Set a positive `--shutdown-grace-secs` or use `HPQL_SHUTDOWN_GRACE_SECS` and `HPQL_MYSQL_SHUTDOWN_GRACE_SECS` respectively. The example units set `TimeoutStopSec=45s`. Increase the service stop deadline too if extending the grace period. Expiry reports failure. Synchronous storage work can outlast the grace period and the service manager may eventually terminate the process. Reconcile any missing commit replies before retrying writes.
