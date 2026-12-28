### Health and shutdown

Use the matching CLI and daemon. Supply `HPQL_USER` and `HPQL_PASSWORD` through the monitoring job's protected environment. Basic readiness needs a valid native login. A dedicated account without grants can probe with `HPQL_DATABASE` unset. Keep admin credentials out of that job.

```bash
hpql -S /run/hpqld/hpql.sock health --timeout-secs 5
# Run separately from an authenticated global ADMIN or ALL account.
hpql -S /run/hpqld/hpql.sock health --metrics
```

The first command prints `{"ready":true}` and exits zero on success. A false result, rejected login, timeout, invalid reply or unavailable endpoint exits nonzero. Connection and login errors can leave stdout empty. The default five-second deadline covers connection, authentication and the response. Probes share ordinary connection and request slots and can fail under overload. Use the existing socket or TLS listener. No separate monitoring port is required.

The server checks the current account, live catalog metadata, commit thread and available space. A failed storage publish leaves readiness false until the database reopens. Check storage space, system I/O errors and outstanding writes before restarting. A successful check does not exercise a durable write, verify every encrypted page or verify the application schema. MySQL `COM_PING` checks the existing backend connection with a five-second timeout. Check Gitea separately through the application path.

#### Reading the metrics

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

#### Slow operations

Set `--slow-query-ms` on either process. The daemon uses `HPQL_SLOW_QUERY_MS` (default 250) and measures decoding, planning, execution including lock waits, and successful result encoding. Queueing, network input and response writes are outside this timer. The bridge uses `HPQL_MYSQL_SLOW_QUERY_MS` (default 20) and measures a complete query or prepared execution through its response write. Zero disables the corresponding timer. Warnings omit SQL, parameters, user names and object names. Native logs include the operation, elapsed milliseconds and error code (zero on success). Bridge logs include the numeric command and elapsed milliseconds. Each process limits these warnings to ten per second.

#### Stopping the services

Stop application traffic first, then the bridge, then the daemon. Both processes handle SIGINT and SIGTERM. They stop accepting sessions, close idle connections and incomplete requests, and let executing commands finish and send replies. Disconnecting rolls back open transactions. A completed statement inside an open transaction still needs an acknowledged commit to confirm persistence.

Both processes default to a 30-second grace period. Set a positive `--shutdown-grace-secs` or use `HPQL_SHUTDOWN_GRACE_SECS` and `HPQL_MYSQL_SHUTDOWN_GRACE_SECS` respectively. The example units set `TimeoutStopSec=45s`. Increase the service stop deadline too if extending the grace period. Expiry reports failure. Synchronous storage work can outlast the grace period and the service manager may eventually terminate the process. Reconcile any missing commit replies before retrying writes.
