# Transactions

Use one connection for the entire transaction. A connection can own one open transaction. A connection pool must reserve the same connection until commit or rollback.

## Visibility and commit

`BEGIN` pins a snapshot of committed rows and indexes. The session sees its own later changes. Other sessions see those changes only after commit. A read-only session can finish reading its snapshot even when another session changes the same rows.

`PUT`, `UPDATE`, and `DELETE` run as individual atomic statements outside an explicit transaction. A multi-row `PUT` uses comma-separated field blocks. All blocks share one commit, including their secondary index changes. The response reports the number of affected rows and the first affected row's integer primary key when available.

```hpql
BEGIN;
PUT items {id: 1, n: 10}, {id: 2, n: 20};
SAVEPOINT sp1;
UPDATE items WHERE id = 1 SET n = n + 1;
ROLLBACK TO SAVEPOINT sp1;
RELEASE SAVEPOINT sp1;
COMMIT;
```

Nested savepoints (`SAVEPOINT <name>`, `RELEASE [SAVEPOINT] <name>`, and `ROLLBACK [WORK] TO [SAVEPOINT] <name>`) revert staged row, index, full-text, and vector mutations back to the named savepoint while keeping the savepoint itself active (and discarding inner savepoints created after it). Reusing a savepoint name shadows the earlier savepoint per SQL standard. Acquired row locks remain held until the enclosing `COMMIT` or `ROLLBACK`. Releasing the outermost savepoint frees its undo-log memory.

Writers take row locks. At commit the storage writer checks the keys and ranges that the transaction used against the current database, including writes already accepted in the same commit group. A change to a scanned range can cause a conflict even when it would leave the final query result unchanged. A full table scan can therefore cause a conflict on any change in the table.

`GET ... FOR UPDATE` locks matching base rows. If the first statement after `BEGIN` waits for a row that changed, it can refresh the snapshot before returning any results. Later locking reads fail on a stale row. The lock wait limit is five seconds per acquisition.

A single-row `PUT ... ON CONFLICT` as the first statement also locks its incoming primary key before checking for conflicts. If the key has changed since `BEGIN`, the engine refreshes the snapshot while holding the lock. This lets concurrent writers allocate a counter and then read it on the same connection. Multi-row statements and transactions with earlier statements keep their original snapshot. A conflict at commit still requires a full retry. The early lock covers the incoming primary key only. Unique secondary keys still need commit validation.

```hpql
BEGIN;
PUT issue_index {group_id: 1, max_index: 1}
    ON CONFLICT UPDATE {max_index: max_index + 1};
GET issue_index WHERE group_id = 1 SELECT max_index;
COMMIT;
```

An `UPDATE` assignment can take a scalar `(GET ...)` directly. The subquery reads through the transaction and requires read access to its source. It must select one column and return at most one row. An empty result yields `NULL` and the target column's nullability still applies.

Waiters for one row receive the lock in queue order. If a request would form a row-lock cycle, HPQL reports a transaction conflict to that requester. In an explicit transaction, roll back promptly to release its existing locks, then retry from `BEGIN`. Acquire related rows in the same order across workers to avoid cycles.

## Generated IDs

HPQL reserves up to 64 integer IDs per table in one durable catalog write before issuing them. This avoids saving the whole catalog for each row in a multi-row `PUT`. The catalog records the highest reserved ID. An explicit ID can advance the sequence and cannot move it backwards. HPQL returns an error when the primary key type runs out of IDs.

Logical snapshots record the highest issued ID at the snapshot boundary. On a clean shutdown the engine tries to return unused IDs if it owns the last storage handle. A crash, a failed shutdown checkpoint or another storage owner can leave up to 63 unused IDs per active table. Rollbacks can also leave gaps. Use the returned `last_insert_id` or `RETURN id` and avoid inferring IDs from row counts or assuming consecutive IDs across writers.

## Error handling

- After an execution error in a mutation or locking read, issue `ROLLBACK`. Trying to commit a failed transaction discards the pending writes and returns an error. Syntax, permission and protocol errors can occur before execution.
- A commit conflict ends the transaction. Retry the entire operation from a new `BEGIN`, including its reads. Autocommit DML makes up to eight attempts on a conflict.
- A disconnect before commit discards pending writes and releases locks. The default header wait during a transaction is five minutes, capped by the session idle timeout. The default lifetime is 15 minutes, even with keepalives. The lifetime also covers queueing, reading the entire frame and sending responses while the transaction remains open. See [server limits](DEPLOYMENT.md#resource-limits) for the settings. An executing statement can finish before the connection closes. A lost connection while awaiting a commit reply leaves the outcome uncertain. Check the operation's application-level identifier before repeating it.
- Schema and administrative writes require autocommit. A schema or administrative operation can invalidate open transactions across databases. Roll back and retry after the change.
- The standalone bulk insert frame requires autocommit. Each chunk enforces primary and unique keys and verifies foreign keys in input order. Put parent rows first. Use multi-row `PUT` inside a transaction.

## Operational limits

The server retains a memory reservation for transaction read dependencies, locks and pending changes across statements. A failed write or locking read requires rollback. A plain read that exceeds its allowance can be retried on the same snapshot with a smaller page. The remote dump command reduces its page size on a resource error. For large exports that might exceed the transaction lifetime, use an offline snapshot.

Keep transactions short. Pinned snapshots delay page reclamation. Repeated changes to one stored key reserve space for its largest staged value. Updates to different index keys still consume separate reservations. The transaction pins [vector blocks](RETRIEVAL.md) with its row view. It sees its own vector changes. Long-running readers can retain earlier blocks and graphs. TTL expiration still follows the clock. Primary key changes through updates are rejected.

Monitor free disk space during long reads and exports on busy databases. A read-only transaction can keep old pages live while other sessions write. Releasing it allows page reuse, but the filesystem can retain allocated blocks. The redb cache setting and query budgets do not bound database file growth. See the [one-minute snapshot measurements](GITEA_TESTS.md#snapshot-storage-cost).

The encrypted storage backend takes an exclusive file lock for the lifetime of the open database. Offline backup, restore and compaction require stopping the server first. See [backups and recovery](DEPLOYMENT.md#5-backups-and-recovery) for the upgrade precautions and restore procedure.

## Compatibility

Upgrade the server before the MySQL bridge. The bridge translates a multi-row INSERT to a single multi-row PUT and translates `SAVEPOINT`, `RELEASE [SAVEPOINT]`, and `ROLLBACK [WORK] TO [SAVEPOINT]` into native HPQL. Use explicit BEGIN or START TRANSACTION. The bridge rejects disabling autocommit and unsupported transaction controls (`ROLLBACK AND CHAIN`, `START TRANSACTION READ ONLY`, `XA`). The remote MariaDB dump command reads all source pages on a single connection inside a transaction. This requires a server with snapshot support.

Embedded Rust callers should keep one owned `Session` per connection. Drop the session to abandon a transaction. `Session` no longer implements `Clone`. Custom storage backends implement `ReadView`, `StorageEngine::begin_transaction` and `StorageEngine::commit`. The parsed `PutQuery` now stores field blocks in `rows`.
