# Production Deployment & Giggin Global Cutover Guide

This guide covers building, hardening, deploying, backing up, and migrating a live MariaDB/Prisma application (such as Giggin Global on `fidelity`) to `hpqld`.

---

## 1. Build Portable Linux Release Binaries

Follow the [release checks and verification guide](RELEASES.md) to create a matching, verified set of binaries, unit files and helpers. For an existing installation, review [the Gitea upgrade procedure](#existing-gitea-installations) before making any change. Stop traffic and services in the documented order.

On a new host, stage the verified directory using the trusted manifest digest. With the example staging path, install the three binaries together.

```bash
stage=/var/lib/hpql-release-candidate
sudo install -m 0755 "$stage/hpqld" "$stage/hpql" "$stage/hpql-mysql-bridge" /usr/local/bin/
```

---

## 2. Provision User, Encryption Key & `systemd` Service

Check the [resource limits](#resource-limits) against the host before enabling either service.

```bash
sudo useradd --system --home-dir /var/lib/hpqld --shell /usr/sbin/nologin hpql
sudo mkdir -p /etc/hpqld /var/lib/hpqld
sudo chown root:hpql /etc/hpqld && sudo chmod 0750 /etc/hpqld
sudo chown hpql:hpql /var/lib/hpqld && sudo chmod 0700 /var/lib/hpqld

# Generate 256-bit master encryption key (BACK THIS UP IN A SEPARATE SECRET MANAGER!)
sudo /usr/local/bin/hpql keygen /etc/hpqld/master.key
sudo chown hpql:hpql /etc/hpqld/master.key && sudo chmod 0600 /etc/hpqld/master.key

# Configure environment and install hardened systemd unit
sudo install -o root -g hpql -m 0640 "$stage/hpqld.env.example" /etc/hpqld/hpqld.env
# For a new empty catalog, set HPQL_ROOT_USER and a unique HPQL_ROOT_PASSWORD before starting.
sudoedit /etc/hpqld/hpqld.env
sudo install -m 0644 "$stage/hpqld.service" /etc/systemd/system/hpqld.service

sudo systemctl daemon-reload
sudo systemctl enable --now hpqld
sudo systemctl status hpqld
```

> [!CAUTION]
> **`/etc/hpqld/master.key` is required to decrypt `/var/lib/hpqld/hpql.hpqldb`.** Store an offline backup of the key separately from your database backups. Without it, the encrypted database is cryptographically unrecoverable.

---

### Resource limits

These are starting values. Test them with an isolated copy of the database and representative Gitea reads, writes, schema migrations and exports. Keep capacity on the native listener for administration and other applications. Each authenticated bridge session holds one server connection.

| Daemon option | Environment | Default | Scope |
| --- | --- | ---: | --- |
| `--max-connections` | `HPQL_MAX_CONNECTIONS` | 256 | Sessions across Unix, TLS and plaintext listeners, including handshakes |
| `--max-concurrent-queries` | `HPQL_MAX_CONCURRENT_QUERIES` | 16 | Requests from validated header through response write |
| `--idle-timeout-secs` | `HPQL_IDLE_TIMEOUT_SECS` | 900 | Wait for the next header |
| `--transaction-idle-secs` | `HPQL_TRANSACTION_IDLE_SECS` | 300 | Header wait inside a transaction, capped by the session idle timeout |
| `--max-transaction-secs` | `HPQL_MAX_TRANSACTION_SECS` | 900 | Absolute lifetime of an explicit transaction, including keepalives and incomplete requests |
| `--min-free-disk-mb` | `HPQL_MIN_FREE_DISK_MB` | 256 | Minimum available MiB for database creation and before each daemon commit group |
| `--max-memory-mb` | `HPQL_MAX_MEMORY_MB` | 256 | redb cache in MiB |
| `--search-cache-mb` | `HPQL_SEARCH_CACHE_MB` | 64 | Shared [SEARCH scopes and lexical postings](RETRIEVAL.md#scoped-exact-search) in MiB. Zero disables reuse |
| `--query-pool-mb` | `HPQL_QUERY_POOL_MB` | 256 | Shared engine allocation estimates in MiB |
| `--max-query-memory-mb` | `HPQL_MAX_QUERY_MEMORY_MB` | 64 | Estimated statement allocations plus retained transaction state in MiB |
| `--max-query-work` | `HPQL_MAX_QUERY_WORK` | 10000000 | Work units per statement, including visited entries, expressions and comparisons |

Use positive integers for the limits above unless the option explicitly accepts zero. The bridge takes the same connection, concurrency and idle options. Its defaults are 128 connections, 16 commands and 900 seconds, with environment variables `HPQL_MYSQL_MAX_CONNECTIONS`, `HPQL_MYSQL_MAX_CONCURRENT_QUERIES` and `HPQL_MYSQL_IDLE_TIMEOUT_SECS`. Use a service override for bridge settings. Keep the daemon environment file private to the daemon.

Connections above the limit close immediately. A request can wait up to five seconds for capacity. The daemon has one extra slot for frames of at most 1 KiB in active transactions so a lock owner can make progress. HPQL body reads and response writes each have a 30-second deadline. The bridge allows 30 seconds for a command body and 120 seconds for command processing including the reply. A timeout closes the connection. After a lost write response, check the operation's outcome before retrying.

Engine accounting estimates selected allocations, including row copies, decompression, join results, locks and staged writes. It charges temporary copies cumulatively within a statement and releases temporary reservations between statements. Work units measure operations, so elapsed time varies with hardware, lock waits and data. A limit error returns HPQL code 413. Reduce the page or batch size and check the access plan. An unindexed filter or sort can still read the entire table before applying `LIMIT`. Offline backup and restore run outside the server pool.

The service units also cover memory used by the catalog, vector indexes, protocol buffers, allocators and other allocations outside engine accounting. On a host with cgroup v2 memory control, the supplied `hpqld.service` sets `MemoryHigh=768M` and `MemoryMax=1G`. The bridge sets `384M` and `512M`. Measure peak usage and adjust these thresholds with a systemd drop-in before rollout. Crossing the high threshold can slow the service. Exceeding the hard limit can cause the kernel to kill it. See [systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html#MemoryHigh=).

#### Disk pressure

Before a group of writes starts, the daemon checks available space on the database filesystem. This includes catalog changes and sequence reservations. If space falls below the threshold or the check fails, the daemon rejects the group with code 413 before publication and reports unready. Existing committed data remains readable if the underlying database is healthy. A write inside a transaction may have been staged successfully before the commit is refused. Check the commit result. An empty deployment must have space for database creation and user bootstrap.

Check `hpql health --metrics`, available space, quotas, filesystem errors and the oldest open transaction. Stop incoming writes and allow readers to finish. Free space safely outside the live database. Never remove the database or its lock files. The next group checks space again and can proceed without a restart. A failed storage publish has a different recovery path described below.

This threshold does not reserve blocks, estimate the size of the next commit or constrain offline tools. A large group or another process can still exhaust space after the check. Size the margin for peak write volume, long reads and recovery work. Alert before reaching it. The [snapshot test](GITEA_TESTS.md#snapshot-storage-cost) shows how much temporary space even a small workload can consume.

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

## 3. Application accounts and bridge access

Use the owner-only HPQL socket for administration. On a new installation, set the bootstrap account and a unique password in the protected service environment before the first start. The bootstrap password initializes an empty user catalog. Changing that setting does not rotate an existing password.

Run the following as a user with access to the private socket. Set `HPQL_PASSWORD` through your secret manager. Supply the complete CREATE USER statement from a protected file or pipe. The CLI reads a single remote statement from standard input with `query -`. Keep passwords out of command arguments and shell history.

```bash
export HPQL_SOCKET=/run/hpqld/hpql.sock HPQL_USER=root
hpql query "CREATE DATABASE giggin;"
hpql query - < /run/secrets/create-giggin-user.hpql
hpql query "GRANT READ, WRITE ON giggin.* TO 'giggin_app'@'localhost';"
unset HPQL_PASSWORD
```

The protected input file should contain `CREATE USER 'giggin_app'@'localhost' IDENTIFIED BY '<unique password>';`. Remove the file after provisioning.

### Permission behavior

- HPQL chooses the most specific matching account before checking the password. An exact host takes precedence over localhost, then the longest matching prefix, then the wildcard.
- Each statement checks current grants. This includes joins, derived tables, subqueries, foreign key projections and bulk inserts. Returning row data requires READ. Locking reads require both READ and WRITE. Cascading deletes and SET NULL require WRITE on the affected child tables.
- SHOW DATABASES and SHOW TABLES list only visible objects. Table details require a grant on the table. Server administration requires global ADMIN or ALL.
- Grants are additive. REVOKE ALL removes all grants at the exact scope. Revoking a single privilege from ALL preserves the other privileges. A broader grant can still cover the same object. Permission changes may invalidate open transactions.
- The MySQL compatibility path accepts scoped application accounts. Global administrators use the regular HPQL login. The bridge supports Unix sockets and loopback TCP only. It forwards authentication over the private HPQL Unix socket. Host matching uses the local bridge connection.

### Existing Gitea installations

**Schedule the server and bridge upgrade together.** The new bridge requires the server-issued challenge. The old bridge's native MySQL authentication flow is incompatible with the new server. Keep the previous binaries, units and protected configuration available for rollback. The fresh-install migration script is unsuitable for upgrading existing data.

**Rehearse both versions on isolated copies first.** Test an existing repository, create a private repository and create at least two issues on the same repository. Check the commit, issue numbers, comments, attachment downloads and LFS content after restart and again after restoring the fallback. After a push, compare the repository's recorded LFS byte count with the total size of its LFS objects. The [Gitea 28.4.0 rehearsal](GITEA_UPGRADE.md) found two write failures on the originally installed stack. Phase 10 passed both writes but left the LFS count at zero. Phase 13 passed those checks with both the original and migrated schemas.

1. Check the actual Gitea database name, user and app.ini location. Review the existing account list using the native administrative socket. Reserve a dedicated application account. The helper stops if that account already exists so an operator can review its credentials and grants.
2. [Verify and stage the release](RELEASES.md#verification-before-installation). While the current daemon runs, provision the application account through its private socket with the staged CLI. For an account that still needs provisioning, run `sudo HPQL_BIN="$stage/hpql" bash "$stage/gitea-access.sh"` from the verified stage. It reads `PASSWD` in the Gitea database section and the generated bootstrap settings in `/etc/hpqld/hpqld.env`. The defaults are `phoenix_git_repo`, `phoenix_gitea`, and `/home/git/bin/custom/conf/app.ini`. Override `DB_NAME`, `DB_USER` and `GITEA_APP_INI` when needed. The helper grants READ, WRITE and DDL on that database for Gitea schema migrations. Review DDL after migration.
3. Create the dedicated `hpql-clients` group and add the Gitea service user to it. Keep application users out of the private `hpql` group. The bridge socket uses `hpql:hpql-clients` and mode `0660`. Keep `/run/hpqld` writable only by the service owner.
4. Pause traffic, background writers, any sync timer and Gitea. Account for all databases in the HPQL file. Stop the bridge and daemon. Save a coordinated restore point with the old CLI, the database, Git repositories, Gitea data including LFS and attachments, and protected configuration. Verify that the matching decryption keys are available separately. Keep this recovery set intact throughout the upgrade.
5. If the upgrade includes [column reconciliation](#restore-with-a-reference-schema), prepare and verify the migrated database in a separate directory. Keep the original file and key intact. Select the verified database and matching key in the service configuration with the correct ownership and permissions before starting the daemon.
6. Install the verified CLI, daemon, bridge and matching units. Remove legacy bridge credentials and any overrides that load them, then reload systemd. The bridge rejects the legacy `HPQL_MYSQL_USER` and `HPQL_MYSQL_PASSWORD` environment variables even if empty. Start the daemon and bridge. If using the sync helper, install `gitea-access.sh` alongside `sync-gitea-db.sh` as root-owned scripts with mode `0700`.
7. Check socket ownership, log in with the scoped account through the bridge, verify expected tables and confirm that another database is inaccessible. Start Gitea to pick up group membership. Keep outside traffic paused while running the application checks above. Exercise scheduled repository and label checks with the normal query limits. Inspect the startup journal for background errors even if the health endpoint passes. Review migration warnings before resuming writes and any sync timer. Retire old credential files securely after the rollback window.
8. If checks fail, keep writes paused. Save the failed state separately. Restore the matching database, repositories, Gitea data, binaries, units and configuration together. Recheck reads and writes before reopening traffic. If real writes were already accepted, reconcile them before replacing any state. Restoring the earlier checkpoint alone loses later changes across every database in the file.

### Gitea standby synchronization

Install the matching CLI and both sync scripts before resuming the timer. Configure `MYSQL_SOCK` and `HPQL_MYSQL_SOCK` to match the socket paths in Gitea. The sync commands reject ambiguous or unknown paths and overlapping runs of the installed script.

- `hpql-to-mariadb` exports through the running server with the scoped account. A row count check can differ if writes continue during verification. Investigate differences before switching.
- `mariadb-to-hpql` requires the existing Gitea database and scoped account. Quiesce writes to the source first. The script exports schema and rows to a private temporary directory. Allow space for the unencrypted export and a copy of the complete HPQL file.
- The reverse direction stops the daemon and bridge for **all** databases during the copy, import and swap. It locks the original, refreshes the Gitea database inside a private copy and preserves the other databases, accounts and grants. The prior file is retained as `hpql.hpqldb.prev` until the next successful replacement. Keep independent backups. The script attempts to restart the services even on staging failure.
- If the switch stops on an error, keep writes paused. Check service status, the configured backend, row counts and application reads before restarting Gitea. Counts alone cannot prove that values, constraints or timestamps match.

---

## 4. Safe Migration from Live MariaDB

The Giggin staging helper requires a new target database and a dedicated local account. It stops if either already exists. Provisioning statements commit individually, so a failed run may leave an empty database or account to review. After provisioning, the importer uses the scoped account.

1. **For an offline trial, supply DATABASE_URL through the environment and use a separate output directory.**
   ```bash
   staging=$(mktemp -d)
   ./deploy/migrate-mariadb-to-hpql.sh \
     --prisma ~/www/giggin.es/prisma/schema.prisma \
     --out-db "$staging/hpql.hpqldb" \
     --key-file "$staging/master.key" \
     --db-name giggin
   ```
2. **Generate TypeScript types for Next.js:**
   ```bash
   hpql import prisma prisma/schema.prisma -o schema.hpql
   hpql codegen ts schema.hpql -o src/db/hpql.types.ts
   ```
3. **Shadow-read verification:** Run read-heavy endpoints (e.g., `PostalReference`, public artist/venue profiles, feeds) against both MariaDB and `@hpql/client/next` in parallel, comparing payloads and latency before flipping writes.
4. **Online schema changes post-cutover:**
   ```hpql
   ALTER TABLE gigs ADD summary str?, ADD INDEX idx_city_date (city, starts_at DESC);
   ```

---

## 5. Backups and recovery

### Before maintenance

The server, local CLI, compactor and restore command use an exclusive lock on the database file. Stop the bridge and daemon before opening their file directly. Older builds do not honor this lock. Never open a live file with an older tool, rename it out from under the daemon, or run two versions on the same file. Use a private, service-owned directory on a local filesystem. Review permissions on older files and keep database and key files at mode `0600`.

For the Gitea deployment, pause the sync timer and application writes before stopping services. Keep the master key and any separate backup key in a protected store independent of the database. Test an actual restore before relying on an archive.

### Create an offline archive

Run as the database owner with access to private key and backup directories. Use a unique file for each backup. Key generation, archive creation, dumps and generated files refuse to overwrite existing output paths. The CLI writes to a private staging file in the same directory and publishes it after successful completion.

```bash
db=/var/lib/hpqld
key=/etc/hpqld/master.key
master="/backups/hpql-$(date -u +%Y%m%d)-master.hpqlbak"
index="/backups/hpql-$(date -u +%Y%m%d)-master.hpqlidx"
hpql --local "$db" --key-file "$key" backup "$master" --write-index "$index"

# Subsequent differential backup against the master archive (or its compact `.hpqlidx` when the master is offsite):
diff="/backups/hpql-$(date -u +%Y%m%dT%H%M%SZ).hpqldiff"
hpql --local "$db" --key-file "$key" backup "$diff" --base "$index"

# Consolidate master + diff(s) into a fresh standalone master without opening a database:
hpql backup-merge "$master" --apply "$diff" -o "/backups/hpql-consolidated.hpqlbak" --backup-key-file "$key"
```

By default, the archive uses the database key. To use a separate existing backup key, add `--backup-key-file /secure/backup.key` to the backup command and use that key for the backup set when taking diffs, merging or restoring. Use `--no-compress` to disable LZ4 frame compression inside `HPQLBAK5`/`HPQLDIF1`/`HPQLIDX1` (positional row encoding still applies). A backup includes the entire catalog, credentials, grants, sequences and live rows across every database, even if a default database is configured. Expired rows are omitted.

| Format | Handling |
| --- | --- |
| `HPQLBAK5` | Default encrypted master archive. Uses domain-separated KDF subkeys (`hpql-backup-v5`), header-bound AAD (`archive_id`), positional row encoding, LZ4 frame compression (opt-out via `--no-compress`), XChaCha20-Poly1305 STREAM, and an end-to-end `BLAKE2b-256` `state_hash` footer. Supports `--write-index` for compact offsite-master diffs. |
| `HPQLDIF1` | Encrypted differential or incremental archive created with `backup --base <master\|index>` (plus optional `--base-apply` for incremental chains without an index). Binds `archive_id` and `base_archive_id` in STREAM AAD and authenticates both `base_state_hash` and `target_state_hash` fail-closed. Restored in a single streaming pass with `restore <master> --apply <diff>...` or folded offline via `backup-merge`. |
| `HPQLIDX1` | Compact encrypted snapshot index (`--write-index`) storing `(pk, blake2b-256)` digests per table so subsequent diffs can be created after moving the large master archive offsite. |
| `HPQLBAK4` | Read and diff-base support for the preceding KDF-separated encrypted stream (`RowMap` frames). |
| `HPQLBAK3` | Read and diff-base support for the raw-key encrypted stream with named JSON catalog. |
| `HPQLBAK2` | Read and diff-base support for the preceding encrypted stream and its positional catalog. Earlier schemas have no recorded column defaults. |
| Encrypted `HPQLBAK1` | Accepted by restore with the original archive key. Legacy decoding holds the archive and snapshot in memory. |
| Plaintext `HPQLBAK1` | Created only with `backup --no-encrypt`. New files use snapshot payload version 2. Restore accepts versions 1 and 2. The checksum only detects accidental changes. It exposes data and password verifiers. Restore requires `--allow-plaintext` and a trusted source. |

Keep a verified pre-upgrade backup and matching CLI for rollback. Older binaries cannot restore the new archive formats and can discard column defaults when rewriting newer catalogs. Do not reopen an upgraded database for writes with an older release. Restore the earlier backup to a separate destination and account for post-upgrade writes before any cutover.

### Rehearse a restore

Use a fresh destination and an independent destination key. The following example restores a master archive plus one or more diff archives using the original database key as the backup key.

```bash
trial=$(mktemp -d)
hpql keygen "$trial/new.key"
hpql --local "$trial/restored-multi" --key-file "$trial/new.key" \
  restore "$master" --apply "$diff" --backup-key-file "$key" --multi-db
hpql --local "$trial/restored-multi" --key-file "$trial/new.key" query 'SHOW DATABASES;'
```

Compare application records, counts, permissions and representative indexed queries with the expected snapshot. Protect the trial copy and key. Restart services with the matching database and key only after verification.

`restore --force` replaces **all databases and users** in the target. Keep a separate copy of the original file and key. The CLI rejects live, aliased or unrelated targets. It builds a separate encrypted database, verifies the archive, checks foreign keys after all tables load, reopens the file and checks the storage tree. An error before publication leaves the destination unchanged. On Unix, replacement preserves the existing owner and group and syncs the parent directory. If the directory sync fails after replacement, the CLI reports that publication happened. Check the installed file before retrying.

### Auto-increment counters after restore

Use the v0.5.3 or newer CLI for logical restores and layout migrations. In v0.5.2, replaying rows into a nonempty table could lower the saved counter to the highest remaining ID. This can happen after a deletion, a rolled-back insert or an unused reservation. The next insert could reuse an ID.

The fix reads existing archives without a format conversion. If a database was already restored with an affected version, upgrading cannot reconstruct a counter that was lost. Restore the original archive into a separate directory with the fixed CLI, compare the counters and reconcile any writes made since the original restore. Keep the current database intact until the comparison is complete.

### Restore with a reference schema

Use this optional migration for an older catalog that lost column declarations. An ordinary restore preserves its archived schema. For Gitea, first run a fresh migration using the **same Gitea build and settings** and the candidate HPQL server and bridge in isolation. Use the same database name. Stop the reference services and review the schema differences before proceeding. Keep a verified restore of the original archive and a matching copy of the application files for rollback.

The following command creates a new encrypted file from an encrypted archive. Supply paths to a trusted offline reference database and its key.

```bash
trial=$(mktemp -d)
hpql keygen "$trial/migrated.key"
hpql --local "$trial/migrated.hpqldb" --key-file "$trial/migrated.key" \
  --database "$DB_NAME" restore "$archive" --backup-key-file "$archive_key" \
  --schema-from "$reference_db" --schema-key-file "$reference_key"
```

The reference supplies only column declarations for the selected database. All rows, accounts, grants, sequences, indexes, column order and other databases come from the archive. The table and column names must match, even if the reference orders columns differently. Review index differences separately. The command keeps archived indexes and rebuilds them from restored rows.

- Missing constant defaults may be added. Changing or removing a declared default fails. Stored nulls remain null. A new default applies to future omitted values.
- A column may change nullability subject to key constraints and validation of every row. A null in a newly required column fails the restore.
- Allowed refinements are `i32` to `i16` or `u32`, unbounded `str` to `char(N)`, `mediumtext` or `longtext`, and `bytes` to `blob` or `varbinary(N)`. The command rejects refinements of foreign keys, their targets and auto-increment columns. It rejects conflicting column key declarations.
- The destination must be new. The CLI rejects `--force` and `--allow-plaintext` with `--schema-from`. A failed validation discards the staged file. If no reference key path is provided, the CLI tries the destination key.

Compare row contents, indexes, identities and sequence values before starting the application. Check the [rehearsal results](GITEA_UPGRADE.md) for the tested releases and limits. **Never open the migrated file with the fallback binaries.** Restore the pre-migration archive to a separate file and restore matching Git and application files. Keep writes paused until the chosen stack passes the application checks.

### After an interruption

On a normal restart, reopen with the original key. HPQL uses redb's recovery for unclean shutdowns. If HPQL reports invalid lengths, page authentication errors or failed recovery, preserve a copy of the affected file for investigation and restore a verified backup to a separate path. Never empty the damaged file to make startup succeed. Abrupt termination can leave private `.hpql-*` or `.hpql-sync-*` staging files. Check that no job is using them before removing them. No automatic cleanup should remove a live job's files.

### Logical exports

For a running server, use the native socket with a scoped user and supply `HPQL_PASSWORD` securely. For a local dump, stop the daemon first.

```bash
hpql -S /run/hpqld/hpql.sock -u phoenix_gitea -d phoenix_git_repo dump -f mariadb -o gitea.sql
hpql --local "$db" --key-file "$key" -d giggin dump -o giggin.dump.hpql
```
