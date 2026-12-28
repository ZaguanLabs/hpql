# Operations: `hpql` CLI, `hpqld`, `hpql-mysql-bridge`, Backups & MariaDB Sync

This guide covers server deployment, CLI workflows, encrypted backups/restores, offline compaction, and MariaDB/Gitea migrations. For authenticated readiness probes, server metrics, slow-query logging, and graceful shutdown order, see [health-and-shutdown.md](health-and-shutdown.md).

---

## 1. Single-Socket Production Architecture (`hpqld` + `hpql-mysql-bridge`)

Run **one** `hpqld` daemon on `/run/hpqld/hpql.sock` (`0600 hpql:hpql`) and **one** stateless, zero-secret `hpql-mysql-bridge` on `/run/hpqld/mysql.sock` (`0660 hpql:hpql-clients`).
- Every MySQL/MariaDB client app (such as Gitea/XORM) connects directly to `/run/hpqld/mysql.sock` using its normal DB credentials (`CREATE DATABASE`, `CREATE USER`, `GRANT ...`).
- `hpqld` enforces per-database RBAC via `Argon2id` + `mysql_native_password` challenge verification over the local Unix socket — zero bridge user files, zero restarts when adding databases or users!
- **Secret Hygiene:** Always pass `HPQL_ROOT_PASSWORD` and `HPQL_PASSWORD` through a mode-`0600` systemd `EnvironmentFile` or stdin (never CLI argv flags visible in `ps`).
- **Network Listeners:** Use TLS 1.3 (`--listen-tls`) across networks. Only enable `--listen-insecure --allow-insecure-tcp` on isolated private networks.

```bash
# 1. Generate a 256-bit master encryption key (mode 0600; never commit!)
hpql keygen /etc/hpqld/master.key

# 2. Boot hpqld (encrypted at rest is mandatory for server mode)
hpqld \
  --data-dir /var/lib/hpqld \
  --key-file /etc/hpqld/master.key \
  --unix-socket /run/hpqld/hpql.sock \
  --max-memory-mb 256 \
  --search-cache-mb 64

# 3. Boot stateless, zero-secret hpql-mysql-bridge
hpql-mysql-bridge \
  --hpql-socket /run/hpqld/hpql.sock \
  --mysql-socket /run/hpqld/mysql.sock \
  --socket-mode 0660
```

---

## 2. Complete `hpql` CLI Reference

### Global Connection Flags
- **Remote `hpqld`:** `-S /run/hpqld/hpql.sock` (or `--host` / `--port` / `--ca-cert` / `--insecure`), `-u <user>` (`HPQL_USER`), `HPQL_PASSWORD` env var, `-d <database>` (`HPQL_DATABASE`).
- **Offline local file/dir:** `--local /path/to/data_dir_or_file --key-file /etc/hpqld/master.key` (**stop `hpqld` before any `--local` operation on its data directory!**).

### Subcommands
```bash
# Readiness & metrics (see health-and-shutdown.md)
hpql -S /run/hpqld/hpql.sock health --timeout-secs 5
hpql -S /run/hpqld/hpql.sock health --metrics          # requires global ADMIN/ALL

# Interactive REPL, single/script queries, EXPLAIN, tokenizer
hpql -S /run/hpqld/hpql.sock -d myapp repl
hpql -S /run/hpqld/hpql.sock -d myapp query "SHOW TABLES;"
hpql -S /run/hpqld/hpql.sock -d myapp query - < schema.hpql
hpql -S /run/hpqld/hpql.sock -d myapp explain "GET orders WHERE user_id = 1 SELECT id;"
hpql lex "GET users WHERE id = 1 SELECT id;"

# Schema migrations & TypeScript interface codegen
hpql -S /run/hpqld/hpql.sock -d myapp migrate schema.hpql
hpql codegen ts schema.hpql -o types.ts

# Imports: .hpql dump, MariaDB schema, Prisma schema, online/offline NDJSON bulk load
hpql -S /run/hpqld/hpql.sock -d myapp import hpql dump.hpql
hpql import mariadb --dump schema.sql -o schema.hpql
hpql import prisma prisma/schema.prisma -o schema.hpql
hpql -S /run/hpqld/hpql.sock -d myapp import ndjson --table sessions --input sessions.ndjson --chunk-size 2500

# Logical dumps (portable .hpql, NDJSON per table, or online zero-downtime MariaDB SQL stream)
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key -d myapp dump -o dump.hpql
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key -d myapp dump --table users --format ndjson -o users.ndjson
hpql -S /run/hpqld/hpql.sock -d myapp dump --format mariadb | mysql myapp

# Built-in read/write latency & throughput benchmarker
hpql -S /run/hpqld/hpql.sock -d myapp bench --query "GET users WHERE id = 1 SELECT id;" --concurrency 8 --requests 10000
```

---

## 3. Encrypted Backups, Differential Chains, Key Rotation & Compaction

Stop `hpqld` before running offline `--local` backup, restore, migrate-layout, or compact commands against its data directory. Always write to fresh output filenames.

- **Default archive formats:** Encrypted `HPQLBAK5` (master), `HPQLDIF1` (differential), and `HPQLIDX1` (compact offsite index so differentials never need the full master archive on disk).
- **Backward compatibility:** `restore` accepts `HPQLBAK5`, `HPQLBAK4`, `HPQLBAK3`, `HPQLBAK2`, and `HPQLBAK1` and fails closed on tampering, wrong lineage, or key mismatch.

```bash
# 1. Full encrypted master backup + compact offsite index
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key \
  backup /backups/master.hpqlbak --write-index /backups/master.hpqlidx

# 2. Daily differential backup against the compact index
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key \
  backup /backups/day1.hpqldiff --base /backups/master.hpqlidx

# 3. Restore (with optional key rotation to a fresh master key!)
hpql --local /var/lib/hpqld-restored --key-file /etc/hpqld/new-master.key \
  restore /backups/master.hpqlbak --apply /backups/day1.hpqldiff \
  --backup-key-file /etc/hpqld/master.key --multi-db

# 4. Synthetic merge (consolidate master + diffs into one standalone HPQLBAK5 without opening a DB)
hpql backup-merge /backups/master.hpqlbak --apply /backups/day1.hpqldiff \
  -o /backups/consolidated.hpqlbak --backup-key-file /etc/hpqld/master.key

# 5. Offline in-place compaction & legacy single-file -> multi-DB directory split
hpql --local /var/lib/hpqld --key-file /etc/hpqld/master.key compact
hpql --key-file /etc/hpqld/master.key migrate-layout --from /var/lib/hpqld/old.hpqldb --to /var/lib/hpqld-multi
```

---

## 4. Bidirectional MariaDB / Gitea Standby Sync (`deploy/sync-gitea-db.sh`)

```bash
sync-gitea-db.sh status             # Compare row counts across all tables
sync-gitea-db.sh hpql-to-mariadb    # Online zero-downtime sync: live hpqld -> MariaDB standby
sync-gitea-db.sh switch mariadb     # Stop Gitea -> final sync -> switch app.ini -> start
sync-gitea-db.sh switch hpql        # Offline copy & import back to HPQL (pauses HPQL during refresh)
```
