# hpql

**High Performance Query Language** — a lean, secure, Rust-native relational + vector CRUD database server built for the 90% of web & AI workloads.

- **Embedded Rust & Node.js libraries (`hpql-embedded` / `@hpql/embedded`):** Pure-Rust, zero-C, zero-daemon single-file local database (`HPQLPK1` unencrypted with full CRC32C checksums or `HPQLPKE1` `XChaCha20-Poly1305` + `Argon2id` passphrase), with block-compressed LSM storage, composite PKs, nested savepoints, covering (`INCLUDE`), general partial (`WHERE`), and functional/expression indexes, persistent BM25F `FULLTEXT INDEX` (`code`, `trigram`, `unicode_cjk` across int & non-int PKs), SQLite-SQL compatibility mode (`FTS5`, triggers, JSON1, `pragma_*` TVFs, `importSqlite`), streaming `BulkLoader`, pre-compiled queries, and native multi-hop graph traversal.
- The `hpqld` daemon and `hpql` CLI support queries, imports, migrations, dumps, backup and restore. The optional `hpql-mysql-bridge` serves MySQL and MariaDB clients.
- **100% safe first-party Rust:** `#![forbid(unsafe_code)]` across every workspace crate.
- **Security & lean storage built in:** Native `XChaCha20-Poly1305` authenticated encryption at rest, transparent pure-Rust LZ4 compression for large row payloads (`>= 512 B`, cutting CI log/YAML tables by 5–10x before page encryption), Unix domain sockets (`0600`), TLS 1.3 (`rustls`), opt-in plaintext TCP, and MariaDB-style `CREATE DATABASE` / `CREATE USER` / `GRANT` with `Argon2id` password hashing.
- **Index-first relational + vector queries:** Strict schemas, single & composite `PRIMARY KEY`s, `AUTO_INCREMENT` + `LastInsertId`, nested `SAVEPOINT`s, foreign keys (`RESTRICT`/`CASCADE`/`SET NULL`), `BEFORE`/`AFTER` triggers + `RAISE()`, multi-level nested FK projections, hash & O(log N) probe-indexed `INNER`/`LEFT`/`CROSS`/`USING` `JOIN`s, `FOR UPDATE`, `UNION`/`INTERSECT`/`EXCEPT`, `WITH`/`WITH RECURSIVE` CTEs, window functions (`ROW_NUMBER`/`RANK`/`DENSE_RANK`/`LAG`/`LEAD` + `ROWS` frames), `GROUP BY`/`HAVING` + `COUNT`/`SUM`/`AVG`/`MIN`/`MAX`, JSON1 + `json_each`, `LIKE`/`ILIKE`, `CASE WHEN`, `IN (GET ...)`, native row `TTL`, and native `vec<f32, N>` similarity search.

## Documentation & Agent Skill

- [Product Plan](docs/PRODUCT_PLAN.md)
- [Exact and hybrid retrieval, grouped batch search, changes and history](docs/RETRIEVAL.md)
- [Retrieval benchmarks and run commands](docs/RETRIEVAL_BENCHMARKS.md)
- [Query plans and local Gitea-style benchmarks](docs/QUERY_PLANS.md)
- [Gitea migration, concurrent API traffic and crash recovery](docs/GITEA_TESTS.md)
- [Gitea 28.4.0 upgrade and rollback rehearsal](docs/GITEA_UPGRADE.md)
- [Concurrent writes, memory use and recovery tests](docs/WRITE_PERFORMANCE.md)
- [Benchmark Report (`hpqld` vs. MariaDB on `fidelity`)](docs/BENCHMARKS.md)
- [Reproducible releases, dependency checks and Gitea CI](docs/RELEASES.md)
- [Production Deployment & Migration Guide](docs/DEPLOYMENT.md)
- [Authenticated readiness, slow statements and graceful shutdown](docs/DEPLOYMENT.md#health-and-shutdown)
- [Offline backups, recovery and archive compatibility](docs/DEPLOYMENT.md#5-backups-and-recovery)
- [Transactions, retries and compatibility](docs/TRANSACTIONS.md)
- [HPQL Grammar Specification](docs/GRAMMAR.md)
- [Binary Wire Protocol Specification](docs/WIRE_PROTOCOL.md)
- [Official AI Agent Skill](skills/hpql/SKILL.md)

## Official SDKs (Zero-Dependency Binary `HPQL/1` Drivers & Embedded Bindings)

- **Rust (Client & Embedded):** [`crates/hpql-client`](crates/hpql-client) (`HPQL/1` client) & [`crates/hpql-embedded`](crates/hpql-embedded) (pure-Rust local embedded engine + SQLite-SQL mode)
- **Node.js / Electron / TypeScript (Embedded N-API):** [`sdk/node-embedded`](sdk/node-embedded) (`@hpql/embedded` sync + libuv async + SQLite-SQL mode + `importSqlite`)
- **TypeScript / Next.js (`HPQL/1`):** [`sdk/ts`](sdk/ts) (`@hpql/client` & `@hpql/client/next`)
- **Go (+ `database/sql` / XORM driver):** [`sdk/go`](sdk/go) (`hpql` & `hpqlsql` with `LastInsertId`, `Savepoint`, composite PK `CREATE TABLE`/`CREATE INDEX`, and `IN (SELECT ...)` translation)
- **PHP 8.2+:** [`sdk/php`](sdk/php) (`hpql/php-client`)
- **Python 3.10+ (Sync + Asyncio):** [`sdk/python`](sdk/python) (`hpql`)

## Resource limits

`--max-memory-mb` sizes the redb cache. The daemon separately limits connections, requests in progress, estimated query memory, and work per statement. Review the [server and bridge defaults](docs/DEPLOYMENT.md#resource-limits) before installing the service units.

## Quick Start

```bash
# Build the native daemon and CLI locally using the workspace lockfile.
cargo build --locked --release --bin hpqld --bin hpql

# Generate a 256-bit master encryption key
./target/release/hpql keygen master.key

# Start hpqld on a Unix socket. Choose a unique password for the first boot.
read -rsp 'Bootstrap password: ' admin_password && echo
HPQL_ROOT_PASSWORD="$admin_password" ./target/release/hpqld \
  --data-dir ./data \
  --key-file master.key \
  --unix-socket ./hpqld.sock \
  --max-memory-mb 64 \
  --root-user root

# In another terminal, enter the same password to connect.
read -rsp 'HPQL password: ' password && echo
HPQL_PASSWORD="$password" ./target/release/hpql -S ./hpqld.sock -u root health --metrics
HPQL_PASSWORD="$password" ./target/release/hpql -S ./hpqld.sock -u root repl
unset password
```

For Gitea, use a dedicated database account. See the [bridge upgrade instructions](docs/DEPLOYMENT.md#existing-gitea-installations) before replacing an existing server.
