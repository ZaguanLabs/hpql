# hpql

**High Performance Query Language** — a lean, secure, Rust-native relational + vector CRUD database server built for the 90% of web & AI workloads.

- **Two lean binaries (`~4.5 MB` + `~4.1 MB`):** `hpqld` (server daemon) and `hpql` (CLI client, REPL, migrations, Prisma/MariaDB/NDJSON/HPQL importer, TypeScript codegen, logical `dump`/`export`, encrypted or unencrypted `backup`/`restore`, benchmarker).
- **100% safe first-party Rust:** `#![forbid(unsafe_code)]` across every workspace crate.
- **Security & lean storage built in:** Native `XChaCha20-Poly1305` authenticated encryption at rest, transparent pure-Rust LZ4 compression for large row payloads (`>= 512 B`, cutting CI log/YAML tables by 5–10x before page encryption), Unix domain sockets (`0600`), TLS 1.3 (`rustls`), opt-in plaintext TCP, and MariaDB-style `CREATE DATABASE` / `CREATE USER` / `GRANT` with `Argon2id` password hashing.
- **Index-first relational + vector queries:** Strict schemas, `AUTO_INCREMENT` + `LastInsertId`, foreign keys (`RESTRICT`/`CASCADE`/`SET NULL`), multi-level nested FK projections, indexed `INNER`/`LEFT JOIN`s, `FOR UPDATE`, `GROUP BY`/`HAVING` + `COUNT`/`SUM`/`AVG`/`MIN`/`MAX`, `LIKE`/`ILIKE`, `CASE WHEN`, `IN (GET ...)`, native row `TTL`, and native `vec<f32, N>` similarity search.

## Documentation & Agent Skill

- [Product Plan](docs/PRODUCT_PLAN.md)
- [Benchmark Report (`hpqld` vs. MariaDB on `fidelity`)](docs/BENCHMARKS.md)
- [Production Deployment & Migration Guide](docs/DEPLOYMENT.md)
- [HPQL Grammar Specification](docs/GRAMMAR.md)
- [Binary Wire Protocol Specification](docs/WIRE_PROTOCOL.md)
- [Official AI Agent Skill](skills/hpql/SKILL.md)

## Official SDKs (Zero-Dependency Binary `HPQL/1` Drivers)

- **Rust:** [`crates/hpql-client`](crates/hpql-client)
- **TypeScript / Next.js:** [`sdk/ts`](sdk/ts) (`@hpql/client` & `@hpql/client/next`)
- **Go (+ `database/sql` / XORM driver):** [`sdk/go`](sdk/go) (`hpql` & `hpqlsql` with `LastInsertId`, `CREATE TABLE`/`CREATE INDEX`, and `IN (SELECT ...)` translation)
- **PHP 8.2+:** [`sdk/php`](sdk/php) (`hpql/php-client`)
- **Python 3.10+ (Sync + Asyncio):** [`sdk/python`](sdk/python) (`hpql`)

## Quick Start

```bash
# Build stripped release binaries (`target/release/hpqld` ~4.2MB, `target/release/hpql` ~3.7MB)
cargo build --release --bin hpqld --bin hpql

# Generate a 256-bit master encryption key
./target/release/hpql keygen master.key

# Start hpqld on a Unix socket with encryption at rest
./target/release/hpqld \
  --data-dir ./data \
  --key-file master.key \
  --unix-socket ./hpqld.sock \
  --max-memory-mb 64 \
  --root-user root \
  --root-password secret

# Connect with the CLI REPL
./target/release/hpql -S ./hpqld.sock -u root -p secret repl
```
