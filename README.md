# hpql

**High Performance Query Language** — a lean, secure, Rust-native relational + vector CRUD database server built for the 90% of web & AI workloads.

- **Two binaries:** `hpqld` (server daemon) and `hpql` (CLI client, REPL, migrations, MariaDB/Prisma importer, benchmarker).
- **100% safe first-party Rust:** `#![forbid(unsafe_code)]` across every workspace crate.
- **Security built in:** Native encryption at rest (AEAD), Unix domain sockets, TLS 1.3 (`rustls`), opt-in plaintext TCP, and MariaDB-style `CREATE DATABASE` / `CREATE USER` / `GRANT`.
- **Index-first relational + vector queries:** Strict schemas, foreign keys, multi-level nested queries, indexed `JOIN`s, `FOR UPDATE`, `TTL`, and native `vec<f32, N>` HNSW search.

## Documentation

- [Product Plan](docs/PRODUCT_PLAN.md)
- [HPQL Grammar Specification](docs/GRAMMAR.md)
- [Binary Wire Protocol Specification](docs/WIRE_PROTOCOL.md)

## Quick Start (Development)

```bash
cargo build --workspace
cargo test --workspace
cargo run --bin hpqld -- --help
cargo run --bin hpql -- --help
```
