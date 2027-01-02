# CLI, deployment, migrations and recovery

For application code see [server SDKs](server-sdks-and-retrieval.md). For probes, resource budgets and shutdown order see [health and shutdown](health-and-shutdown.md). For packed embedded files use [the embedded library](embedded-rust-and-node.md). Use CLI tools from the same release as the server.

## Temporary CLI database

From the repository, build with `cargo build --locked --bin hpql` and use `target/debug/hpql` if `hpql` is absent from PATH. Save the [native starter](../SKILL.md) as `example.hpql` and run the following in Bash with the CLI on PATH. This opens a fresh encrypted server-format file. It can execute native scripts without a daemon.

```bash
(
  set -eu
  scratch=$(mktemp -d)
  trap 'rm -r -- "$scratch"' EXIT
  hpql keygen "$scratch/key"
  hpql --local "$scratch/demo.hpqldb" --key-file "$scratch/key" -d default query - < example.hpql
)
```

Use literal test data and a quoted heredoc or file to protect dollar signs from shell expansion. For bound statements use a client. `hpql lex 'GET users WHERE id = $id SELECT id;'` tokenizes only. Test schema changes and query semantics by executing against representative fixtures.

## Connect to a running daemon

- Supply `HPQL_USER` and `HPQL_PASSWORD` through a protected environment. Use `-S` / `--socket` or `HPQL_SOCKET` for Unix sockets. For TLS remove socket overrides and use `--host`, `--port` and `--ca-cert`. Select the logical database with `-d` / `--database` or `HPQL_DATABASE`.
- Check inherited `HPQL_LOCAL_DB`, `HPQL_KEY_FILE`, `HPQL_SOCKET` and `HPQL_DATABASE` before connecting. A local path selects offline operation. Never open a live daemon's storage directly. Local query mode can create a file at a mistyped path.
- Put connection flags before the command. Each CLI invocation starts a new session. Remote `query` sends **one** statement even with `query -` on stdin. Use `migrate` for multi-statement scripts and `repl` for successive interactive commands. Local `query` can parse multiple statements.

```bash
hpql -S /run/hpqld/hpql.sock -d myapp query 'SHOW TABLES;'
hpql -S /run/hpqld/hpql.sock -d myapp query 'SHOW CREATE TABLE orders;'
hpql -S /run/hpqld/hpql.sock -d myapp query 'SHOW COLUMNS FROM orders;'
hpql -S /run/hpqld/hpql.sock -d myapp query 'SHOW INDEXES ON orders;'
hpql -S /run/hpqld/hpql.sock -d myapp query 'SHOW TRIGGERS ON orders;'
hpql -S /run/hpqld/hpql.sock -d myapp explain 'GET orders WHERE user_id = 1 SELECT id;'
hpql -S /run/hpqld/hpql.sock -d myapp repl
```

`explain` adds the keyword and supports `GET`, `UPDATE` and `DELETE`. For executed read statistics use `query 'EXPLAIN ANALYZE GET ...;'`. For a disposable load test use `hpql -S "$sock" -d myapp bench --query 'GET users WHERE id = 1 SELECT id;' --concurrency 4 --requests 1000`. Adding `--write-query` and `--write-ratio` can change data.

## Start hpqld and the optional MySQL bridge

Build from source with `cargo build --locked --release --bin hpql --bin hpqld --bin hpql-mysql-bridge`. In an HPQL checkout review `deploy/hpqld.service`, `deploy/hpqld.env.example`, `deploy/hpql-mysql-bridge.service` and `docs/DEPLOYMENT.md` before installing. Match runtime directory ownership to the service users.

1. For a new installation generate the key once with `hpql keygen /etc/hpqld/master.key`. Preserve the existing key for existing storage. Keep a recoverable copy of the key independently of the data.
2. On the first boot of an empty catalog supply a unique `HPQL_ROOT_PASSWORD` via a protected environment, then remove the bootstrap setting. It does not rotate existing credentials. Start the server with its key file and a private socket.

```bash
hpqld --data-dir /var/lib/hpqld --key-file /etc/hpqld/master.key \
  --unix-socket /run/hpqld/hpql.sock --max-memory-mb 256 --search-cache-mb 64
```

The native socket defaults to 0600. A separate bridge account needs directory traversal and connect permission, such as the supplied units' 0660 native socket with a dedicated group. Keep data and keys private to the daemon. For remote clients configure `--listen-tls`, `--tls-cert` and `--tls-key`. Plaintext TCP requires both `--listen-insecure` and `--allow-insecure-tcp`.

3. Verify native `health` and provision scoped logins. Start a bridge only for MySQL/MariaDB protocol clients. Upgrade the daemon before the bridge. The example service uses a separate socket directory.

```bash
hpql-mysql-bridge --hpql-socket /run/hpqld/hpql.sock \
  --mysql-socket /run/hpql-mysql-bridge/mysql.sock --socket-mode 0660
```

Point the application at the **MySQL** socket. A custom installation may choose another path. The bridge supports Unix sockets or loopback TCP and forwards authentication to the native Unix socket. Use a scoped application account. Global administrators use the native interface. Verify actual ORM SQL, prepared statements, schema upgrades, `LastInsertId`, savepoints and reconnects. Use explicit transactions. The bridge rejects disabling autocommit and unsupported controls such as XA.

## Accounts and grants

Use a native administrative session. Process the following as separate statements. Send a password-bearing statement through protected stdin, e.g. `hpql -S "$sock" query - < "$private_statement"`. The password placeholder is for illustration only. Avoid passing credentials in command arguments, logs or checked-in files.

```hpql
CREATE DATABASE IF NOT EXISTS myapp;
CREATE USER 'app'@'localhost' IDENTIFIED BY '<unique generated password>';
GRANT READ, WRITE ON myapp.* TO 'app'@'localhost';
SHOW GRANTS FOR 'app'@'localhost';
```

- `SHOW DATABASES`, `SHOW TABLES` and the catalog views reflect visibility. Use `SHOW GRANTS;` as the application account. Account host matching prefers specific matches. The bridge appears local to the daemon.
- Scope privileges to `myapp.orders`, `myapp.*` or `*.*`. Returning data requires READ. A locking read requires READ and WRITE. Check joins, nested reads, FK parents, cascades and trigger targets. Give a migration account DDL on its database when needed.
- ADMIN and METRICS are global. For monitoring use `GRANT METRICS ON *.* TO 'monitor'@'localhost';` on an existing account. Global ALL includes administrative access.
- Use `ALTER USER ... IDENTIFIED BY ...` to rotate a password. Inspect `SHOW USERS;` and `SHOW GRANTS FOR ...;` before changing access. `REVOKE WRITE ON myapp.* FROM 'app'@'localhost';` removes the exact scope. A broader grant can still supply access. Changes may invalidate transactions.

## Migrate and verify

For SQLite use [the embedded importer](sqlite-compat.md). For MariaDB or Prisma, the CLI translates a **schema** and writes a new file. Pick the appropriate source.

```bash
hpql import mariadb --dump schema.sql -o from-mariadb.hpql
hpql import prisma prisma/schema.prisma -o from-prisma.hpql
```

1. For MariaDB start with a schema-only SQL dump. Review translator warnings, types, defaults, generated columns, keys, foreign key actions, collations, partial indexes and application-specific objects. Save the reviewed script as `schema.hpql`. Generate TypeScript types with `hpql codegen ts schema.hpql -o types.ts`.
2. Apply to a fresh staging database. `migrate` executes statements in order without an automatic enclosing transaction or a migration ledger. Use an explicit transaction for compatible table/trigger changes. Keep database and user administration and `TRACK` outside it. Check existing state before reapplying a partially completed migration.
3. For NDJSON provide one row object per line, create tables first and load parents before children. Each chunk commits separately. Compare the printed total table count with the expected count and account for any existing rows.

**Check the translated primary key.** The 0.9.4 MariaDB importer looks for a table-level `PRIMARY KEY (id)`. Inline `id BIGINT PRIMARY KEY AUTO_INCREMENT` can produce a synthetic `_hpql_id` primary key and leave `id` as a non-PK auto-increment column instead of the primary key. Use a table-level key in the input copy or correct the translated schema to `id i64 PRIMARY KEY AUTO_INCREMENT`. Composite keys can become a synthetic ID plus a unique index. Review identity and references before loading data.

```bash
hpql -S "$sock" -d staging migrate schema.hpql
hpql -S "$sock" -d staging import ndjson --table users --input users.ndjson --chunk-size 2500 --verify
```

For a portable HPQL script containing both schema and rows use `hpql -S "$sock" -d staging import hpql dump.hpql` on a suitable fresh target instead. Verify counts, representative values, generated IDs, FK behavior, index plans and application reads and writes. Keep the source recoverable until cutover and reconcile intervening writes.

### Exports and standby sync

- Native and NDJSON dumps use **offline** storage. For example, with the daemon stopped run `hpql --local "$data" --key-file "$key" -d myapp dump -o dump.hpql`. For NDJSON add `--table users --format ndjson` and use a new output file. Native dumps support `--schema-only` and `--data-only`.
- `hpql -S "$sock" -d myapp dump --format mariadb -o sync.sql` streams a live transactional snapshot. **The SQL deletes and reinserts rows in existing destination tables.** Review the file, target schema and recovery plan before applying. Protect plaintext exports. A long export can exceed the server transaction lifetime.
- For Gitea, inspect `deploy/sync-gitea-db.sh` and the configured socket paths. `status` compares counts. `hpql-to-mariadb` refreshes a standby from the live server. `mariadb-to-hpql` requires quiesced source writes and stops the bridge and daemon for all databases during refresh. `switch mariadb` and `switch hpql` also stop the app, sync, edit configuration and restart. Rehearse on a copy and keep independent backups. Counts alone miss changed values.

## Offline backup, restore and compaction

Stop application writes, bridge and daemon before offline access. Verify the actual data path, available space, key, matching CLI and fresh output names. A server backup covers **all databases, users, grants, sequences and live rows** even with a default database configured. It omits temporary (`TEMP`) tables, expired rows and internal change history. The archive uses the data key by default. If using a separate `--backup-key-file`, retain that key for the whole archive set.

```bash
hpql --local "$data" --key-file "$key" backup "$master" --write-index "$index"
# At a later offline checkpoint
hpql --local "$data" --key-file "$key" backup "$diff" --base "$index"

# Rehearse into a fresh directory using the original key to read the archive
trial=$(mktemp -d)
hpql keygen "$trial/new.key"
hpql --local "$trial/restored" --key-file "$trial/new.key" \
  restore "$master" --apply "$diff" --backup-key-file "$key" --multi-db
hpql --local "$trial/restored" --key-file "$trial/new.key" query 'SHOW DATABASES;'
```

- The encrypted master is `HPQLBAK5`. `HPQLIDX1` is a compact base index for creating diffs when the master is offsite. Keep the master for restore. A differential `HPQLDIF1` is relative to its chosen base. For incremental chains use the matching `--base-apply` history and apply diffs in lineage order. Do not stack independent diffs that share the same master.
- Merge a verified chain without opening a database using `hpql backup-merge "$master" --apply "$diff" -o "$merged" --backup-key-file "$key"`. Restore accepts older encrypted master versions 1–4 with the matching key. Keep pre-upgrade backups and matching binaries. For schema adaptation inspect `restore --help` and the reference-schema procedure in `docs/DEPLOYMENT.md`.
- Verify restored records, expected counts, permissions and representative indexed queries. Re-enable change tracking and bootstrap consumers. Preserve later writes before cutover. `restore --force` replaces **all databases and users** in the target.
- For server maintenance use `hpql --local "$data" --key-file "$key" compact` offline. To split a legacy server file use `hpql --key-file "$key" migrate-layout --from "$old_file" --to "$new_dir"`. Keep the old layout and key until verification.
