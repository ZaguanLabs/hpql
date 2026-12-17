#!/usr/bin/env bash
# Read from MariaDB and load a separate encrypted HPQL file.
#
# Usage:
#   Supply DATABASE_URL via the environment, then run
#     ./deploy/migrate-mariadb-to-hpql.sh \
#       --prisma /path/to/schema.prisma \
#       --out-db ./staging.hpqldb \
#       --key-file /etc/hpqld/master.key \
#       --db-name giggin

set -euo pipefail

HPQL_BIN="${HPQL_BIN:-hpql}"
PRISMA_SCHEMA=""
OUT_DB=""
KEY_FILE=""
DB_NAME=""
CHUNK_SIZE=10000

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prisma) PRISMA_SCHEMA="$2"; shift 2 ;;
    --out-db) OUT_DB="$2"; shift 2 ;;
    --key-file) KEY_FILE="$2"; shift 2 ;;
    --db-name) DB_NAME="$2"; shift 2 ;;
    --chunk-size) CHUNK_SIZE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${DATABASE_URL:-}" || -z "$OUT_DB" || -z "$KEY_FILE" || -z "$DB_NAME" ]]; then
  echo "Required: DATABASE_URL env var plus --out-db, --key-file, and --db-name" >&2
  exit 1
fi

export -n DATABASE_URL
umask 077
TMP_WORK=$(mktemp -d)
trap 'rm -rf "$TMP_WORK"' EXIT

if [[ ! -f "$KEY_FILE" ]]; then
  "$HPQL_BIN" keygen "$KEY_FILE"
fi

# 1. Translate schema (from Prisma if provided, otherwise mysqldump --no-data)
if [[ -n "$PRISMA_SCHEMA" ]]; then
  "$HPQL_BIN" import prisma "$PRISMA_SCHEMA" -o "$TMP_WORK/schema.hpql"
else
  python3 - "$TMP_WORK/schema.sql" 3<<<"$DATABASE_URL" <<'PY'
import os, sys, urllib.parse, subprocess
with os.fdopen(3, encoding="utf-8") as secret:
    u = urllib.parse.urlparse(secret.read().strip())
env = {"MYSQL_PWD": urllib.parse.unquote(u.password or ""), "PATH": "/usr/bin:/bin:/usr/local/bin"}
cmd = [
    "mysqldump", "--no-data", "--skip-triggers", "--skip-comments",
    "-h", u.hostname or "127.0.0.1", "-P", str(u.port or 3306),
    "-u", urllib.parse.unquote(u.username or ""), u.path.lstrip("/")
]
with open(sys.argv[1], "w", encoding="utf-8") as out:
    subprocess.run(cmd, env=env, stdout=out, check=True)
PY
  "$HPQL_BIN" import mariadb --dump "$TMP_WORK/schema.sql" -o "$TMP_WORK/schema.hpql"
fi

# 2. Initialize target database & apply schema DDL
"$HPQL_BIN" --local "$OUT_DB" --key-file "$KEY_FILE" query "CREATE DATABASE IF NOT EXISTS $DB_NAME;"
"$HPQL_BIN" --local "$OUT_DB" --key-file "$KEY_FILE" -d "$DB_NAME" migrate "$TMP_WORK/schema.hpql"

# 3. Export every non-empty table from MariaDB (read-only) and bulk-load into hpql
python3 - "$TMP_WORK" "$HPQL_BIN" "$OUT_DB" "$KEY_FILE" "$DB_NAME" "$CHUNK_SIZE" 3<<<"$DATABASE_URL" <<'PY'
import sys, os, json, urllib.parse, subprocess

work, hpql_bin, out_db, key_file, db_name, chunk_size = sys.argv[1:]
with os.fdopen(3, encoding="utf-8") as secret:
    u = urllib.parse.urlparse(secret.read().strip())
host = u.hostname or "127.0.0.1"
port = str(u.port or 3306)
user = urllib.parse.unquote(u.username or "")
pw = urllib.parse.unquote(u.password or "")
src_db = u.path.lstrip("/")
env = {"MYSQL_PWD": pw, "PATH": "/usr/bin:/bin:/usr/local/bin"}

def query_lines(sql):
    r = subprocess.run(
        ["mariadb", "--default-character-set=utf8mb4", "-h", host, "-P", port, "-u", user,
         "-D", src_db, "--batch", "--raw", "--skip-column-names", "-e", sql],
        env=env, capture_output=True, check=True
    )
    return [line.decode("utf-8", errors="replace") for line in r.stdout.splitlines() if line]

tables = query_lines(
    f"SELECT table_name FROM information_schema.tables WHERE table_schema = '{src_db}' AND table_type = 'BASE TABLE' ORDER BY table_name;"
)

migrated_tables = 0
total_rows = 0

for tbl in tables:
    cols = query_lines(
        f"SELECT column_name, data_type, column_type FROM information_schema.columns WHERE table_schema = '{src_db}' AND table_name = '{tbl}' ORDER BY ordinal_position;"
    )
    col_meta = [c.split("\t") for c in cols]
    if not col_meta:
        continue

    col_names = [m[0] for m in col_meta]
    select_list = ", ".join(f"COALESCE(CAST(`{c}` AS CHAR), '__HPQL_NULL__')" for c in col_names)
    p = subprocess.Popen(
        ["mariadb", "--default-character-set=utf8mb4", "-h", host, "-P", port, "-u", user,
         "-D", src_db, "--batch", "--raw", "--skip-column-names", "-e", f"SELECT {select_list} FROM `{tbl}`;"],
        env=env, stdout=subprocess.PIPE
    )

    ndjson_path = os.path.join(work, f"{tbl}.ndjson")
    row_count = 0
    with open(ndjson_path, "w", encoding="utf-8") as out:
        for raw in p.stdout:
            parts = raw.decode("utf-8", errors="replace").rstrip("\r\n").split("\t")
            if len(parts) != len(col_meta):
                raise SystemExit(f"Unexpected column count while reading {tbl}")
            obj = {}
            for (cname, dtype, ctype), raw_val in zip(col_meta, parts):
                if raw_val == "__HPQL_NULL__":
                    obj[cname] = None
                elif ctype.lower().startswith("tinyint(1)"):
                    obj[cname] = raw_val in ("1", "true", "TRUE")
                elif dtype in ("int", "bigint", "smallint", "mediumint", "tinyint"):
                    obj[cname] = int(raw_val)
                elif dtype in ("double", "float"):
                    obj[cname] = float(raw_val)
                else:
                    obj[cname] = raw_val
            out.write(json.dumps(obj, ensure_ascii=False) + "\n")
            row_count += 1
    if p.wait() != 0:
        raise SystemExit(f"Failed to read {tbl}")

    if row_count == 0:
        continue

    r = subprocess.run(
        [hpql_bin, "--local", out_db, "--key-file", key_file, "-d", db_name,
         "import", "ndjson", "--table", tbl, "--input", ndjson_path, "--chunk-size", chunk_size],
        capture_output=True, text=True
    )
    if r.returncode == 0:
        migrated_tables += 1
        total_rows += row_count
        print(f"  [OK] {tbl}: {row_count} rows")
    else:
        raise SystemExit(f"Failed to load {tbl}: {r.stderr.strip()}")
    os.remove(ndjson_path)

print(f"\nMigration complete: {migrated_tables} non-empty tables, {total_rows} total rows -> {out_db}")
PY
