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
if [[ ! "$DB_NAME" =~ ^[A-Za-z0-9_-]{1,128}$ ]]; then
  echo "ERROR: invalid --db-name '${DB_NAME}'" >&2
  exit 1
fi
if [[ ! "$CHUNK_SIZE" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: invalid --chunk-size '${CHUNK_SIZE}'" >&2
  exit 1
fi

export -n DATABASE_URL
umask 077
TMP_WORK="$(mktemp -d -t hpql-mariadb-migrate-XXXXXX)"
trap 'rm -rf "$TMP_WORK"' EXIT

# Write mode-0600 MariaDB client defaults file (never export MYSQL_PWD in process env).
SRC_CNF="$TMP_WORK/source.cnf"
SRC_DB_FILE="$TMP_WORK/src_db.txt"
python3 - "$SRC_CNF" "$SRC_DB_FILE" 3<<<"$DATABASE_URL" <<'PY'
import os, re, sys, urllib.parse

cnf_path, src_db_path = sys.argv[1:3]
with os.fdopen(3, encoding="utf-8") as secret:
    u = urllib.parse.urlparse(secret.read().strip())

host = u.hostname or "127.0.0.1"
port = u.port or 3306
user = urllib.parse.unquote(u.username or "")
pw = urllib.parse.unquote(u.password or "")
src_db = u.path.lstrip("/")
qs = urllib.parse.parse_qs(u.query)
sock = qs.get("socketPath", qs.get("host", [""]))[0]

if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", src_db) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", user):
    raise SystemExit("ERROR: invalid source database or username in DATABASE_URL")
if any(c in pw + host + sock for c in "\r\n"):
    raise SystemExit("ERROR: invalid control character in DATABASE_URL")

quoted_pw = pw.replace("\\", "\\\\").replace('"', '\\"')
fd = os.open(cnf_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as out:
    out.write("[client]\n")
    out.write(f"user={user}\n")
    out.write(f'password="{quoted_pw}"\n')
    out.write("default-character-set=utf8mb4\n")
    if sock.startswith("/"):
        out.write(f"socket={sock}\n")
    else:
        out.write(f"host={host}\n")
        out.write(f"port={port}\n")

with open(src_db_path, "w", encoding="utf-8") as out:
    out.write(src_db)
PY
SRC_DB="$(cat "$SRC_DB_FILE")"
unset DATABASE_URL

if [[ ! -f "$KEY_FILE" ]]; then
  "$HPQL_BIN" keygen "$KEY_FILE"
fi

# 1. Translate schema (from Prisma if provided, otherwise mysqldump --no-data)
if [[ -n "$PRISMA_SCHEMA" ]]; then
  "$HPQL_BIN" import prisma "$PRISMA_SCHEMA" -o "$TMP_WORK/schema.hpql"
else
  mysqldump --defaults-extra-file="$SRC_CNF" --single-transaction --no-data --skip-triggers --skip-comments "$SRC_DB" > "$TMP_WORK/schema.sql"
  "$HPQL_BIN" import mariadb --dump "$TMP_WORK/schema.sql" -o "$TMP_WORK/schema.hpql"
fi

# 2. Initialize target database & apply schema DDL
"$HPQL_BIN" --local "$OUT_DB" --key-file "$KEY_FILE" query "CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\`;"
"$HPQL_BIN" --local "$OUT_DB" --key-file "$KEY_FILE" -d "$DB_NAME" migrate "$TMP_WORK/schema.hpql"

# 3. Export every non-empty table from MariaDB (read-only) using escaped TSV + HEX blobs and bulk-load into hpql
python3 - "$SRC_CNF" "$SRC_DB" "$TMP_WORK" "$HPQL_BIN" "$OUT_DB" "$KEY_FILE" "$DB_NAME" "$CHUNK_SIZE" <<'PY'
import json, os, re, subprocess, sys, tempfile

cnf, src_db, work, hpql_bin, out_db, key_file, db_name, chunk_size = sys.argv[1:]
NULL_SENTINEL = "__HPQL_SQL_NULL__"
SAFE_IDENT = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
work_real = os.path.realpath(work)

def check_ident(name, label):
    if not SAFE_IDENT.fullmatch(name):
        raise SystemExit(f"ERROR: unsafe {label} identifier: {name!r}")
    return name

def sql_lit(val):
    return "'" + val.replace("\\", "\\\\").replace("'", "''") + "'"

def unescape(s):
    if s in (r"\N", NULL_SENTINEL):
        return None
    out, i, n = [], 0, len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            out.append({"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "0": "\0"}.get(nxt, nxt))
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)

check_ident(src_db, "source database")
check_ident(db_name, "target database")

def query_lines(sql):
    r = subprocess.run(
        ["mariadb", f"--defaults-extra-file={cnf}", "-D", src_db,
         "--batch", "--skip-column-names", "-e", sql],
        capture_output=True, check=True
    )
    return [line.decode("utf-8", errors="replace") for line in r.stdout.splitlines() if line]

tables = query_lines(
    f"SELECT table_name FROM information_schema.tables "
    f"WHERE table_schema = {sql_lit(src_db)} AND table_type = 'BASE TABLE' ORDER BY table_name;"
)

migrated_tables = 0
total_rows = 0

for tbl_idx, tbl in enumerate(tables):
    check_ident(tbl, "table")
    cols_raw = query_lines(
        f"SELECT column_name, data_type, column_type FROM information_schema.columns "
        f"WHERE table_schema = {sql_lit(src_db)} AND table_name = {sql_lit(tbl)} ORDER BY ordinal_position;"
    )
    if not cols_raw:
        continue

    cols, exprs = [], []
    for line in cols_raw:
        cname, dtype, ctype = line.split("\t")
        check_ident(cname, f"column on {tbl}")
        dl, cl = dtype.lower(), ctype.lower()
        if dl in ("datetime", "timestamp"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', DATE_FORMAT(`{cname}`, '%Y-%m-%d %H:%i:%s.%f'))", "str"
        elif dl == "date":
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', DATE_FORMAT(`{cname}`, '%Y-%m-%d'))", "str"
        elif dl in ("blob", "tinyblob", "mediumblob", "longblob", "varbinary", "binary"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', HEX(`{cname}`))", "hex"
        elif cl.startswith("tinyint(1)"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "bool"
        elif dl in ("bigint", "int", "integer", "smallint", "mediumint", "tinyint"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "int"
        elif dl == "decimal":
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', CAST(`{cname}` AS CHAR))", "str"
        elif dl in ("double", "float"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "float"
        else:
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "str"
        exprs.append(expr)
        cols.append((cname, kind))

    ndjson_path = os.path.join(work_real, f"table-{tbl_idx}.ndjson")
    if os.path.commonpath([work_real, os.path.realpath(ndjson_path)]) != work_real:
        raise SystemExit("ERROR: staged output path escaped work directory")

    row_count = 0
    with tempfile.TemporaryFile() as err_file:
        p = subprocess.Popen(
            ["mariadb", f"--defaults-extra-file={cnf}", "-D", src_db,
             "--batch", "--quick", "--skip-column-names", "-e", f"SELECT {', '.join(exprs)} FROM `{tbl}`;"],
            stdout=subprocess.PIPE, stderr=err_file
        )
        with open(ndjson_path, "w", encoding="utf-8") as out:
            for raw in p.stdout:
                parts = raw.rstrip(b"\r\n").decode("utf-8", errors="replace").split("\t")
                if len(parts) != len(cols):
                    raise SystemExit(f"Unexpected column count while reading {tbl}")
                obj = {}
                for (cname, kind), raw_val in zip(cols, parts):
                    val = unescape(raw_val)
                    if val is None:
                        obj[cname] = None
                    elif kind == "hex":
                        obj[cname] = {"$hex": val}
                    elif kind == "bool":
                        obj[cname] = val in ("1", "true", "TRUE")
                    elif kind == "int":
                        obj[cname] = int(val)
                    elif kind == "float":
                        obj[cname] = float(val)
                    else:
                        obj[cname] = val
                out.write(json.dumps(obj, ensure_ascii=False) + "\n")
                row_count += 1
        if p.wait() != 0:
            err_file.seek(0)
            raise SystemExit(f"Failed to read {tbl}: {err_file.read().decode(errors='replace')}")

    if row_count == 0:
        os.remove(ndjson_path)
        continue

    r = subprocess.run(
        [hpql_bin, "--local", out_db, "--key-file", key_file, "-d", db_name,
         "import", "ndjson", "--table", tbl, "--input", ndjson_path, "--chunk-size", chunk_size],
        capture_output=True, text=True
    )
    os.remove(ndjson_path)
    if r.returncode == 0:
        migrated_tables += 1
        total_rows += row_count
        print(f"  [OK] {tbl}: {row_count} rows")
    else:
        raise SystemExit(f"Failed to load {tbl}: {r.stderr.strip()}")

print(f"\nMigration complete: {migrated_tables} non-empty tables, {total_rows} total rows -> {out_db}")
PY
