#!/usr/bin/env bash
# Zero-downtime online migration of Giggin Global (204 tables, ~102k rows) into the
# SINGLE unified `hpqld` server (/run/hpqld/hpql.sock) + single MySQL socket
# (/run/hpqld/mysql.sock), using native MariaDB-style `CREATE DATABASE`,
# `CREATE USER`, and `GRANT ALL ON <db>.*` — ZERO extra config files and ZERO
# Gitea downtime!
#
# Usage (as root on `fidelity`):
#   bash /home/stig/hpql-giggin-staging/migrate-giggin-staging.sh
#   # Optional: load under a different DB name (default: giggin_global) or custom .env:
#   bash /home/stig/hpql-giggin-staging/migrate-giggin-staging.sh --target-db giggin_staging --env-file /home/stig/www/giggin-beta/.env
#
# Safety guarantees:
# - 100% read-only against MariaDB `giggin_global` (`--single-transaction`).
# - 100% online against live `hpqld` — Gitea stays up the entire time!
# - Strictly isolated by `hpqld` per-user RBAC (`giggin_admin` can ONLY access its
#   granted database and cannot read or `USE phoenix_git_repo`).
set -euo pipefail

ENV_FILE="${ENV_FILE:-/home/stig/www/giggin.es/.env}"
TARGET_DB=""
HPQL_SOCK="${HPQL_SOCK:-/run/hpqld/hpql.sock}"
MYSQL_BRIDGE_SOCK="${MYSQL_BRIDGE_SOCK:-/run/hpqld/mysql.sock}"
HPQL_BIN="${HPQL_BIN:-/usr/local/bin/hpql}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      ENV_FILE="${2:?missing path after --env-file}"
      shift 2
      ;;
    --target-db)
      TARGET_DB="${2:?missing database name after --target-db}"
      shift 2
      ;;
    -h|--help)
      cat <<EOF
Usage: $0 [--env-file /path/to/.env] [--target-db <db_name>]

Migrates Giggin Global's MariaDB database directly into the single live `hpqld`
instance over ${HPQL_SOCK}, creates the MySQL user & GRANTs inside `hpqld`,
and verifies access through the single ${MYSQL_BRIDGE_SOCK} socket.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root (e.g. 'su -l' then run this script)." >&2
  exit 1
fi
if [[ ! -r "$ENV_FILE" ]]; then
  echo "ERROR: cannot read env file '${ENV_FILE}'." >&2
  exit 1
fi
if [[ ! -r /etc/hpqld/hpqld.env ]]; then
  echo "ERROR: /etc/hpqld/hpqld.env not found." >&2
  exit 1
fi
if [[ ! -S "$HPQL_SOCK" ]]; then
  echo "ERROR: live hpqld socket ${HPQL_SOCK} not found (is hpqld running?)." >&2
  exit 1
fi

# Load hpqld root credentials into environment (never printed or passed on argv)
set -a
# shellcheck disable=SC1091
source /etc/hpqld/hpqld.env
set +a
export HPQL_SOCKET="$HPQL_SOCK"
export HPQL_USER="${HPQL_ROOT_USER:-root}"
export HPQL_PASSWORD="${HPQL_ROOT_PASSWORD:-}"

WORK="$(mktemp -d -t hpql-giggin-migrate-XXXXXX)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
umask 077

# 1. Parse source DATABASE_URL from Giggin's .env safely (never prints secrets)
SRC_CNF="$WORK/source-mariadb.cnf"
META_ENV="$WORK/meta.env"
python3 - "$ENV_FILE" "$SRC_CNF" "$META_ENV" <<'PYEOF'
import sys, urllib.parse

env_path, cnf_path, meta_path = sys.argv[1:4]
url = None
with open(env_path, "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if s.startswith("DATABASE_URL="):
            url = s.split("=", 1)[1].strip().strip('"').strip("'")
            break
if not url:
    raise SystemExit(f"ERROR: DATABASE_URL not found in {env_path}")

u = urllib.parse.urlparse(url)
qs = urllib.parse.parse_qs(u.query)
user = urllib.parse.unquote(u.username or "")
pw = urllib.parse.unquote(u.password or "")
db = u.path.lstrip("/")
sock = qs.get("socketPath", qs.get("host", [""]))[0]
host = u.hostname or "127.0.0.1"
port = u.port or 3306

with open(cnf_path, "w", encoding="utf-8") as out:
    out.write("[client]\n")
    out.write(f"user={user}\n")
    out.write(f"password={pw}\n")
    out.write("default-character-set=utf8mb4\n")
    if sock.startswith("/"):
        out.write(f"socket={sock}\n")
    else:
        out.write(f"host={host}\n")
        out.write(f"port={port}\n")

with open(meta_path, "w", encoding="utf-8") as out:
    out.write(f"SRC_DB={db}\n")
    out.write(f"APP_USER={user}\n")
    out.write(f"APP_PASS={pw}\n")
PYEOF

# shellcheck disable=SC1090
source "$META_ENV"
TARGET_DB="${TARGET_DB:-$SRC_DB}"

BRIDGE_CNF="$WORK/hpql-bridge.cnf"
cat > "$BRIDGE_CNF" <<EOF
[client]
user=${APP_USER}
password=${APP_PASS}
socket=${MYSQL_BRIDGE_SOCK}
default-character-set=utf8mb4
EOF

echo "=== 1. Creating database '${TARGET_DB}' & user '${APP_USER}'@'localhost' inside live hpqld ==="
# Drop & recreate target DB cleanly for idempotent staging reloads (never touches phoenix_git_repo!)
"$HPQL_BIN" query "DROP DATABASE IF EXISTS \`${TARGET_DB}\`;"
"$HPQL_BIN" query "CREATE DATABASE \`${TARGET_DB}\`;"

# Create the native DB user inside hpqld with exact password & scoped database grant
python3 - "$HPQL_BIN" "$APP_USER" "$APP_PASS" "$TARGET_DB" <<'PYEOF'
import subprocess, sys
hpql_bin, user, pw, db = sys.argv[1:5]
esc_pw = pw.replace("\\", "\\\\").replace("'", "\\'")
for stmt in [
    f"CREATE USER IF NOT EXISTS '{user}'@'localhost' IDENTIFIED BY '{esc_pw}';",
    f"GRANT ALL ON `{db}`.* TO '{user}'@'localhost';",
]:
    subprocess.run([hpql_bin, "query", stmt], check=True)
PYEOF
unset APP_PASS

echo "=== 2. Exporting schema (read-only) & migrating 204 tables online into live hpqld ==="
mysqldump --defaults-extra-file="$SRC_CNF" --single-transaction --no-data --skip-triggers --skip-routines "$SRC_DB" > "$WORK/schema.sql"
"$HPQL_BIN" import mariadb --dump "$WORK/schema.sql" -o "$WORK/schema.hpql"
"$HPQL_BIN" -d "$TARGET_DB" migrate "$WORK/schema.hpql"

echo "=== 3. Bulk-loading ALL rows online into live hpqld (zero downtime for Gitea) ==="
python3 - "$SRC_CNF" "$SRC_DB" "$TARGET_DB" "$WORK" "$HPQL_BIN" <<'PYEOF'
import json, os, subprocess, sys, time

cnf, src_db, target_db, work, hpql_bin = sys.argv[1:6]
NULL_SENTINEL = "__HPQL_SQL_NULL__"

def mysql_query(sql):
    p = subprocess.run(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--skip-column-names", src_db, "-e", sql],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return p.stdout.decode("utf-8", errors="replace").splitlines()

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

tables = mysql_query(
    f"SELECT table_name FROM information_schema.tables "
    f"WHERE table_schema = '{src_db}' AND table_type = 'BASE TABLE' ORDER BY table_rows DESC;"
)
total, non_empty, t_all = 0, 0, time.monotonic()
for tbl in tables:
    cols_raw = mysql_query(
        f"SELECT column_name, column_type, data_type FROM information_schema.columns "
        f"WHERE table_schema = '{src_db}' AND table_name = '{tbl}' ORDER BY ordinal_position;"
    )
    cols, exprs = [], []
    for line in cols_raw:
        cname, ctype, dtype = line.split("\t")
        cl, dl = ctype.lower(), dtype.lower()
        if dl in ("datetime", "timestamp"):
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', DATE_FORMAT(`{cname}`, '%Y-%m-%d %H:%i:%s.%f'))"
            kind = "str"
        elif dl == "date":
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', DATE_FORMAT(`{cname}`, '%Y-%m-%d'))", "str"
        elif dl in ("blob", "tinyblob", "mediumblob", "longblob", "varbinary", "binary"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', HEX(`{cname}`))", "hex"
        elif cl.startswith("tinyint(1)"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "bool"
        elif dl in ("bigint", "int", "integer", "smallint", "mediumint", "tinyint"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "int"
        elif dl in ("double", "float"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "float"
        elif dl == "decimal":
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', CAST(`{cname}` AS CHAR))", "str"
        else:
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "str"
        exprs.append(expr)
        cols.append((cname, kind))

    ndjson_path = os.path.join(work, f"{tbl}.ndjson")
    proc = subprocess.Popen(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--quick", "--skip-column-names", src_db,
         "-e", f"SELECT {', '.join(exprs)} FROM `{tbl}`;"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    rc = 0
    with open(ndjson_path, "w", encoding="utf-8") as out:
        for raw in proc.stdout:
            fields = raw.rstrip(b"\r\n").decode("utf-8", errors="replace").split("\t")
            obj = {}
            for idx, (cname, kind) in enumerate(cols):
                val = unescape(fields[idx]) if idx < len(fields) else None
                if val is None:
                    obj[cname] = None
                elif kind == "hex":
                    obj[cname] = {"$hex": val}
                elif kind == "bool":
                    obj[cname] = (val != "0" and val.lower() != "false")
                elif kind == "int":
                    obj[cname] = int(val)
                elif kind == "float":
                    obj[cname] = float(val)
                else:
                    obj[cname] = val
            out.write(json.dumps(obj, ensure_ascii=False) + "\n")
            rc += 1
    if proc.wait() != 0:
        raise RuntimeError(f"export failed on {tbl}: {proc.stderr.read().decode()}")
    if rc == 0:
        os.remove(ndjson_path)
        continue
    t0 = time.monotonic()
    subprocess.run(
        [hpql_bin, "-d", target_db, "import", "ndjson", "--table", tbl, "--input", ndjson_path, "--chunk-size", "2500"],
        check=True, stdout=subprocess.DEVNULL
    )
    os.remove(ndjson_path)
    total += rc
    non_empty += 1
    if rc >= 500:
        dt = time.monotonic() - t0
        print(f"  loaded {tbl:<34} {rc:>8} rows in {dt:5.2f}s ({rc/max(dt,0.001):>7.0f} rows/s)")

print(f"Online bulk-loaded {total} rows across {non_empty} non-empty tables ({len(tables)} total) in {time.monotonic() - t_all:.2f}s")
PYEOF

echo "=== 4. Verifying ALL 204 tables & native per-user auth over single ${MYSQL_BRIDGE_SOCK} ==="
python3 - "$SRC_CNF" "$BRIDGE_CNF" "$SRC_DB" "$TARGET_DB" <<'PYEOF'
import subprocess, sys

m_cnf, h_cnf, src_db, target_db = sys.argv[1:5]

def q(cnf, db, sql):
    p = subprocess.run(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--skip-column-names", db, "-e", sql],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return p.stdout.decode("utf-8", errors="replace").splitlines()

tables = sorted(q(m_cnf, src_db, f"SELECT table_name FROM information_schema.tables WHERE table_schema='{src_db}' AND table_type='BASE TABLE';"))
m_total = h_total = diffs = 0
for t in tables:
    mc = int(q(m_cnf, src_db, f"SELECT COUNT(*) FROM `{t}`;")[0])
    hc = int(q(h_cnf, target_db, f"SELECT COUNT(*) FROM `{t}`;")[0])
    m_total += mc
    h_total += hc
    if mc != hc:
        diffs += 1
        print(f"  MISMATCH {t:<36} mariadb={mc} hpql={hc}")

print(f"Verified {len(tables)} tables as '{target_db}' | MariaDB={m_total} rows | HPQL={h_total} rows | Mismatches={diffs}")
if diffs > 0:
    raise SystemExit("ERROR: row count mismatch detected!")
PYEOF

echo "=== 5. Smoke-checking DATETIME(3) & RBAC isolation as '${APP_USER}' ==="
mysql --defaults-extra-file="$BRIDGE_CNF" "$TARGET_DB" -e "SELECT id, createdAt FROM \`Gig\` LIMIT 3;"
if mysql --defaults-extra-file="$BRIDGE_CNF" phoenix_git_repo -e "SELECT 1;" >/dev/null 2>&1; then
  echo "WARN: expected RBAC to deny ${APP_USER} access to phoenix_git_repo!" >&2
else
  echo "RBAC OK: '${APP_USER}' is strictly denied access to 'phoenix_git_repo'!"
fi

echo ""
echo "========================================================================"
echo " GIGGIN DATABASE '${TARGET_DB}' IS LIVE ON THE SINGLE SOCKET ${MYSQL_BRIDGE_SOCK}"
echo "========================================================================"
echo "Point your staging Giggin .env DATABASE_URL at the single hpql MySQL socket:"
echo "  DATABASE_URL=\"mysql://${APP_USER}:<your-password>@localhost:3306/${TARGET_DB}?host=${MYSQL_BRIDGE_SOCK}\""
echo "========================================================================"
