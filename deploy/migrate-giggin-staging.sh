#!/usr/bin/env bash
# Isolated staging migration: MariaDB `giggin_global` (204 tables, ~102k rows) ->
# encrypted `hpqld-giggin-staging` + `hpql-mysql-bridge-giggin-staging` on
# `/run/hpqld-giggin-staging/mysql.sock` (group `stig`, mode `0660`).
#
# Run as root on `fidelity`:
#   bash /home/stig/hpql-gitea-deploy/migrate-giggin-staging.sh
#   # Or specify a different .env file:
#   bash /home/stig/hpql-gitea-deploy/migrate-giggin-staging.sh --env-file /home/stig/www/giggin-beta/.env
#
# Safety guarantees:
# - 100% read-only against MariaDB `giggin_global` (`--single-transaction`).
# - 100% isolated from live Gitea (`/var/lib/hpqld` & `/run/hpqld` are untouched).
# - Does NOT edit any `.env` file automatically; prints the 1-line staging
#   `DATABASE_URL` socket path change once all 204 tables pass row-count verification.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ENV_FILE:-/home/stig/www/giggin.es/.env}"
APP_GROUP="${APP_GROUP:-stig}"
DATA_DIR="/var/lib/hpqld-giggin-staging"
ETC_DIR="/etc/hpqld-giggin-staging"
RUN_DIR="/run/hpqld-giggin-staging"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      ENV_FILE="${2:?missing path after --env-file}"
      shift 2
      ;;
    --app-group)
      APP_GROUP="${2:?missing group after --app-group}"
      shift 2
      ;;
    -h|--help)
      cat <<EOF
Usage: $0 [--env-file /path/to/.env] [--app-group stig]

Migrates Giggin Global's MariaDB database into an isolated encrypted HPQL
staging instance on ${RUN_DIR}/mysql.sock without touching production MariaDB
or live Gitea's hpqld instance.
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

WORK="$(mktemp -d -t hpql-giggin-staging-XXXXXX)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
umask 077

# 1. Parse DATABASE_URL from .env safely (never prints secrets)
CNF="$WORK/mariadb.cnf"
META_ENV="$WORK/meta.env"
python3 - "$ENV_FILE" "$CNF" "$META_ENV" <<'PYEOF'
import os, sys, urllib.parse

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
    out.write(f"DB_NAME={db}\n")
    out.write(f"DB_USER={user}\n")
    out.write(f"DB_PASS={pw}\n")
PYEOF

# shellcheck disable=SC1090
source "$META_ENV"

echo "=== 1. Installing binaries & staging systemd units ==="
if [[ -f "$DEPLOY_DIR/hpqld" ]]; then
  install -m 0755 "$DEPLOY_DIR/hpqld" /usr/local/bin/hpqld
fi
if [[ -f "$DEPLOY_DIR/hpql" ]]; then
  install -m 0755 "$DEPLOY_DIR/hpql" /usr/local/bin/hpql
fi
if [[ -f "$DEPLOY_DIR/hpql-mysql-bridge" ]]; then
  install -m 0755 "$DEPLOY_DIR/hpql-mysql-bridge" /usr/local/bin/hpql-mysql-bridge
fi
install -m 0644 "$DEPLOY_DIR/hpqld-giggin-staging.service" /etc/systemd/system/hpqld-giggin-staging.service
install -m 0644 "$DEPLOY_DIR/hpql-mysql-bridge-giggin-staging.service" /etc/systemd/system/hpql-mysql-bridge-giggin-staging.service

id -u hpql >/dev/null 2>&1 || useradd --system --no-create-home --shell /sbin/nologin hpql
usermod -aG "$APP_GROUP" hpql 2>/dev/null || true

mkdir -p "$ETC_DIR" "$DATA_DIR" "$RUN_DIR"
chown "hpql:${APP_GROUP}" "$DATA_DIR" "$RUN_DIR"
chmod 0750 "$DATA_DIR" "$RUN_DIR"
chown root:hpql "$ETC_DIR"
chmod 0750 "$ETC_DIR"

if [[ ! -f "${ETC_DIR}/master.key" ]]; then
  /usr/local/bin/hpql keygen "${ETC_DIR}/master.key"
  chown hpql:hpql "${ETC_DIR}/master.key"
  chmod 0600 "${ETC_DIR}/master.key"
fi

HPQL_ROOT_PW="$(openssl rand -hex 24)"
cat > "${ETC_DIR}/hpqld.env" <<EOF
HPQL_DATA_DIR=${DATA_DIR}
HPQL_KEY_FILE=${ETC_DIR}/master.key
HPQL_UNIX_SOCKET=${RUN_DIR}/hpql.sock
HPQL_MAX_MEMORY_MB=256
HPQL_ROOT_USER=root
HPQL_ROOT_PASSWORD=${HPQL_ROOT_PW}
EOF
chown root:hpql "${ETC_DIR}/hpqld.env"
chmod 0640 "${ETC_DIR}/hpqld.env"

cat > "${ETC_DIR}/mysql-bridge.env" <<EOF
HPQL_USER=root
HPQL_PASSWORD=${HPQL_ROOT_PW}
HPQL_DATABASE=${DB_NAME}
HPQL_MYSQL_USER=${DB_USER}
HPQL_MYSQL_PASSWORD=${DB_PASS}
EOF
chown root:hpql "${ETC_DIR}/mysql-bridge.env"
chmod 0640 "${ETC_DIR}/mysql-bridge.env"

BRIDGE_CNF="$WORK/bridge.cnf"
cat > "$BRIDGE_CNF" <<EOF
[client]
user=${DB_USER}
password=${DB_PASS}
socket=${RUN_DIR}/mysql.sock
default-character-set=utf8mb4
EOF
unset DB_PASS HPQL_ROOT_PW

echo "=== 2. Stopping any prior Giggin staging hpqld/bridge for clean ingest ==="
systemctl stop hpql-mysql-bridge-giggin-staging hpqld-giggin-staging 2>/dev/null || true
rm -f "${DATA_DIR}/hpql.hpqldb"

echo "=== 3. Exporting schema & ALL rows from MariaDB '${DB_NAME}' (read-only) ==="
mysqldump --defaults-extra-file="$CNF" --single-transaction --no-data --skip-triggers --skip-routines "$DB_NAME" > "$WORK/schema.sql"
/usr/local/bin/hpql import mariadb --dump "$WORK/schema.sql" -o "$WORK/schema.hpql"
/usr/local/bin/hpql --local "${DATA_DIR}/hpql.hpqldb" --key-file "${ETC_DIR}/master.key" query "CREATE DATABASE \`${DB_NAME}\`;"
/usr/local/bin/hpql --local "${DATA_DIR}/hpql.hpqldb" --key-file "${ETC_DIR}/master.key" -d "$DB_NAME" migrate "$WORK/schema.hpql"

python3 - "$CNF" "$DB_NAME" "$WORK" "${DATA_DIR}/hpql.hpqldb" "${ETC_DIR}/master.key" <<'PYEOF'
import json, os, subprocess, sys, time

cnf, db_name, work, db_path, key_path = sys.argv[1:6]
hpql_bin = "/usr/local/bin/hpql"
NULL_SENTINEL = "__HPQL_SQL_NULL__"

def mysql_query(sql):
    p = subprocess.run(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--skip-column-names", db_name, "-e", sql],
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
    f"WHERE table_schema = '{db_name}' AND table_type = 'BASE TABLE' ORDER BY table_rows DESC;"
)
total, non_empty, t_all = 0, 0, time.monotonic()
for tbl in tables:
    cols_raw = mysql_query(
        f"SELECT column_name, column_type, data_type FROM information_schema.columns "
        f"WHERE table_schema = '{db_name}' AND table_name = '{tbl}' ORDER BY ordinal_position;"
    )
    cols, exprs = [], []
    for line in cols_raw:
        cname, ctype, dtype = line.split("\t")
        cl, dl = ctype.lower(), dtype.lower()
        if dl in ("datetime", "timestamp"):
            # Export full DATETIME(3)/DATETIME(6) precision as ISO string (supports pre-1970 & post-2038 dates cleanly).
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
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--quick", "--skip-column-names", db_name,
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
        [hpql_bin, "--local", db_path, "--key-file", key_path, "-d", db_name,
         "import", "ndjson", "--table", tbl, "--input", ndjson_path, "--chunk-size", "5000"],
        check=True, stdout=subprocess.DEVNULL
    )
    os.remove(ndjson_path)
    total += rc
    non_empty += 1
    if rc >= 500:
        dt = time.monotonic() - t0
        print(f"  loaded {tbl:<34} {rc:>8} rows in {dt:5.2f}s ({rc/max(dt,0.001):>7.0f} rows/s)")

print(f"Migrated {total} real rows across {non_empty} non-empty tables ({len(tables)} total) in {time.monotonic() - t_all:.2f}s")
PYEOF

chown hpql:hpql "${DATA_DIR}/hpql.hpqldb"
chmod 0600 "${DATA_DIR}/hpql.hpqldb"

echo "=== 4. Starting isolated Giggin staging hpqld + MySQL bridge ==="
systemctl daemon-reload
systemctl enable --now hpqld-giggin-staging hpql-mysql-bridge-giggin-staging

for _ in $(seq 1 50); do
  [[ -S "${RUN_DIR}/mysql.sock" ]] && break
  sleep 0.1
done
ls -l "${RUN_DIR}/hpql.sock" "${RUN_DIR}/mysql.sock"

echo "=== 5. Verifying ALL table row counts (MariaDB vs HPQL staging) ==="
python3 - "$CNF" "$BRIDGE_CNF" "$DB_NAME" <<'PYEOF'
import subprocess, sys

m_cnf, h_cnf, db = sys.argv[1:4]

def q(cnf, sql):
    p = subprocess.run(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--skip-column-names", db, "-e", sql],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return p.stdout.decode("utf-8", errors="replace").splitlines()

tables = sorted(q(m_cnf, f"SELECT table_name FROM information_schema.tables WHERE table_schema='{db}' AND table_type='BASE TABLE';"))
m_total = h_total = diffs = 0
for t in tables:
    mc = int(q(m_cnf, f"SELECT COUNT(*) FROM `{t}`;")[0])
    hc = int(q(h_cnf, f"SELECT COUNT(*) FROM `{t}`;")[0])
    m_total += mc
    h_total += hc
    if mc != hc:
        diffs += 1
        print(f"  MISMATCH {t:<36} mariadb={mc} hpql={hc}")

print(f"Verified {len(tables)} tables | MariaDB={m_total} rows | HPQL staging={h_total} rows | Mismatches={diffs}")
if diffs > 0:
    raise SystemExit("ERROR: row count mismatch detected!")
PYEOF

echo "=== 6. Smoke-checking DATETIME(3) & Prisma-style queries over ${RUN_DIR}/mysql.sock ==="
mysql --defaults-extra-file="$BRIDGE_CNF" "$DB_NAME" -e "SELECT id, createdAt FROM \`Gig\` LIMIT 3;"
echo "On-disk encrypted DB size: $(du -sh "${DATA_DIR}/hpql.hpqldb" | awk '{print $1}')"
echo "Staging hpqld RSS: $(ps -o rss= -p "$(systemctl show -p MainPID --value hpqld-giggin-staging)" | awk '{printf "%.1f MB\n", $1/1024}')"
echo ""
echo "========================================================================"
echo " GIGGIN STAGING HPQL IS READY (ZERO CHANGES MADE TO PRODUCTION)"
echo "========================================================================"
echo "Point your STAGING Giggin .env DATABASE_URL to the staging Unix socket:"
echo "  DATABASE_URL=\"mysql://${DB_USER}:<your-password>@localhost:3306/${DB_NAME}?host=${RUN_DIR}/mysql.sock\""
echo ""
echo "Watch live bridge logs / slow SQL while testing staging:"
echo "  journalctl -fu hpql-mysql-bridge-giggin-staging"
echo "========================================================================"
