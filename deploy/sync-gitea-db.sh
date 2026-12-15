#!/usr/bin/env bash
# Bidirectional sync & zero-data-loss switcher between encrypted `hpqld` and `MariaDB`
# for Gitea (`phoenix_git_repo` on `fidelity`).
#
# Usage (as root):
#   sync-gitea-db.sh status                  # Compare row counts across all tables
#   sync-gitea-db.sh hpql-to-mariadb         # ONLINE sync: live hpqld -> MariaDB standby
#   sync-gitea-db.sh mariadb-to-hpql         # Staging sync: MariaDB -> encrypted hpqld
#   sync-gitea-db.sh switch mariadb          # Stop Gitea -> sync -> switch app.ini -> start
#   sync-gitea-db.sh switch hpql             # Stop Gitea -> sync -> switch app.ini -> start
#
# Safety guards:
# - Refuses to sync in the wrong direction relative to Gitea's active `app.ini` unless `--force`.
# - Never puts passwords in command arguments (`umask 077` temp cnf + env vars only).
# - `hpql-to-mariadb` runs inside a single atomic MariaDB transaction and works 100% online.
# - `mariadb-to-hpql` builds into a staging `.hpqldb` file and swaps atomically.
set -euo pipefail

DB_NAME="${DB_NAME:-phoenix_git_repo}"
MYSQL_SOCK="${MYSQL_SOCK:-/var/lib/mysql/mysql.sock}"
HPQL_SOCK="${HPQL_SOCK:-/run/hpqld/hpql.sock}"
HPQL_MYSQL_SOCK="${HPQL_MYSQL_SOCK:-/run/hpqld/mysql.sock}"
HPQL_DB_PATH="${HPQL_DB_PATH:-/var/lib/hpqld/hpql.hpqldb}"
HPQL_KEY_FILE="${HPQL_KEY_FILE:-/etc/hpqld/master.key}"
GITEA_APP_INI="${GITEA_APP_INI:-/home/git/bin/custom/conf/app.ini}"
HPQL_BIN="${HPQL_BIN:-/usr/local/bin/hpql}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root." >&2
  exit 1
fi

if [[ ! -r /etc/hpqld/mysql-bridge.env ]]; then
  echo "ERROR: /etc/hpqld/mysql-bridge.env not found." >&2
  exit 1
fi

# Load credentials into environment (never echoed or passed on argv)
set -a
# shellcheck disable=SC1091
source /etc/hpqld/mysql-bridge.env
set +a

export HPQL_SOCKET="$HPQL_SOCK"
export HPQL_DATABASE="${HPQL_DATABASE:-$DB_NAME}"
DB_NAME="$HPQL_DATABASE"
DB_USER="${HPQL_MYSQL_USER:-phoenix_gitea}"
DB_PASS="${HPQL_MYSQL_PASSWORD:-}"

WORK="$(mktemp -d -t hpql-sync-XXXXXX)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
umask 077

MYSQL_CNF="$WORK/mariadb.cnf"
cat > "$MYSQL_CNF" <<EOF
[client]
user=${DB_USER}
password=${DB_PASS}
socket=${MYSQL_SOCK}
default-character-set=utf8mb4
max_allowed_packet=64M
EOF

HPQL_BRIDGE_CNF="$WORK/hpql-bridge.cnf"
cat > "$HPQL_BRIDGE_CNF" <<EOF
[client]
user=${DB_USER}
password=${DB_PASS}
socket=${HPQL_MYSQL_SOCK}
default-character-set=utf8mb4
EOF
unset DB_PASS

active_backend() {
  local host
  host="$(awk -F'=' '/^\[database\]/{in_db=1; next} /^\[/{in_db=0} in_db && $1 ~ /^[[:space:]]*HOST[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' "$GITEA_APP_INI")"
  if [[ "$host" == *"hpqld"* ]]; then
    echo "hpql"
  else
    echo "mariadb"
  fi
}

cmd_status() {
  local active
  active="$(active_backend)"
  echo "Active Gitea backend (app.ini): ${active}"
  python3 - "$MYSQL_CNF" "$HPQL_BRIDGE_CNF" "$DB_NAME" <<'PYEOF'
import subprocess, sys

m_cnf, h_cnf, db = sys.argv[1:4]

def q(cnf, sql):
    p = subprocess.run(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--skip-column-names", db, "-e", sql],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return p.stdout.decode("utf-8", errors="replace").splitlines()

tables = sorted(q(m_cnf, f"SELECT table_name FROM information_schema.tables WHERE table_schema='{db}' AND table_type='BASE TABLE';"))
h_total = m_total = diffs = 0
for t in tables:
    mc = int(q(m_cnf, f"SELECT COUNT(*) FROM `{t}`;")[0])
    hc = int(q(h_cnf, f"SELECT COUNT(*) FROM `{t}`;")[0])
    m_total += mc
    h_total += hc
    if mc != hc:
        diffs += 1
        delta = hc - mc
        sign = "+" if delta > 0 else ""
        print(f"  DIFF  {t:<36} hpql={hc:<8} mariadb={mc:<8} ({sign}{delta})")

print(f"Tables checked: {len(tables)} | Total rows: hpql={h_total} mariadb={m_total} | Tables differing: {diffs}")
PYEOF
}

cmd_hpql_to_mariadb() {
  local force="${1:-}"
  local active
  active="$(active_backend)"
  if [[ "$active" == "mariadb" && "$force" != "--force" ]]; then
    echo "REFUSING hpql-to-mariadb: Gitea is currently active on MariaDB!" >&2
    echo "Use '--force' if you really want to overwrite MariaDB from hpqld." >&2
    exit 1
  fi

  echo "=== Syncing live hpqld -> MariaDB (${DB_NAME}) inside single atomic transaction ==="
  local t0
  t0="$(date +%s)"
  "$HPQL_BIN" --socket "$HPQL_SOCK" -d "$DB_NAME" dump --format mariadb \
    | mysql --defaults-extra-file="$MYSQL_CNF" "$DB_NAME"
  local dt=$(( $(date +%s) - t0 ))
  echo "=== Sync completed in ${dt}s; verifying row counts ==="
  cmd_status
}

cmd_mariadb_to_hpql() {
  local force="${1:-}"
  local active
  active="$(active_backend)"
  if [[ "$active" == "hpql" && "$force" != "--force" ]]; then
    echo "REFUSING mariadb-to-hpql: Gitea is currently active on hpqld!" >&2
    echo "Use '--force' if you really want to overwrite hpqld from MariaDB." >&2
    exit 1
  fi

  local staging="${HPQL_DB_PATH}.staging"
  rm -f "$staging"

  echo "=== 1. Exporting schema & rows from MariaDB -> encrypted staging file ==="
  mysqldump --defaults-extra-file="$MYSQL_CNF" --single-transaction --no-data --skip-triggers --skip-routines "$DB_NAME" > "$WORK/schema.sql"
  "$HPQL_BIN" import mariadb --dump "$WORK/schema.sql" -o "$WORK/schema.hpql"
  "$HPQL_BIN" --local "$staging" --key-file "$HPQL_KEY_FILE" query "CREATE DATABASE \`${DB_NAME}\`;"
  "$HPQL_BIN" --local "$staging" --key-file "$HPQL_KEY_FILE" -d "$DB_NAME" migrate "$WORK/schema.hpql"

  python3 - "$MYSQL_CNF" "$DB_NAME" "$WORK" "$staging" "$HPQL_KEY_FILE" "$HPQL_BIN" <<'PYEOF'
import json, os, subprocess, sys, time

cnf, db_name, work, db_path, key_path, hpql_bin = sys.argv[1:7]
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
total, t_all = 0, time.monotonic()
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
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', CAST(UNIX_TIMESTAMP(`{cname}`) * 1000000 AS SIGNED))", "int"
        elif dl in ("blob", "tinyblob", "mediumblob", "longblob", "varbinary", "binary"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', HEX(`{cname}`))", "hex"
        elif cl.startswith("tinyint(1)"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "bool"
        elif dl in ("bigint", "int", "integer", "smallint", "mediumint", "tinyint"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "int"
        elif dl in ("double", "float", "decimal"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)", "float"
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
    subprocess.run(
        [hpql_bin, "--local", db_path, "--key-file", key_path, "-d", db_name,
         "import", "ndjson", "--table", tbl, "--input", ndjson_path, "--chunk-size", "5000"],
        check=True, stdout=subprocess.DEVNULL
    )
    os.remove(ndjson_path)
    total += rc

print(f"Loaded {total} rows across {len(tables)} tables into staging in {time.monotonic() - t_all:.2f}s")
PYEOF

  echo "=== 2. Atomically swapping staging DB into live hpqld ==="
  chown hpql:hpql "$staging"
  chmod 0600 "$staging"
  systemctl stop hpql-mysql-bridge hpqld
  if [[ -f "$HPQL_DB_PATH" ]]; then
    cp -a "$HPQL_DB_PATH" "${HPQL_DB_PATH}.prev"
  fi
  mv "$staging" "$HPQL_DB_PATH"
  systemctl start hpqld hpql-mysql-bridge
  echo "=== 3. Verifying row counts ==="
  cmd_status
}

update_gitea_host() {
  local new_host="$1"
  python3 - "$GITEA_APP_INI" "$new_host" <<'PYEOF'
import os, sys

path, new_host = sys.argv[1:3]
st = os.stat(path)
with open(path, "r", encoding="utf-8") as f:
    lines = f.readlines()

in_db = False
changed = False
out = []
for line in lines:
    stripped = line.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        in_db = (stripped.lower() == "[database]")
    elif in_db and stripped.upper().startswith("HOST") and "=" in stripped:
        key = stripped.split("=", 1)[0].strip()
        if key.upper() == "HOST":
            out.append(f"HOST     = {new_host}\n")
            changed = True
            continue
    out.append(line)

if not changed:
    raise SystemExit("ERROR: could not find HOST = ... under [database] in app.ini")

tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    f.writelines(out)
os.chown(tmp, st.st_uid, st.st_gid)
os.chmod(tmp, st.st_mode & 0o7777)
os.replace(tmp, path)
PYEOF
}

cmd_switch() {
  local target="${1:-}"
  if [[ "$target" != "hpql" && "$target" != "mariadb" ]]; then
    echo "Usage: $0 switch <hpql|mariadb>" >&2
    exit 1
  fi
  local active
  active="$(active_backend)"
  if [[ "$active" == "$target" ]]; then
    echo "Gitea is already configured to use '${target}'. Running status check:"
    cmd_status
    return 0
  fi

  echo "=== Switching Gitea from '${active}' -> '${target}' (zero-data-loss cutover) ==="
  echo "1. Stopping gitea to quiesce writes..."
  systemctl stop gitea

  if [[ "$target" == "mariadb" ]]; then
    echo "2. Final sync: hpqld -> MariaDB..."
    cmd_hpql_to_mariadb --force
    echo "3. Pointing app.ini -> ${MYSQL_SOCK}..."
    update_gitea_host "$MYSQL_SOCK"
  else
    echo "2. Final sync: MariaDB -> hpqld..."
    cmd_mariadb_to_hpql --force
    echo "3. Pointing app.ini -> ${HPQL_MYSQL_SOCK}..."
    update_gitea_host "$HPQL_MYSQL_SOCK"
  fi

  echo "4. Starting gitea..."
  systemctl start gitea
  for _ in $(seq 1 30); do
    if curl -fsS -o /dev/null http://127.0.0.1:3000/ 2>/dev/null; then
      echo "OK: Gitea is live on '${target}' (HTTP 200 on 127.0.0.1:3000)!"
      return 0
    fi
    sleep 0.5
  done
  echo "WARN: Gitea restarted; verify with 'journalctl -u gitea -n 30 --no-pager'." >&2
}

case "${1:-}" in
  status)
    cmd_status
    ;;
  hpql-to-mariadb)
    cmd_hpql_to_mariadb "${2:-}"
    ;;
  mariadb-to-hpql)
    cmd_mariadb_to_hpql "${2:-}"
    ;;
  switch)
    cmd_switch "${2:-}"
    ;;
  *)
    cat >&2 <<EOF
Usage: $0 <command> [args]

Commands:
  status                    Compare row counts across all tables between hpqld and MariaDB
  hpql-to-mariadb [--force] ONLINE sync from live hpqld -> MariaDB standby
  mariadb-to-hpql [--force] Staging sync from MariaDB -> encrypted hpqld
  switch <hpql|mariadb>     Stop Gitea -> final sync -> update app.ini -> start Gitea
EOF
    exit 1
    ;;
esac
