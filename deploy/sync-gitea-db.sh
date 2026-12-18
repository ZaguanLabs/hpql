#!/usr/bin/env bash
# Bidirectional sync and planned cutover between encrypted `hpqld` and `MariaDB`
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
# - `hpql-to-mariadb` runs inside a single atomic MariaDB transaction with a pinned source snapshot.
# - `mariadb-to-hpql` refreshes Gitea in a private copy under an offline file lock.
set -euo pipefail

DB_NAME="${DB_NAME:-phoenix_git_repo}"
MYSQL_SOCK="${MYSQL_SOCK:-/var/lib/mysql/mysql.sock}"
HPQL_SOCK="${HPQL_SOCK:-/run/hpqld/hpql.sock}"
HPQL_MYSQL_SOCK="${HPQL_MYSQL_SOCK:-/run/hpql-mysql-bridge/mysql.sock}"
HPQL_DB_PATH="${HPQL_DB_PATH:-/var/lib/hpqld/hpql.hpqldb}"
HPQL_KEY_FILE="${HPQL_KEY_FILE:-/etc/hpqld/master.key}"
GITEA_OS_USER="${GITEA_OS_USER:-git}"
GITEA_APP_INI="${GITEA_APP_INI:-/home/git/bin/custom/conf/app.ini}"
HPQL_BIN="${HPQL_BIN:-/usr/local/bin/hpql}"
LOCK_FILE="${HPQL_SYNC_LOCK:-/run/hpql-sync.lock}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root." >&2
  exit 1
fi

umask 077
# Serialize scheduled sync and manual cutovers via a dedicated runtime lockfile (not script inode).
exec 8>"$LOCK_FILE"
flock -n 8 || { echo "Another Gitea sync is running" >&2; exit 1; }
unset HPQL_LOCAL_DB HPQL_DATABASE

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/gitea-access.sh"
DB_USER="${DB_USER:-phoenix_gitea}"
DB_PASS="$(gitea_password)"
gitea_validate_account

WORK="$(mktemp -d -t hpql-sync-XXXXXX)"
GITEA_STOPPED_BY_SWITCH=0
cleanup() {
  local rc=$?
  if [[ "$GITEA_STOPPED_BY_SWITCH" -eq 1 && "$rc" -ne 0 ]]; then
    echo "WARN: switch failed (exit $rc); restarting gitea so service is not left down..." >&2
    systemctl start gitea || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

MYSQL_CNF="$WORK/mariadb.cnf"
gitea_client_config "$MYSQL_SOCK" > "$MYSQL_CNF"
echo 'max_allowed_packet=64M' >> "$MYSQL_CNF"
HPQL_BRIDGE_CNF="$WORK/hpql-bridge.cnf"
gitea_bridge_config "$HPQL_MYSQL_SOCK" > "$HPQL_BRIDGE_CNF"

active_backend() {
  local host
  host="$(awk -F'=' '/^\[database\]/{in_db=1; next} /^\[/{in_db=0} in_db && $1 ~ /^[[:space:]]*HOST[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' "$GITEA_APP_INI")"
  if [[ "$host" == "$HPQL_MYSQL_SOCK" && "$host" != "$MYSQL_SOCK" ]]; then
    echo "hpql"
  elif [[ "$host" == "$MYSQL_SOCK" && "$host" != "$HPQL_MYSQL_SOCK" ]]; then
    echo "mariadb"
  else
    echo "Unknown or ambiguous Gitea database socket. Refusing sync." >&2
    return 1
  fi
}

cmd_status() {
  local active
  active="$(active_backend)"
  echo "Active Gitea backend (app.ini): ${active}"
  python3 - "$MYSQL_CNF" "$HPQL_BRIDGE_CNF" "$DB_NAME" <<'PYEOF'
import re, subprocess, sys

m_cnf, h_cnf, db = sys.argv[1:4]
SAFE_IDENT = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

def sql_lit(val):
    return "'" + val.replace("\\", "\\\\").replace("'", "''") + "'"

if not SAFE_IDENT.fullmatch(db):
    raise SystemExit(f"ERROR: unsafe database name: {db!r}")

def q(cnf, sql):
    option = "--defaults-file" if cnf == h_cnf else "--defaults-extra-file"
    p = subprocess.run(
        ["mysql", f"{option}={cnf}", "--batch", "--skip-column-names", db, "-e", sql],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return p.stdout.decode("utf-8", errors="replace").splitlines()

tables = sorted(q(m_cnf, f"SELECT table_name FROM information_schema.tables WHERE table_schema={sql_lit(db)} AND table_type='BASE TABLE';"))
h_total = m_total = diffs = 0
for t in tables:
    if not SAFE_IDENT.fullmatch(t):
        raise SystemExit(f"ERROR: unsafe table identifier: {t!r}")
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
if not tables or diffs:
    raise SystemExit("No source tables or row counts differ. Verify before cutover.")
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
  HPQL_USER="$DB_USER" HPQL_PASSWORD="$DB_PASS" "$HPQL_BIN" --socket "$HPQL_SOCK" -d "$DB_NAME" dump --format mariadb \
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

  # Validate the scoped account while the current server is still online.
  HPQL_USER="$DB_USER" HPQL_PASSWORD="$DB_PASS" "$HPQL_BIN" --socket "$HPQL_SOCK" -d "$DB_NAME" query "SHOW TABLES;" >/dev/null
  echo "=== 1. Exporting schema and rows from the quiescent MariaDB source ==="
  mysqldump --defaults-extra-file="$MYSQL_CNF" --single-transaction --no-data --skip-triggers --skip-routines "$DB_NAME" > "$WORK/schema.sql"
  "$HPQL_BIN" import mariadb --dump "$WORK/schema.sql" -o "$WORK/schema.hpql"
  python3 - "$MYSQL_CNF" "$DB_NAME" "$WORK" "$HPQL_DB_PATH" "$HPQL_KEY_FILE" "$HPQL_BIN" <<'PYEOF'
import fcntl, json, os, re, stat, subprocess, sys, tempfile, time

cnf, db_name, work, db_path, key_path, hpql_bin = sys.argv[1:7]
NULL_SENTINEL = "__HPQL_SQL_NULL__"
SAFE_IDENT = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
work_real = os.path.realpath(work)

def check_ident(name, label):
    if not SAFE_IDENT.fullmatch(name):
        raise SystemExit(f"ERROR: unsafe {label} identifier: {name!r}")
    return name

def sql_lit(val):
    return "'" + val.replace("\\", "\\\\").replace("'", "''") + "'"

check_ident(db_name, "database")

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
    f"WHERE table_schema = {sql_lit(db_name)} AND table_type = 'BASE TABLE' ORDER BY table_rows DESC;"
)
if not tables:
    raise SystemExit("No MariaDB source tables, refusing to replace Gitea")
total, t_all = 0, time.monotonic()
imports = []
for number, tbl in enumerate(tables):
    check_ident(tbl, "table")
    cols_raw = mysql_query(
        f"SELECT column_name, column_type, data_type FROM information_schema.columns "
        f"WHERE table_schema = {sql_lit(db_name)} AND table_name = {sql_lit(tbl)} ORDER BY ordinal_position;"
    )
    cols, exprs = [], []
    for line in cols_raw:
        cname, ctype, dtype = line.split("\t")
        check_ident(cname, f"column on {tbl}")
        cl, dl = ctype.lower(), dtype.lower()
        if dl in ("datetime", "timestamp"):
            expr, kind = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', CAST(UNIX_TIMESTAMP(`{cname}`) * 1000000 AS SIGNED))", "int"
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

    ndjson_path = os.path.join(work_real, f"table-{number}.ndjson")
    rc = 0
    with tempfile.TemporaryFile() as err_file:
        proc = subprocess.Popen(
            ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--quick", "--skip-column-names", db_name,
             "-e", f"SELECT {', '.join(exprs)} FROM `{tbl}`;"],
            stdout=subprocess.PIPE, stderr=err_file
        )
        with open(ndjson_path, "w", encoding="utf-8") as out:
            for raw in proc.stdout:
                fields = raw.rstrip(b"\r\n").decode("utf-8").split("\t")
                if len(fields) != len(cols):
                    raise SystemExit(f"Column count mismatch during export of {tbl}")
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
            err_file.seek(0)
            raise RuntimeError(f"export failed on {tbl}: {err_file.read().decode(errors='replace')}")
    if rc == 0:
        os.remove(ndjson_path)
        continue
    imports.append((tbl, ndjson_path))
    total += rc

print(f"Exported {total} rows across {len(tables)} tables in {time.monotonic() - t_all:.2f}s", flush=True)

def refresh():
    parent = os.path.dirname(os.path.abspath(db_path))
    with os.fdopen(os.open(db_path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as live, \
            tempfile.TemporaryDirectory(prefix=".hpql-sync-", dir=parent) as staging:
        fcntl.flock(live, fcntl.LOCK_EX | fcntl.LOCK_NB)
        original = os.fstat(live.fileno())
        if not stat.S_ISREG(original.st_mode) or original.st_nlink != 1:
            raise SystemExit("Expected one regular, unaliased HPQL file")
        staged = os.path.join(staging, "database")
        subprocess.run(["cp", "--reflink=auto", "--", db_path, staged], check=True)
        cmd = [hpql_bin, "--local", staged, "--key-file", key_path]
        # All mutations are confined to the private copy. Keep unrelated databases,
        # accounts, password hashes, sequences and grants from the original.
        subprocess.run(cmd + ["query", f"DROP DATABASE `{db_name}`; CREATE DATABASE `{db_name}`;"], check=True)
        cmd += ["-d", db_name]
        subprocess.run(cmd + ["migrate", os.path.join(work, "schema.hpql")], check=True)
        for tbl, path in imports:
            subprocess.run(cmd + ["import", "ndjson", "--table", tbl, "--input", path,
                                  "--chunk-size", "5000"], check=True, stdout=subprocess.DEVNULL)
            os.remove(path)
        subprocess.run(cmd + ["query", "SHOW TABLES;"], check=True, stdout=subprocess.DEVNULL)
        # Preserve a separate reflink copy for rollback without adding a hardlink (st_nlink stays 1).
        rollback = os.path.join(staging, "previous")
        subprocess.run(["cp", "--reflink=auto", "--", db_path, rollback], check=True)
        with open(rollback, "rb") as prev_copy:
            os.fchown(prev_copy.fileno(), original.st_uid, original.st_gid)
            os.fchmod(prev_copy.fileno(), 0o600)
            os.fsync(prev_copy.fileno())
        with open(staged, "rb") as replacement:
            fcntl.flock(replacement, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.fchown(replacement.fileno(), original.st_uid, original.st_gid)
            os.fchmod(replacement.fileno(), 0o600)
            os.fsync(replacement.fileno())
            if not os.path.samestat(original, os.lstat(db_path)):
                raise SystemExit("HPQL file changed during staging")
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.replace(rollback, db_path + ".prev")
                os.fsync(directory)
                os.replace(staged, db_path)
                os.fsync(directory)
            finally:
                os.close(directory)

print("=== 2. Refreshing Gitea in an offline copy ===", flush=True)
services = ["hpqld", "hpql-mysql-bridge"]
subprocess.run(["systemctl", "stop", *reversed(services)], check=True)
try:
    refresh()
finally:
    subprocess.run(["systemctl", "start", *services], check=True)
PYEOF
  # Type=simple can return from systemctl before the sockets accept queries.
  for _ in {1..100}; do
    if mysql --defaults-file="$HPQL_BRIDGE_CNF" "$DB_NAME" -e 'SELECT 1;' >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  echo "=== 3. Verifying row counts ==="
  cmd_status
}

update_gitea_host() {
  local new_host="$1"
  # Drop privileges to the unprivileged Gitea OS user and refuse symlinks via O_NOFOLLOW.
  runuser -u "$GITEA_OS_USER" -- python3 - "$GITEA_APP_INI" "$new_host" <<'PYEOF'
import os, stat, sys, tempfile

path, new_host = sys.argv[1:3]
fd_in = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
try:
    st = os.fstat(fd_in)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit("ERROR: app.ini must be a regular file")
    f_obj = os.fdopen(fd_in, "r", encoding="utf-8")
    fd_in = -1
    with f_obj as f:
        lines = f.readlines()
finally:
    if fd_in >= 0:
        os.close(fd_in)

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

parent = os.path.dirname(os.path.abspath(path))
fd, tmp = tempfile.mkstemp(prefix=".gitea-", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(out)
        f.flush()
        os.fchmod(f.fileno(), st.st_mode & 0o777)
        os.fsync(f.fileno())
    os.replace(tmp, path)
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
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

  echo "=== Switching Gitea from '${active}' -> '${target}' ==="
  echo "1. Stopping gitea to quiesce writes..."
  systemctl stop gitea
  GITEA_STOPPED_BY_SWITCH=1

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
  GITEA_STOPPED_BY_SWITCH=0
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
