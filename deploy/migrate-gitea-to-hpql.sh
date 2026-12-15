#!/usr/bin/env bash
# End-to-end staged migration helper: MariaDB `phoenix_git_repo` -> encrypted `hpqld`
# + `hpql-mysql-bridge` on `/run/hpqld/mysql.sock` (group `git`, mode `0660`).
#
# Run as root on `fidelity`:
#   sudo bash ~/hpql-gitea-deploy/migrate-gitea-to-hpql.sh
#
# Safety:
# - Never touches or modifies MariaDB `phoenix_git_repo` (read-only export).
# - Does NOT edit Gitea's live `app.ini` automatically; prints the exact 1-line
#   `HOST = /run/hpqld/mysql.sock` change and verification steps so you control cutover
#   and have instant rollback back to `/var/lib/mysql/mysql.sock`.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DB_NAME="${DB_NAME:-phoenix_git_repo}"
DB_USER="${DB_USER:-phoenix_gitea}"
MYSQL_SOCK="${MYSQL_SOCK:-/var/lib/mysql/mysql.sock}"
GITEA_APP_INI="${GITEA_APP_INI:-/home/git/bin/custom/conf/app.ini}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root (e.g. 'su -l' then run this script)." >&2
  exit 1
fi

# 1. Extract DB password cleanly from Gitea's app.ini (or prompt if not found)
DB_PASS=""
if [[ -r "$GITEA_APP_INI" ]]; then
  DB_PASS="$(awk -F'=' '/^\[database\]/{in_db=1; next} /^\[/{in_db=0} in_db && $1 ~ /^[[:space:]]*PASSWD[[:space:]]*$/ {sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit}' "$GITEA_APP_INI")"
fi
if [[ -z "$DB_PASS" ]]; then
  read -rsp "Enter MariaDB password for '${DB_USER}': " DB_PASS
  echo ""
fi

WORK="$(mktemp -d -t hpql-gitea-migrate-XXXXXX)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

umask 077
CNF="$WORK/gitea.cnf"
cat > "$CNF" <<EOF
[client]
user=${DB_USER}
password=${DB_PASS}
socket=${MYSQL_SOCK}
EOF

echo "=== 1. Installing hpqld, hpql, hpql-mysql-bridge to /usr/local/bin ==="
install -m 0755 "$DEPLOY_DIR/hpqld" /usr/local/bin/hpqld
install -m 0755 "$DEPLOY_DIR/hpql" /usr/local/bin/hpql
install -m 0755 "$DEPLOY_DIR/hpql-mysql-bridge" /usr/local/bin/hpql-mysql-bridge

id -u hpql >/dev/null 2>&1 || useradd --system --no-create-home --shell /sbin/nologin hpql
usermod -aG git hpql 2>/dev/null || true

mkdir -p /etc/hpqld /var/lib/hpqld /run/hpqld
chown hpql:git /var/lib/hpqld /run/hpqld
chmod 0750 /var/lib/hpqld /run/hpqld
chmod 0750 /etc/hpqld
chown root:hpql /etc/hpqld

if [[ ! -f /etc/hpqld/master.key ]]; then
  /usr/local/bin/hpql keygen /etc/hpqld/master.key
  chown hpql:hpql /etc/hpqld/master.key
  chmod 0600 /etc/hpqld/master.key
fi

HPQL_ROOT_PW="$(openssl rand -hex 24)"
cat > /etc/hpqld/hpqld.env <<EOF
HPQL_DATA_DIR=/var/lib/hpqld
HPQL_KEY_FILE=/etc/hpqld/master.key
HPQL_UNIX_SOCKET=/run/hpqld/hpql.sock
HPQL_MAX_MEMORY_MB=256
HPQL_ROOT_USER=root
HPQL_ROOT_PASSWORD=${HPQL_ROOT_PW}
EOF
chown root:hpql /etc/hpqld/hpqld.env
chmod 0640 /etc/hpqld/hpqld.env

cat > /etc/hpqld/mysql-bridge.env <<EOF
HPQL_USER=root
HPQL_PASSWORD=${HPQL_ROOT_PW}
HPQL_DATABASE=${DB_NAME}
HPQL_MYSQL_USER=${DB_USER}
HPQL_MYSQL_PASSWORD=${DB_PASS}
EOF
chown root:hpql /etc/hpqld/mysql-bridge.env
chmod 0640 /etc/hpqld/mysql-bridge.env
unset DB_PASS HPQL_ROOT_PW

echo "=== 2. Stopping existing hpqld/bridge if running for clean offline ingest ==="
systemctl stop hpql-mysql-bridge hpqld 2>/dev/null || true
rm -f /var/lib/hpqld/hpql.hpqldb

echo "=== 3. Migrating live schema + ALL rows from MariaDB ${DB_NAME} into encrypted hpql ==="
mysqldump --defaults-extra-file="$CNF" --single-transaction --no-data --skip-triggers --skip-routines "$DB_NAME" > "$WORK/schema.sql"
/usr/local/bin/hpql import mariadb --dump "$WORK/schema.sql" -o "$WORK/schema.hpql"
/usr/local/bin/hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key query "CREATE DATABASE ${DB_NAME};"
/usr/local/bin/hpql --local /var/lib/hpqld/hpql.hpqldb --key-file /etc/hpqld/master.key -d "$DB_NAME" migrate "$WORK/schema.hpql"

python3 - "$CNF" "$DB_NAME" "$WORK" <<'PYEOF'
import json, os, subprocess, sys, time

cnf, db_name, work = sys.argv[1:4]
db_path = "/var/lib/hpqld/hpql.hpqldb"
key_path = "/etc/hpqld/master.key"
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

print(f"Migrated {total} real rows across {len(tables)} tables in {time.monotonic() - t_all:.2f}s")
PYEOF

chown hpql:hpql /var/lib/hpqld/hpql.hpqldb
chmod 0600 /var/lib/hpqld/hpql.hpqldb

echo "=== 4. Installing & starting systemd units (hpqld + hpql-mysql-bridge) ==="
install -m 0644 "$DEPLOY_DIR/hpqld.service" /etc/systemd/system/hpqld.service
install -m 0644 "$DEPLOY_DIR/hpql-mysql-bridge.service" /etc/systemd/system/hpql-mysql-bridge.service
systemctl daemon-reload
systemctl enable --now hpqld hpql-mysql-bridge
sleep 1
systemctl --no-pager status hpqld hpql-mysql-bridge

echo "=== 5. Smoke-testing /run/hpqld/mysql.sock with mariadb CLI ==="
# Swap socket in temp cnf to test the bridge!
sed -i "s|^socket=.*|socket=/run/hpqld/mysql.sock|" "$CNF"
mysql --defaults-extra-file="$CNF" "$DB_NAME" -e "SELECT VERSION(); SHOW TABLES;" | head -n 15

echo ""
echo "========================================================================"
echo " MIGRATION READY! Next steps to cut over Gitea safely:"
echo "========================================================================"
echo "  1. Back up live app.ini:"
echo "       su -l git -c 'cp ~/bin/custom/conf/app.ini ~/bin/custom/conf/app.ini.mariadb.bak'"
echo "  2. Point Gitea at the hpql MySQL Unix socket:"
echo "       Edit [database] in /home/git/bin/custom/conf/app.ini:"
echo "         HOST = /run/hpqld/mysql.sock"
echo "  3. Restart Gitea & watch logs:"
echo "       systemctl restart gitea && journalctl -u gitea -f"
echo "  4. Instant rollback if anything misbehaves:"
echo "       su -l git -c 'cp ~/bin/custom/conf/app.ini.mariadb.bak ~/bin/custom/conf/app.ini' && systemctl restart gitea"
