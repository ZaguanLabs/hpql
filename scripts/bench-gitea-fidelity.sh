#!/usr/bin/env bash
# Head-to-head benchmark of encrypted hpqld (with LZ4 large-row compression)
# vs. live unencrypted MariaDB 10.11.18 on the real Gitea `phoenix_git_repo` DB.
#
# Safety guarantees:
# - 100% READ-ONLY against live MariaDB `phoenix_git_repo` (no writes, no DDL).
# - Password is read silently via `read -rsp` (never printed, never in args/history)
#   into a `0600` temp file that is deleted automatically on EXIT.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HPQL="$BENCH_DIR/hpql"
HPQLD="$BENCH_DIR/hpqld"
MYSQL_SOCKET="${MYSQL_SOCKET:-/var/lib/mysql/mysql.sock}"
DB_NAME="${DB_NAME:-phoenix_git_repo}"
DB_USER="${DB_USER:-phoenix_gitea}"

if [[ ! -x "$HPQL" || ! -x "$HPQLD" ]]; then
  echo "ERROR: $HPQL and $HPQLD must exist and be executable." >&2
  exit 1
fi

WORK="$(mktemp -d -t hpql-gitea-bench-XXXXXX)"
HPQLD_PID=""
cleanup() {
  if [[ -n "$HPQLD_PID" ]]; then
    kill "$HPQLD_PID" 2>/dev/null || true
    wait "$HPQLD_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

CNF="$WORK/gitea.cnf"
if [[ -n "${HPQL_BENCH_MYCNF:-}" && -r "${HPQL_BENCH_MYCNF}" ]]; then
  cp "$HPQL_BENCH_MYCNF" "$CNF"
  chmod 600 "$CNF"
else
  read -rsp "Enter MariaDB password for '${DB_USER}' (hidden, read-only benchmark): " DB_PASS
  echo ""
  umask 077
  cat > "$CNF" <<EOF
[client]
user=${DB_USER}
password=${DB_PASS}
socket=${MYSQL_SOCKET}
EOF
  unset DB_PASS
fi

echo "=== 0. Verifying read-only MariaDB connection to ${DB_NAME} ==="
mysql --defaults-extra-file="$CNF" "$DB_NAME" -e "
SELECT COUNT(*) AS tables,
       SUM(table_rows) AS approx_rows,
       ROUND(SUM(data_length)/1048576, 2) AS data_mb,
       ROUND(SUM(index_length)/1048576, 2) AS index_mb,
       ROUND(SUM(data_length + index_length)/1048576, 2) AS total_mb
FROM information_schema.tables
WHERE table_schema = '${DB_NAME}';
"

echo "=== 1. Dumping real Gitea schema (read-only) & migrating into encrypted hpql ==="
mkdir -p "$WORK/data"
"$HPQL" keygen "$WORK/master.key"
mysqldump --defaults-extra-file="$CNF" --single-transaction --no-data --skip-triggers --skip-routines "$DB_NAME" > "$WORK/schema.sql"
"$HPQL" import mariadb --dump "$WORK/schema.sql" -o "$WORK/schema.hpql"
"$HPQL" --local "$WORK/data/hpql.hpqldb" --key-file "$WORK/master.key" query "CREATE DATABASE ${DB_NAME};"
"$HPQL" --local "$WORK/data/hpql.hpqldb" --key-file "$WORK/master.key" -d "$DB_NAME" migrate "$WORK/schema.hpql"

echo "=== 2. Exporting ALL real rows from ${DB_NAME} & bulk-loading into encrypted hpql (LZ4 + XChaCha20-Poly1305) ==="
python3 - "$CNF" "$DB_NAME" "$WORK" "$HPQL" <<'PYEOF'
import json, os, subprocess, sys, time

cnf, db_name, work, hpql_bin = sys.argv[1:5]
db_path = os.path.join(work, "data", "hpql.hpqldb")
key_path = os.path.join(work, "master.key")

def mysql_query(sql):
    p = subprocess.run(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--skip-column-names", db_name, "-e", sql],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return p.stdout.decode("utf-8", errors="replace").splitlines()

NULL_SENTINEL = "__HPQL_SQL_NULL__"

def unescape_mysql_batch(s):
    if s in (r"\N", NULL_SENTINEL):
        return None
    out = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "\\":
                out.append("\\")
            elif nxt == "0":
                out.append("\0")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)

tables_raw = mysql_query(
    f"SELECT table_name FROM information_schema.tables "
    f"WHERE table_schema = '{db_name}' AND table_type = 'BASE TABLE' ORDER BY table_rows DESC;"
)

total_rows = 0
total_load_secs = 0.0
loaded_tables = 0
skipped_empty = 0

for tbl in tables_raw:
    cols_raw = mysql_query(
        f"SELECT column_name, column_type, data_type FROM information_schema.columns "
        f"WHERE table_schema = '{db_name}' AND table_name = '{tbl}' ORDER BY ordinal_position;"
    )
    cols = []
    select_exprs = []
    for line in cols_raw:
        cname, ctype, dtype = line.split("\t")
        ctype_l = ctype.lower()
        dtype_l = dtype.lower()
        if dtype_l in ("datetime", "timestamp"):
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', CAST(UNIX_TIMESTAMP(`{cname}`) * 1000000 AS SIGNED))"
            kind = "int"
        elif dtype_l in ("blob", "tinyblob", "mediumblob", "longblob", "varbinary", "binary"):
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', TO_BASE64(`{cname}`))"
            kind = "str"
        elif ctype_l.startswith("tinyint(1)"):
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)"
            kind = "bool"
        elif dtype_l in ("bigint", "int", "integer", "smallint", "mediumint", "tinyint"):
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)"
            kind = "int"
        elif dtype_l in ("double", "float", "decimal"):
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)"
            kind = "float"
        else:
            expr = f"IF(`{cname}` IS NULL, '{NULL_SENTINEL}', `{cname}`)"
            kind = "str"
        select_exprs.append(expr)
        cols.append((cname, kind))

    ndjson_path = os.path.join(work, f"{tbl}.ndjson")
    select_sql = f"SELECT {', '.join(select_exprs)} FROM `{tbl}`;"
    proc = subprocess.Popen(
        ["mysql", f"--defaults-extra-file={cnf}", "--batch", "--quick", "--skip-column-names", db_name, "-e", select_sql],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    row_count = 0
    with open(ndjson_path, "w", encoding="utf-8") as out:
        for raw_line in proc.stdout:
            line = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")
            fields = line.split("\t")
            obj = {}
            for idx, (cname, kind) in enumerate(cols):
                val = unescape_mysql_batch(fields[idx]) if idx < len(fields) else None
                if val is None:
                    obj[cname] = None
                elif kind == "bool":
                    obj[cname] = (val != "0" and val.lower() != "false")
                elif kind == "int":
                    obj[cname] = int(val)
                elif kind == "float":
                    obj[cname] = float(val)
                else:
                    obj[cname] = val
            out.write(json.dumps(obj, ensure_ascii=False) + "\n")
            row_count += 1
    stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
    if proc.wait() != 0:
        raise RuntimeError(f"mysql export failed for {tbl}: {stderr_out}")

    if row_count == 0:
        os.remove(ndjson_path)
        skipped_empty += 1
        continue

    t0 = time.monotonic()
    subprocess.run(
        [
            hpql_bin, "--local", db_path, "--key-file", key_path,
            "-d", db_name, "import", "ndjson",
            "--table", tbl, "--input", ndjson_path, "--chunk-size", "5000"
        ],
        check=True, stdout=subprocess.DEVNULL
    )
    dt = time.monotonic() - t0
    os.remove(ndjson_path)
    total_rows += row_count
    total_load_secs += dt
    loaded_tables += 1
    if row_count >= 500:
        print(f"  loaded {tbl:30s} {row_count:7d} rows in {dt:6.3f}s ({row_count/max(dt,1e-6):8.0f} rows/s)")

print(f"\nTOTAL BULK LOAD: {total_rows} real rows across {loaded_tables} non-empty tables ({skipped_empty} empty) in {total_load_secs:.2f}s ({total_rows/max(total_load_secs,1e-6):.0f} rows/s)")
PYEOF

echo ""
echo "=== 3. Real On-Disk Size: Positional + LZ4 + AEAD hpql.hpqldb (Pre & Post Compact) vs MariaDB 10.11.18 ==="
echo -n "Pre-compact  du: "; du -h "$WORK/data/hpql.hpqldb"
"$HPQL" --local "$WORK/data/hpql.hpqldb" --key-file "$WORK/master.key" compact
echo -n "Post-compact du: "; du -h "$WORK/data/hpql.hpqldb"
ls -lh "$WORK/data/hpql.hpqldb"

echo ""
echo "=== 4. Starting encrypted hpqld over Unix socket ==="
HPQL_SOCK="$WORK/hpqld.sock"
HPQL_PW="$(openssl rand -hex 24)"
HPQL_ROOT_PASSWORD="$HPQL_PW" "$HPQLD" \
  --data-dir "$WORK/data" \
  --key-file "$WORK/master.key" \
  --unix-socket "$HPQL_SOCK" \
  --max-memory-mb 256 \
  --root-user root > "$WORK/hpqld.log" 2>&1 &
HPQLD_PID=$!

for _ in $(seq 1 50); do
  [[ -S "$HPQL_SOCK" ]] && break
  sleep 0.1
done
if [[ ! -S "$HPQL_SOCK" ]]; then
  cat "$WORK/hpqld.log" >&2
  exit 1
fi

echo "Idle hpqld RSS: $(ps -o rss= -p "$HPQLD_PID" | awk '{printf "%.1f MB", $1/1024}')"
echo "Live mariadbd RSS: $(ps -C mariadbd -o rss= 2>/dev/null | awk '{s+=$1} END {printf "%.1f MB", s/1024}')"

# Pick real existing IDs from production Gitea tables so every query returns real rows!
ARTIFACT_ID=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT id FROM action_artifact ORDER BY id DESC LIMIT 1 OFFSET 100;")
ARTIFACT_RUN_ID=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT run_id FROM action_artifact WHERE run_id IS NOT NULL GROUP BY run_id ORDER BY COUNT(*) DESC LIMIT 1 OFFSET 5;")
STEP_ID=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT id FROM action_task_step ORDER BY id DESC LIMIT 1 OFFSET 100;")
STEP_TASK_ID=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT task_id FROM action_task_step WHERE task_id IS NOT NULL GROUP BY task_id ORDER BY COUNT(*) DESC LIMIT 1 OFFSET 5;")
ACTION_REPO_ID=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT repo_id FROM action WHERE repo_id IS NOT NULL GROUP BY repo_id ORDER BY COUNT(*) DESC LIMIT 1;")
LARGE_RUN_ID=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT id FROM action_run ORDER BY LENGTH(COALESCE(event_payload,'')) DESC LIMIT 1;")
LARGE_RUN_BYTES=$(mysql --defaults-extra-file="$CNF" -N -B "$DB_NAME" -e "SELECT LENGTH(COALESCE(event_payload,'')) FROM action_run WHERE id = ${LARGE_RUN_ID};")

echo ""
echo "Sample real target IDs: action_artifact.id=${ARTIFACT_ID}, action_artifact.run_id=${ARTIFACT_RUN_ID}, action_task_step.id=${STEP_ID}, action_task_step.task_id=${STEP_TASK_ID}, action.repo_id=${ACTION_REPO_ID}, largest action_run.id=${LARGE_RUN_ID} (${LARGE_RUN_BYTES} B payload)"

run_mariadb_slap() {
  local label="$1"
  local n="$2"
  local sql="$3"
  echo "--- [MariaDB 10.11.18 Unencrypted] ${label} (32 workers, ${n} reqs) ---"
  local out
  out=$(mysqlslap --defaults-extra-file="$CNF" \
    --create-schema="$DB_NAME" \
    --no-drop \
    --concurrency=32 \
    --iterations=1 \
    --number-of-queries="$n" \
    --query="$sql")
  echo "$out"
  echo "$out" | awk -v n="$n" '/Average number of seconds/{secs=$(NF-1)+0; if (secs > 0) printf "  => Throughput: %.0f req/s (%.3fs)\n", n/secs, secs}'
}

run_hpql_bench() {
  local label="$1"
  local n="$2"
  local q="$3"
  echo "--- [hpqld Encrypted + LZ4] ${label} (32 workers, ${n} reqs) ---"
  HPQL_PASSWORD="$HPQL_PW" "$HPQL" -S "$HPQL_SOCK" -u root -d "$DB_NAME" bench -c 32 -n "$n" -q "$q"
}

echo ""
echo "========================================================================"
echo " WORKLOAD 1: action_artifact (88k rows) — PK Point Lookup"
echo "========================================================================"
run_mariadb_slap "action_artifact PK" 100000 \
  "SELECT id, run_id, artifact_name, file_size, status FROM action_artifact WHERE id = ${ARTIFACT_ID}"
run_hpql_bench "action_artifact PK" 100000 \
  "GET \`action_artifact\` WHERE id = ${ARTIFACT_ID} SELECT id, run_id, artifact_name, file_size, status;"

echo ""
echo "========================================================================"
echo " WORKLOAD 2: action_artifact (88k rows) — Secondary Index Lookup (run_id)"
echo "========================================================================"
run_mariadb_slap "action_artifact by run_id" 50000 \
  "SELECT id, artifact_name, file_size, status FROM action_artifact WHERE run_id = ${ARTIFACT_RUN_ID} LIMIT 25"
run_hpql_bench "action_artifact by run_id" 50000 \
  "GET \`action_artifact\` WHERE run_id = ${ARTIFACT_RUN_ID} LIMIT 25 SELECT id, artifact_name, file_size, status;"

echo ""
echo "========================================================================"
echo " WORKLOAD 3: action_task_step (54k rows) — Secondary Index Lookup (task_id)"
echo "========================================================================"
run_mariadb_slap "action_task_step by task_id" 50000 \
  "SELECT id, name, status, log_length FROM action_task_step WHERE task_id = ${STEP_TASK_ID}"
run_hpql_bench "action_task_step by task_id" 50000 \
  "GET \`action_task_step\` WHERE task_id = ${STEP_TASK_ID} SELECT id, name, status, log_length;"

echo ""
echo "========================================================================"
echo " WORKLOAD 4: action (19k rows, Activity Feed) — Index Lookup + LIMIT 20"
echo "========================================================================"
run_mariadb_slap "action feed by repo_id" 50000 \
  "SELECT id, op_type, act_user_id, ref_name, created_unix FROM action WHERE repo_id = ${ACTION_REPO_ID} LIMIT 20"
run_hpql_bench "action feed by repo_id" 50000 \
  "GET \`action\` WHERE repo_id = ${ACTION_REPO_ID} LIMIT 20 SELECT id, op_type, act_user_id, ref_name, created_unix;"

echo ""
echo "========================================================================"
echo " WORKLOAD 5: action_run (${LARGE_RUN_BYTES} B payload!) — Large-Row LZ4 + AEAD Lookup"
echo "========================================================================"
run_mariadb_slap "action_run large payload PK" 20000 \
  "SELECT id, title, status, event_payload FROM action_run WHERE id = ${LARGE_RUN_ID}"
run_hpql_bench "action_run large payload PK" 20000 \
  "GET \`action_run\` WHERE id = ${LARGE_RUN_ID} SELECT id, title, status, event_payload;"

echo ""
echo "========================================================================"
echo " WORKLOAD 6: hpqld 90% Read / 10% Durable Encrypted Write (CI Runner Heartbeat)"
echo " (hpqld only — live production MariaDB kept 100% read-only)"
echo "========================================================================"
HPQL_PASSWORD="$HPQL_PW" "$HPQL" -S "$HPQL_SOCK" -u root -d "$DB_NAME" bench \
  -c 32 -n 20000 \
  -q "GET \`action_task_step\` WHERE id = ${STEP_ID} SELECT id, status, log_length;" \
  -w "UPDATE \`action_task_step\` WHERE id = ${STEP_ID} SET status = 6;" \
  --write-ratio 10

echo ""
echo "========================================================================"
echo " WORKLOAD 7: hpqld 100% Durable Encrypted UPDATEs (fsync group commit)"
echo "========================================================================"
HPQL_PASSWORD="$HPQL_PW" "$HPQL" -S "$HPQL_SOCK" -u root -d "$DB_NAME" bench \
  -c 32 -n 2000 \
  -q "GET \`action_task_step\` WHERE id = ${STEP_ID} SELECT id;" \
  -w "UPDATE \`action_task_step\` WHERE id = ${STEP_ID} SET status = 6;" \
  --write-ratio 100

echo ""
echo "========================================================================"
echo " WORKLOAD 7b: hpqld Short-Lived Connection Auth Cache (Warm 32-Worker Reconnect)"
echo "========================================================================"
HPQL_PASSWORD="$HPQL_PW" "$HPQL" -S "$HPQL_SOCK" -u root -d "$DB_NAME" bench \
  -c 32 -n 3200 \
  -q "GET \`action_artifact\` WHERE id = ${ARTIFACT_ID} SELECT id;"

echo ""
echo "========================================================================"
echo " WORKLOAD 8: Final Post-Benchmark Memory Footprint (RSS)"
echo "========================================================================"
echo "Post-load hpqld RSS:    $(ps -o rss= -p "$HPQLD_PID" | awk '{printf "%.1f MB (%d kB)", $1/1024, $1}')"
echo "Live mariadbd RSS:      $(ps -C mariadbd -o rss= 2>/dev/null | awk '{s+=$1} END {printf "%.1f MB (%d kB)", s/1024, s}')"
echo "Encrypted hpql.hpqldb:  $(du -h "$WORK/data/hpql.hpqldb" | awk '{print $1}')"
echo "=== DONE ==="
