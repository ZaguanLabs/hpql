#!/usr/bin/env bash
# Shared by the fresh install and standby sync scripts. The deployer owns this
# file and the scripts that source it. No shell evaluation of app credentials.

gitea_password() {
  awk '
    /^\[database\][[:space:]]*$/ { in_db=1; next }
    /^\[/ { in_db=0 }
    in_db && /^[[:space:]]*PASSWD[[:space:]]*=/ {
      sub(/^[^=]*=[[:space:]]*/, "")
      sub(/[[:space:]]+$/, "")
      if ($0 ~ /^`.*`$/ || $0 ~ /^".*"$/) $0 = substr($0, 2, length($0)-2)
      print; exit
    }
  ' "$GITEA_APP_INI"
}

gitea_validate_account() {
  if [[ ! "$DB_NAME" =~ ^[a-zA-Z0-9_-]+$ || ! "$DB_USER" =~ ^[a-zA-Z0-9_.-]+$ || -z "$DB_PASS" ]]; then
    echo "Expected a database name, a dedicated Gitea user and a non-empty app password." >&2
    return 1
  fi
}

gitea_client_config() {
  local quoted
  quoted="${DB_PASS//\\/\\\\}"
  quoted="${quoted//\"/\\\"}"
  printf '[client]\nuser=%s\npassword="%s"\nsocket=%s\ndefault-character-set=utf8mb4\n' "$DB_USER" "$quoted" "$1"
}

# The local bridge speaks MySQL over a Unix socket without TLS. Pin that
# transport here and keep the source MariaDB connection settings separate.
gitea_bridge_config() {
  gitea_client_config "$1"
  printf 'protocol=socket\nskip-ssl\n'
}

# With a path, initialize a new offline catalog. Without one, provision only
# the application user through a running HPQL server's private Unix socket.
hpql_provision_gitea() {
  gitea_validate_account || return 1
  python3 - "${HPQL_BIN:-/usr/local/bin/hpql}" "${HPQL_ENV_FILE:-/etc/hpqld/hpqld.env}" \
    "${HPQL_SOCK:-/run/hpqld/hpql.sock}" "${HPQL_KEY_FILE:-/etc/hpqld/master.key}" \
    "$DB_NAME" "$DB_USER" "${1:-}" 3<<<"$DB_PASS" <<'PY'
import os, subprocess, sys

cli, env_file, sock, key, db, app, offline = sys.argv[1:]
with os.fdopen(3, encoding="utf-8") as secret:
    app_password = secret.read().removesuffix("\n")
settings = {}
with open(env_file, encoding="utf-8") as config:
    for line in config:
        name, sep, value = line.strip().partition("=")
        if sep and name in ("HPQL_ROOT_USER", "HPQL_ROOT_PASSWORD"):
            settings[name] = value
admin = settings.get("HPQL_ROOT_USER", "root")
password = settings.get("HPQL_ROOT_PASSWORD")
if not password or not admin or app == admin or app_password == password:
    raise SystemExit("Require separate Gitea and bootstrap administrator credentials.")

def literal(value):
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"

def query(text):
    env = {k:v for k,v in os.environ.items() if not k.startswith("HPQL_")}
    if offline:
        argv = [cli, "--local", offline, "--key-file", key]
    else:
        env.update(HPQL_USER=admin, HPQL_PASSWORD=password)
        argv = [cli, "--socket", sock]
    subprocess.run(argv + ["query", "-"], input=text, text=True, env=env, check=True)

if offline and not os.path.isfile(offline):
    raise SystemExit("Missing staging database")
query(f"USE `{db}`;")
if offline:
    query(f"CREATE USER {literal(admin)}@'%' IDENTIFIED BY {literal(password)};")
    query(f"GRANT ALL ON *.* TO {literal(admin)}@'%';")
query(f"CREATE USER {literal(app)}@'localhost' IDENTIFIED BY {literal(app_password)};")
query(f"GRANT READ, WRITE, DDL ON `{db}`.* TO {literal(app)}@'localhost';")
PY
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  DB_NAME="${DB_NAME:-phoenix_git_repo}"
  DB_USER="${DB_USER:-phoenix_gitea}"
  GITEA_APP_INI="${GITEA_APP_INI:-/home/git/bin/custom/conf/app.ini}"
  DB_PASS="$(gitea_password)"
  hpql_provision_gitea
fi
