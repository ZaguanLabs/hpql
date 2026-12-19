#!/usr/bin/env python3
"""Exercise release binaries and all SDKs against a private, disposable database."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def run(*args, env, stdin=None, denied=None, cwd=ROOT):
    result = subprocess.run(args, cwd=cwd, env=env, input=stdin, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE if denied else None, timeout=120)
    if denied:
        if result.returncode <= 0 or denied not in result.stderr:
            raise RuntimeError(f"expected a rejection from {args[0]}")
    else:
        result.check_returncode()
    return result.stdout.strip()


@contextmanager
def service(command, socket, env):
    proc = subprocess.Popen(command, env=env)
    try:
        until = time.monotonic() + 30
        while not socket.is_socket():
            if proc.poll() is not None or time.monotonic() >= until:
                raise RuntimeError(f"{command[0]} failed to start")
            time.sleep(0.02)
        yield
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        if proc.returncode or socket.exists():
            raise RuntimeError(f"{command[0]} failed to shut down cleanly")


def exercise(binaries, tmp):
    # Never allow local connection, key or database settings to reach test tools.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("HPQL_", "MYSQL_", "MARIADB_", "PYTHON"))}
    env.update(RUST_LOG="warn", PYTHONDONTWRITEBYTECODE="1")
    hpql = binaries / "hpql"
    sock, mysql, key = tmp / "db.sock", tmp / "mysql.sock", tmp / "key"
    admin, password = secrets.token_hex(24), secrets.token_hex(24)
    native = dict(env, HPQL_SOCKET=str(sock), HPQL_PASSWORD=admin)
    app = dict(native, HPQL_USER="web", HPQL_PASSWORD=password, HPQL_DATABASE="site")
    run(hpql, "keygen", key, env=env)
    daemon = [binaries / "hpqld", "--data-dir", tmp, "--key-file", key, "--unix-socket", sock]
    bridge = [binaries / "hpql-mysql-bridge", "--hpql-socket", sock, "--mysql-socket", mysql]
    with service(daemon, sock, dict(env, HPQL_ROOT_PASSWORD=admin)):
        status = json.loads(run(hpql, "health", "--metrics", env=native))
        if not status["ready"] or status["metrics"]["active_connections"] != 1:
            raise RuntimeError("unexpected readiness result")
        for stmt in ("CREATE DATABASE site;",
                     f"CREATE USER 'web'@'localhost' IDENTIFIED BY '{password}';",
                     "GRANT READ, WRITE, DDL ON site.* TO 'web'@'localhost';"):
            run(hpql, "query", "-", env=native, stdin=stmt)
        run(hpql, "health", env=app)
        run(hpql, "health", "--metrics", env=app, denied="metrics require global ADMIN")
        with service(bridge, mysql, env):
            def sql(query, denied=None):
                return run("mariadb", "--no-defaults", "--protocol=SOCKET", "--skip-ssl",
                           "--socket", mysql, "--user=web", "--batch", "--skip-column-names",
                           "site", "-e", query, env=dict(env, MYSQL_PWD=password), denied=denied)

            result = sql("CREATE TABLE notes (id BIGINT PRIMARY KEY, title VARCHAR(64)); "
                         "INSERT INTO notes (id, title) VALUES (1,'durable'); BEGIN; "
                         "UPDATE notes SET title='discard' WHERE id=1; ROLLBACK; "
                         "SELECT title FROM notes WHERE id=1;")
            if result != "durable":
                raise RuntimeError("bridge rollback failed")
            counter = ("INSERT INTO issue_index (group_id,max_index) VALUES (1,1) "
                       "ON DUPLICATE KEY UPDATE max_index=max_index+1; ")
            result = sql("CREATE TABLE issue_index (group_id BIGINT PRIMARY KEY, max_index INT); "
                         + counter + "BEGIN; " + counter +
                         "SELECT max_index FROM issue_index WHERE group_id=1; "
                         "UPDATE issue_index SET max_index=(SELECT COUNT(*) FROM notes WHERE id=1) "
                         "WHERE group_id=1; COMMIT; "
                         "SELECT max_index FROM issue_index WHERE group_id=1;")
            if result.splitlines() != ["2", "1"]:
                raise RuntimeError("bridge counter or scalar update failed")
            lfs_size = ("SELECT COALESCE(sum(`size`),0) FROM `lfs_meta_object` "
                        "WHERE (repository_id = 1) LIMIT 1; ")
            result = sql("CREATE TABLE lfs_meta_object (id BIGINT PRIMARY KEY, size BIGINT, "
                         "repository_id BIGINT, KEY by_repo (repository_id)); " + lfs_size +
                         "INSERT INTO lfs_meta_object (id,size,repository_id) VALUES "
                         "(1,22528,1),(2,22542,1),(3,1,2); " + lfs_size)
            if result.splitlines() != ["0", "45070"]:
                raise RuntimeError("wrong aggregate LFS size through the bridge")
            label_check = (
                "SELECT `label`.id FROM `label` WHERE `label`.num_closed_issues!="
                "(SELECT COUNT(*) FROM `issue_label`,`issue` WHERE `issue_label`.label_id=`label`.id "
                "AND `issue_label`.issue_id=`issue`.id AND `issue`.is_closed=1);"
            )
            result = sql("CREATE TABLE label (id BIGINT PRIMARY KEY, num_closed_issues INT); "
                         "CREATE TABLE issue (id BIGINT PRIMARY KEY, is_closed INT); "
                         "CREATE TABLE issue_label (id BIGINT PRIMARY KEY, issue_id BIGINT, label_id BIGINT); "
                         "INSERT INTO label (id,num_closed_issues) VALUES (1,1),(2,0),(3,1); "
                         "INSERT INTO issue (id,is_closed) VALUES (11,1),(12,0); "
                         "INSERT INTO issue_label (id,issue_id,label_id) VALUES (1,11,1),(2,12,2); "
                         + label_check)
            if result.splitlines() != ["3"]:
                raise RuntimeError("incorrect correlated Gitea label count through the bridge")
            sql("CREATE TABLE jobs (id BIGINT PRIMARY KEY, "
                "continue_on_error TINYINT(1) DEFAULT FALSE NOT NULL, "
                "note VARCHAR(255) DEFAULT 'queued', retry_count INT DEFAULT -1 NOT NULL); "
                "INSERT INTO jobs (id) VALUES (1); "
                "ALTER TABLE jobs ALTER COLUMN retry_count SET DEFAULT 2; "
                "INSERT INTO jobs (id,note) VALUES (2,NULL);")
            result = sql("SELECT note,retry_count FROM jobs WHERE id IN (1,2) ORDER BY id;")
            if result.splitlines() != ["queued\t-1", "NULL\t2"]:
                raise RuntimeError(f"bridge column defaults failed {result!r}")
            metadata = sql("SELECT COLUMN_NAME,COLUMN_DEFAULT FROM INFORMATION_SCHEMA.COLUMNS "
                           "WHERE TABLE_NAME='jobs';")
            if "continue_on_error\tFALSE" not in metadata.splitlines() or "note\t'queued'" not in metadata.splitlines():
                raise RuntimeError(f"wrong column default metadata {metadata!r}")
            sql("CREATE TABLE typed (id BIGINT PRIMARY KEY, n INT UNSIGNED, "
                "mode SMALLINT, tag CHAR(4), data VARBINARY(8), log MEDIUMTEXT, "
                "content LONGTEXT, raw BLOB); "
                "INSERT INTO typed (id,n,mode,tag) VALUES (1,4294967295,-32768,'ok');")
            metadata = sql("SELECT COLUMN_NAME,COLUMN_TYPE,DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                           "WHERE TABLE_NAME='typed';")
            expected = {"n": "int(10) unsigned", "mode": "smallint(6)", "tag": "char(4)",
                        "data": "varbinary(8)", "log": "mediumtext", "content": "longtext", "raw": "blob"}
            for name, ty in expected.items():
                if "\t".join((name, ty, ty.split("(")[0])) not in metadata.splitlines():
                    raise RuntimeError(f"wrong type metadata for {name} in {metadata!r}")
            sql("UPDATE typed SET n=-1 WHERE id=1;", denied="type mismatch")
            sql("UPDATE typed SET mode=32768 WHERE id=1;", denied="type mismatch")
            sql("USE private;", denied="1045")

        # The TypeScript fixture seeds giggin for the Python and PHP clients.
        sdk = dict(env, HPQL_TEST_SOCKET=str(sock), HPQL_TEST_PASSWORD=admin)
        print(run("go", "test", "-count=1", "./...", env=sdk, cwd=ROOT/"sdk/go"))
        print(run("bun", "sdk/ts/test/e2e.test.ts", env=sdk))
        print(run(sys.executable, "-B", "sdk/python/tests/test_e2e.py", env=sdk))
        print(run("php", "-n", "sdk/php/tests/e2e.php", env=sdk))

    # Refuse writes without filling the volume. The existing database stays readable.
    with service([*daemon, "--min-free-disk-mb", "4294967295"], sock, env):
        run(hpql, "query", "-", env=app, stdin="PUT notes {id: 2, title:'blocked'};",
            denied="free space threshold")
        value = run(hpql, "query", "GET notes WHERE id=1 SELECT title;", env=app)
        status = json.loads(run(hpql, "health", "--metrics", env=native, denied="server not ready"))
        if status["ready"] or status["metrics"]["disk_rejected_writes"] < 1 or "durable" not in value:
            raise RuntimeError("disk reserve or readiness failed")

    if not (tmp / "system.hpqldb").is_file() or not (tmp / "databases" / "site.hpqldb").is_file():
        raise RuntimeError("expected isolated system.hpqldb and per-database site.hpqldb files")
    archive = tmp / "snapshot.hpqlbak"
    index = tmp / "snapshot.hpqlidx"
    run(hpql, "--local", tmp, "--key-file", key, "backup", archive, "--write-index", index, env=env)
    restored = tmp / "restored-dir"
    run(hpql, "--local", restored, "--key-file", key, "restore", "--multi-db", archive, env=env)
    if not (restored / "system.hpqldb").is_file() or not (restored / "databases" / "site.hpqldb").is_file():
        raise RuntimeError("multi-db restore did not produce isolated per-database files")
    value = run(hpql, "--local", restored, "--key-file", key, "-d", "site",
                "query", "GET notes WHERE id=1 SELECT title;", env=env)
    if "durable" not in value or "discard" in value:
        raise RuntimeError("restored contents differ from the committed state")
    local = [hpql, "--local", restored, "--key-file", key, "-d", "site", "query"]
    run(*local, "PUT jobs {id:3};", env=env)
    value = run(*local, "GET jobs WHERE id=3 SELECT note,retry_count;", env=env)
    if "queued" not in value or "2" not in value:
        raise RuntimeError("missing defaults in restored database")
    value = run(*local, "GET typed WHERE id=1 SELECT n,mode,tag;", env=env)
    if not all(item in value for item in ("4294967295", "-32768", "ok")):
        raise RuntimeError("restore lost typed values")
    diff = tmp / "delta.hpqldiff"
    run(hpql, "--local", restored, "--key-file", key, "backup", diff, "--base", index, env=env)
    merged = tmp / "merged.hpqlbak"
    run(hpql, "backup-merge", archive, "--apply", diff, "-o", merged, "--backup-key-file", key, env=env)
    restored_diff = tmp / "restored-diff-dir"
    run(hpql, "--local", restored_diff, "--key-file", key, "restore", "--multi-db", archive, "--apply", diff, env=env)
    value = run(hpql, "--local", restored_diff, "--key-file", key, "-d", "site",
                "query", "GET jobs WHERE id=3 SELECT note,retry_count;", env=env)
    if "queued" not in value or "2" not in value:
        raise RuntimeError("diff restore lost post-master row")
    print("Release smoke tests passed, including multi-DB master/diff/merge backup and restore.")


def smoke(binaries):
    with tempfile.TemporaryDirectory(prefix="hpql-test-") as work:
        exercise(binaries.resolve(), Path(work))


if __name__ == "__main__":
    smoke(Path(sys.argv[1]))
