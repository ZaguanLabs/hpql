#!/usr/bin/env python3
"""Exercise a supplied Gitea binary against an isolated, disposable HPQL stack."""

import argparse
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_EXCEPTION
from contextlib import contextmanager, ExitStack, closing
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from smoke import ROOT, run

sys.path.insert(0, str(ROOT / "sdk/python"))
from hpql.client import HpqlClient

REPO = "/repos/tester/project"
ISSUES = REPO + "/issues"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def process(args, path, env, root, *, crash=False):
    # Only the test daemon marked for failure may exit via SIGKILL.
    path.unlink(missing_ok=True)
    proc = subprocess.Popen(args, cwd=root, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 60
        while not path.is_socket():
            require(proc.poll() is None and time.monotonic() < until,
                    f"{args[0]} failed to start")
            time.sleep(0.025)
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
    require(proc.returncode == (-signal.SIGKILL if crash else 0),
            f"unexpected exit from {args[0]} ({proc.returncode})")


def unix_http(web):
    class UnixConnection(http.client.HTTPConnection):
        def connect(self):
            self.sock=socket.socket(socket.AF_UNIX)
            self.sock.settimeout(30)
            self.sock.connect(str(web))
    return UnixConnection("localhost")


def check_history(api, web, root, env):
    # This server is reachable only over a private disposable Unix socket.
    # A full page of CI statuses makes Gitea issue a wide OR-of-AND lookup.
    api("/user/repos", {"name": "history", "private": False, "auto_init": True,
                        "default_branch": "main"})
    repo = next(root.rglob("history.git"))
    git = ["git", "--git-dir", str(repo)]
    author = dict(env, GIT_AUTHOR_NAME="Tester", GIT_AUTHOR_EMAIL="user@example.invalid",
                  GIT_COMMITTER_NAME="Tester", GIT_COMMITTER_EMAIL="user@example.invalid")
    tip = run(*git, "rev-parse", "refs/heads/main", env=author)
    tree = run(*git, "rev-parse", tip + "^{tree}", env=author)
    for i in range(50):
        tip = run(*git, "commit-tree", tree, "-p", tip, "-m", f"Fixture commit {i}", env=author)
    run(*git, "update-ref", "refs/heads/main", tip, env=author)
    for sha in run(*git, "rev-list", "--max-count=50", "main", env=author).splitlines():
        for context in ("build", "test"):
            api("/repos/tester/history/statuses/" + sha,
                {"state": "success", "context": context, "description": "fixture"})
    verify_history(web)


def verify_history(web):
    with closing(unix_http(web)) as conn:
        conn.request("GET", "/tester/history/commits/branch/main")
        response = conn.getresponse()
        require(response.status == 200 and b"Fixture commit 49" in response.read(),
                f"commit history returned {response.status} or missed latest commit")
    print("Gitea commit history with 100 CI statuses passed", flush=True)


def api_client(web, token):
    def api(path, body=None, method=None):
        with closing(unix_http(web)) as conn:
            verb = method or ("GET" if body is None else "POST")
            conn.request(verb, "/api/v1" + path, json.dumps(body) if body else None,
                         {"Content-Type": "application/json", "Authorization": "token " + token})
            response = conn.getresponse()
            require(200 <= response.status < 300, f"{verb} {path} returned {response.status}")
            return json.loads(response.read())

    return api


def seed(api, pool, workers):
    print("Gitea", api("/version")["version"], flush=True)
    require(api("/user")["login"] == "tester", "wrong API user")
    api("/user/repos", {"name": "project", "private": True, "auto_init": False})
    first = api(ISSUES, {"title": "first"})
    require(first["number"] == 1, "wrong initial number")
    api(ISSUES + "/1/comments", {"body": "first comment"})
    api(ISSUES + "/1", {"state": "closed"}, "PATCH")

    def create(i):
        record = {"title": f"issue-{i}", "body": f"initial-{i}"}
        return api(ISSUES, record)["number"], record

    total = max(20, workers)
    expected = dict(pool.map(create, range(total)))
    require(sorted(expected) == list(range(2, total + 2)), "missing or duplicate issue number")
    print(f"Created {total} concurrent issues with {workers} workers", flush=True)
    return expected


def verify(api, expected):
    require(api(REPO)["open_issues_count"] == len(expected), "wrong open issue count")
    first = api(ISSUES + "/1")
    require(first["state"] == "closed" and first["comments"] == 1, "wrong closed issue")
    comments = api(ISSUES + "/1/comments")
    require([c["body"] for c in comments] == ["first comment"], "wrong comment history")
    for number, record in expected.items():
        issue = api(f"{ISSUES}/{number}")
        require(issue["state"] == "open" and all(issue[k] == v for k, v in record.items()),
                f"wrong content of issue {number}")


def rss(proc):
    for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return round(int(line.split()[1]) / 1024, 1)
    raise RuntimeError("no RSS measurement")


def soak(api, pool, expected, workers, seconds, processes, reader):
    # Keep one issue per worker so a stale read is unambiguous. Bound the
    # measurement state even on long runs. Only Gitea retains edit history.
    stop = threading.Event()
    key = {"id": api(ISSUES + "/2")["id"]}
    query = "GET issue WHERE id=$id SELECT content;"
    before = [{"content": expected[2]["body"]}]
    reader.query("USE site;")
    reader.query("BEGIN;")
    require(reader.query_rows(query, key) == before, "wrong initial snapshot")

    def work(number):
        path = f"{ISSUES}/{number}"
        record = expected[number]
        requests = writes = 0
        while not stop.is_set() and time.monotonic() < deadline:
            if requests % 10 == 0:
                body = f"edit-{number}-{writes}"
                api(path, {"body": body}, "PATCH")
                record["body"] = body
                writes += 1
            else:
                require(api(path)["body"] == record["body"], f"stale read on issue {number}")
            requests += 1
        return requests, writes

    def sample():
        return [rss(proc) for proc in processes]

    initial = peak = sample()
    start = time.monotonic()
    deadline = start + seconds
    snapshot = True
    jobs = [pool.submit(work, i + 2) for i in range(workers)]
    try:
        while True:
            _, pending = wait(jobs, timeout=1, return_when=FIRST_EXCEPTION)
            current = sample()
            peak = list(map(max, peak, current))
            if snapshot:
                require(reader.query_rows(query, key) == before, "snapshot changed during edits")
                if not pending or time.monotonic() - start >= 60:
                    reader.query("ROLLBACK;")
                    snapshot = False
            if not pending or any(job.done() and job.exception() for job in jobs):
                break
        counts = [job.result() for job in jobs if job.done()]
    finally:
        stop.set()
    require(len(counts) == workers and all(w for _, w in counts), "incomplete workload")
    elapsed = time.monotonic() - start
    require(reader.query_rows(query, key) == [{"content": expected[2]["body"]}],
            "wrong committed body outside snapshot")
    requests, edits = map(sum, zip(*counts))
    print(f"{requests} mixed API requests including {edits} edits in {elapsed:.1f}s "
          f"({requests/elapsed:.1f} requests/s)")
    print(f"RSS MiB [hpqld, bridge, Gitea] start {initial}, sampled peak {peak}, end {current}",
          flush=True)


def exercise(args, root, ipc):
    db, mysql, web = (ipc / name for name in ("db.sock", "mysql.sock", "web.sock"))
    key, ini = root / "key", root / "app.ini"
    admin, password = secrets.token_hex(24), secrets.token_hex(24)
    env = dict(PATH=os.environ["PATH"], HOME=str(root), USER=getpass.getuser(),
               GITEA_WORK_DIR=str(root), GITEA_CUSTOM=str(root / "custom"),
               GITEA_APP_INI=str(ini), GIT_CONFIG_NOSYSTEM="1", RUST_LOG="warn", LANG="C.UTF-8")
    ini.write_text(f"""RUN_MODE = prod
RUN_USER = {env["USER"]}
WORK_PATH = {root}
[database]
DB_TYPE = mysql
HOST = {mysql}
NAME = site
USER = web
PASSWD = {password}
CHARSET = utf8mb4
SSL_MODE = disable
[server]
PROTOCOL = http+unix
HTTP_ADDR = {web}
ROOT_URL = http://localhost/
DISABLE_SSH = true
OFFLINE_MODE = true
[security]
INSTALL_LOCK = true
INTERNAL_TOKEN = {secrets.token_hex(64)}
SECRET_KEY = {secrets.token_hex(32)}
[oauth2]
JWT_SECRET = {secrets.token_hex(32)}
[log]
MODE = console
LEVEL = warn
[service]
DISABLE_REGISTRATION = true
[actions]
ENABLED = false
[cron]
ENABLED = false
[cron.update_checker]
ENABLED = false
""")
    binaries = args.bin_dir.resolve()
    gitea = [args.gitea.resolve(), "--config", ini, "--work-path", root]
    server = [binaries / "hpqld", "--data-dir", root / "db", "--key-file", key,
              "--unix-socket", db]
    bridge = [binaries / "hpql-mysql-bridge", "--hpql-socket", db, "--mysql-socket", mysql]
    run(binaries / "hpql", "keygen", key, env=env)

    def connect():
        return closing(HpqlClient.connect(username="root", password=admin,
                                          socket_path=str(db), timeout=30))

    def command(*opts):
        return run(*gitea, *opts, cwd=root, env=env)

    def verify_defaults(client):
        client.query("USE site;")
        # These columns are version dependent. Check their declarations if present.
        tables = {r["table"] for r in client.query_rows("SHOW TABLES;")}
        for table, field, literal in (("action_run_job", "continue_on_error", "FALSE"),
                                      ("label", "archived_unix", "NULL")):
            if table in tables:
                columns = client.query_rows(f"SHOW COLUMNS FROM {table};")
                for col in columns:
                    if col["column"] == field:
                        require(col["default_sql"] == literal, f"wrong default on {table}.{field}")

    bootstrap = dict(env, HPQL_ROOT_PASSWORD=admin)
    with process(server, db, bootstrap, root, crash=True) as daemon:
        with connect() as client:
            client.query("CREATE DATABASE site;")
            client.query(f"CREATE USER 'web'@'localhost' IDENTIFIED BY '{password}';")
            client.query("GRANT READ, WRITE, DDL ON site.* TO 'web'@'localhost';")
            client.query("TABLE probe {id i64 PRIMARY KEY};")
            client.query("PUT probe {id: 0};")
        with process(bridge, mysql, env, root) as gateway:
            command("migrate")
            with connect() as client:
                verify_defaults(client)
            command("admin", "user", "create", "--username", "tester", "--email",
                    "user@example.invalid", "--random-password", "--must-change-password=false")
            output = command("admin", "user", "generate-access-token", "--username", "tester",
                             "--scopes", "write:repository,write:issue,write:user,read:organization",
                             "--raw")
            tokens = re.findall(r"(?m)^[0-9a-f]{40,64}$", output)
            require(len(tokens) == 1, "failed to get a single Gitea API token")
            api = api_client(web, tokens[0])
            with process([*gitea, "web"], web, env, root) as app:
                with ThreadPoolExecutor(args.workers) as pool:
                    check_history(api, web, root, env)
                    expected = seed(api, pool, args.workers)
                    verify(api, expected)
                    if args.seconds:
                        with connect() as reader:
                            soak(api, pool, expected, args.workers, args.seconds,
                                 [daemon, gateway, app], reader)
                    verify(api, expected)
                # Concurrent uncommitted transactions have unambiguous recovery
                # expectations, even when the process dies before any rollback.
                with ExitStack() as stack:
                    for i in range(1, args.workers + 1):
                        tx = stack.enter_context(connect())
                        tx.query("BEGIN;")
                        require(tx.query("PUT probe {id: $i};", {"i": i})["affected"] == 1,
                                "failed to stage probe")
                    daemon.kill()
                    daemon.wait(timeout=15)

    with process(server, db, bootstrap, root):
        with connect() as client:
            require(client.query_rows("GET probe SCAN SELECT id;") == [{"id": 0}],
                    "unexpected probe contents after crash")
            verify_defaults(client)
        with process(bridge, mysql, env, root), process([*gitea, "web"], web, env, root):
            verify_history(web)
            verify(api, expected)
            next_issue = api(ISSUES, {"title": "after recovery"})
            require(next_issue["number"] == len(expected) + 2, "wrong next issue number")
            expected[next_issue["number"]] = {"title": "after recovery"}
            verify(api, expected)
    print("Gitea data, rollback of uncommitted writes and post-recovery creation verified.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gitea", type=Path, required=True, help="trusted local Gitea executable")
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/release")
    parser.add_argument("--workers", type=int, default=5)
    parser.add_argument("--seconds", type=int, default=0, help="optional mixed load duration")
    args = parser.parse_args()
    if args.workers < 1 or args.seconds < 0:
        parser.error("workers must be positive and seconds nonnegative")
    if os.getuid() == 0:
        parser.error("Gitea requires an unprivileged user")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as work, tempfile.TemporaryDirectory() as ipc:
        exercise(args, Path(work), Path(ipc))


if __name__ == "__main__":
    main()
