#!/usr/bin/env python3
"""Replay synthetic journal revisions into a disposable HPQL shadow index.

SQLite is authoritative. All embeddings here are hand-labelled fixture data.
The deliberately interrupted checkpoints exercise both halves of the outbox.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
from contextlib import contextmanager

from smoke import ROOT, run, service

sys.path.insert(0, str(ROOT / "sdk/python"))
from hpql import HpqlClient, HpqlError


def setup(db, retention):
    db.query("""TABLE sources {id i64 PRIMARY KEY, version i64, owner_id i64, visible bool,
             body str, event_day i64, recorded_day i64, INDEX by_owner(owner_id,event_day)};""")
    db.query("""TABLE passages {id i64 PRIMARY KEY, source_id i64 REFERENCES sources(id) ON DELETE CASCADE,
             source_version i64, owner_id i64, profile_id str, kind str, body str, start_offset i64,
             end_offset i64, cost i64, correction bool, v vec<f32,4>,
             INDEX scope(owner_id, profile_id, kind), INDEX by_source(source_id,source_version),
             VECTOR INDEX semantic(v) USING HNSW METRIC cosine};""")
    db.query("TABLE checkpoint {id i64 PRIMARY KEY, pos str, published str};")
    db.query("TABLE tasks {id str PRIMARY KEY, source_id i64, revision i64?, op str, INDEX by_source(source_id)};")
    db.query("TRACK sources $r;", {"r": dict(retention=retention, version="version", visible="visible", history=True)})
    boundary = db.query_rows("CHANGES sources $r;", {"r": {}})[0]["result"]["through"]
    db.query("PUT checkpoint {id: 1,pos:$p,published:$p};", {"p": boundary})


def capture(local, key, version, owner, text, event, recorded, visible=True):
    # No embedding or model work in this transaction.
    local.execute("INSERT OR REPLACE INTO journal VALUES(?,?,?,?,?,?,?)",
                  (key, version, owner, text, event, recorded, visible))
    # Capture immutable payloads so several edits before delivery remain
    # distinct revisions in HPQL history.
    local.execute("INSERT INTO outbox(id,revision,owner,body,event_day,recorded_day,visible) VALUES (?,?,?,?,?,?,?)",
                  (key, version, owner, text, event, recorded, visible))


def deliver(local, db, interrupt=False):
    while True:
        work = local.execute("SELECT * FROM outbox ORDER BY seq LIMIT 100").fetchall()
        if not work:
            return
        db.query("BEGIN;")
        try:
            for _, key, version, owner, body, event, recorded, visible in work:
                row = db.query_rows("GET sources WHERE id=$id SELECT version;", {"id": key})
                if row and row[0]["version"] >= version:
                    continue
                params = dict(id=key, v=version, owner=owner, body=body, event=event,
                              recorded=recorded, visible=bool(visible))
                db.query("""PUT sources {id:$id, version:$v, owner_id:$owner, body:$body,
                         event_day:$event, recorded_day:$recorded, visible:$visible}
                         ON CONFLICT UPDATE {version:$v, body:$body, visible:$visible,
                         event_day:$event, recorded_day:$recorded, owner_id:$owner};""", params)
            db.query("COMMIT;")
        except Exception:
            db.query("ROLLBACK;")
            raise
        if interrupt:
            return
        with local:
            local.execute("DELETE FROM outbox WHERE seq<=?", (work[-1][0],))


def consume(db, limit=500, interrupt=False, stop_after_commit=False, through=None):
    while True:
        db.query("BEGIN;")
        try:
            checkpoint = db.query_rows("GET checkpoint WHERE id=1 SELECT pos,published;")[0]
            options = dict(since=checkpoint["pos"], limit=limit)
            if through:
                options["through"] = through
            page = db.query_rows("CHANGES sources $r;", {"r": options})[0]["result"]
            through = page["through"]
            published = checkpoint["published"]
            for item in page["events"]:
                e = item["event"]
                db.query("""PUT tasks {id:$key, source_id:$source, revision:$rev, op:$op}
                         ON CONFLICT NOTHING;""",
                         dict(key=item["cursor"], source=e["id"], rev=e["new_version"], op=e["operation"]))
                # Old derivatives are already fenced at read time. Clean
                # them up by indexed source ID while enqueueing the refresh.
                if e["operation"] != "insert":
                    db.query("DELETE passages WHERE source_id=$id AND source_version=$old;",
                             dict(id=e["id"], old=e["old_version"]))
                if item["end"]:
                    published = item["cursor"]
            db.query("UPDATE checkpoint WHERE id=1 SET pos=$p,published=$b;", dict(p=page["next"], b=published))
            if interrupt:
                db.query("ROLLBACK;")
                return
            db.query("COMMIT;")
        except Exception:
            db.query("ROLLBACK;")
            raise
        if stop_after_commit:
            assert published != page["next"] and page["backlog"]
            return through
        if not page["backlog"]:
            assert published == through
            return through


def publish(db, key, src, version, kind, body, vector, correction=False):
    # Inference happened outside HPQL. Reading the revision again inside the
    # publishing transaction makes a concurrent source edit conflict at COMMIT.
    db.query("BEGIN;")
    row = db.query_rows("GET sources WHERE id=$id AND version=$v AND visible=true SELECT owner_id;",
                        dict(id=src, v=version))
    if not row:
        db.query("ROLLBACK;")
        return False
    db.query("""PUT passages {id:$id,source_id:$src,source_version:$rev,owner_id:$owner,
             profile_id:'fixture',kind:$kind,body:$body,start_offset:0,end_offset:$end,
             cost:5,correction:$c,v:$vec};""",
             dict(id=key, src=src, rev=version, owner=row[0]["owner_id"], kind=kind, body=body,
                  end=len(body), c=correction, vec=vector))
    db.query("COMMIT;")
    return True


def recall(db):
    req = dict(column="v", inputs=[dict(id="garage", text="v1.2", vector=[1, 0, 0, 0], profile="fixture")],
               filter=dict(owner_id=1, profile_id="fixture"), group_by="source_id", version="source_version",
               limit=5, fields=["kind", "start_offset", "end_offset"], lexical=dict(column="body", keep_punctuation=True),
               dependencies=[dict(table="sources", source_id="source_id", source_version="source_version",
                                  version="version", filter=dict(visible=True))],
               cost=dict(column="cost", profile="fixture", budget=10, required="correction"))
    result = db.search("passages", req)["results"][0]
    assert not result["incomplete"]
    return [(hit["group"], hit["version"]) for hit in result["hits"]]


def compare_recall(db):
    # Labels and embeddings are fixed independent of the database results.
    # A match means inspect the source, never automatically notify the owner.
    cases = [
        ("Space became available", 1, [1, 0, 0, 0], True),
        ("The old workshop idea", 1, [0, 1, 0, 0], True),
        ("A neighbour's garage", 3, [1, 0, 0, 0], False),
        ("Still no space", 1, [0, 0, 1, 0], False),
        ("Lunch and a walk", 1, [0, 0, 0, 1], False),
    ]
    report = {}
    for kind in ["original", "condition", "both"]:
        opened = useful = false_positives = 0
        for label, owner, vector, relevant in cases:
            scope = dict(owner_id=owner, profile_id="fixture")
            if kind != "both":
                scope["kind"] = kind
            req = dict(column="v", inputs=[dict(id=label, vector=vector, profile="fixture")],
                       filter=scope, limit=5, group_by="source_id", max_distance=0.1,
                       dependencies=[dict(table="sources", source_id="source_id", source_version="source_version",
                                          version="version", filter=dict(visible=True))],
                       cost=dict(column="cost", profile="fixture", budget=5))
            result = db.search("passages", req)["results"][0]
            assert result["used_cost"] <= 5 and not result["incomplete"]
            assert all(hit["group"] == 1 for hit in result["hits"])
            opened += len(result["hits"])
            useful += int(bool(result["hits"]) and relevant)
            false_positives += int(bool(result["hits"]) and not relevant)
        report[kind] = dict(useful=useful, false_positives=false_positives, opened=opened)
    assert [v["useful"] for v in report.values()] == [1, 1, 2]
    assert not any(v["false_positives"] for v in report.values())
    print(json.dumps(report))


def compare_conditions(local, db, *, cancelled=False):
    """Compare privately. No prompts, notifications or changes to the reader."""
    # The outbox and the HPQL consumer can lag independently. A real indexer
    # must also track completion of inference for each embedding profile.
    if local.execute("SELECT 1 FROM outbox LIMIT 1").fetchone():
        return "use existing reader"
    checkpoint = db.query_rows("GET checkpoint WHERE id=1 SELECT published;")[0]
    changes = db.query_rows("CHANGES sources $r;", {"r": {}})[0]["result"]
    if checkpoint["published"] != changes["through"]:
        return "use existing reader"

    # All five items deliberately have the same embedding. The fixture
    # supplies intent labels separately to test the application's policy.
    # (name, speaker owns the space, constraint changed, open to suggestions)
    cases = [
        ("cleared my garage", True, True, True),
        ("neighbour's garage", False, True, True),
        ("still no room", True, False, True),
        ("only venting", True, True, False),
        ("another mention", True, True, True),
    ]
    # Family 1 is the workshop idea in this labelled corpus.
    workshop = 1
    expected = set() if cancelled else {"cleared my garage"}
    request = dict(column="v", limit=3, group_by="source_id", version="source_version",
                   inputs=[dict(id=name, profile="fixture", vector=[1, 0, 0, 0]) for name, *_ in cases],
                   filter=dict(owner_id=1, profile_id="fixture", kind="condition"),
                   dependencies=[dict(table="sources", source_id="source_id", source_version="source_version",
                                      version="version", filter=dict(visible=True))])
    proposed, seen = set(), set()
    stale = repeated = reversals = 0
    db.query("BEGIN;")
    try:
        ranked = db.search("passages", request)["results"]
        for (name, own, changed, welcome), result in zip(cases, ranked, strict=True):
            assert result["input_id"] == name
            assert len({h["group"] for h in result["hits"]}) == len(result["hits"]) == 3
            for hit in result["hits"]:
                source = hit["group"]
                # Re-read the authoritative original and the entire current
                # family. Filtering the second read to conditions hides reversals.
                current = local.execute(
                    "SELECT revision, body FROM journal WHERE id=? AND owner=1 AND visible=1", (source,)
                ).fetchone()
                if not current or current[0] != hit["version"]:
                    stale += 1
                    continue
                evidence = db.query_rows(
                    "GET passages WHERE source_id=$id AND source_version=$rev AND owner_id=1 SELECT correction;",
                    dict(id=source, rev=current[0]))
                if any(row["correction"] for row in evidence):
                    reversals += 1
                    continue
                if source != workshop or not (current[1] and own and changed and welcome):
                    continue
                if source in seen:
                    repeated += 1
                    continue
                seen.add(source)
                proposed.add(name)
    finally:
        db.query("ROLLBACK;")
    metrics = dict(cancelled=cancelled, false_invitations=len(proposed - expected),
                   missed_opportunities=len(expected - proposed), repeats_blocked=repeated,
                   stale_evidence=stale, reversals_seen=reversals)
    assert proposed == expected and not stale
    assert repeated == int(not cancelled)
    assert reversals == (len(cases) if cancelled else 0)
    print(json.dumps({"comparison": metrics}))
    return metrics


@contextmanager
def server(tmp, binaries, password):
    sock, key = tmp / "fixture.sock", tmp / "master.key"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HPQL_", "HPQLD_"))}
    fresh = not key.exists()
    if fresh:
        run(binaries / "hpql", "keygen", key, env=env)
    cmd = [binaries / "hpqld", "--key-file", key, "--data-dir", tmp / "db", "--unix-socket", sock]
    with service(cmd, sock, dict(env, HPQL_ROOT_PASSWORD=password, RUST_LOG="error")):
        with HpqlClient.connect(socket_path=str(sock), username="root", password=password, timeout=30) as db:
            if fresh:
                db.query("CREATE DATABASE fixture;")
            db.query("USE fixture;")
            yield db


def exercise(tmp, binaries, days):
    local = sqlite3.connect(tmp / "synthetic.db")
    local.executescript("""
        CREATE TABLE journal(id INTEGER PRIMARY KEY, revision INTEGER, owner INTEGER, body TEXT,
                             event_day INTEGER, recorded_day INTEGER, visible INTEGER);
        CREATE TABLE outbox(seq INTEGER PRIMARY KEY AUTOINCREMENT, id INTEGER, revision INTEGER,
                            owner INTEGER, body TEXT, event_day INTEGER, recorded_day INTEGER, visible INTEGER);
    """)
    password = secrets.token_hex(24)
    with server(tmp, binaries, password) as db:
        setup(db, days*10+100)
        with local:
            capture(local, 1, 1, 1, "Ikke plass til verkstedet v1.2", 1, 2)
            capture(local, 2, 1, 2, "A neighbour has cleared his garage.", 2, 2)
            for i in range(3, days*10+1):
                capture(local, i, 1, 1, "Lunch and a walk.", i//10+2, i//10+2)
        deliver(local, db, interrupt=True)
    with server(tmp, binaries, password) as db:
        deliver(local, db)
        consume(db, limit=1, interrupt=True)
        assert not db.query_rows("GET tasks SCAN LIMIT 1 SELECT id;")
        through = consume(db, limit=1, stop_after_commit=True)
    with server(tmp, binaries, password) as db:
        boundary = consume(db, limit=237, through=through)
        assert db.query_rows("GET tasks SCAN SELECT COUNT(*) AS n;")[0]["n"] == days*10
        assert publish(db, 1, 1, 1, "original", "Ikke plass til verkstedet v1.2", [0,1,0,0])
        assert publish(db, 2, 1, 1, "condition", "Space becomes available.", [1,0,0,0])
        assert publish(db, 3, 2, 1, "original", "Garage v1.2", [1,0,0,0])
        assert recall(db) == [(1, 1)]
        compare_recall(db)
        # Duplicate the winning condition, then add two distractor families.
        for key, src in [(6, 1), (7, 3), (8, 4)]:
            assert publish(db, key, src, 1, "condition", "Fixture condition", [1, 0, 0, 0])
        compare_conditions(local, db)
        with local:
            capture(local, 1, 2, 1, "The workshop plan was cancelled.", 1, days+3)
        assert compare_conditions(local, db) == "use existing reader"
        deliver(local, db)
        assert compare_conditions(local, db) == "use existing reader"
        assert not publish(db, 4, 1, 1, "stale", "Workshop", [1,0,0,0])
        assert all(source != 1 for source, _ in recall(db))
        consume(db)
        assert publish(db, 5, 1, 2, "reversal", "Workshop cancelled v1.2", [0,0,1,0], True)
        assert publish(db, 9, 1, 2, "condition", "Space becomes available.", [1,0,0,0])
        compare_conditions(local, db, cancelled=True)
        db.query("DELETE passages WHERE id IN (7,8);")
        assert recall(db) == [(1, 2)]
        past = dict(id=1, as_of=boundary, fields=["body", "event_day", "recorded_day"])
        assert db.query_rows("HISTORY sources $r;", {"r": past})[0]["result"]["row"]["recorded_day"] == 2
        with local:
            capture(local, 1, 3, 1, "withdrawn", 1, days+4, False)
        deliver(local, db)
        consume(db)
        assert not recall(db)
        assert not db.query_rows("GET passages WHERE source_id=1 SELECT id;")
        assert db.query_rows("HISTORY sources $r;", {"r": past})[0]["result"]["row"] is None
        db.query("TRACK sources $r;", {"r": dict(reset=True, retention=100)})
        try:
            db.query("CHANGES sources $r;", {"r": dict(since=boundary)})
            raise AssertionError("obsolete cursor accepted")
        except HpqlError as exc:
            assert exc.code == 410
    local.close()
    print(f"PASS: {days*10} synthetic entries, duplicate delivery, interrupted checkpoint, reversal and withdrawal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/release")
    parser.add_argument("--days", type=int, default=3650)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="hpql-replay-") as work:
        exercise(Path(work), args.bin_dir.resolve(), args.days)
