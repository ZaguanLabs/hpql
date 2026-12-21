#![forbid(unsafe_code)]
#![cfg(unix)]

//! Use a real child process so destructors cannot flush an interrupted transaction.

use std::collections::HashMap;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_core::Value;
use hpql_crypto::MasterKey;
use hpql_engine::{Engine, QueryResult, Session};
use hpql_storage::{MultiDbStorage, RedbStorage, ReplacementGuard, SYSTEM_DB_FILE};
use tokio::io::AsyncReadExt;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn start(dir: &tempfile::TempDir, key: &MasterKey) -> anyhow::Result<(Server, ClientConfig)> {
    let socket = dir.path().join("test.sock");
    let key_path = dir.path().join("key");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&key_path)?;
        key.write_to(&mut f)?;
    }
    let mut child = Server(
        Command::new(env!("CARGO_BIN_EXE_hpqld"))
            .env_clear()
            .env("HPQL_ROOT_PASSWORD", "test-password")
            .arg("--data-dir")
            .arg(dir.path())
            .arg("--key-file")
            .arg(key_path)
            .arg("--unix-socket")
            .arg(&socket)
            .env("HPQL_SLOW_QUERY_MS", "10")
            .env("RUST_LOG", "debug")
            .stdout(std::fs::File::create(dir.path().join("daemon.log"))?)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        anyhow::ensure!(child.0.try_wait()?.is_none(), "test server exited");
        anyhow::ensure!(Instant::now() < deadline, "test server failed to start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok((
        child,
        ClientConfig {
            endpoint: Endpoint::UnixSocket(socket),
            username: "root".into(),
            password: "test-password".into(),
            database: None,
        },
    ))
}

#[tokio::test]
async fn kill_preserves_acknowledged_commit_but_discards_open_transaction() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let sys_db = dir.path().join(SYSTEM_DB_FILE);
    let key = MasterKey::generate();
    let (mut child, config) = start(&dir, &key).await?;
    let mut client = Client::connect(&config).await?;
    assert!(RedbStorage::open_existing(&sys_db, &key).is_err());
    assert!(ReplacementGuard::acquire(&sys_db).is_err());
    for sql in [
        "TABLE notes { id i64 PRIMARY KEY, title str UNIQUE };",
        "BEGIN;",
        "PUT notes {id: 1, title: 'saved'};",
        "PUT notes {id: 2, title: 'also-saved'};",
        "COMMIT;",
        "BEGIN;",
        "UPDATE notes WHERE id = 1 SET title = 'pending';",
        "DELETE notes WHERE id = 2;",
    ] {
        client.query(sql, HashMap::new()).await?;
    }
    child.0.kill()?;
    child.0.wait()?;
    let engine = Engine::open(Arc::new(MultiDbStorage::open_existing(dir.path(), &key)?))?;
    let mut session = Session::default();
    for (title, id) in [("saved", 1), ("also-saved", 2)] {
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut session,
            &format!("GET notes WHERE title = '{title}' SELECT id;"),
            &HashMap::new(),
        )?
        else {
            panic!("expected rows")
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values, [Value::I64(id)]);
    }
    assert_eq!(engine.export_table_rows("default", "notes")?.len(), 2);
    engine.execute_str(
        &mut session,
        "PUT notes {id: 3, title: 'after'};",
        &HashMap::new(),
    )?;
    Ok(())
}

async fn write_event(client: &mut Client, worker: i64, n: i64) -> anyhow::Result<i64> {
    client.query("BEGIN;", HashMap::new()).await?;
    let params = HashMap::from([
        ("worker".into(), Value::I64(worker)),
        ("n".into(), Value::I64(n)),
    ]);
    let response = client
        .query("PUT events {worker:$worker,n:$n};", params.clone())
        .await?;
    let hpql_wire::QueryResponse::Rows {
        last_insert_id: Some(id),
        ..
    } = response
    else {
        anyhow::bail!("missing event id")
    };
    client
        .query("UPDATE totals WHERE id=$worker SET n=n+1;", params)
        .await?;
    client.query("COMMIT;", HashMap::new()).await?;
    Ok(id)
}

#[tokio::test]
async fn kill_during_group_commits_keeps_rows_counters_and_indexes_in_sync() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let (mut child, config) = start(&dir, &key).await?;
    let mut setup = Client::connect(&config).await?;
    for sql in [
        "TABLE events {id i64 PRIMARY KEY AUTO_INCREMENT, worker i64, n i64, INDEX by_worker(worker)};",
        "TABLE totals {id i64 PRIMARY KEY, n i64};",
        "PUT totals {id:1,n:0},{id:2,n:0},{id:3,n:0},{id:4,n:0};",
    ] {
        setup.query(sql, HashMap::new()).await?;
    }

    let (progress, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut jobs = Vec::new();
    let gate = Arc::new(tokio::sync::Barrier::new(4));
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for worker in 1..=4 {
        let mut client = Client::connect(&config).await?;
        let progress = progress.clone();
        let stopping = Arc::clone(&stopping);
        let gate = Arc::clone(&gate);
        jobs.push(tokio::spawn(async move {
            gate.wait().await;
            let mut ids = Vec::new();
            for n in 1..=512 {
                match write_event(&mut client, worker, n).await {
                    Ok(id) => {
                        ids.push(id);
                        progress.send(worker)?;
                    }
                    Err(_) if stopping.load(std::sync::atomic::Ordering::Acquire) => break,
                    Err(error) => return Err(error),
                }
            }
            Ok((worker, ids))
        }));
    }
    drop(progress);
    // Cross a sequence reservation boundary and interrupt the busy writer.
    tokio::time::timeout(Duration::from_secs(30), async {
        for _ in 0..96 {
            anyhow::ensure!(receiver.recv().await.is_some(), "writers stopped early");
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    stopping.store(true, std::sync::atomic::Ordering::Release);
    child.0.kill()?;
    child.0.wait()?;
    let mut acknowledgements = Vec::new();
    for job in jobs {
        acknowledgements.push(job.await??);
    }
    let engine = Engine::open(Arc::new(MultiDbStorage::open_existing(dir.path(), &key)?))?;
    verify_recovery(&engine, acknowledgements)
}

fn verify_recovery(engine: &Engine, acknowledgements: Vec<(i64, Vec<i64>)>) -> anyhow::Result<()> {
    let mut s = Session::default();
    let mut ids = std::collections::BTreeSet::new();
    for (worker, ack) in acknowledgements {
        let QueryResult::Rows { rows, .. } = engine.execute_str(
            &mut s,
            &format!("GET events WHERE worker={worker} ORDER BY id SELECT id,n;"),
            &HashMap::new(),
        )?
        else {
            anyhow::bail!("expected events")
        };
        // An in-flight COMMIT may be durable even if its reply was lost.
        assert!((ack.len()..=ack.len() + 1).contains(&rows.len()));
        for (i, r) in rows.iter().enumerate() {
            let [Value::I64(id), Value::I64(n)] = r.values.as_slice() else {
                anyhow::bail!("malformed event")
            };
            assert_eq!(*n, i64::try_from(i + 1)?);
            assert!(ids.insert(*id));
            if let Some(expected) = ack.get(i) {
                assert_eq!(id, expected);
            }
        }
        let QueryResult::Rows { rows: totals, .. } = engine.execute_str(
            &mut s,
            &format!("GET totals WHERE id={worker} SELECT n;"),
            &HashMap::new(),
        )?
        else {
            anyhow::bail!("missing total")
        };
        assert_eq!(totals[0].values, [Value::I64(i64::try_from(rows.len())?)]);
    }
    assert_eq!(
        engine.export_table_rows("default", "events")?.len(),
        ids.len()
    );
    let QueryResult::Rows {
        last_insert_id: Some(next),
        ..
    } = engine.execute_str(&mut s, "PUT events {worker:5,n:1};", &HashMap::new())?
    else {
        anyhow::bail!("missing next id")
    };
    assert!(next > *ids.last().unwrap());
    Ok(())
}

#[tokio::test]
async fn terminate_releases_idle_locks_and_replies_to_the_waiting_writer() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let (mut child, config) = start(&dir, &key).await?;
    let mut holder = Client::connect(&config).await?;
    let mut writer = Client::connect(&config).await?;
    let mut observer = Client::connect(&config).await?;
    let mut stalled = tokio::net::UnixStream::connect(dir.path().join("test.sock")).await?;
    for statement in [
        "TABLE notes { id i64 PRIMARY KEY, title str };",
        "PUT notes {id: 1, title: 'original'};",
        "BEGIN;",
        "GET notes WHERE id = 1 FOR UPDATE SELECT title;",
        "PUT notes {id: 2, title: 'private-marker'};",
    ] {
        holder.query(statement, HashMap::new()).await?;
    }
    let before = observer.health(true).await?.metrics.unwrap();
    assert_eq!(before.statements, 5);
    assert_eq!(before.busy_slots, 1);
    let update = tokio::spawn(async move {
        writer
            .query(
                "UPDATE notes WHERE id = 1 SET title = $title;",
                HashMap::from([("title".into(), Value::Str("committed-marker".into()))]),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while observer.health(true).await?.metrics.unwrap().busy_slots < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!update.is_finished());
    assert!(
        Command::new("kill")
            .arg("-TERM")
            .arg(child.0.id().to_string())
            .status()?
            .success()
    );
    tokio::time::timeout(Duration::from_secs(4), async {
        update.await??;
        assert_eq!(stalled.read(&mut [0]).await?, 0);
        loop {
            if let Some(status) = child.0.try_wait()? {
                assert!(status.success());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    assert!(!dir.path().join("test.sock").exists());
    let log = std::fs::read_to_string(dir.path().join("daemon.log"))?;
    assert!(
        log.lines()
            .any(|line| line.contains("slow statement") && line.contains("update"))
    );
    for token in [
        "private-marker",
        "committed-marker",
        "test-password",
        "UPDATE notes",
    ] {
        assert!(!log.contains(token));
    }
    let engine = Engine::open(Arc::new(MultiDbStorage::open_existing(dir.path(), &key)?))?;
    let rows = engine.export_table_rows("default", "notes")?;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get("title"),
        Some(&Value::Str("committed-marker".into()))
    );
    Ok(())
}

#[tokio::test]
async fn kill_between_feed_pages_preserves_only_durable_work() -> anyhow::Result<()> {
    use serde_json::{Value as Json, json};
    let dir = tempfile::tempdir()?;
    let key = MasterKey::generate();
    let (mut child, config) = start(&dir, &key).await?;
    let mut db = Client::connect(&config).await?;
    db.query("TABLE notes {id i64 PRIMARY KEY, rev i64};", HashMap::new())
        .await?;
    db.query("TABLE jobs {id i64 PRIMARY KEY, pos str};", HashMap::new())
        .await?;
    let params = |j: Json| HashMap::from([("r".to_owned(), Value::Json(j.to_string()))]);
    db.query(
        "TRACK notes $r;",
        params(json!({"retention":20,"version":"rev"})),
    )
    .await?;
    let result = |response| -> anyhow::Result<Json> {
        let hpql_wire::QueryResponse::Rows { rows, .. } = response else {
            anyhow::bail!("missing change page")
        };
        let Value::Json(body) = &rows[0].values[0] else {
            anyhow::bail!("missing result")
        };
        Ok(serde_json::from_str(body)?)
    };
    let feed = "CHANGES notes $r;";
    let base = result(db.query(feed, params(json!({}))).await?)?;
    db.query("PUT notes {id:1,rev:1},{id:2,rev:1};", HashMap::new())
        .await?;
    let first = result(
        db.query(feed, params(json!({"since":base["through"],"limit":1})))
            .await?,
    )?;
    assert_eq!(first["events"][0]["end"], false);
    let params_for = |cursor: &Json| {
        HashMap::from([("cursor".into(), Value::Str(cursor.as_str().unwrap().into()))])
    };
    db.query("BEGIN;", HashMap::new()).await?;
    db.query("PUT jobs {id:1,pos:$cursor};", params_for(&first["next"]))
        .await?;
    db.query("COMMIT;", HashMap::new()).await?;
    db.query("BEGIN;", HashMap::new()).await?;
    db.query(
        "PUT jobs {id:2,pos:$cursor};",
        params_for(&first["through"]),
    )
    .await?;
    db.query("DELETE notes WHERE id=2;", HashMap::new()).await?;
    child.0.kill()?;
    child.0.wait()?;
    let engine = Engine::open(Arc::new(MultiDbStorage::open_existing(dir.path(), &key)?))?;
    let jobs = engine.export_table_rows("default", "jobs")?;
    assert_eq!(jobs.len(), 1);
    let Value::Str(cursor) = &jobs[0]["pos"] else {
        anyhow::bail!("missing durable cursor")
    };
    let QueryResult::Rows { rows, .. } = engine.execute_str(
        &mut Session::default(),
        feed,
        &params(json!({"since":cursor})),
    )?
    else {
        anyhow::bail!("missing resumed page")
    };
    let Value::Json(body) = &rows[0].values[0] else {
        anyhow::bail!("missing result")
    };
    let resumed: Json = serde_json::from_str(body)?;
    assert_eq!(resumed["events"].as_array().unwrap().len(), 1);
    assert_eq!(resumed["events"][0]["event"]["id"], 2);
    assert_eq!(resumed["events"][0]["event"]["ordinal"], 1);
    assert_eq!(resumed["events"][0]["end"], true);
    assert_eq!(resumed["through"], first["through"]);
    Ok(())
}
