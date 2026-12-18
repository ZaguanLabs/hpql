#![forbid(unsafe_code)]
#![cfg(unix)]

mod common;
use common::native_response;
use std::collections::HashMap;
use std::sync::Arc;

use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_core::{HpqlError, Value};
use hpql_engine::{Engine, Session};
use hpql_server::{bind_unix, spawn_unix_accept_loop};
use hpql_storage::RedbStorage;
use hpql_wire::QueryResponse;

struct Fixture {
    _dir: tempfile::TempDir,
    config: ClientConfig,
    listener: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sock");
        let engine = Arc::new(Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap());
        engine.ensure_bootstrap_admin("root", "test-admin").unwrap();
        let mut s = Session::default();
        for stmt in [
            "CREATE DATABASE hidden;",
            "TABLE users { id i64 PRIMARY KEY, name str };",
            "TABLE posts { id i64 PRIMARY KEY, author_id i64 REFERENCES users(id), title str };",
            "TABLE notes { id i64 PRIMARY KEY, post_id i64 REFERENCES posts(id) };",
            "PUT users {id: 1, name: 'reader'};",
            "PUT posts {id: 2, author_id: 1, title: 'public'};",
            "PUT notes {id: 3, post_id: 2};",
            "CREATE USER 'app'@'localhost' IDENTIFIED BY 'app-test';",
            "GRANT READ ON default.posts TO 'app'@'localhost';",
        ] {
            engine.execute_str(&mut s, stmt, &HashMap::new()).unwrap();
        }
        let listener = spawn_unix_accept_loop(engine, bind_unix(&path).unwrap());
        Self {
            _dir: dir,
            config: ClientConfig {
                endpoint: Endpoint::UnixSocket(path),
                username: "app".into(),
                password: "app-test".into(),
                database: Some("default".into()),
            },
            listener,
        }
    }

    async fn app(&self) -> Client {
        Client::connect(&self.config).await.unwrap()
    }

    async fn admin(&self) -> Client {
        Client::connect(&ClientConfig {
            username: "root".into(),
            password: "test-admin".into(),
            ..self.config.clone()
        })
        .await
        .unwrap()
    }
}

async fn run(client: &mut Client, sql: &str) -> QueryResponse {
    client
        .query(sql, HashMap::new())
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

async fn denied(client: &mut Client, sql: &str) {
    let result = client.query(sql, HashMap::new()).await;
    assert!(
        matches!(result, Err(HpqlError::PermissionDenied(_))),
        "{sql}: {result:?}"
    );
}

async fn names(client: &mut Client, sql: &str) -> Vec<Value> {
    let QueryResponse::Rows { rows, .. } = run(client, sql).await else {
        panic!("expected rows")
    };
    rows.into_iter().map(|r| r.values[0].clone()).collect()
}

#[tokio::test]
async fn read_scope_covers_the_entire_query() {
    let f = Fixture::new();
    let mut app = f.app().await;
    let mut admin = f.admin().await;
    let join = "GET posts p INNER JOIN users u ON p.author_id = u.id WHERE p.id = 2 SELECT u.name;";
    for stmt in [
        join,
        "GET posts p LEFT JOIN (GET users SCAN SELECT id, name) u ON p.author_id = u.id WHERE p.id = 2 SELECT u.name;",
        "GET posts WHERE id = 2 SELECT author { name };",
        "GET posts WHERE id = 2 SELECT notes { id };",
        "GET posts WHERE id = 2 AND EXISTS notes() SELECT title;",
        "GET posts WHERE id = 2 AND author_id IN (GET users SCAN SELECT id) SELECT title;",
        "GET posts WHERE id = 2 AND NOT EXISTS (GET users SCAN SELECT id) SELECT title;",
        "EXPLAIN GET posts WHERE id = 2 SELECT author { name };",
        "GET posts WHERE id = 2 FOR UPDATE SELECT id;",
    ] {
        denied(&mut app, stmt).await;
    }
    run(
        &mut admin,
        "GRANT READ ON default.users TO 'app'@'localhost';",
    )
    .await;
    assert_eq!(names(&mut app, join).await, [Value::Str("reader".into())]);
    run(&mut app, "GET posts WHERE id = 2 SELECT author { name };").await;
    denied(
        &mut app,
        "GET users WHERE id = 1 SELECT posts { notes { id } };",
    )
    .await;
}

#[tokio::test]
async fn metadata_is_scoped_even_without_a_requested_database() {
    let f = Fixture::new();
    let mut app = Client::connect(&ClientConfig {
        database: None,
        ..f.config.clone()
    })
    .await
    .unwrap();
    assert_eq!(
        names(&mut app, "SHOW DATABASES;").await,
        [Value::Str("default".into())]
    );
    assert_eq!(
        names(&mut app, "SHOW TABLES;").await,
        [Value::Str("posts".into())]
    );
    run(&mut app, "SHOW COLUMNS FROM posts;").await;
    for stmt in [
        "SHOW USERS;",
        "SHOW COLUMNS FROM users;",
        "SHOW INDEXES ON notes;",
        "USE hidden;",
    ] {
        denied(&mut app, stmt).await;
    }
}

#[tokio::test]
async fn active_session_and_bulk_use_current_grants() {
    let f = Fixture::new();
    let mut admin = f.admin().await;
    run(
        &mut admin,
        "GRANT WRITE ON default.posts TO 'app'@'localhost';",
    )
    .await;
    let mut app = f.app().await;
    run(&mut app, "BEGIN;").await;
    run(&mut app, "UPDATE posts WHERE id = 2 SET title = 'pending';").await;
    run(
        &mut admin,
        "REVOKE ALL ON default.posts FROM 'app'@'localhost';",
    )
    .await;
    assert!(app.query("COMMIT;", HashMap::new()).await.is_err());
    let read = "GET posts WHERE id = 2 SELECT title;";
    denied(&mut app, read).await;
    assert!(matches!(
        app.bulk_insert("posts", vec![]).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    assert_eq!(names(&mut admin, read).await, [Value::Str("public".into())]);
    assert!(matches!(
        Client::connect(&f.config).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    run(
        &mut admin,
        "GRANT ALL ON default.posts TO 'app'@'localhost';",
    )
    .await;
    run(&mut app, read).await;
    run(
        &mut admin,
        "REVOKE READ ON default.posts FROM 'app'@'localhost';",
    )
    .await;
    denied(&mut app, read).await;
    denied(
        &mut app,
        "UPDATE posts WHERE id = 2 SET title = 'bad' RETURN title;",
    )
    .await;
    denied(
        &mut app,
        "DELETE posts WHERE id = 2 AND EXISTS (GET users SCAN SELECT id);",
    )
    .await;
    run(&mut app, "UPDATE posts WHERE id = 2 SET title = 'new';").await;
    assert_eq!(names(&mut admin, read).await, [Value::Str("new".into())]);
}

#[tokio::test]
async fn local_account_precedes_wildcard_even_for_warm_logins() {
    let f = Fixture::new();
    let mut admin = f.admin().await;
    run(&mut admin, "CREATE USER 'dual'@'%' IDENTIFIED BY 'first';").await;
    run(&mut admin, "GRANT ALL ON *.* TO 'dual'@'%';").await;
    let mut cfg = ClientConfig {
        username: "dual".into(),
        password: "first".into(),
        ..f.config.clone()
    };
    Client::connect(&cfg).await.unwrap().close().await.unwrap();
    run(
        &mut admin,
        "CREATE USER 'dual'@'localhost' IDENTIFIED BY 'second';",
    )
    .await;
    run(
        &mut admin,
        "GRANT READ ON default.posts TO 'dual'@'localhost';",
    )
    .await;
    assert!(matches!(
        Client::connect(&cfg).await,
        Err(HpqlError::AuthFailed)
    ));
    cfg.password = "second".into();
    let mut local = Client::connect(&cfg).await.unwrap();
    denied(&mut local, "SHOW USERS;").await;
    run(&mut local, "GET posts WHERE id = 2 SELECT id;").await;
}

#[tokio::test]
async fn native_requires_a_server_challenge() {
    use hpql_wire::{
        AuthRequest, ErrorResponse, Frame, MysqlNativeAuth, Opcode, read_frame, write_frame,
        write_handshake,
    };
    let f = Fixture::new();
    let Endpoint::UnixSocket(path) = &f.config.endpoint else {
        unreachable!()
    };
    let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
    write_handshake(&mut stream).await.unwrap();
    let pending = Client::begin_mysql_native(&f.config.endpoint)
        .await
        .unwrap();
    let salt = pending.challenge();
    let proof = native_response(salt, "app-test");
    let req = AuthRequest {
        username: "app".into(),
        password: String::new(),
        database: None,
        mysql_native: Some(MysqlNativeAuth {
            salt: salt.to_vec(),
            scramble: proof.to_vec(),
        }),
    };
    write_frame(
        &mut stream,
        &Frame::from_json(0, Opcode::AuthRequest, &req).unwrap(),
    )
    .await
    .unwrap();
    let response = read_frame(&mut stream).await.unwrap().unwrap();
    assert_eq!(response.opcode, Opcode::Error);
    assert_eq!(response.decode_json::<ErrorResponse>().unwrap().code, 401);
}

#[tokio::test]
async fn cascades_and_returning_require_access_to_the_physical_targets() {
    let f = Fixture::new();
    let mut admin = f.admin().await;
    let mut app = f.app().await;
    run(
        &mut admin,
        "TABLE pending { id i64 PRIMARY KEY, ref_id i64 REFERENCES posts(id) ON DELETE CASCADE };",
    )
    .await;
    run(&mut admin, "PUT pending { id: 8, ref_id: 2 };").await;
    run(
        &mut admin,
        "GRANT WRITE ON default.posts TO 'app'@'localhost';",
    )
    .await;
    denied(
        &mut app,
        "UPDATE posts WHERE id = 2 SET title = 'bad' RETURN author { name };",
    )
    .await;
    denied(&mut app, "DELETE posts WHERE id = 2;").await;
    assert_eq!(
        names(&mut app, "GET posts WHERE id = 2 SELECT title;").await,
        [Value::Str("public".into())]
    );
    assert_eq!(
        names(&mut admin, "GET pending WHERE id = 8 SELECT ref_id;").await,
        [Value::I64(2)]
    );
}

#[tokio::test]
async fn socket_binding_preserves_files_symlinks_and_active_listeners() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("socket");
    let file = dir.path().join("file");
    std::fs::write(&file, b"preserve").unwrap();
    assert!(bind_unix(&file).is_err());
    symlink(&file, &path).unwrap();
    assert!(bind_unix(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"preserve");
    std::fs::remove_file(&path).unwrap();
    let active = bind_unix(&path).unwrap();
    assert!(bind_unix(&path).is_err());
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(active);
    assert!(hpql_wire::bind_private_socket(&path, 0o777).is_err());
    let _next = hpql_wire::bind_private_socket(&path, 0o660).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o660
    );
}

#[tokio::test]
async fn readiness_is_authenticated_and_metrics_follow_live_global_grants() {
    let fixture = Fixture::new();
    let mut admin = fixture.admin().await;
    let mut app = fixture.app().await;
    let health = app.health(false).await.unwrap();
    assert!(health.ready);
    assert!(health.metrics.is_none());
    run(&mut admin, "GRANT ALL ON default.* TO 'app'@'localhost';").await;
    assert!(matches!(
        app.health(true).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    run(&mut admin, "GRANT ADMIN ON *.* TO 'app'@'localhost';").await;
    assert!(app.health(true).await.unwrap().metrics.is_some());
    run(&mut admin, "REVOKE ADMIN ON *.* FROM 'app'@'localhost';").await;
    assert!(matches!(
        app.health(true).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(app.health(false).await.unwrap().ready);
}

#[tokio::test]
async fn scalar_update_requires_access_to_source_table() {
    let f = Fixture::new();
    let mut admin = f.admin().await;
    run(
        &mut admin,
        "GRANT WRITE ON default.posts TO 'app'@'localhost';",
    )
    .await;
    let mut app = f.app().await;
    let update = "UPDATE posts WHERE id=2 SET title=(GET users WHERE id=1 SELECT name);";
    let read = "GET posts WHERE id=2 SELECT title;";
    denied(&mut app, update).await;
    assert_eq!(names(&mut app, read).await, [Value::Str("public".into())]);
    run(
        &mut admin,
        "GRANT READ ON default.users TO 'app'@'localhost';",
    )
    .await;
    run(&mut app, update).await;
    assert_eq!(names(&mut app, read).await, [Value::Str("reader".into())]);
}

#[tokio::test]
async fn metrics_privilege_and_structured_errors_and_cidr_hosts() {
    let f = Fixture::new();
    let mut admin = f.admin().await;
    let mut app = f.app().await;

    run(&mut admin, "GRANT METRICS ON *.* TO 'app'@'localhost';").await;
    assert!(app.health(true).await.unwrap().metrics.is_some());
    denied(&mut app, "SHOW USERS;").await;
    denied(
        &mut app,
        "CREATE USER 'escalated'@'localhost' IDENTIFIED BY 'pw';",
    )
    .await;

    let dup = admin
        .query(
            "PUT posts { id: 2, author_id: 1, title: 'dup' };",
            HashMap::new(),
        )
        .await;
    assert!(matches!(dup, Err(HpqlError::Storage(_))), "{dup:?}");
    let syn = admin.query("NOT VALID SQL;", HashMap::new()).await;
    assert!(matches!(syn, Err(HpqlError::Syntax { .. })), "{syn:?}");

    let eng = Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap();
    eng.ensure_bootstrap_admin("root", "pw").unwrap();
    let mut s = Session::default();
    for stmt in [
        "CREATE USER 'local'@'localhost' IDENTIFIED BY 'pw';",
        "CREATE USER 'cidr'@'10.0.0.0/24' IDENTIFIED BY 'pw';",
        "CREATE USER 'partial'@'10.0.0.1%' IDENTIFIED BY 'pw';",
    ] {
        eng.execute_str(&mut s, stmt, &HashMap::new()).unwrap();
    }
    assert!(eng.matching_user("local", "::ffff:127.0.0.1").is_ok());
    assert!(eng.matching_user("cidr", "10.0.0.42").is_ok());
    assert!(eng.matching_user("cidr", "::ffff:10.0.0.42").is_ok());
    assert!(eng.matching_user("cidr", "10.0.1.42").is_err());
    assert!(eng.matching_user("partial", "10.0.0.100").is_err());
}
