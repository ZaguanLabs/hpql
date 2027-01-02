#![forbid(unsafe_code)]

//! End-to-end networked tests for `hpqld` + `hpql-client` across Unix sockets,
//! TLS 1.3 (`rustls`), plaintext TCP, `Argon2id` auth, and `MariaDB`-style RBAC.

mod common;
use common::native_response;
use std::collections::HashMap;
use std::fs;
use std::sync::Arc;

use hpql_client::{Client, ClientConfig, Endpoint};
use hpql_core::{HpqlError, Value};
use hpql_crypto::MasterKey;
use hpql_engine::Engine;
use hpql_server::{
    bind_unix, load_tls_acceptor, spawn_insecure_tcp_accept_loop, spawn_tls_accept_loop,
    spawn_unix_accept_loop,
};
use hpql_storage::RedbStorage;
use hpql_wire::QueryResponse;
use tokio::net::TcpListener;

#[tokio::test]
async fn unix_socket_tls_and_rbac_end_to_end() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("server.hpqldb");
    let sock_path = dir.path().join("hpqld.sock");
    let key = MasterKey::generate();

    let storage = Arc::new(RedbStorage::open_encrypted(&db_path, &key)?);
    let engine = Arc::new(Engine::open(storage)?);
    engine.ensure_bootstrap_admin("root", "root-secret")?;

    // 1. Start Unix socket listener.
    let unix_listener = bind_unix(&sock_path)?;
    let unix_handle = spawn_unix_accept_loop(Arc::clone(&engine), unix_listener);

    // 2. Start TLS 1.3 TCP listener with self-signed localhost certificate.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    fs::write(&cert_path, cert.cert.pem())?;
    fs::write(&key_path, cert.key_pair.serialize_pem())?;

    let acceptor = load_tls_acceptor(&cert_path, &key_path)?;
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_port = tls_listener.local_addr()?.port();
    let tls_handle = spawn_tls_accept_loop(Arc::clone(&engine), tls_listener, acceptor);

    // 3. Start opt-in plaintext TCP listener.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp_port = tcp_listener.local_addr()?.port();
    let tcp_handle = spawn_insecure_tcp_accept_loop(Arc::clone(&engine), tcp_listener);

    // Connect as root over Unix socket, create DB, table, data, and a read-only user.
    let mut root = Client::connect(&ClientConfig {
        endpoint: Endpoint::UnixSocket(sock_path.clone()),
        username: "root".to_owned(),
        password: "root-secret".to_owned(),
        database: None,
    })
    .await?;
    root.ping().await?;
    root.query("CREATE DATABASE giggin;", HashMap::new())
        .await?;
    root.query("USE giggin;", HashMap::new()).await?;
    root.query(
        "TABLE artists { id i64 PRIMARY KEY, slug str UNIQUE, name str };",
        HashMap::new(),
    )
    .await?;
    root.query(
        "PUT artists { id: 1, slug: 'the-band', name: 'The Band' };",
        HashMap::new(),
    )
    .await?;
    root.query(
        "CREATE USER 'reader'@'localhost' IDENTIFIED BY 'read-only-pw';",
        HashMap::new(),
    )
    .await?;
    root.query(
        "GRANT READ ON giggin.* TO 'reader'@'localhost';",
        HashMap::new(),
    )
    .await?;
    root.close().await?;

    // Wrong password must be rejected.
    let bad = Client::connect(&ClientConfig {
        endpoint: Endpoint::InsecureTcp {
            host: "127.0.0.1".to_owned(),
            port: tcp_port,
        },
        username: "reader".to_owned(),
        password: "wrong".to_owned(),
        database: Some("giggin".to_owned()),
    })
    .await;
    assert!(matches!(bad, Err(HpqlError::AuthFailed)));

    verify_tls_reader(tls_port, cert_path).await?;
    verify_mysql_native_multi_user_and_bulk_insert(&sock_path).await?;

    unix_handle.abort();
    tls_handle.abort();
    tcp_handle.abort();
    Ok(())
}

async fn verify_tls_reader(tls_port: u16, cert_path: std::path::PathBuf) -> Result<(), HpqlError> {
    // Connect as read-only user over TLS 1.3 and verify READ succeeds while WRITE is denied!
    let mut tls_reader = Client::connect(&ClientConfig {
        endpoint: Endpoint::Tls {
            host: "localhost".to_owned(),
            port: tls_port,
            ca_cert_pem: Some(cert_path),
        },
        username: "reader".to_owned(),
        password: "read-only-pw".to_owned(),
        database: Some("giggin".to_owned()),
    })
    .await?;

    assert!(tls_reader.health(false).await?.ready);
    assert!(matches!(
        tls_reader.health(true).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    let mut params = HashMap::new();
    params.insert("slug".to_owned(), Value::Str("the-band".to_owned()));
    let QueryResponse::Rows { rows, .. } = tls_reader
        .query("GET artists WHERE slug = $slug SELECT id, name;", params)
        .await?
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].values[1], Value::Str("The Band".to_owned()));

    let write_attempt = tls_reader
        .query(
            "PUT artists { id: 2, slug: 'hacked', name: 'Nope' };",
            HashMap::new(),
        )
        .await;
    assert!(matches!(write_attempt, Err(HpqlError::PermissionDenied(_))));
    tls_reader.close().await?;

    Ok(())
}

async fn verify_mysql_native_multi_user_and_bulk_insert(
    sock_path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut admin = Client::connect(&ClientConfig {
        endpoint: Endpoint::UnixSocket(sock_path.to_path_buf()),
        username: "root".to_owned(),
        password: "root-secret".to_owned(),
        database: Some("giggin".to_owned()),
    })
    .await?;
    admin
        .query("CREATE DATABASE other_app;", HashMap::new())
        .await?;
    admin
        .query(
            "CREATE USER 'giggin_app'@'localhost' IDENTIFIED BY 'giggin-pw';",
            HashMap::new(),
        )
        .await?;
    admin
        .query(
            "GRANT ALL PRIVILEGES ON giggin.* TO 'giggin_app'@'localhost';",
            HashMap::new(),
        )
        .await?;
    let mut bulk_row = HashMap::new();
    bulk_row.insert("id".to_owned(), Value::I64(2));
    bulk_row.insert("slug".to_owned(), Value::Str("bulk-band".to_owned()));
    bulk_row.insert("name".to_owned(), Value::Str("Bulk Band".to_owned()));
    assert_eq!(admin.bulk_insert("artists", vec![bulk_row]).await?, 1);
    admin.close().await?;

    let endpoint = Endpoint::UnixSocket(sock_path.to_path_buf());
    let pending = Client::begin_mysql_native(&endpoint).await?;
    let salt = *pending.challenge();
    let scramble = native_response(&salt, "giggin-pw");
    let mut mysql_user = pending
        .finish("giggin_app", &scramble, Some("giggin".into()))
        .await?;
    let QueryResponse::Rows {
        rows: bulk_rows, ..
    } = mysql_user
        .query(
            "GET artists WHERE slug = 'bulk-band' SELECT id, name;",
            HashMap::new(),
        )
        .await?
    else {
        panic!("expected rows");
    };
    assert_eq!(bulk_rows.len(), 1);
    assert_eq!(bulk_rows[0].values[1], Value::Str("Bulk Band".to_owned()));
    mysql_user.close().await?;

    let pending = Client::begin_mysql_native(&endpoint).await?;
    let proof = native_response(pending.challenge(), "giggin-pw");
    let cross_db = pending
        .finish("giggin_app", &proof, Some("other_app".into()))
        .await;
    assert!(matches!(cross_db, Err(HpqlError::PermissionDenied(_))));

    let next = Client::begin_mysql_native(&endpoint).await?;
    assert_ne!(next.challenge(), &salt);
    assert!(matches!(
        next.finish("giggin_app", &scramble, None).await,
        Err(HpqlError::AuthFailed)
    ));
    let root = Client::begin_mysql_native(&endpoint).await?;
    let proof = native_response(root.challenge(), "root-secret");
    assert!(matches!(
        root.finish("root", &proof, None).await,
        Err(HpqlError::AuthFailed)
    ));
    Ok(())
}

#[tokio::test]
async fn transports_share_login_capacity_and_release_it_on_disconnect()
-> Result<(), Box<dyn std::error::Error>> {
    use hpql_core::budget::QueryLimits;
    use hpql_server::{
        ServerLimits, spawn_insecure_tcp_accept_loop_with_limits,
        spawn_unix_accept_loop_with_limits,
    };
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("admission.sock");
    let engine = Arc::new(Engine::open(Arc::new(RedbStorage::in_memory()?))?);
    let limits = Arc::new(ServerLimits::new(
        1,
        1,
        Duration::from_secs(30),
        QueryLimits::new(1024, 1024, 10),
    ));
    let unix =
        spawn_unix_accept_loop_with_limits(engine.clone(), bind_unix(&socket)?, limits.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let tcp = spawn_insecure_tcp_accept_loop_with_limits(engine, listener, limits.clone());

    let endpoint = Endpoint::UnixSocket(socket);
    let login = Client::begin_mysql_native(&endpoint).await?;
    let mut excess = tokio::net::TcpStream::connect(address).await?;
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), excess.read(&mut byte)).await??,
        0
    );
    let metrics = limits.metrics();
    assert_eq!(
        (metrics.active_connections, metrics.max_connections),
        (1, 1)
    );
    assert_eq!(
        (metrics.accepted_connections, metrics.rejected_connections),
        (1, 1)
    );
    drop(login);
    let _stalled = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(pending) = Client::begin_mysql_native(&endpoint).await {
                break pending;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    hpql_wire::listener::stop_listeners(vec![unix, tcp]).await;
    tokio::time::timeout(Duration::from_secs(2), limits.drain()).await?;
    assert_eq!(limits.metrics().active_connections, 0);
    Ok(())
}

#[tokio::test]
async fn cleanup_preserves_a_replacement_socket() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("listener.sock");
    let original = tokio::net::UnixListener::bind(&path)?;
    let socket = hpql_wire::listener::SocketPath::capture(&path)?;
    fs::rename(&path, dir.path().join("old.sock"))?;
    let replacement = tokio::net::UnixListener::bind(&path)?;
    drop(original);
    socket.remove()?;
    let _client = tokio::net::UnixStream::connect(&path).await?;
    replacement.accept().await?;
    Ok(())
}

#[tokio::test]
async fn typed_search_negotiates_packed_f32_and_rechecks_grants()
-> Result<(), Box<dyn std::error::Error>> {
    use hpql_client::search::{Input, Scalar, Search};
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("search.sock");
    let engine = Arc::new(Engine::open(Arc::new(RedbStorage::in_memory()?))?);
    engine.ensure_bootstrap_admin("root", "root-test")?;
    let server = spawn_unix_accept_loop(engine, bind_unix(&socket)?);
    let mut config = ClientConfig {
        endpoint: Endpoint::UnixSocket(socket),
        username: "root".into(),
        password: "root-test".into(),
        database: None,
    };
    let mut admin = Client::connect(&config).await?;
    for sql in [
        "CREATE DATABASE app;",
        "USE app;",
        "TABLE products { id i64 PRIMARY KEY, name str, embedding vec<f32,3>, VECTOR INDEX idx (embedding) USING HNSW METRIC cosine };",
        "PUT products {id:1,name:'Acoustic Guitar',embedding:[1.0,0.0,0.0]}, {id:2,name:'Drum Kit',embedding:[0.0,1.0,0.0]};",
        "CREATE USER 'reader'@'localhost' IDENTIFIED BY 'read-only-pw';",
        "GRANT READ ON app.products TO 'reader'@'localhost';",
    ] {
        admin.query(sql, HashMap::new()).await?;
    }
    config.username = "reader".into();
    config.password = "read-only-pw".into();
    config.database = Some("app".into());
    let mut reader = Client::connect(&config).await?;
    let req = Search {
        column: "embedding".into(),
        limit: 2,
        group_by: Some("name".into()),
        inputs: vec![
            Input {
                id: "left".into(),
                vector: vec![1., 0., 0.],
                ..Input::default()
            },
            Input {
                id: "right".into(),
                vector: vec![0., 1., 0.],
                ..Input::default()
            },
        ],
        ..Search::default()
    };
    for _ in 0..2 {
        let reply = reader.search("products", &req).await?;
        assert!(reply.packed_supported);
        assert_eq!(reply.results[0].hits[0].id, Scalar::Integer(1));
        assert_eq!(reply.results[1].hits[0].id, Scalar::Integer(2));
    }
    assert!(matches!(
        reader.query("TRACK products $r;", HashMap::new()).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    admin
        .query(
            "REVOKE READ ON app.products FROM 'reader'@'localhost';",
            HashMap::new(),
        )
        .await?;
    assert!(matches!(
        reader.search("products", &req).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn live_hpql_sessions_and_processes_over_wire_enforce_admin_rbac()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("sessions.sock");
    let engine = Arc::new(Engine::open(Arc::new(RedbStorage::in_memory()?))?);
    engine.ensure_bootstrap_admin("root", "root-test")?;
    let server = spawn_unix_accept_loop(engine, bind_unix(&socket)?);
    let base_cfg = ClientConfig {
        endpoint: Endpoint::UnixSocket(socket),
        username: "root".into(),
        password: "root-test".into(),
        database: None,
    };
    let mut admin = Client::connect(&base_cfg).await?;
    admin
        .query(
            "CREATE USER 'viewer'@'localhost' IDENTIFIED BY 'viewer-pw';",
            HashMap::new(),
        )
        .await?;
    admin
        .query(
            "GRANT METRICS ON *.* TO 'viewer'@'localhost';",
            HashMap::new(),
        )
        .await?;

    let mut viewer_cfg = base_cfg.clone();
    viewer_cfg.username = "viewer".into();
    viewer_cfg.password = "viewer-pw".into();
    let mut viewer = Client::connect(&viewer_cfg).await?;

    // Non-admin (even with METRICS) is denied _hpql_sessions and _hpql_processes.
    assert!(matches!(
        viewer.query("GET _hpql_sessions;", HashMap::new()).await,
        Err(HpqlError::PermissionDenied(_))
    ));
    assert!(matches!(
        viewer.query("GET _hpql_processes;", HashMap::new()).await,
        Err(HpqlError::PermissionDenied(_))
    ));

    // Admin sees both active connections: itself (running) and viewer (idle).
    let resp = admin
        .query(
            "GET _hpql_sessions ORDER BY username ASC SELECT username, state, current_query;",
            HashMap::new(),
        )
        .await?;
    let QueryResponse::Rows { rows, .. } = resp else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].values[0], Value::Str("root".into()));
    assert_eq!(rows[0].values[1], Value::Str("running".into()));
    assert!(matches!(&rows[0].values[2], Value::Str(q) if q.contains("_hpql_sessions")));
    assert_eq!(rows[1].values[0], Value::Str("viewer".into()));
    assert_eq!(rows[1].values[1], Value::Str("idle".into()));
    assert_eq!(rows[1].values[2], Value::Null);

    // Dropping viewer disconnects and removes it from _hpql_sessions.
    drop(viewer);
    let mut seen_one = false;
    for _ in 0..40 {
        let resp = admin
            .query("GET _hpql_processes SELECT username;", HashMap::new())
            .await?;
        if let QueryResponse::Rows { rows, .. } = resp
            && rows.len() == 1
        {
            seen_one = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(seen_one, "disconnected session should unregister promptly");

    server.abort();
    Ok(())
}
