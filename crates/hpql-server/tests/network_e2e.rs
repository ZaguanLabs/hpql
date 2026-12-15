#![forbid(unsafe_code)]

//! End-to-end networked tests for `hpqld` + `hpql-client` across Unix sockets,
//! TLS 1.3 (`rustls`), plaintext TCP, `Argon2id` auth, and `MariaDB`-style RBAC.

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
    root.query("CREATE DATABASE giggin;", HashMap::new()).await?;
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

    let mut params = HashMap::new();
    params.insert("slug".to_owned(), Value::Str("the-band".to_owned()));
    let QueryResponse::Rows { rows, .. } = tls_reader
        .query(
            "GET artists WHERE slug = $slug SELECT id, name;",
            params,
        )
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

    verify_mysql_native_multi_user_and_bulk_insert(&sock_path).await?;

    unix_handle.abort();
    tls_handle.abort();
    tcp_handle.abort();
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

    let salt = [7u8; 20];
    let stage2 = hpql_crypto::mysql_native_hash("giggin-pw");
    let mut scramble = [0u8; 20];
    {
        use sha1::{Digest, Sha1};
        let s1 = Sha1::digest(b"giggin-pw");
        let mut h = Sha1::new();
        h.update(salt);
        h.update(stage2);
        let mask = h.finalize();
        for i in 0..20 {
            scramble[i] = s1[i] ^ mask[i];
        }
    }

    let mut mysql_user = Client::connect_mysql_native(
        &Endpoint::UnixSocket(sock_path.to_path_buf()),
        "giggin_app",
        &salt,
        &scramble,
        Some("giggin".to_owned()),
    )
    .await?;
    let QueryResponse::Rows { rows: bulk_rows, .. } = mysql_user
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

    let cross_db = Client::connect_mysql_native(
        &Endpoint::UnixSocket(sock_path.to_path_buf()),
        "giggin_app",
        &salt,
        &scramble,
        Some("other_app".to_owned()),
    )
    .await;
    assert!(matches!(cross_db, Err(HpqlError::PermissionDenied(_))));

    let bad_scramble = Client::connect_mysql_native(
        &Endpoint::UnixSocket(sock_path.to_path_buf()),
        "giggin_app",
        &salt,
        &[0u8; 20],
        Some("giggin".to_owned()),
    )
    .await;
    assert!(matches!(bad_scramble, Err(HpqlError::AuthFailed)));
    Ok(())
}
