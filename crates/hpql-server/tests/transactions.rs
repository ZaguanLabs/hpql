#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use hpql_engine::{Engine, Session};
use hpql_server::handle_connection;
use hpql_storage::RedbStorage;
use hpql_wire::{
    AuthRequest, ErrorResponse, Frame, Opcode, QueryRequest, QueryResponse, read_frame,
    write_frame, write_handshake,
};
use tokio::io::DuplexStream;

const CREATE: &str = "TABLE tests { id i64 PRIMARY KEY, n i64 UNIQUE };";
const INSERT: &str = "PUT tests { id: 1, n: 10 };";
const GET: &str = "GET tests WHERE id = 1 SELECT n;";

async fn exchange(stream: &mut DuplexStream, request: Frame, opcode: Opcode) -> Frame {
    write_frame(stream, &request).await.unwrap();
    let reply = read_frame(stream).await.unwrap().unwrap();
    assert_eq!(reply.stream_id, request.stream_id);
    assert_eq!(reply.opcode, opcode, "{reply:?}");
    reply
}

fn control(opcode: Opcode, bytes: &[u8]) -> Frame {
    Frame {
        stream_id: 3,
        opcode,
        flags: 0,
        payload: bytes::Bytes::copy_from_slice(bytes),
    }
}

fn query(tx_id: u64, sql: &str) -> Frame {
    Frame::from_json(
        4,
        Opcode::Query,
        &QueryRequest {
            tx_id,
            statement: sql.to_owned(),
            params: HashMap::new(),
        },
    )
    .unwrap()
}

fn database() -> Arc<Engine> {
    let engine = Arc::new(Engine::open(Arc::new(RedbStorage::in_memory().unwrap())).unwrap());
    engine
        .ensure_bootstrap_admin("root", "test-password")
        .unwrap();
    engine
        .execute_str(&mut Session::default(), CREATE, &HashMap::new())
        .unwrap();
    engine
}

async fn connect(engine: Arc<Engine>) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(async move {
        handle_connection(engine, server, "localhost")
            .await
            .unwrap();
    });
    write_handshake(&mut client).await.unwrap();
    let auth = AuthRequest {
        username: "root".into(),
        password: "test-password".into(),
        database: None,
        mysql_native: None,
    };
    exchange(
        &mut client,
        Frame::from_json(1, Opcode::AuthRequest, &auth).unwrap(),
        Opcode::AuthOk,
    )
    .await;
    (client, task)
}

async fn begin(client: &mut DuplexStream, mode: u8) -> u64 {
    let reply = exchange(client, control(Opcode::TxBegin, &[mode]), Opcode::TxStarted).await;
    u64::from_le_bytes(reply.payload.as_ref().try_into().unwrap())
}

#[tokio::test]
async fn wire_transaction_state_is_bound_to_the_connection() {
    let db = database();
    let (mut a, _) = connect(db.clone()).await;
    let (mut b, _) = connect(db).await;
    exchange(
        &mut a,
        control(Opcode::TxCommit, &0u64.to_le_bytes()),
        Opcode::Error,
    )
    .await;
    exchange(&mut a, control(Opcode::TxBegin, &[2]), Opcode::Error).await;
    let id = begin(&mut a, 0).await;
    let commit = control(Opcode::TxCommit, &id.to_le_bytes());
    exchange(&mut a, control(Opcode::TxBegin, &[0]), Opcode::Error).await;
    exchange(&mut a, control(Opcode::TxRollback, &[1]), Opcode::Error).await;
    exchange(
        &mut a,
        control(Opcode::TxCommit, &(id + 1).to_le_bytes()),
        Opcode::Error,
    )
    .await;
    exchange(&mut a, query(0, INSERT), Opcode::Error).await;
    exchange(&mut a, query(id, "COMMIT;"), Opcode::Error).await;
    exchange(&mut a, query(id, INSERT), Opcode::ResultSet).await;
    exchange(&mut a, control(Opcode::BulkInsert, &[]), Opcode::Error).await;
    exchange(&mut b, query(id, GET), Opcode::Error).await;
    exchange(&mut b, commit.clone(), Opcode::Error).await;
    let result = exchange(&mut b, query(0, GET), Opcode::ResultSet).await;
    assert!(
        matches!(result.decode_json::<QueryResponse>().unwrap(), QueryResponse::Rows {rows, ..} if rows.is_empty())
    );
    exchange(&mut a, commit.clone(), Opcode::TxOk).await;
    exchange(&mut a, commit, Opcode::Error).await;
    let read = begin(&mut b, 1).await;
    exchange(
        &mut b,
        query(read, "DELETE tests WHERE id = 1;"),
        Opcode::Error,
    )
    .await;
    let result = exchange(&mut b, query(read, GET), Opcode::ResultSet).await;
    assert!(
        matches!(result.decode_json::<QueryResponse>().unwrap(), QueryResponse::Rows {rows, ..} if rows.len() == 1)
    );
    exchange(
        &mut b,
        control(Opcode::TxRollback, &read.to_le_bytes()),
        Opcode::TxOk,
    )
    .await;
}

#[tokio::test]
async fn failed_wire_commit_reports_error_and_eof_drops_writes_and_locks() {
    let db = database();
    let (mut a, task) = connect(db.clone()).await;
    let id = begin(&mut a, 0).await;
    exchange(&mut a, query(id, INSERT), Opcode::ResultSet).await;
    exchange(&mut a, query(id, INSERT), Opcode::Error).await;
    let result = exchange(
        &mut a,
        control(Opcode::TxCommit, &id.to_le_bytes()),
        Opcode::Error,
    )
    .await;
    assert_eq!(result.decode_json::<ErrorResponse>().unwrap().code, 409);
    exchange(&mut a, query(0, "BEGIN;"), Opcode::ResultSet).await;
    exchange(&mut a, query(0, INSERT), Opcode::ResultSet).await;
    drop(a);
    task.await.unwrap();
    db.execute_str(&mut Session::default(), INSERT, &HashMap::new())
        .unwrap();
}

#[tokio::test]
async fn idle_timeout_closes_connection_and_releases_uncommitted_rows() {
    let db = database();
    let (mut client, task) = connect(db.clone()).await;
    let id = begin(&mut client, 0).await;
    exchange(&mut client, query(id, INSERT), Opcode::ResultSet).await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(301)).await;
    task.await.unwrap();
    assert!(read_frame(&mut client).await.unwrap().is_none());
    db.execute_str(&mut Session::default(), INSERT, &HashMap::new())
        .unwrap();
}

#[tokio::test]
async fn a_waiting_writer_does_not_block_the_lock_owners_commit() {
    let db = database();
    db.execute_str(&mut Session::default(), INSERT, &HashMap::new())
        .unwrap();
    let (mut a, _) = connect(db.clone()).await;
    let (mut b, _) = connect(db).await;
    let id = begin(&mut a, 0).await;
    exchange(
        &mut a,
        query(id, "GET tests WHERE id = 1 FOR UPDATE SELECT n;"),
        Opcode::ResultSet,
    )
    .await;
    write_frame(
        &mut b,
        &query(0, "UPDATE tests WHERE id = 1 SET n = n + 1;"),
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    exchange(
        &mut a,
        control(Opcode::TxCommit, &id.to_le_bytes()),
        Opcode::TxOk,
    )
    .await;
    assert_eq!(
        read_frame(&mut b).await.unwrap().unwrap().opcode,
        Opcode::ResultSet
    );
}

#[tokio::test]
async fn rejected_statement_does_not_desynchronize_the_session() {
    let (mut client, task) = connect(database()).await;
    let sql = format!("{}SHOW TABLES;", "EXPLAIN ".repeat(36));
    let frame = exchange(&mut client, query(0, &sql), Opcode::Error).await;
    assert_eq!(frame.decode_json::<ErrorResponse>().unwrap().code, 413);
    exchange(&mut client, query(0, INSERT), Opcode::ResultSet).await;
    drop(client);
    task.await.unwrap();
}

#[tokio::test]
async fn incomplete_body_does_not_hold_a_slot_indefinitely() {
    use tokio::io::AsyncWriteExt;
    let (mut client, task) = connect(database()).await;
    let mut buf = bytes::BytesMut::new();
    query(0, GET).encode(&mut buf).unwrap();
    client
        .write_all(&buf[..hpql_wire::FRAME_HEADER_LEN])
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
    task.await.unwrap();
}

#[tokio::test]
async fn ordinary_idle_sessions_expire() {
    let (mut client, task) = connect(database()).await;
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(901)).await;
    task.await.unwrap();
    assert!(read_frame(&mut client).await.unwrap().is_none());
}

#[tokio::test]
async fn keepalives_cannot_hold_a_transaction_forever() {
    let (mut client, task) = connect(database()).await;
    begin(&mut client, 0).await;
    tokio::time::pause();
    for _ in 0..3 {
        tokio::time::advance(std::time::Duration::from_secs(240)).await;
        exchange(&mut client, control(Opcode::Ping, &[]), Opcode::Pong).await;
    }
    tokio::time::advance(std::time::Duration::from_secs(181)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
    task.await.unwrap();
}

#[tokio::test]
async fn pipelined_frames_preserve_the_next_header() {
    use tokio::io::AsyncWriteExt;
    let (mut client, task) = connect(database()).await;
    let mut buffer = bytes::BytesMut::new();
    for size in [4, 1024, 5000] {
        control(Opcode::Ping, &vec![1; size])
            .encode(&mut buffer)
            .unwrap();
    }
    client.write_all(&buffer).await.unwrap();
    for size in [4, 1024, 5000] {
        let reply = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(reply.opcode, Opcode::Pong);
        assert_eq!(reply.payload.len(), size);
    }
    drop(client);
    task.await.unwrap();
}

#[tokio::test]
async fn health_requires_login_and_valid_connection_control_frame() {
    let engine = database();
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(handle_connection(engine.clone(), server, "localhost"));
    write_handshake(&mut client).await.unwrap();
    let mut health = control(Opcode::Health, &[1]);
    health.stream_id = 0;
    let error = exchange(&mut client, health.clone(), Opcode::Error).await;
    assert_eq!(error.decode_json::<ErrorResponse>().unwrap().code, 401);
    task.await.unwrap().unwrap();

    let (mut client, _) = connect(engine).await;
    let mut bad_flags = health.clone();
    bad_flags.flags = 1;
    let mut bad_payload = control(Opcode::Health, &[1, 0]);
    bad_payload.stream_id = 0;
    for malformed in [bad_flags, bad_payload, control(Opcode::Health, &[])] {
        let reply = exchange(&mut client, malformed, Opcode::Error).await;
        assert_eq!(reply.decode_json::<ErrorResponse>().unwrap().code, 400);
    }
    let reply = exchange(&mut client, health, Opcode::HealthStatus).await;
    assert!(
        reply
            .decode_json::<hpql_wire::HealthStatus>()
            .unwrap()
            .ready
    );
}

#[tokio::test]
async fn incomplete_transaction_body_cannot_extend_the_absolute_deadline() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    let db = database();
    let (mut client, task) = connect(db.clone()).await;
    let id = begin(&mut client, 0).await;
    exchange(&mut client, query(id, INSERT), Opcode::ResultSet).await;
    tokio::time::pause();
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(240)).await;
        exchange(&mut client, control(Opcode::Ping, &[]), Opcode::Pong).await;
    }
    tokio::time::advance(Duration::from_secs(175)).await;
    let mut buf = bytes::BytesMut::new();
    query(id, GET).encode(&mut buf).unwrap();
    client
        .write_all(&buf[..hpql_wire::FRAME_HEADER_LEN])
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert!(task.is_finished());
    task.await.unwrap();
    db.execute_str(&mut Session::default(), INSERT, &HashMap::new())
        .unwrap();
}

#[tokio::test]
async fn slow_header_only_clients_do_not_exhaust_execution_slots() {
    use tokio::io::AsyncWriteExt;
    let db = database();
    let mut stalled = Vec::new();
    let mut fake_hdr = [0u8; hpql_wire::FRAME_HEADER_LEN];
    fake_hdr[0..4].copy_from_slice(
        &u32::try_from(hpql_wire::MAX_PAYLOAD_LEN)
            .unwrap()
            .to_le_bytes(),
    );
    fake_hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
    fake_hdr[8] = Opcode::Query as u8;
    for _ in 0..20 {
        let (mut c, t) = connect(db.clone()).await;
        c.write_all(&fake_hdr).await.unwrap();
        stalled.push((c, t));
    }
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let (mut healthy, healthy_task) = connect(db.clone()).await;
    exchange(&mut healthy, query(0, GET), Opcode::ResultSet).await;
    drop(healthy);
    healthy_task.await.unwrap();
    for (c, t) in stalled {
        drop(c);
        let _ = t.await;
    }
}

#[tokio::test]
async fn read_only_wire_tx_blocks_subquery_for_update() {
    let db = database();
    db.execute_str(&mut Session::default(), INSERT, &HashMap::new())
        .unwrap();
    let (mut client, task) = connect(db).await;
    let id = begin(&mut client, 1).await;
    exchange(
        &mut client,
        query(
            id,
            "GET tests WHERE id = 1 AND EXISTS (GET tests WHERE id = 1 FOR UPDATE SELECT id) SELECT n;",
        ),
        Opcode::Error,
    )
    .await;
    exchange(
        &mut client,
        control(Opcode::TxRollback, &id.to_le_bytes()),
        Opcode::TxOk,
    )
    .await;
    drop(client);
    task.await.unwrap();
}

#[tokio::test]
async fn wire_transaction_supports_nested_savepoints_and_recovery() {
    let db = database();
    let (mut client, task) = connect(db.clone()).await;
    let id = begin(&mut client, 0).await;

    exchange(&mut client, query(id, INSERT), Opcode::ResultSet).await;
    exchange(&mut client, query(id, "SAVEPOINT sp1;"), Opcode::ResultSet).await;
    exchange(
        &mut client,
        query(id, "PUT tests {id: 2, n: 20};"),
        Opcode::ResultSet,
    )
    .await;
    // Duplicate PK fails inside savepoint, then ROLLBACK TO SAVEPOINT recovers the tx!
    exchange(&mut client, query(id, INSERT), Opcode::Error).await;
    exchange(
        &mut client,
        query(id, "ROLLBACK TO SAVEPOINT sp1;"),
        Opcode::ResultSet,
    )
    .await;
    exchange(
        &mut client,
        query(id, "PUT tests {id: 3, n: 30};"),
        Opcode::ResultSet,
    )
    .await;
    exchange(
        &mut client,
        query(id, "RELEASE SAVEPOINT sp1;"),
        Opcode::ResultSet,
    )
    .await;
    exchange(
        &mut client,
        control(Opcode::TxCommit, &id.to_le_bytes()),
        Opcode::TxOk,
    )
    .await;

    drop(client);
    task.await.unwrap();

    // Row 1 and Row 3 persisted; Row 2 was rolled back to sp1.
    let res = db
        .execute_str(
            &mut Session::default(),
            "GET tests SCAN ORDER BY id ASC SELECT id;",
            &HashMap::new(),
        )
        .unwrap();
    let hpql_engine::QueryResult::Rows { rows, .. } = res else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].values[0], hpql_core::Value::I64(1));
    assert_eq!(rows[1].values[0], hpql_core::Value::I64(3));
}
