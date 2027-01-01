#![forbid(unsafe_code)]

//! Official async Rust client for `hpqld` over Unix sockets, TLS 1.3, and opt-in plaintext TCP.

pub mod search;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hpql_core::{HpqlError, Value};
use hpql_wire::{
    AuthOk, AuthRequest, BulkInsertRequest, ErrorResponse, Frame, HealthStatus, MysqlNativeAuth,
    Opcode, QueryRequest, QueryResponse, read_frame, write_frame, write_handshake,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig as RustlsClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(60);

const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Connection target for an `hpql` client.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Endpoint {
    /// Local Unix domain socket (lowest latency, preferred for co-located apps).
    UnixSocket(PathBuf),
    /// Secure TLS 1.3 TCP connection.
    Tls {
        host: String,
        port: u16,
        ca_cert_pem: Option<PathBuf>,
    },
    /// Plaintext TCP connection (for trusted private networks only).
    InsecureTcp { host: String, port: u16 },
}

/// Client connection configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub endpoint: Endpoint,
    pub username: String,
    pub password: String,
    pub database: Option<String>,
}

impl ClientConfig {
    /// Overwrites the in-memory password bytes with zeros.
    pub fn zeroize_password(&mut self) {
        self.password.zeroize();
    }
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("database", &self.database)
            .finish_non_exhaustive()
    }
}

trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

/// Authenticated async `hpql` client session.
pub struct Client {
    stream: tokio::io::BufReader<Box<dyn Transport>>,
    next_stream_id: u32,
    server_version: String,
    session_id: u64,
    database: String,
    io_timeout: Duration,
    /// True whenever a request is in flight or was cancelled/timed out before a
    /// matched response arrived. Prevents cross-query response swaps on reuse.
    poisoned: bool,
    packed_search: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server_version", &self.server_version)
            .field("session_id", &self.session_id)
            .field("database", &self.database)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

/// One pending `MySQL` handshake. The proof must return on this same transport.
pub struct MysqlHandshake {
    stream: Box<dyn Transport>,
    challenge: [u8; 20],
}

impl std::fmt::Debug for MysqlHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MysqlHandshake").finish_non_exhaustive()
    }
}

impl MysqlHandshake {
    pub fn challenge(&self) -> &[u8; 20] {
        &self.challenge
    }

    pub async fn finish(
        self,
        username: &str,
        scramble: &[u8],
        database: Option<String>,
    ) -> Result<Client, HpqlError> {
        let request = AuthRequest {
            username: username.to_owned(),
            password: String::new(),
            database,
            mysql_native: Some(MysqlNativeAuth {
                salt: self.challenge.to_vec(),
                scramble: scramble.to_vec(),
            }),
        };
        Client::authenticate(self.stream, &request).await
    }
}

fn classify_tx_state_message(msg: &str) -> &'static str {
    if msg.contains("no active transaction to rollback") {
        "no active transaction to rollback"
    } else if msg.contains("no active transaction to commit") {
        "no active transaction to commit"
    } else if msg.contains("transaction already active") {
        "transaction already active"
    } else if msg.contains("failed transaction rolled back") {
        "failed transaction rolled back"
    } else if msg.contains("transaction failed, rollback required") {
        "transaction failed, rollback required"
    } else if msg.contains("invalid transaction ID") {
        "invalid transaction ID"
    } else if msg.contains("read-only transaction") {
        "read-only transaction"
    } else if msg.contains("unknown savepoint") {
        "unknown savepoint"
    } else if msg.contains("bulk insert requires autocommit") {
        "bulk insert requires autocommit"
    } else if msg.contains("DDL and administration require autocommit") {
        "DDL and administration require autocommit"
    } else if msg.contains("cannot switch databases inside an active transaction") {
        "cannot switch databases inside an active transaction"
    } else if msg.contains("use transaction frames to end this transaction") {
        "use transaction frames to end this transaction"
    } else {
        "transaction state error"
    }
}

fn parse_syntax_error(msg: &str) -> Option<(usize, String)> {
    let rest = msg.strip_prefix("syntax error at byte ")?;
    let (off_str, detail) = rest.split_once(": ")?;
    let offset = off_str.parse::<usize>().ok()?;
    Some((offset, detail.to_owned()))
}

fn parse_unindexed_error(msg: &str) -> Option<(String, String)> {
    let rest = msg.strip_prefix("unindexed query rejected in strict mode on table `")?;
    let (table, hint_part) = rest.split_once("` (hint: ")?;
    let hint = hint_part.strip_suffix(')')?;
    Some((table.to_owned(), hint.to_owned()))
}

fn decode_server_error(err: ErrorResponse) -> HpqlError {
    match err.code {
        400 if err.message.starts_with("syntax error") => {
            if let Some((offset, message)) = parse_syntax_error(&err.message) {
                HpqlError::Syntax { offset, message }
            } else {
                HpqlError::Syntax {
                    offset: 0,
                    message: err
                        .message
                        .strip_prefix("syntax error: ")
                        .unwrap_or(&err.message)
                        .to_owned(),
                }
            }
        }
        400 if err.message.starts_with("invalid identifier: ") => HpqlError::InvalidIdentifier(
            err.message
                .strip_prefix("invalid identifier: ")
                .unwrap_or(&err.message)
                .to_owned(),
        ),
        401 => HpqlError::AuthFailed,
        403 => HpqlError::PermissionDenied(
            err.message
                .strip_prefix("permission denied: ")
                .unwrap_or(&err.message)
                .to_owned(),
        ),
        409 if err.message.contains("conflict") => HpqlError::TransactionConflict,
        409 => HpqlError::TransactionState(classify_tx_state_message(&err.message)),
        410 => HpqlError::Resnapshot,
        413 | 429 | 503 => HpqlError::ResourceLimit(err.message),
        422 => {
            if let Some((table, hint)) = parse_unindexed_error(&err.message) {
                HpqlError::UnindexedQuery { table, hint }
            } else {
                HpqlError::UnindexedQuery {
                    table: String::new(),
                    hint: err.message,
                }
            }
        }
        500 => HpqlError::Storage(
            err.message
                .strip_prefix("storage error: ")
                .unwrap_or(&err.message)
                .to_owned(),
        ),
        504 => HpqlError::CommitOutcomeUnknown(
            err.message
                .strip_prefix("commit outcome unknown: ")
                .unwrap_or(&err.message)
                .to_owned(),
        ),
        _ => HpqlError::Wire(
            err.message
                .strip_prefix("wire protocol error: ")
                .unwrap_or(&err.message)
                .to_owned(),
        ),
    }
}

impl Client {
    /// Connects to `hpqld`, completes the `HPQL/1` handshake, and authenticates.
    pub async fn connect(config: &ClientConfig) -> Result<Self, HpqlError> {
        let auth = AuthRequest {
            username: config.username.clone(),
            password: config.password.clone(),
            database: config.database.clone(),
            mysql_native: None,
        };
        let stream = Self::open_transport(&config.endpoint).await?;
        Self::authenticate(stream, &auth).await
    }

    /// Overrides the per-request I/O timeout (default 60 seconds).
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Returns whether this connection was poisoned by a cancelled or desynced I/O operation.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Requests a server-issued challenge for a local `MySQL` bridge connection.
    pub async fn begin_mysql_native(endpoint: &Endpoint) -> Result<MysqlHandshake, HpqlError> {
        if !matches!(endpoint, Endpoint::UnixSocket(_)) {
            return Err(HpqlError::AuthFailed);
        }
        let mut stream = Self::open_transport(endpoint).await?;
        let request = Frame {
            stream_id: 0,
            opcode: Opcode::MysqlChallenge,
            flags: 0,
            payload: Bytes::new(),
        };
        tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, write_frame(&mut stream, &request))
            .await
            .map_err(|_| HpqlError::Wire("mysql challenge write timed out".into()))??;
        let reply = tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT,
            hpql_wire::read_frame_limited(&mut stream, 1024),
        )
        .await
        .map_err(|_| HpqlError::Wire("mysql challenge read timed out".into()))??
        .ok_or(HpqlError::AuthFailed)?;
        if reply.opcode != Opcode::MysqlChallenge || reply.stream_id != 0 || reply.flags != 0 {
            return Err(HpqlError::AuthFailed);
        }
        let challenge = reply
            .payload
            .as_ref()
            .try_into()
            .map_err(|_| HpqlError::AuthFailed)?;
        Ok(MysqlHandshake { stream, challenge })
    }

    async fn open_transport(endpoint: &Endpoint) -> Result<Box<dyn Transport>, HpqlError> {
        let connect_fut = async {
            let mut stream: Box<dyn Transport> = match endpoint {
                #[cfg(unix)]
                Endpoint::UnixSocket(path) => {
                    let s = UnixStream::connect(path).await.map_err(|e| {
                        HpqlError::Wire(format!("unix connect `{}` failed: {e}", path.display()))
                    })?;
                    Box::new(s)
                }
                #[cfg(not(unix))]
                Endpoint::UnixSocket(_) => {
                    return Err(HpqlError::Wire(
                        "unix sockets are not supported on this platform".to_owned(),
                    ));
                }
                Endpoint::InsecureTcp { host, port } => {
                    let s = TcpStream::connect((host.as_str(), *port))
                        .await
                        .map_err(|e| HpqlError::Wire(format!("tcp connect failed: {e}")))?;
                    let _ = s.set_nodelay(true);
                    Box::new(s)
                }
                Endpoint::Tls {
                    host,
                    port,
                    ca_cert_pem,
                } => {
                    let tcp = TcpStream::connect((host.as_str(), *port))
                        .await
                        .map_err(|e| HpqlError::Wire(format!("tls tcp connect failed: {e}")))?;
                    let _ = tcp.set_nodelay(true);
                    let tls_cfg = build_tls_client_config(ca_cert_pem.as_deref())?;
                    let connector = TlsConnector::from(Arc::new(tls_cfg));
                    let server_name = ServerName::try_from(host.clone())
                        .map_err(|e| HpqlError::Wire(format!("invalid TLS server name: {e}")))?;
                    let tls = connector
                        .connect(server_name, tcp)
                        .await
                        .map_err(|e| HpqlError::Wire(format!("tls handshake failed: {e}")))?;
                    Box::new(tls)
                }
            };

            write_handshake(&mut stream).await?;
            Ok(stream)
        };
        tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, connect_fut)
            .await
            .map_err(|_| HpqlError::Wire("connection timed out".into()))?
    }

    async fn authenticate(
        mut stream: Box<dyn Transport>,
        auth: &AuthRequest,
    ) -> Result<Self, HpqlError> {
        let auth_frame = Frame::from_json(0, Opcode::AuthRequest, auth)?;
        tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT,
            write_frame(&mut stream, &auth_frame),
        )
        .await
        .map_err(|_| HpqlError::Wire("auth write timed out".into()))??;

        let reply = tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, read_frame(&mut stream))
            .await
            .map_err(|_| HpqlError::Wire("auth read timed out".into()))??
            .ok_or_else(|| HpqlError::Wire("server closed connection during auth".to_owned()))?;

        if reply.stream_id != 0 || reply.flags != 0 {
            return Err(HpqlError::Wire(
                "protocol desync: unexpected auth stream_id or flags".to_owned(),
            ));
        }
        match reply.opcode {
            Opcode::AuthOk => {
                let ok: AuthOk = reply.decode_json()?;
                Ok(Self {
                    stream: tokio::io::BufReader::with_capacity(1024, stream),
                    next_stream_id: 1,
                    server_version: ok.server_version,
                    session_id: ok.session_id,
                    database: ok.database,
                    io_timeout: DEFAULT_IO_TIMEOUT,
                    poisoned: false,
                    packed_search: false,
                })
            }
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                Err(decode_server_error(err))
            }
            other => Err(HpqlError::Wire(format!(
                "unexpected auth response opcode `{other:?}`"
            ))),
        }
    }

    async fn exchange(
        &mut self,
        frame: &Frame,
        max_reply_len: Option<usize>,
    ) -> Result<Frame, HpqlError> {
        if self.poisoned {
            return Err(HpqlError::Wire(
                "client connection poisoned after interrupted request; reconnect required".into(),
            ));
        }
        // Mark poisoned before writing so any future cancellation leaves the
        // client unusable rather than returning a stale response to the next caller.
        self.poisoned = true;
        tokio::time::timeout(self.io_timeout, write_frame(&mut self.stream, frame))
            .await
            .map_err(|_| HpqlError::Wire("request write timed out".into()))??;
        let read_fut = async {
            if let Some(limit) = max_reply_len {
                hpql_wire::read_frame_limited(&mut self.stream, limit).await
            } else {
                read_frame(&mut self.stream).await
            }
        };
        let reply = tokio::time::timeout(self.io_timeout, read_fut)
            .await
            .map_err(|_| HpqlError::Wire("response read timed out".into()))??
            .ok_or_else(|| HpqlError::Wire("connection closed waiting for response".to_owned()))?;
        if reply.stream_id != frame.stream_id || reply.flags != 0 {
            return Err(HpqlError::Wire(format!(
                "protocol desync: expected stream_id {} with flags 0, got {} with flags {}",
                frame.stream_id, reply.stream_id, reply.flags
            )));
        }
        self.poisoned = false;
        Ok(reply)
    }

    /// Returns the authenticated session ID assigned by `hpqld`.
    #[must_use]
    pub const fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Returns the server version reported during authentication.
    #[must_use]
    pub fn server_version(&self) -> &str {
        &self.server_version
    }

    /// Sends a `Ping` frame and verifies the matching `Pong`.
    pub async fn ping(&mut self) -> Result<(), HpqlError> {
        let nonce = 0xCAFE_BABE_u64.to_le_bytes();
        let frame = Frame {
            stream_id: 0,
            opcode: Opcode::Ping,
            flags: 0,
            payload: Bytes::copy_from_slice(&nonce),
        };
        let reply = self.exchange(&frame, Some(1024)).await?;
        if reply.opcode != Opcode::Pong || reply.payload.as_ref() != nonce {
            self.poisoned = true;
            return Err(HpqlError::Wire("invalid pong response".to_owned()));
        }
        Ok(())
    }

    /// Check readiness. Requesting server-wide metrics requires global ADMIN or METRICS.
    pub async fn health(&mut self, metrics: bool) -> Result<HealthStatus, HpqlError> {
        let frame = Frame {
            stream_id: 0,
            opcode: Opcode::Health,
            flags: 0,
            payload: if metrics {
                Bytes::from_static(&[1])
            } else {
                Bytes::new()
            },
        };
        let reply = self.exchange(&frame, Some(16 * 1024)).await?;
        match reply.opcode {
            Opcode::HealthStatus => {
                let status: HealthStatus = reply.decode_json()?;
                if status.metrics.is_some() == metrics {
                    return Ok(status);
                }
            }
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                return Err(match err.code {
                    401 => HpqlError::AuthFailed,
                    403 => HpqlError::PermissionDenied(err.message),
                    _ => HpqlError::Wire(format!("health check failed (code {})", err.code)),
                });
            }
            _ => {}
        }
        self.poisoned = true;
        Err(HpqlError::Wire("invalid health response".into()))
    }

    /// Executes a single HPQL statement with bound parameters.
    pub async fn query(
        &mut self,
        statement: &str,
        params: HashMap<String, Value>,
    ) -> Result<QueryResponse, HpqlError> {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);

        let frame = Frame::from_json(
            stream_id,
            Opcode::Query,
            &QueryRequest {
                tx_id: 0,
                statement: statement.to_owned(),
                params,
            },
        )?;
        let reply = self.exchange(&frame, None).await?;

        match reply.opcode {
            Opcode::ResultSet => reply.decode_json(),
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                Err(decode_server_error(err))
            }
            other => {
                self.poisoned = true;
                Err(HpqlError::Wire(format!(
                    "unexpected response opcode `{other:?}`"
                )))
            }
        }
    }

    /// Atomically bulk-inserts a batch of rows into `table` on the live `hpqld` server
    /// in a single transaction (`Opcode::BulkInsert`), returning the number of inserted rows.
    pub async fn bulk_insert(
        &mut self,
        table: &str,
        rows: Vec<HashMap<String, Value>>,
    ) -> Result<u64, HpqlError> {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);

        let frame = Frame::from_json(
            stream_id,
            Opcode::BulkInsert,
            &BulkInsertRequest {
                table: table.to_owned(),
                rows,
            },
        )?;
        let reply = self.exchange(&frame, None).await?;

        match reply.opcode {
            Opcode::ResultSet => match reply.decode_json::<QueryResponse>()? {
                QueryResponse::Rows { affected, .. } => Ok(affected),
                _ => Ok(0),
            },
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                Err(decode_server_error(err))
            }
            other => {
                self.poisoned = true;
                Err(HpqlError::Wire(format!(
                    "unexpected bulk insert response opcode `{other:?}`"
                )))
            }
        }
    }

    /// Creates a named savepoint inside an active transaction (`SAVEPOINT <name>;`).
    pub async fn savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        let ident = validate_ident(name)?;
        self.query(&format!("SAVEPOINT `{ident}`;"), HashMap::new())
            .await?;
        Ok(())
    }

    /// Releases a named savepoint inside an active transaction (`RELEASE SAVEPOINT <name>;`).
    pub async fn release_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        let ident = validate_ident(name)?;
        self.query(&format!("RELEASE SAVEPOINT `{ident}`;"), HashMap::new())
            .await?;
        Ok(())
    }

    /// Rolls back an active transaction to a named savepoint (`ROLLBACK TO SAVEPOINT <name>;`).
    pub async fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), HpqlError> {
        let ident = validate_ident(name)?;
        self.query(&format!("ROLLBACK TO SAVEPOINT `{ident}`;"), HashMap::new())
            .await?;
        Ok(())
    }

    /// Sends a graceful `Close` frame.
    pub async fn close(mut self) -> Result<(), HpqlError> {
        if self.poisoned {
            return Ok(());
        }
        let frame = Frame {
            stream_id: 0,
            opcode: Opcode::Close,
            flags: 0,
            payload: Bytes::new(),
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            write_frame(&mut self.stream, &frame),
        )
        .await;
        Ok(())
    }
}

fn validate_ident(name: &str) -> Result<&str, HpqlError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(HpqlError::InvalidIdentifier(name.to_owned()));
    }
    Ok(name)
}

fn load_pem_roots(path: &Path, roots: &mut RootCertStore) -> Result<usize, HpqlError> {
    let file = File::open(path).map_err(|e| {
        HpqlError::Wire(format!("failed to open CA cert `{}`: {e}", path.display()))
    })?;
    let certs: Vec<_> = CertificateDer::pem_reader_iter(file)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| HpqlError::Wire(format!("failed to parse CA PEM: {e}")))?;
    let mut added = 0usize;
    for cert in certs {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    Ok(added)
}

fn build_tls_client_config(ca_cert_pem: Option<&Path>) -> Result<RustlsClientConfig, HpqlError> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_cert_pem {
        let added = load_pem_roots(path, &mut roots)?;
        if added == 0 {
            return Err(HpqlError::Wire(
                "CA file contains no valid certificates".into(),
            ));
        }
    } else {
        let mut loaded = 0usize;
        for candidate in SYSTEM_CA_PATHS {
            let path = Path::new(candidate);
            if path.is_file()
                && let Ok(n) = load_pem_roots(path, &mut roots)
            {
                loaded += n;
                if loaded > 0 {
                    break;
                }
            }
        }
        if loaded == 0 {
            return Err(HpqlError::Wire(
                "no system CA bundle found; pass ca_cert_pem explicitly".into(),
            ));
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    RustlsClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| HpqlError::Wire(format!("tls 1.3 config failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe_ok()
}

trait PipeOk: Sized {
    fn pipe_ok(self) -> Result<Self, HpqlError> {
        Ok(self)
    }
}
impl PipeOk for RustlsClientConfig {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_server_error_distinguishes_tx_state_conflict_and_commit_unknown() {
        assert!(matches!(
            decode_server_error(ErrorResponse {
                code: 409,
                limit_kind: None,
                message: "transaction conflict, retry the transaction".into(),
            }),
            HpqlError::TransactionConflict
        ));
        assert!(matches!(
            decode_server_error(ErrorResponse {
                code: 409,
                limit_kind: None,
                message: "transaction state error: no active transaction to rollback".into(),
            }),
            HpqlError::TransactionState("no active transaction to rollback")
        ));
        assert!(matches!(
            decode_server_error(ErrorResponse {
                code: 504,
                limit_kind: None,
                message: "commit outcome unknown: WAL sync failed".into(),
            }),
            HpqlError::CommitOutcomeUnknown(_)
        ));

        // Wire errors must round-trip without duplicating error prefixes.
        let cases = [
            (
                400,
                "syntax error at byte 20: unexpected trailing tokens",
                "syntax error at byte 20: unexpected trailing tokens",
            ),
            (
                400,
                "invalid identifier: bad-name",
                "invalid identifier: bad-name",
            ),
            (
                403,
                "permission denied: user `u` lacks Read",
                "permission denied: user `u` lacks Read",
            ),
            (
                422,
                "unindexed query rejected in strict mode on table `repository` (hint: use `SCAN`)",
                "unindexed query rejected in strict mode on table `repository` (hint: use `SCAN`)",
            ),
            (
                500,
                "storage error: table `default.missing` does not exist",
                "storage error: table `default.missing` does not exist",
            ),
            (
                504,
                "commit outcome unknown: WAL sync failed",
                "commit outcome unknown: WAL sync failed",
            ),
        ];
        for (code, wire_msg, expected_display) in cases {
            let decoded = decode_server_error(ErrorResponse {
                code,
                limit_kind: None,
                message: wire_msg.into(),
            });
            assert_eq!(decoded.to_string(), expected_display);
        }
    }
}
