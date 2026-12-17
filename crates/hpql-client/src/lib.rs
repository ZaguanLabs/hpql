#![forbid(unsafe_code)]

//! Official async Rust client for `hpqld` over Unix sockets, TLS 1.3, and opt-in plaintext TCP.

use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("server_version", &self.server_version)
            .field("session_id", &self.session_id)
            .field("database", &self.database)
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
        write_frame(&mut stream, &request).await?;
        let reply = hpql_wire::read_frame_limited(&mut stream, 1024)
            .await?
            .ok_or(HpqlError::AuthFailed)?;
        if reply.opcode != Opcode::MysqlChallenge || reply.stream_id != 0 {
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
    }

    async fn authenticate(
        mut stream: Box<dyn Transport>,
        auth: &AuthRequest,
    ) -> Result<Self, HpqlError> {
        let auth_frame = Frame::from_json(0, Opcode::AuthRequest, auth)?;
        write_frame(&mut stream, &auth_frame).await?;

        let reply = read_frame(&mut stream)
            .await?
            .ok_or_else(|| HpqlError::Wire("server closed connection during auth".to_owned()))?;

        match reply.opcode {
            Opcode::AuthOk => {
                let ok: AuthOk = reply.decode_json()?;
                Ok(Self {
                    // Fetch the header and typical result together.
                    stream: tokio::io::BufReader::with_capacity(1024, stream),
                    next_stream_id: 1,
                    server_version: ok.server_version,
                    session_id: ok.session_id,
                    database: ok.database,
                })
            }
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                match err.code {
                    401 => Err(HpqlError::AuthFailed),
                    403 => Err(HpqlError::PermissionDenied(err.message)),
                    413 => Err(HpqlError::ResourceLimit(err.message)),
                    _ => Err(HpqlError::Wire(err.message)),
                }
            }
            other => Err(HpqlError::Wire(format!(
                "unexpected auth response opcode `{other:?}`"
            ))),
        }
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
        write_frame(&mut self.stream, &frame).await?;
        let reply = read_frame(&mut self.stream)
            .await?
            .ok_or_else(|| HpqlError::Wire("connection closed waiting for pong".to_owned()))?;
        if reply.opcode != Opcode::Pong
            || reply.stream_id != 0
            || reply.flags != 0
            || reply.payload.as_ref() != nonce
        {
            return Err(HpqlError::Wire("invalid pong response".to_owned()));
        }
        Ok(())
    }

    /// Check readiness. Requesting server-wide metrics requires global ADMIN.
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
        write_frame(&mut self.stream, &frame).await?;
        let reply = hpql_wire::read_frame_limited(&mut self.stream, 16 * 1024)
            .await?
            .ok_or_else(|| HpqlError::Wire("connection closed waiting for health status".into()))?;
        if reply.stream_id == frame.stream_id && reply.flags == 0 {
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
                        403 => HpqlError::PermissionDenied("metrics require global ADMIN".into()),
                        _ => HpqlError::Wire(format!("health check failed (code {})", err.code)),
                    });
                }
                _ => {}
            }
        }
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
        write_frame(&mut self.stream, &frame).await?;

        let reply = read_frame(&mut self.stream).await?.ok_or_else(|| {
            HpqlError::Wire("connection closed waiting for query result".to_owned())
        })?;

        match reply.opcode {
            Opcode::ResultSet => reply.decode_json(),
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                match err.code {
                    401 => Err(HpqlError::AuthFailed),
                    403 => Err(HpqlError::PermissionDenied(err.message)),
                    413 => Err(HpqlError::ResourceLimit(err.message)),
                    _ => Err(HpqlError::Wire(err.message)),
                }
            }
            other => Err(HpqlError::Wire(format!(
                "unexpected response opcode `{other:?}`"
            ))),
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
        write_frame(&mut self.stream, &frame).await?;

        let reply = read_frame(&mut self.stream).await?.ok_or_else(|| {
            HpqlError::Wire("connection closed waiting for bulk insert result".to_owned())
        })?;

        match reply.opcode {
            Opcode::ResultSet => match reply.decode_json::<QueryResponse>()? {
                QueryResponse::Rows { affected, .. } => Ok(affected),
                _ => Ok(0),
            },
            Opcode::Error => {
                let err: ErrorResponse = reply.decode_json()?;
                match err.code {
                    401 => Err(HpqlError::AuthFailed),
                    403 => Err(HpqlError::PermissionDenied(err.message)),
                    413 => Err(HpqlError::ResourceLimit(err.message)),
                    _ => Err(HpqlError::Wire(err.message)),
                }
            }
            other => Err(HpqlError::Wire(format!(
                "unexpected bulk insert response opcode `{other:?}`"
            ))),
        }
    }

    /// Sends a graceful `Close` frame.
    pub async fn close(mut self) -> Result<(), HpqlError> {
        let frame = Frame {
            stream_id: 0,
            opcode: Opcode::Close,
            flags: 0,
            payload: Bytes::new(),
        };
        let _ = write_frame(&mut self.stream, &frame).await;
        Ok(())
    }
}

fn build_tls_client_config(ca_cert_pem: Option<&Path>) -> Result<RustlsClientConfig, HpqlError> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_cert_pem {
        let file = File::open(path).map_err(|e| {
            HpqlError::Wire(format!("failed to open CA cert `{}`: {e}", path.display()))
        })?;
        let certs: Vec<_> = CertificateDer::pem_reader_iter(file)
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| HpqlError::Wire(format!("failed to parse CA PEM: {e}")))?;
        if certs.is_empty() {
            return Err(HpqlError::Wire("CA file contains no certificates".into()));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| HpqlError::Wire(format!("invalid CA cert: {e}")))?;
        }
    }
    #[allow(deprecated)]
    // `ring` avoids CMake/C++ build deps; upgrade to `aws-lc-rs` for PQ TLS when desired.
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
