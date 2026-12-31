#![forbid(unsafe_code)]

//! Compact, multiplexed binary wire protocol (`HPQL/1`) for `hpqld` and clients.

pub mod listener;

use std::collections::HashMap;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use hpql_core::{HpqlError, Row, Value};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

/// Bind a private Unix listener in a service-owned directory. A leftover
/// socket is removable only when no server is listening at that path.
#[cfg(unix)]
pub fn bind_private_socket(
    path: &std::path::Path,
    mode: u32,
) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::{fs, io};

    static BIND_SEQ: AtomicU64 = AtomicU64::new(1);

    if !matches!(mode, 0o600 | 0o660) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected 0600 or 0660",
        ));
    }
    let dir_mode = if mode == 0o600 { 0o700 } else { 0o750 };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(dir_mode)
            .create(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_socket()
            && matches!(UnixStream::connect(path), Err(e) if e.kind() == io::ErrorKind::ConnectionRefused)
        {
            fs::remove_file(path)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "refusing to replace existing socket path",
            ));
        }
    }
    // Bind a hidden sibling first, apply restrictive permissions BEFORE making
    // the socket visible at `path`, and publish via `hard_link` (fails with
    // EEXIST if anything raced to create `path`).
    let seq = BIND_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".hpql-bind-{}-{seq}.sock", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let listener = tokio::net::UnixListener::bind(&tmp)?;
    if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)) {
        drop(listener);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(listener)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            drop(listener);
            let _ = fs::remove_file(&tmp);
            Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "refusing to replace existing socket path",
            ))
        }
        Err(_) => {
            // Fallback for filesystems disallowing hard links on sockets.
            drop(listener);
            let _ = fs::remove_file(&tmp);
            let listener = tokio::net::UnixListener::bind(path)?;
            if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
                drop(listener);
                let _ = fs::remove_file(path);
                return Err(err);
            }
            Ok(listener)
        }
    }
}

/// 4-byte protocol magic sent at the start of every connection.
pub const PROTOCOL_MAGIC: [u8; 4] = *b"HPQL";
/// Current binary wire protocol major version.
pub const PROTOCOL_VERSION: u16 = 1;
/// Full 8-byte handshake preamble (`HPQL` + version `1` u16 BE + 2 reserved zero bytes).
pub const HANDSHAKE_PREAMBLE: [u8; 8] = [b'H', b'P', b'Q', b'L', 0, 1, 0, 0];
/// Fixed length of a frame header in bytes (`len: u32 + stream_id: u32 + opcode: u8 + flags: u8`).
pub const FRAME_HEADER_LEN: usize = 10;
/// Default maximum frame payload size (16 MiB).
pub use hpql_core::budget::MAX_PAYLOAD_LEN;

/// Binary wire protocol message opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum Opcode {
    AuthRequest = 0x01,
    AuthOk = 0x02,
    Ping = 0x03,
    Pong = 0x04,
    Close = 0x05,
    MysqlChallenge = 0x06,
    Health = 0x07,
    HealthStatus = 0x08,
    Prepare = 0x10,
    Prepared = 0x11,
    Execute = 0x12,
    Query = 0x13,
    ResultSet = 0x14,
    ExecOk = 0x15,
    BulkInsert = 0x16,
    TxBegin = 0x20,
    TxStarted = 0x21,
    TxCommit = 0x22,
    TxRollback = 0x23,
    TxOk = 0x24,
    Error = 0xFF,
}

impl TryFrom<u8> for Opcode {
    type Error = HpqlError;

    fn try_from(value: u8) -> Result<Self, HpqlError> {
        match value {
            0x01 => Ok(Self::AuthRequest),
            0x02 => Ok(Self::AuthOk),
            0x03 => Ok(Self::Ping),
            0x04 => Ok(Self::Pong),
            0x05 => Ok(Self::Close),
            0x06 => Ok(Self::MysqlChallenge),
            0x07 => Ok(Self::Health),
            0x08 => Ok(Self::HealthStatus),
            0x10 => Ok(Self::Prepare),
            0x11 => Ok(Self::Prepared),
            0x12 => Ok(Self::Execute),
            0x13 => Ok(Self::Query),
            0x14 => Ok(Self::ResultSet),
            0x15 => Ok(Self::ExecOk),
            0x16 => Ok(Self::BulkInsert),
            0x20 => Ok(Self::TxBegin),
            0x21 => Ok(Self::TxStarted),
            0x22 => Ok(Self::TxCommit),
            0x23 => Ok(Self::TxRollback),
            0x24 => Ok(Self::TxOk),
            0xFF => Ok(Self::Error),
            other => Err(HpqlError::Wire(format!("unknown opcode 0x{other:02X}"))),
        }
    }
}

/// Authenticated readiness response, optionally including admin-only metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_databases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<ServerMetrics>,
}

/// Approximate process-local counters and gauges, with no user or query labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMetrics {
    pub uptime_secs: u64,
    pub max_connections: usize,
    pub active_connections: usize,
    pub accepted_connections: u64,
    pub rejected_connections: u64,
    pub auth_failures: u64,
    pub session_timeouts: u64,
    #[serde(default)]
    pub active_transactions: usize,
    #[serde(default)]
    pub oldest_transaction_secs: u64,
    #[serde(default)]
    pub transaction_timeouts: u64,
    #[serde(default)]
    pub max_transaction_secs: u64,
    #[serde(default)]
    pub transaction_idle_secs: u64,
    #[serde(default)]
    pub min_free_disk_bytes: u64,
    #[serde(default)]
    pub available_disk_bytes: Option<u64>,
    #[serde(default)]
    pub disk_rejected_writes: u64,
    pub max_concurrent_queries: usize,
    pub busy_slots: usize,
    pub admission_timeouts: u64,
    pub statements: u64,
    pub statement_errors: u64,
    pub resource_limit_errors: u64,
    pub transaction_conflicts: u64,
    pub slow_query_ms: u64,
    pub slow_statements: u64,
    pub suppressed_slow_logs: u64,
    pub response_write_errors: u64,
}

/// Optional `mysql_native_password` challenge-response proof forwarded by `hpql-mysql-bridge`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MysqlNativeAuth {
    pub salt: Vec<u8>,
    pub scramble: Vec<u8>,
}

impl std::fmt::Debug for MysqlNativeAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MysqlNativeAuth").finish_non_exhaustive()
    }
}

impl Drop for MysqlNativeAuth {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.scramble.zeroize();
    }
}

/// Client authentication payload (`Opcode::AuthRequest`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRequest {
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub database: Option<String>,
    #[serde(default)]
    pub mysql_native: Option<MysqlNativeAuth>,
}

impl Drop for AuthRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl std::fmt::Debug for AuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthRequest")
            .field("username", &self.username)
            .field("database", &self.database)
            .finish_non_exhaustive()
    }
}

/// High-throughput atomic bulk-row insert payload (`Opcode::BulkInsert`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BulkInsertRequest {
    pub table: String,
    pub rows: Vec<HashMap<String, Value>>,
}

/// Server authentication success payload (`Opcode::AuthOk`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthOk {
    pub server_version: String,
    pub session_id: u64,
    pub database: String,
}

/// Client query payload (`Opcode::Query`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryRequest {
    pub tx_id: u64,
    pub statement: String,
    pub params: HashMap<String, Value>,
}

/// Server query result payload (`Opcode::ResultSet`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum QueryResponse {
    Message(String),
    Explain(String),
    Rows {
        columns: Vec<String>,
        rows: Vec<Row>,
        next_cursor: Option<String>,
        affected: u64,
        #[serde(default)]
        last_insert_id: Option<i64>,
    },
}

/// Server error payload (`Opcode::Error`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub code: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_kind: Option<String>,
    pub message: String,
}

/// A single multiplexed wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream_id: u32,
    pub opcode: Opcode,
    pub flags: u8,
    pub payload: Bytes,
}

impl Frame {
    /// Serializes a payload struct into a [`Frame`].
    pub fn from_json<T: Serialize>(
        stream_id: u32,
        opcode: Opcode,
        value: &T,
    ) -> Result<Self, HpqlError> {
        let mut data = Vec::with_capacity(128);
        let mut bytes = hpql_core::budget::PayloadWriter::new(&mut data);
        if let Err(e) = serde_json::to_writer(&mut bytes, value) {
            if bytes.oversized {
                return Err(HpqlError::ResourceLimit(
                    "JSON payload exceeds 16 MiB frame limit".into(),
                ));
            }
            return Err(HpqlError::Wire(format!("failed to encode payload: {e}")));
        }
        Ok(Self {
            stream_id,
            opcode,
            flags: 0,
            payload: Bytes::from(data),
        })
    }

    /// Deserializes the frame payload as `T`.
    pub fn decode_json<T: for<'de> Deserialize<'de>>(&self) -> Result<T, HpqlError> {
        serde_json::from_slice(&self.payload)
            .map_err(|e| HpqlError::Wire(format!("failed to decode payload: {e}")))
    }

    /// Borrows the `"statement"` string from a JSON [`QueryRequest`] frame without
    /// allocating the parameter map or cloning unescaped statements.
    #[must_use]
    pub fn peek_query_statement(&self) -> Option<std::borrow::Cow<'_, str>> {
        #[derive(Deserialize)]
        struct StatementPeek<'a> {
            #[serde(borrow)]
            statement: std::borrow::Cow<'a, str>,
        }
        serde_json::from_slice::<StatementPeek<'_>>(&self.payload)
            .ok()
            .map(|p| p.statement)
    }

    /// Encodes the frame into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), HpqlError> {
        self.encode_header(dst)?;
        dst.put_slice(&self.payload);
        Ok(())
    }

    fn encode_header_array(&self) -> Result<[u8; FRAME_HEADER_LEN], HpqlError> {
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(HpqlError::Wire(format!(
                "payload length {} exceeds limit {MAX_PAYLOAD_LEN}",
                self.payload.len()
            )));
        }
        let payload_len = u32::try_from(self.payload.len())
            .map_err(|_| HpqlError::Wire("payload length overflow".to_owned()))?;
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        hdr[..4].copy_from_slice(&payload_len.to_le_bytes());
        hdr[4..8].copy_from_slice(&self.stream_id.to_le_bytes());
        hdr[8] = self.opcode as u8;
        hdr[9] = self.flags;
        Ok(hdr)
    }

    fn encode_header(&self, dst: &mut BytesMut) -> Result<(), HpqlError> {
        let hdr = self.encode_header_array()?;
        dst.put_slice(&hdr);
        Ok(())
    }

    /// Attempts to decode a single frame from `src`, returning `Ok(None)` if incomplete.
    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, HpqlError> {
        if src.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }

        let payload_len = u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(HpqlError::Wire(format!(
                "frame payload {payload_len} exceeds limit {MAX_PAYLOAD_LEN}"
            )));
        }

        let total_len = FRAME_HEADER_LEN + payload_len;
        if src.len() < total_len {
            return Ok(None);
        }

        src.advance(4);
        let stream_id = src.get_u32_le();
        let opcode = Opcode::try_from(src.get_u8())?;
        let flags = src.get_u8();
        let payload = src.split_to(payload_len).freeze();

        Ok(Some(Self {
            stream_id,
            opcode,
            flags,
            payload,
        }))
    }
}

/// Writes the 8-byte `HPQL/1` client handshake preamble.
pub async fn write_handshake<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), HpqlError> {
    writer
        .write_all(&HANDSHAKE_PREAMBLE)
        .await
        .map_err(|e| HpqlError::Wire(format!("handshake write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| HpqlError::Wire(format!("handshake flush failed: {e}")))
}

/// Reads and validates the 8-byte `HPQL/1` handshake preamble.
pub async fn read_handshake<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(), HpqlError> {
    let mut buf = [0u8; 8];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| HpqlError::Wire(format!("handshake read failed: {e}")))?;
    if buf[..4] != PROTOCOL_MAGIC {
        return Err(HpqlError::Wire("invalid protocol magic".to_owned()));
    }
    let version = u16::from_be_bytes([buf[4], buf[5]]);
    if version != PROTOCOL_VERSION {
        return Err(HpqlError::Wire(format!(
            "unsupported protocol version {version}"
        )));
    }
    Ok(())
}

/// Writes a single framed message to `writer` and flushes.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), HpqlError> {
    // Coalesce tiny frames on the stack (zero heap alloc), medium frames in one buffer,
    // and stream large payloads directly after a stack header array.
    let hdr = frame.encode_header_array()?;
    let payload_len = frame.payload.len();
    if payload_len <= 256 {
        let mut stack = [0u8; FRAME_HEADER_LEN + 256];
        stack[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        stack[FRAME_HEADER_LEN..FRAME_HEADER_LEN + payload_len].copy_from_slice(&frame.payload);
        writer
            .write_all(&stack[..FRAME_HEADER_LEN + payload_len])
            .await
            .map_err(|e| HpqlError::Wire(format!("frame write failed: {e}")))?;
    } else if payload_len <= 8192 {
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + payload_len);
        buf.put_slice(&hdr);
        buf.put_slice(&frame.payload);
        writer
            .write_all(&buf)
            .await
            .map_err(|e| HpqlError::Wire(format!("frame write failed: {e}")))?;
    } else {
        writer
            .write_all(&hdr)
            .await
            .map_err(|e| HpqlError::Wire(format!("frame write failed: {e}")))?;
        writer
            .write_all(&frame.payload)
            .await
            .map_err(|e| HpqlError::Wire(format!("frame write failed: {e}")))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| HpqlError::Wire(format!("frame flush failed: {e}")))
}

/// Reads a single framed message from `reader`, returning `Ok(None)` on clean EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>, HpqlError> {
    read_frame_limited(reader, MAX_PAYLOAD_LEN).await
}

/// Reject oversized unauthenticated frames before allocating their payload.
pub async fn read_frame_limited<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Frame>, HpqlError> {
    let Some(header) = read_header(reader, limit).await? else {
        return Ok(None);
    };
    header.read_body(reader).await.map(Some)
}

/// A validated header, so servers can obtain capacity before allocating a body.
#[derive(Debug)]
pub struct FrameHeader {
    payload_len: usize,
    stream_id: u32,
    opcode: Opcode,
    flags: u8,
}

pub async fn read_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<FrameHeader>, HpqlError> {
    let limit = limit.min(MAX_PAYLOAD_LEN);
    let mut header = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(HpqlError::Wire(format!("frame header read failed: {e}"))),
    }

    let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if payload_len > limit {
        return Err(HpqlError::Wire(format!(
            "frame payload {payload_len} exceeds limit {limit}"
        )));
    }
    let stream_id = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let opcode = Opcode::try_from(header[8])?;
    let flags = header[9];

    Ok(Some(FrameHeader {
        payload_len,
        stream_id,
        opcode,
        flags,
    }))
}

impl FrameHeader {
    pub fn payload_len(&self) -> usize {
        self.payload_len
    }

    pub fn opcode(&self) -> Opcode {
        self.opcode
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Incrementally reads the frame payload in bounded 64 KiB chunks directly into a
    /// `BytesMut` buffer so an attacker sending a 10-byte header claiming 16 MiB cannot
    /// force an immediate 16 MiB allocation before any body bytes arrive, while avoiding
    /// intermediate stack scratch copies.
    pub async fn read_body<R: AsyncRead + Unpin>(self, reader: &mut R) -> Result<Frame, HpqlError> {
        const CHUNK_SIZE: usize = 64 * 1024;
        let Self {
            payload_len,
            stream_id,
            opcode,
            flags,
        } = self;
        let mut payload = BytesMut::with_capacity(payload_len.min(CHUNK_SIZE));
        let mut remaining = payload_len;
        while remaining > 0 {
            let step = remaining.min(CHUNK_SIZE);
            payload.reserve(step);
            let mut limited = (&mut *reader).take(step as u64);
            while limited.limit() > 0 {
                let n = limited
                    .read_buf(&mut payload)
                    .await
                    .map_err(|e| HpqlError::Wire(format!("frame payload read failed: {e}")))?;
                if n == 0 {
                    return Err(HpqlError::Wire(
                        "frame payload read failed: unexpected eof".to_owned(),
                    ));
                }
                remaining -= n;
            }
        }

        Ok(Frame {
            stream_id,
            opcode,
            flags,
            payload: payload.freeze(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_encode_decode_round_trip() -> Result<(), HpqlError> {
        let frame = Frame {
            stream_id: 7,
            opcode: Opcode::Ping,
            flags: 0,
            payload: Bytes::copy_from_slice(&12345_u64.to_le_bytes()),
        };

        let mut buf = BytesMut::new();
        frame.encode(&mut buf)?;
        assert_eq!(buf.len(), FRAME_HEADER_LEN + 8);

        let decoded = Frame::decode(&mut buf)?.expect("complete frame should decode");
        assert_eq!(decoded, frame);
        assert!(buf.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn json_encoding_accounts_for_escaping() {
        let expanded = "\0".repeat(MAX_PAYLOAD_LEN / 6 + 1);
        assert!(matches!(
            Frame::from_json(1, Opcode::ResultSet, &expanded),
            Err(HpqlError::ResourceLimit(_))
        ));
    }

    #[tokio::test]
    async fn large_payload_roundtrip_uses_separate_header_and_body() {
        let frame = Frame {
            stream_id: 17,
            opcode: Opcode::Ping,
            flags: 0,
            payload: vec![9; 16384].into(),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &frame).await.unwrap();
        assert_eq!(
            read_frame(&mut bytes.as_slice()).await.unwrap(),
            Some(frame)
        );
    }
}
