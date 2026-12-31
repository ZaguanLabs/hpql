#![forbid(unsafe_code)]

//! Pure-Rust `MySQL` / `MariaDB` wire protocol v10 framing, authentication, text resultsets,
//! and binary prepared statements (`COM_STMT_PREPARE` / `COM_STMT_EXECUTE`).

use std::fmt::Write as _;
use std::io;

use hpql_core::{Row, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const SERVER_VERSION: &str =
    concat!("10.11.18-MariaDB-hpql-", env!("CARGO_PKG_VERSION"));

// Capability flags
const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_FOUND_ROWS: u32 = 0x0000_0002;
const CLIENT_LONG_FLAG: u32 = 0x0000_0004;
pub(crate) const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_TRANSACTIONS: u32 = 0x0000_2000;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;

pub(crate) const SERVER_STATUS_IN_TRANS: u16 = 0x0001;
pub(crate) const SERVER_STATUS_AUTOCOMMIT: u16 = 0x0002;
const CHARSET_UTF8MB4: u16 = 45;
const CHARSET_BINARY: u16 = 63;

// Command bytes
pub(crate) const COM_QUIT: u8 = 0x01;
pub(crate) const COM_INIT_DB: u8 = 0x02;
pub(crate) const COM_QUERY: u8 = 0x03;
pub(crate) const COM_PING: u8 = 0x0E;
pub(crate) const COM_STMT_PREPARE: u8 = 0x16;
pub(crate) const COM_STMT_EXECUTE: u8 = 0x17;
pub(crate) const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
pub(crate) const COM_STMT_CLOSE: u8 = 0x19;
pub(crate) const COM_STMT_RESET: u8 = 0x1A;

// MySQL column / parameter types
pub(crate) const MYSQL_TYPE_TINY: u8 = 0x01;
pub(crate) const MYSQL_TYPE_SHORT: u8 = 0x02;
pub(crate) const MYSQL_TYPE_LONG: u8 = 0x03;
pub(crate) const MYSQL_TYPE_FLOAT: u8 = 0x04;
pub(crate) const MYSQL_TYPE_DOUBLE: u8 = 0x05;
pub(crate) const MYSQL_TYPE_NULL: u8 = 0x06;
pub(crate) const MYSQL_TYPE_TIMESTAMP: u8 = 0x07;
pub(crate) const MYSQL_TYPE_LONGLONG: u8 = 0x08;
pub(crate) const MYSQL_TYPE_INT24: u8 = 0x09;
pub(crate) const MYSQL_TYPE_DATE: u8 = 0x0A;
pub(crate) const MYSQL_TYPE_TIME: u8 = 0x0B;
pub(crate) const MYSQL_TYPE_DATETIME: u8 = 0x0C;
pub(crate) const MYSQL_TYPE_NEWDECIMAL: u8 = 0xF6;
pub(crate) const MYSQL_TYPE_TINY_BLOB: u8 = 0xF9;
pub(crate) const MYSQL_TYPE_MEDIUM_BLOB: u8 = 0xFA;
pub(crate) const MYSQL_TYPE_LONG_BLOB: u8 = 0xFB;
pub(crate) const MYSQL_TYPE_BLOB: u8 = 0xFC;
pub(crate) const MYSQL_TYPE_VAR_STRING: u8 = 0xFD;

/// Parsed client handshake response (`Protocol::HandshakeResponse41`).
#[derive(Debug, Clone)]
pub(crate) struct ClientHandshake {
    pub username: String,
    pub auth_response: Vec<u8>,
    pub database: Option<String>,
}

pub(crate) async fn read_handshake_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let Some((seq, len)) = read_packet_header(reader, 64 * 1024).await? else {
        return Ok(None);
    };
    Ok(Some((seq, read_body(reader, len).await?)))
}

pub(crate) async fn read_packet_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Option<(u8, usize)>> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len =
        usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16);
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized MySQL packet",
        ));
    }
    Ok(Some((header[3], len)))
}

const READ_CHUNK_SIZE: usize = 64 * 1024;

/// Reads a packet body incrementally in bounded 64 KiB chunks directly into `payload`
/// so a malicious client declaring an 8 MiB header without sending bytes cannot force
/// eager allocation, while avoiding intermediate stack scratch copies.
pub(crate) async fn read_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
) -> io::Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut payload = Vec::with_capacity(len.min(READ_CHUNK_SIZE));
    let mut remaining = len;
    while remaining > 0 {
        let to_read = remaining.min(8192);
        let old_len = payload.len();
        payload.resize(old_len + to_read, 0);
        let n = reader.read(&mut payload[old_len..]).await?;
        payload.truncate(old_len + n);
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated MySQL packet body",
            ));
        }
        remaining -= n;
    }
    Ok(payload)
}

/// Writes a single `MySQL` packet without flushing so multi-packet responses
/// coalesce cleanly into buffered writes.
#[allow(clippy::cast_possible_truncation)]
async fn write_packet_unflushed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = payload.len();
    if len >= 0x00ff_ffff {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multi-packet responses unsupported",
        ));
    }
    let header = [
        (len & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        ((len >> 16) & 0xFF) as u8,
        seq,
    ];
    writer.write_all(&header).await?;
    writer.write_all(payload).await
}

/// Writes a single `MySQL` packet with the given sequence ID and payload and flushes.
pub(crate) async fn write_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    payload: &[u8],
) -> io::Result<()> {
    write_packet_unflushed(writer, seq, payload).await?;
    writer.flush().await
}

/// Sends `Protocol::HandshakeV10` advertising `mysql_native_password`.
pub(crate) async fn write_initial_handshake<W: AsyncWrite + Unpin>(
    writer: &mut W,
    conn_id: u32,
    salt: &[u8; 20],
) -> io::Result<()> {
    let caps = CLIENT_LONG_PASSWORD
        | CLIENT_FOUND_ROWS
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;

    let mut p = Vec::with_capacity(128);
    p.push(10); // protocol version
    p.extend_from_slice(SERVER_VERSION.as_bytes());
    p.push(0); // NUL terminator
    p.extend_from_slice(&conn_id.to_le_bytes());
    p.extend_from_slice(&salt[..8]);
    p.push(0); // filler
    p.extend_from_slice(&((caps & 0xFFFF) as u16).to_le_bytes());
    p.push(u8::try_from(CHARSET_UTF8MB4).unwrap_or(45));
    p.extend_from_slice(&SERVER_STATUS_AUTOCOMMIT.to_le_bytes());
    p.extend_from_slice(&(((caps >> 16) & 0xFFFF) as u16).to_le_bytes());
    p.push(21); // auth_plugin_data_len (20 + NUL)
    p.extend_from_slice(&[0u8; 10]); // reserved
    p.extend_from_slice(&salt[8..20]);
    p.push(0); // NUL terminator for salt part 2
    p.extend_from_slice(b"mysql_native_password\0");

    write_packet(writer, 0, &p).await
}

/// Parses `Protocol::HandshakeResponse41`.
pub(crate) fn parse_client_handshake(payload: &[u8]) -> io::Result<ClientHandshake> {
    if payload.len() < 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated client handshake",
        ));
    }
    let client_flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let mut pos = 32; // skip flags(4) + max_packet(4) + charset(1) + reserved(23)

    let username = read_nul_string(payload, &mut pos)?;
    let len = if (client_flags & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0 {
        read_lenenc_int(payload, &mut pos)?
    } else if (client_flags & CLIENT_SECURE_CONNECTION) != 0 {
        u64::from(read_u8(payload, &mut pos)?)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "secure handshake required",
        ));
    };
    if len != 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid authentication response",
        ));
    }
    let auth_response = read_exact_bytes::<20>(payload, &mut pos)?.to_vec();

    let database = if (client_flags & CLIENT_CONNECT_WITH_DB) != 0 && pos < payload.len() {
        let db = read_nul_string(payload, &mut pos)?;
        if db.is_empty() { None } else { Some(db) }
    } else {
        None
    };

    Ok(ClientHandshake {
        username,
        auth_response,
        database,
    })
}

pub(crate) async fn write_ok<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    affected_rows: u64,
    last_insert_id: u64,
    status_flags: u16,
) -> io::Result<()> {
    let mut p = Vec::with_capacity(16);
    p.push(0x00); // OK header
    put_lenenc_int(&mut p, affected_rows);
    put_lenenc_int(&mut p, last_insert_id);
    p.extend_from_slice(&status_flags.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes()); // warnings
    write_packet(writer, seq, &p).await
}

async fn write_eof_unflushed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    status_flags: u16,
) -> io::Result<()> {
    let mut p = Vec::with_capacity(5);
    p.push(0xFE);
    p.extend_from_slice(&0u16.to_le_bytes()); // warnings
    p.extend_from_slice(&status_flags.to_le_bytes());
    write_packet_unflushed(writer, seq, &p).await
}

pub(crate) async fn write_eof<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    status_flags: u16,
) -> io::Result<()> {
    write_eof_unflushed(writer, seq, status_flags).await?;
    writer.flush().await
}

pub(crate) async fn write_err<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    code: u16,
    sql_state: &str,
    message: &str,
) -> io::Result<()> {
    let mut p = Vec::with_capacity(16 + message.len());
    p.push(0xFF);
    p.extend_from_slice(&code.to_le_bytes());
    p.push(b'#');
    let state_bytes = sql_state.as_bytes();
    for i in 0..5 {
        p.push(*state_bytes.get(i).unwrap_or(&b'0'));
    }
    p.extend_from_slice(message.as_bytes());
    write_packet(writer, seq, &p).await
}

/// Infers `MySQL` wire column types for each column in a resultset.
pub(crate) fn infer_column_types(columns: &[String], rows: &[Row]) -> Vec<u8> {
    columns
        .iter()
        .enumerate()
        .map(|(col_idx, _)| {
            for r in rows {
                if let Some(v) = r.values.get(col_idx) {
                    match v {
                        Value::Null => {}
                        Value::Bool(_) => return MYSQL_TYPE_TINY,
                        Value::I32(_) => return MYSQL_TYPE_LONG,
                        Value::I64(_) => return MYSQL_TYPE_LONGLONG,
                        Value::Timestamp(_) => return MYSQL_TYPE_DATETIME,
                        Value::Date(_) => return MYSQL_TYPE_DATE,
                        Value::Decimal { .. } => return MYSQL_TYPE_NEWDECIMAL,
                        Value::F64(_) => return MYSQL_TYPE_DOUBLE,
                        Value::Bytes(_) => return MYSQL_TYPE_BLOB,
                        _ => return MYSQL_TYPE_VAR_STRING,
                    }
                }
            }
            MYSQL_TYPE_VAR_STRING
        })
        .collect()
}

fn encode_column_def(schema: &str, name: &str, col_type: u8) -> Vec<u8> {
    let mut p = Vec::with_capacity(64 + name.len() * 2);
    put_lenenc_str(&mut p, "def");
    put_lenenc_str(&mut p, schema);
    put_lenenc_str(&mut p, "");
    put_lenenc_str(&mut p, "");
    put_lenenc_str(&mut p, name);
    put_lenenc_str(&mut p, name);
    p.push(0x0C);
    let charset = if col_type == MYSQL_TYPE_BLOB {
        CHARSET_BINARY
    } else {
        CHARSET_UTF8MB4
    };
    p.extend_from_slice(&charset.to_le_bytes());
    let max_len: u32 = match col_type {
        MYSQL_TYPE_TINY => 1,
        MYSQL_TYPE_LONG => 11,
        MYSQL_TYPE_LONGLONG => 20,
        MYSQL_TYPE_DOUBLE => 22,
        _ => 65_535,
    };
    p.extend_from_slice(&max_len.to_le_bytes());
    p.push(col_type);
    p.extend_from_slice(&0u16.to_le_bytes()); // flags
    p.push(if col_type == MYSQL_TYPE_DOUBLE {
        0x1F
    } else {
        0
    }); // decimals
    p.extend_from_slice(&[0u8; 2]); // filler
    p
}

/// Sends a full `COM_QUERY` text-protocol resultset (`col_count` + column defs + EOF + text rows + EOF).
pub(crate) async fn write_text_resultset<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut seq: u8,
    schema: &str,
    columns: &[String],
    rows: &[Row],
    status_flags: u16,
) -> io::Result<()> {
    let col_types = infer_column_types(columns, rows);

    let mut count_pkt = Vec::with_capacity(9);
    put_lenenc_int(&mut count_pkt, columns.len() as u64);
    write_packet_unflushed(writer, seq, &count_pkt).await?;
    seq = seq.wrapping_add(1);

    for (name, &ty) in columns.iter().zip(&col_types) {
        let def = encode_column_def(schema, name, ty);
        write_packet_unflushed(writer, seq, &def).await?;
        seq = seq.wrapping_add(1);
    }

    write_eof_unflushed(writer, seq, status_flags).await?;
    seq = seq.wrapping_add(1);

    let mut buf = Vec::with_capacity(128);
    let mut num_buf = String::with_capacity(32);
    for row in rows {
        buf.clear();
        for col_idx in 0..columns.len() {
            match row.values.get(col_idx).unwrap_or(&Value::Null) {
                Value::Null => buf.push(0xFB),
                Value::Bool(b) => put_lenenc_str(&mut buf, if *b { "1" } else { "0" }),
                Value::I32(n) => {
                    num_buf.clear();
                    let _ = write!(num_buf, "{n}");
                    put_lenenc_str(&mut buf, &num_buf);
                }
                Value::I64(n) => {
                    num_buf.clear();
                    let _ = write!(num_buf, "{n}");
                    put_lenenc_str(&mut buf, &num_buf);
                }
                Value::Timestamp(us) => put_lenenc_str(&mut buf, &format_timestamp_mysql(*us)),
                Value::Date(d) => put_lenenc_str(&mut buf, &format_date_mysql(*d)),
                Value::F64(f) => {
                    num_buf.clear();
                    let _ = write!(num_buf, "{f}");
                    put_lenenc_str(&mut buf, &num_buf);
                }
                Value::Decimal { mantissa, scale } => {
                    put_lenenc_str(&mut buf, &format_decimal(*mantissa, *scale));
                }
                Value::Str(s) | Value::Json(s) => put_lenenc_str(&mut buf, s),
                Value::Bytes(b) => put_lenenc_bytes(&mut buf, b),
                Value::Uuid(u) => {
                    num_buf.clear();
                    let _ = write!(num_buf, "{u}");
                    put_lenenc_str(&mut buf, &num_buf);
                }
                Value::VecF32(v) => {
                    num_buf.clear();
                    let _ = write!(num_buf, "{v:?}");
                    put_lenenc_str(&mut buf, &num_buf);
                }
                other => {
                    num_buf.clear();
                    let _ = write!(num_buf, "{other:?}");
                    put_lenenc_str(&mut buf, &num_buf);
                }
            }
        }
        write_packet_unflushed(writer, seq, &buf).await?;
        seq = seq.wrapping_add(1);
    }

    write_eof(writer, seq, status_flags).await
}

/// Sends `COM_STMT_PREPARE_OK` plus dummy parameter definitions for each `?` placeholder.
pub(crate) async fn write_stmt_prepare_ok<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut seq: u8,
    stmt_id: u32,
    num_params: u16,
    status_flags: u16,
) -> io::Result<()> {
    let mut p = Vec::with_capacity(12);
    p.push(0x00); // OK
    p.extend_from_slice(&stmt_id.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes()); // num_columns (0 -> sent on execute)
    p.extend_from_slice(&num_params.to_le_bytes());
    p.push(0x00); // reserved
    p.extend_from_slice(&0u16.to_le_bytes()); // warnings
    write_packet_unflushed(writer, seq, &p).await?;
    seq = seq.wrapping_add(1);

    if num_params > 0 {
        for _ in 0..num_params {
            let def = encode_column_def("", "?", MYSQL_TYPE_VAR_STRING);
            write_packet_unflushed(writer, seq, &def).await?;
            seq = seq.wrapping_add(1);
        }
        write_eof(writer, seq, status_flags).await?;
    } else {
        writer.flush().await?;
    }
    Ok(())
}

/// Decodes binary bound parameters from a `COM_STMT_EXECUTE` payload.
pub(crate) fn decode_stmt_execute_params(
    payload: &[u8],
    num_params: usize,
    cached_types: &mut Vec<(u8, bool)>,
    long_data: &std::collections::HashMap<u16, Vec<u8>>,
) -> io::Result<Vec<Value>> {
    // payload starts right after COM_STMT_EXECUTE byte:
    // stmt_id(4) + flags(1) + iteration_count(4) = 9 bytes
    if payload.len() < 9 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated COM_STMT_EXECUTE",
        ));
    }
    if num_params == 0 {
        return Ok(Vec::new());
    }

    let mut pos = 9;
    let null_bitmap_len = num_params.div_ceil(8);
    if pos + null_bitmap_len + 1 > payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated COM_STMT_EXECUTE bitmap",
        ));
    }
    let null_bitmap = &payload[pos..pos + null_bitmap_len];
    pos += null_bitmap_len;

    let new_params_bound = payload[pos];
    pos += 1;

    if new_params_bound == 1 {
        if pos + num_params * 2 > payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated COM_STMT_EXECUTE param types",
            ));
        }
        cached_types.clear();
        for _ in 0..num_params {
            let ty = payload[pos];
            let unsigned = (payload[pos + 1] & 0x80) != 0;
            cached_types.push((ty, unsigned));
            pos += 2;
        }
    }

    let mut out = Vec::with_capacity(num_params);
    for i in 0..num_params {
        let is_null = (null_bitmap[i / 8] & (1u8 << (i % 8))) != 0;
        if is_null {
            out.push(Value::Null);
            continue;
        }
        let (ty, unsigned) = cached_types
            .get(i)
            .copied()
            .unwrap_or((MYSQL_TYPE_VAR_STRING, false));
        if let Ok(param_id) = u16::try_from(i)
            && let Some(data) = long_data.get(&param_id)
        {
            if matches!(
                ty,
                MYSQL_TYPE_TINY_BLOB
                    | MYSQL_TYPE_MEDIUM_BLOB
                    | MYSQL_TYPE_LONG_BLOB
                    | MYSQL_TYPE_BLOB
            ) {
                out.push(Value::Bytes(data.clone()));
            } else {
                out.push(Value::Str(String::from_utf8_lossy(data).into_owned()));
            }
            continue;
        }
        let val = decode_binary_value(payload, &mut pos, ty, unsigned)?;
        out.push(val);
    }
    Ok(out)
}

#[allow(clippy::cast_possible_wrap)]
fn decode_binary_value(
    payload: &[u8],
    pos: &mut usize,
    ty: u8,
    unsigned: bool,
) -> io::Result<Value> {
    match ty {
        MYSQL_TYPE_NULL => Ok(Value::Null),
        MYSQL_TYPE_TINY => {
            let b = read_u8(payload, pos)?;
            if unsigned {
                Ok(Value::I64(i64::from(b)))
            } else {
                Ok(Value::I64(i64::from(b as i8)))
            }
        }
        MYSQL_TYPE_SHORT => {
            let bytes = read_exact_bytes::<2>(payload, pos)?;
            if unsigned {
                Ok(Value::I64(i64::from(u16::from_le_bytes(bytes))))
            } else {
                Ok(Value::I64(i64::from(i16::from_le_bytes(bytes))))
            }
        }
        MYSQL_TYPE_LONG | MYSQL_TYPE_INT24 => {
            let bytes = read_exact_bytes::<4>(payload, pos)?;
            if unsigned {
                Ok(Value::I64(i64::from(u32::from_le_bytes(bytes))))
            } else {
                Ok(Value::I64(i64::from(i32::from_le_bytes(bytes))))
            }
        }
        MYSQL_TYPE_LONGLONG => {
            let bytes = read_exact_bytes::<8>(payload, pos)?;
            if unsigned {
                let u = u64::from_le_bytes(bytes);
                let n = i64::try_from(u).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsigned 64-bit integer exceeds signed i64 range",
                    )
                })?;
                Ok(Value::I64(n))
            } else {
                Ok(Value::I64(i64::from_le_bytes(bytes)))
            }
        }
        MYSQL_TYPE_FLOAT => {
            let bytes = read_exact_bytes::<4>(payload, pos)?;
            Ok(Value::F64(f64::from(f32::from_le_bytes(bytes))))
        }
        MYSQL_TYPE_DOUBLE => {
            let bytes = read_exact_bytes::<8>(payload, pos)?;
            Ok(Value::F64(f64::from_le_bytes(bytes)))
        }
        MYSQL_TYPE_DATE | MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => {
            let len = usize::from(read_u8(payload, pos)?);
            if len > payload.len().saturating_sub(*pos) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated binary datetime",
                ));
            }
            let raw = &payload[*pos..*pos + len];
            *pos += len;
            Ok(Value::Str(format_binary_datetime(raw)))
        }
        MYSQL_TYPE_TIME => {
            let len = usize::from(read_u8(payload, pos)?);
            if len > payload.len().saturating_sub(*pos) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated binary TIME parameter",
                ));
            }
            let raw = &payload[*pos..*pos + len];
            *pos += len;
            Ok(Value::Str(format_binary_time(raw)?))
        }
        MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB | MYSQL_TYPE_BLOB => {
            let len = usize::try_from(read_lenenc_int(payload, pos)?).unwrap_or(0);
            if len > payload.len().saturating_sub(*pos) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated binary blob",
                ));
            }
            let bytes = payload[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(Value::Bytes(bytes))
        }
        _ => {
            let len = usize::try_from(read_lenenc_int(payload, pos)?).unwrap_or(0);
            if len > payload.len().saturating_sub(*pos) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated binary string",
                ));
            }
            let s = String::from_utf8_lossy(&payload[*pos..*pos + len]).into_owned();
            *pos += len;
            Ok(Value::Str(s))
        }
    }
}

fn format_binary_datetime(raw: &[u8]) -> String {
    if raw.len() < 4 {
        return "1970-01-01 00:00:00".to_owned();
    }
    let year = u16::from_le_bytes([raw[0], raw[1]]);
    let month = raw[2];
    let day = raw[3];
    if raw.len() >= 7 {
        let hour = raw[4];
        let min = raw[5];
        let sec = raw[6];
        if raw.len() >= 11 {
            let micros = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
            if micros > 0 {
                return format!(
                    "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}.{micros:06}"
                );
            }
        }
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
    } else {
        format!("{year:04}-{month:02}-{day:02}")
    }
}

fn format_binary_time(raw: &[u8]) -> io::Result<String> {
    if raw.is_empty() {
        return Ok("00:00:00".to_owned());
    }
    if raw.len() != 8 && raw.len() != 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid binary TIME length",
        ));
    }
    let sign = if raw[0] != 0 { "-" } else { "" };
    let days = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
    let total_hours = u64::from(days) * 24 + u64::from(raw[5]);
    let min = raw[6];
    let sec = raw[7];
    if raw.len() == 12 {
        let micros = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if micros > 0 {
            return Ok(format!(
                "{sign}{total_hours:02}:{min:02}:{sec:02}.{micros:06}"
            ));
        }
    }
    Ok(format!("{sign}{total_hours:02}:{min:02}:{sec:02}"))
}

/// Sends a full `COM_STMT_EXECUTE` **binary-protocol** resultset.
pub(crate) async fn write_binary_resultset<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut seq: u8,
    schema: &str,
    columns: &[String],
    rows: &[Row],
    status_flags: u16,
) -> io::Result<()> {
    let col_types = infer_column_types(columns, rows);

    let mut count_pkt = Vec::with_capacity(9);
    put_lenenc_int(&mut count_pkt, columns.len() as u64);
    write_packet_unflushed(writer, seq, &count_pkt).await?;
    seq = seq.wrapping_add(1);

    for (name, &ty) in columns.iter().zip(&col_types) {
        let def = encode_column_def(schema, name, ty);
        write_packet_unflushed(writer, seq, &def).await?;
        seq = seq.wrapping_add(1);
    }

    write_eof_unflushed(writer, seq, status_flags).await?;
    seq = seq.wrapping_add(1);

    let bitmap_len = (columns.len() + 9) / 8;
    let mut buf = Vec::with_capacity(128);
    let mut scratch = String::with_capacity(32);
    for row in rows {
        buf.clear();
        buf.push(0x00); // binary row packet header
        let bitmap_start = buf.len();
        buf.resize(bitmap_start + bitmap_len, 0u8);

        for (col_idx, &ty) in col_types.iter().enumerate() {
            let val = row.values.get(col_idx).unwrap_or(&Value::Null);
            if matches!(val, Value::Null) {
                let bit_index = col_idx + 2;
                buf[bitmap_start + bit_index / 8] |= 1u8 << (bit_index % 8);
                continue;
            }
            encode_binary_cell(&mut buf, &mut scratch, ty, val);
        }

        write_packet_unflushed(writer, seq, &buf).await?;
        seq = seq.wrapping_add(1);
    }

    write_eof(writer, seq, status_flags).await
}

fn encode_binary_cell(buf: &mut Vec<u8>, scratch: &mut String, ty: u8, val: &Value) {
    match ty {
        MYSQL_TYPE_TINY => {
            let b: u8 = match val {
                Value::Bool(v) => u8::from(*v),
                Value::I32(n) => u8::from(*n != 0),
                Value::I64(n) => u8::from(*n != 0),
                _ => 0,
            };
            buf.push(b);
        }
        MYSQL_TYPE_LONG => {
            let n: i32 = match val {
                Value::I32(v) => *v,
                Value::I64(v) => i32::try_from(*v).unwrap_or(0),
                Value::Bool(b) => i32::from(*b),
                _ => 0,
            };
            buf.extend_from_slice(&n.to_le_bytes());
        }
        MYSQL_TYPE_LONGLONG => {
            let n: i64 = match val {
                Value::I64(v) | Value::Timestamp(v) => *v,
                Value::I32(v) => i64::from(*v),
                Value::Bool(b) => i64::from(*b),
                _ => 0,
            };
            buf.extend_from_slice(&n.to_le_bytes());
        }
        MYSQL_TYPE_DOUBLE => {
            #[allow(clippy::cast_precision_loss)]
            let f: f64 = match val {
                Value::F64(v) => *v,
                Value::I64(v) => *v as f64,
                Value::I32(v) => f64::from(*v),
                _ => 0.0,
            };
            buf.extend_from_slice(&f.to_le_bytes());
        }
        MYSQL_TYPE_DATETIME => {
            let us = match val {
                Value::Timestamp(v) | Value::I64(v) => *v,
                _ => 0,
            };
            encode_binary_datetime(buf, us);
        }
        MYSQL_TYPE_DATE => {
            let days = match val {
                Value::Date(d) | Value::I32(d) => *d,
                Value::I64(d) => i32::try_from(*d).unwrap_or(0),
                _ => 0,
            };
            encode_binary_date(buf, days);
        }
        MYSQL_TYPE_BLOB => match val {
            Value::Bytes(b) => put_lenenc_bytes(buf, b),
            Value::Str(s) | Value::Json(s) => put_lenenc_bytes(buf, s.as_bytes()),
            other => put_value_as_lenenc_str(buf, scratch, other),
        },
        _ => put_value_as_lenenc_str(buf, scratch, val),
    }
}

fn put_value_as_lenenc_str(buf: &mut Vec<u8>, scratch: &mut String, v: &Value) {
    match v {
        Value::Null => put_lenenc_str(buf, ""),
        Value::Bool(b) => put_lenenc_str(buf, if *b { "1" } else { "0" }),
        Value::I32(n) => {
            scratch.clear();
            let _ = write!(scratch, "{n}");
            put_lenenc_str(buf, scratch);
        }
        Value::I64(n) => {
            scratch.clear();
            let _ = write!(scratch, "{n}");
            put_lenenc_str(buf, scratch);
        }
        Value::Timestamp(us) => put_lenenc_str(buf, &format_timestamp_mysql(*us)),
        Value::Date(d) => put_lenenc_str(buf, &format_date_mysql(*d)),
        Value::F64(f) => {
            scratch.clear();
            let _ = write!(scratch, "{f}");
            put_lenenc_str(buf, scratch);
        }
        Value::Decimal { mantissa, scale } => {
            put_lenenc_str(buf, &format_decimal(*mantissa, *scale));
        }
        Value::Str(s) | Value::Json(s) => put_lenenc_str(buf, s),
        Value::Bytes(b) => put_lenenc_str(buf, &String::from_utf8_lossy(b)),
        Value::Uuid(u) => {
            scratch.clear();
            let _ = write!(scratch, "{u}");
            put_lenenc_str(buf, scratch);
        }
        Value::VecF32(v) => {
            scratch.clear();
            let _ = write!(scratch, "{v:?}");
            put_lenenc_str(buf, scratch);
        }
        other => {
            scratch.clear();
            let _ = write!(scratch, "{other:?}");
            put_lenenc_str(buf, scratch);
        }
    }
}

fn format_decimal(mantissa: i128, scale: u8) -> String {
    if scale == 0 {
        return mantissa.to_string();
    }
    let sign = if mantissa < 0 { "-" } else { "" };
    let digits = mantissa.unsigned_abs().to_string();
    let s = usize::from(scale);
    if digits.len() <= s {
        format!("{sign}0.{}{digits}", "0".repeat(s - digits.len()))
    } else {
        let split = digits.len() - s;
        format!("{sign}{}.{}", &digits[..split], &digits[split..])
    }
}

fn civil_from_days(days_since_epoch: i64) -> (u16, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        u16::try_from(year.clamp(0, 9999)).unwrap_or(1970),
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

fn timestamp_parts(us: i64) -> (u16, u8, u8, u8, u8, u8, u32) {
    let total_secs = us.div_euclid(1_000_000);
    let micros = u32::try_from(us.rem_euclid(1_000_000)).unwrap_or(0);
    let days = total_secs.div_euclid(86_400);
    let sec_of_day = total_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = u8::try_from(sec_of_day / 3600).unwrap_or(0);
    let min = u8::try_from((sec_of_day % 3600) / 60).unwrap_or(0);
    let sec = u8::try_from(sec_of_day % 60).unwrap_or(0);
    (year, month, day, hour, min, sec, micros)
}

fn format_date_mysql(days: i32) -> String {
    let (year, month, day) = civil_from_days(i64::from(days));
    format!("{year:04}-{month:02}-{day:02}")
}

fn format_timestamp_mysql(us: i64) -> String {
    let (year, month, day, hour, min, sec, micros) = timestamp_parts(us);
    if micros > 0 {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}.{micros:06}")
    } else {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
    }
}

fn encode_binary_datetime(buf: &mut Vec<u8>, us: i64) {
    let (year, month, day, hour, min, sec, micros) = timestamp_parts(us);
    if micros > 0 {
        buf.push(11);
        buf.extend_from_slice(&year.to_le_bytes());
        buf.push(month);
        buf.push(day);
        buf.push(hour);
        buf.push(min);
        buf.push(sec);
        buf.extend_from_slice(&micros.to_le_bytes());
    } else {
        buf.push(7);
        buf.extend_from_slice(&year.to_le_bytes());
        buf.push(month);
        buf.push(day);
        buf.push(hour);
        buf.push(min);
        buf.push(sec);
    }
}

fn encode_binary_date(buf: &mut Vec<u8>, days: i32) {
    let (year, month, day) = civil_from_days(i64::from(days));
    buf.push(4);
    buf.extend_from_slice(&year.to_le_bytes());
    buf.push(month);
    buf.push(day);
}

#[allow(clippy::cast_possible_truncation)]
fn put_lenenc_int(buf: &mut Vec<u8>, n: u64) {
    if n < 251 {
        buf.push(n as u8);
    } else if n < 65_536 {
        buf.push(0xFC);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n < 16_777_216 {
        buf.push(0xFD);
        buf.push((n & 0xFF) as u8);
        buf.push(((n >> 8) & 0xFF) as u8);
        buf.push(((n >> 16) & 0xFF) as u8);
    } else {
        buf.push(0xFE);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

fn put_lenenc_str(buf: &mut Vec<u8>, s: &str) {
    put_lenenc_bytes(buf, s.as_bytes());
}

fn put_lenenc_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    put_lenenc_int(buf, b.len() as u64);
    buf.extend_from_slice(b);
}

fn read_u8(payload: &[u8], pos: &mut usize) -> io::Result<u8> {
    if *pos >= payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected EOF in packet",
        ));
    }
    let b = payload[*pos];
    *pos += 1;
    Ok(b)
}

fn read_exact_bytes<const N: usize>(payload: &[u8], pos: &mut usize) -> io::Result<[u8; N]> {
    if *pos + N > payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected EOF reading fixed bytes",
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&payload[*pos..*pos + N]);
    *pos += N;
    Ok(out)
}

fn read_nul_string(payload: &[u8], pos: &mut usize) -> io::Result<String> {
    let remaining = &payload[*pos..];
    let len = remaining.iter().position(|&b| b == 0).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "unterminated handshake field")
    })?;
    let value = std::str::from_utf8(&remaining[..len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid handshake text"))?;
    *pos += len + 1;
    Ok(value.to_owned())
}

fn read_lenenc_int(payload: &[u8], pos: &mut usize) -> io::Result<u64> {
    let first = read_u8(payload, pos)?;
    match first {
        0..=250 => Ok(u64::from(first)),
        0xFC => {
            let b = read_exact_bytes::<2>(payload, pos)?;
            Ok(u64::from(u16::from_le_bytes(b)))
        }
        0xFD => {
            let b = read_exact_bytes::<3>(payload, pos)?;
            Ok(u64::from(b[0]) | (u64::from(b[1]) << 8) | (u64::from(b[2]) << 16))
        }
        0xFE => {
            let b = read_exact_bytes::<8>(payload, pos)?;
            Ok(u64::from_le_bytes(b))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid lenenc prefix 0x{other:02X}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetime_and_date_text_and_binary_round_trip() {
        // 1970-01-01 00:00:00
        assert_eq!(format_date_mysql(0), "1970-01-01");
        assert_eq!(format_timestamp_mysql(0), "1970-01-01 00:00:00");
        // 2000-03-01 (day 11017) + 14:30:05.123000
        let us = (11_017_i64 * 86_400 + 14 * 3600 + 30 * 60 + 5) * 1_000_000 + 123_000;
        assert_eq!(format_timestamp_mysql(us), "2000-03-01 14:30:05.123000");

        let mut buf = Vec::new();
        encode_binary_datetime(&mut buf, us);
        assert_eq!(buf[0], 11);
        assert_eq!(
            format_binary_datetime(&buf[1..]),
            "2000-03-01 14:30:05.123000"
        );
    }

    #[test]
    fn unsigned_longlong_overflow_and_binary_time_decode_safely() {
        let mut types = Vec::new();
        let empty = std::collections::HashMap::new();

        // Unsigned u64::MAX must fail instead of wrapping negative.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes()); // stmt_id
        payload.push(0); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // iter
        payload.push(0); // null bitmap
        payload.push(1); // new_params_bound
        payload.push(MYSQL_TYPE_LONGLONG);
        payload.push(0x80); // unsigned flag
        payload.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_stmt_execute_params(&payload, 1, &mut types, &empty).is_err());

        // Unsigned i64::MAX succeeds.
        let mut ok_payload = payload[..payload.len() - 8].to_vec();
        ok_payload.extend_from_slice(&(i64::MAX as u64).to_le_bytes());
        assert_eq!(
            decode_stmt_execute_params(&ok_payload, 1, &mut types, &empty).unwrap(),
            vec![Value::I64(i64::MAX)]
        );

        // MYSQL_TYPE_TIME decodes negative multi-day durations with micros accurately.
        let mut time_payload = Vec::new();
        time_payload.extend_from_slice(&1u32.to_le_bytes());
        time_payload.push(0);
        time_payload.extend_from_slice(&1u32.to_le_bytes());
        time_payload.push(0);
        time_payload.push(1);
        time_payload.push(MYSQL_TYPE_TIME);
        time_payload.push(0);
        time_payload.push(12); // len
        time_payload.push(1); // negative
        time_payload.extend_from_slice(&2u32.to_le_bytes()); // 2 days = 48h
        time_payload.push(3); // +3h = 51h
        time_payload.push(4); // 4m
        time_payload.push(5); // 5s
        time_payload.extend_from_slice(&650_000u32.to_le_bytes());
        assert_eq!(
            decode_stmt_execute_params(&time_payload, 1, &mut types, &empty).unwrap(),
            vec![Value::Str("-51:04:05.650000".into())]
        );
    }
}
