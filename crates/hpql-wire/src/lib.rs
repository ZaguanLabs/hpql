#![forbid(unsafe_code)]

//! Compact, multiplexed binary wire protocol (`HPQL/1`) for `hpqld` and clients.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use hpql_core::HpqlError;

/// 4-byte protocol magic sent at the start of every connection.
pub const PROTOCOL_MAGIC: [u8; 4] = *b"HPQL";
/// Current binary wire protocol major version.
pub const PROTOCOL_VERSION: u16 = 1;
/// Fixed length of a frame header in bytes (`len: u32 + stream_id: u32 + opcode: u8 + flags: u8`).
pub const FRAME_HEADER_LEN: usize = 10;
/// Default maximum frame payload size (16 MiB).
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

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
    Prepare = 0x10,
    Prepared = 0x11,
    Execute = 0x12,
    Query = 0x13,
    ResultSet = 0x14,
    ExecOk = 0x15,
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
            0x10 => Ok(Self::Prepare),
            0x11 => Ok(Self::Prepared),
            0x12 => Ok(Self::Execute),
            0x13 => Ok(Self::Query),
            0x14 => Ok(Self::ResultSet),
            0x15 => Ok(Self::ExecOk),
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

/// A single multiplexed wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream_id: u32,
    pub opcode: Opcode,
    pub flags: u8,
    pub payload: Bytes,
}

impl Frame {
    /// Encodes the frame into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), HpqlError> {
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(HpqlError::Wire(format!(
                "payload length {} exceeds limit {MAX_PAYLOAD_LEN}",
                self.payload.len()
            )));
        }
        let payload_len = u32::try_from(self.payload.len())
            .map_err(|_| HpqlError::Wire("payload length overflow".to_owned()))?;

        dst.reserve(FRAME_HEADER_LEN + self.payload.len());
        dst.put_u32_le(payload_len);
        dst.put_u32_le(self.stream_id);
        dst.put_u8(self.opcode as u8);
        dst.put_u8(self.flags);
        dst.put_slice(&self.payload);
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
