#![forbid(unsafe_code)]

//! Authenticated encryption-at-rest `redb::StorageBackend` using `XChaCha20-Poly1305`.
//!
//! Every 4 KiB logical block is encrypted and bound to its block index via AAD,
//! preventing offline inspection, silent bit-rot, and block-swap tampering.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use hpql_crypto::{MasterKey, NONCE_LEN, PageCipher};
use redb::StorageBackend;

const HEADER_MAGIC: &[u8; 8] = b"HPQLENC1";
const HEADER_LEN: u64 = 64;
const LOGICAL_BLOCK_LEN: usize = 4096;
const TAG_LEN: usize = 16;
const PHYSICAL_BLOCK_LEN: u64 = (NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN) as u64;

struct FileState {
    file: File,
    logical_len: u64,
}

/// Encrypted file storage backend for `redb` implementing [`StorageBackend`].
pub struct EncryptedFileBackend {
    cipher: PageCipher,
    state: Mutex<FileState>,
}

impl std::fmt::Debug for EncryptedFileBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFileBackend")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

impl EncryptedFileBackend {
    /// Opens or creates an encrypted database file at `path`.
    pub fn open(path: impl AsRef<Path>, master_key: &MasterKey) -> io::Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        let physical_len = file.metadata()?.len();
        let logical_len = if physical_len == 0 {
            let mut header = [0u8; 64];
            header[..8].copy_from_slice(HEADER_MAGIC);
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&header)?;
            file.sync_data()?;
            0
        } else {
            if physical_len < HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "encrypted database header truncated",
                ));
            }
            let mut header = [0u8; 64];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut header)?;
            if &header[..8] != HEADER_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid encrypted database header magic",
                ));
            }
            u64::from_le_bytes([
                header[8], header[9], header[10], header[11], header[12], header[13], header[14],
                header[15],
            ])
        };

        Ok(Self {
            cipher: PageCipher::new(master_key),
            state: Mutex::new(FileState { file, logical_len }),
        })
    }

    fn write_logical_len(file: &mut File, logical_len: u64) -> io::Result<()> {
        file.seek(SeekFrom::Start(8))?;
        file.write_all(&logical_len.to_le_bytes())
    }

    fn read_block(&self, file: &mut File, block_id: u64) -> io::Result<[u8; LOGICAL_BLOCK_LEN]> {
        let phys_offset = HEADER_LEN + block_id * PHYSICAL_BLOCK_LEN;
        let phys_file_len = file.metadata()?.len();
        if phys_offset + PHYSICAL_BLOCK_LEN > phys_file_len {
            return Ok([0u8; LOGICAL_BLOCK_LEN]);
        }

        let mut sealed = vec![0u8; usize::try_from(PHYSICAL_BLOCK_LEN).unwrap_or(0)];
        file.seek(SeekFrom::Start(phys_offset))?;
        file.read_exact(&mut sealed)?;

        // Sparse/unwritten zeroed physical blocks are treated as zeroed logical blocks.
        if sealed.iter().all(|&b| b == 0) {
            return Ok([0u8; LOGICAL_BLOCK_LEN]);
        }

        let plain = self
            .cipher
            .decrypt_page(block_id, &sealed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut block = [0u8; LOGICAL_BLOCK_LEN];
        if plain.len() != LOGICAL_BLOCK_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted block length mismatch",
            ));
        }
        block.copy_from_slice(&plain);
        Ok(block)
    }

    fn write_block(
        &self,
        file: &mut File,
        block_id: u64,
        plain: &[u8; LOGICAL_BLOCK_LEN],
    ) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt_page(block_id, plain)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let phys_offset = HEADER_LEN + block_id * PHYSICAL_BLOCK_LEN;
        file.seek(SeekFrom::Start(phys_offset))?;
        file.write_all(&sealed)
    }
}

impl StorageBackend for EncryptedFileBackend {
    fn len(&self) -> io::Result<u64> {
        let guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        Ok(guard.logical_len)
    }

    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;

        let mut out = Vec::with_capacity(len);
        let mut remaining = len;
        let mut cursor = offset;

        while remaining > 0 {
            let block_id = cursor / (LOGICAL_BLOCK_LEN as u64);
            let in_block = usize::try_from(cursor % (LOGICAL_BLOCK_LEN as u64)).unwrap_or(0);
            let to_copy = remaining.min(LOGICAL_BLOCK_LEN - in_block);

            let block = self.read_block(&mut guard.file, block_id)?;
            out.extend_from_slice(&block[in_block..in_block + to_copy]);

            cursor += to_copy as u64;
            remaining -= to_copy;
        }

        Ok(out)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;

        let blocks = len.div_ceil(LOGICAL_BLOCK_LEN as u64);
        let phys_len = HEADER_LEN + blocks * PHYSICAL_BLOCK_LEN;
        guard.file.set_len(phys_len)?;
        guard.logical_len = len;
        Self::write_logical_len(&mut guard.file, len)
    }

    fn sync_data(&self, _eventual: bool) -> io::Result<()> {
        let guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        guard.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;

        let mut data_pos = 0;
        let mut cursor = offset;

        while data_pos < data.len() {
            let block_id = cursor / (LOGICAL_BLOCK_LEN as u64);
            let in_block = usize::try_from(cursor % (LOGICAL_BLOCK_LEN as u64)).unwrap_or(0);
            let to_write = (data.len() - data_pos).min(LOGICAL_BLOCK_LEN - in_block);

            let mut block = if in_block == 0 && to_write == LOGICAL_BLOCK_LEN {
                [0u8; LOGICAL_BLOCK_LEN]
            } else {
                self.read_block(&mut guard.file, block_id)?
            };

            block[in_block..in_block + to_write]
                .copy_from_slice(&data[data_pos..data_pos + to_write]);
            self.write_block(&mut guard.file, block_id, &block)?;

            cursor += to_write as u64;
            data_pos += to_write;
        }

        let end = offset + data.len() as u64;
        if end > guard.logical_len {
            guard.logical_len = end;
            Self::write_logical_len(&mut guard.file, end)?;
        }

        Ok(())
    }
}
