#![forbid(unsafe_code)]

//! Authenticated encryption-at-rest `redb::StorageBackend` using `XChaCha20-Poly1305`.
//!
//! Every 4 KiB logical block is encrypted and bound to its block index via AAD,
//! preventing offline inspection, silent bit-rot, and block-swap tampering.
//!
//! On Unix, reads use positional `pread` (`FileExt::read_exact_at`) with a shared
//! `RwLock` and perform AEAD decryption completely lock-free across all CPU cores.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::RwLock;

use hpql_crypto::{MasterKey, NONCE_LEN, PageCipher};
use redb::StorageBackend;

const HEADER_MAGIC: &[u8; 8] = b"HPQLENC1";
const HEADER_LEN: u64 = 64;
const LOGICAL_BLOCK_LEN: usize = 4096;
const TAG_LEN: usize = 16;
const PHYSICAL_BLOCK_LEN: u64 = (NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN) as u64;
const PHYSICAL_BLOCK_USIZE: usize = NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN;

struct FileLengths {
    logical_len: u64,
    phys_len: u64,
}

/// Encrypted file storage backend for `redb` implementing [`StorageBackend`].
pub struct EncryptedFileBackend {
    cipher: PageCipher,
    file: File,
    lengths: RwLock<FileLengths>,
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

        let mut phys_len = file.metadata()?.len();
        let logical_len = if phys_len == 0 {
            let mut header = [0u8; 64];
            header[..8].copy_from_slice(HEADER_MAGIC);
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&header)?;
            file.sync_data()?;
            phys_len = HEADER_LEN;
            0
        } else {
            if phys_len < HEADER_LEN {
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
            file,
            lengths: RwLock::new(FileLengths {
                logical_len,
                phys_len,
            }),
        })
    }

    #[cfg(unix)]
    fn read_sealed_at(&self, phys_offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, phys_offset)
    }

    #[cfg(not(unix))]
    fn read_sealed_at(&self, phys_offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(phys_offset))?;
        f.read_exact(buf)
    }

    #[cfg(unix)]
    fn write_all_pos(&self, phys_offset: u64, buf: &[u8]) -> io::Result<()> {
        self.file.write_all_at(buf, phys_offset)
    }

    #[cfg(not(unix))]
    fn write_all_pos(&self, phys_offset: u64, buf: &[u8]) -> io::Result<()> {
        let mut f = self.file.try_clone()?;
        f.seek(SeekFrom::Start(phys_offset))?;
        f.write_all(buf)
    }

    fn write_logical_len(&self, logical_len: u64) -> io::Result<()> {
        self.write_all_pos(8, &logical_len.to_le_bytes())
    }

    /// Reads and decrypts a single 4 KiB block using `phys_len` snapshot.
    /// Safe to run concurrently across threads without holding any exclusive lock.
    fn read_block_with_phys_len(
        &self,
        phys_len: u64,
        block_id: u64,
    ) -> io::Result<[u8; LOGICAL_BLOCK_LEN]> {
        let phys_offset = HEADER_LEN + block_id * PHYSICAL_BLOCK_LEN;
        if phys_offset + PHYSICAL_BLOCK_LEN > phys_len {
            return Ok([0u8; LOGICAL_BLOCK_LEN]);
        }

        let mut sealed = [0u8; PHYSICAL_BLOCK_USIZE];
        self.read_sealed_at(phys_offset, &mut sealed)?;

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
        lengths: &mut FileLengths,
        block_id: u64,
        plain: &[u8; LOGICAL_BLOCK_LEN],
    ) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt_page(block_id, plain)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let phys_offset = HEADER_LEN + block_id * PHYSICAL_BLOCK_LEN;
        self.write_all_pos(phys_offset, &sealed)?;
        let phys_end = phys_offset + PHYSICAL_BLOCK_LEN;
        if phys_end > lengths.phys_len {
            lengths.phys_len = phys_end;
        }
        Ok(())
    }
}

impl StorageBackend for EncryptedFileBackend {
    fn len(&self) -> io::Result<u64> {
        let guard = self
            .lengths
            .read()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        Ok(guard.logical_len)
    }

    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        // Snapshot physical length under a shared read lock, then release before
        // running positional pread + XChaCha20-Poly1305 decryption in parallel!
        let phys_len = {
            let guard = self
                .lengths
                .read()
                .map_err(|_| io::Error::other("storage lock poisoned"))?;
            guard.phys_len
        };

        let mut out = Vec::with_capacity(len);
        let mut remaining = len;
        let mut cursor = offset;

        while remaining > 0 {
            let block_id = cursor / (LOGICAL_BLOCK_LEN as u64);
            let in_block = usize::try_from(cursor % (LOGICAL_BLOCK_LEN as u64)).unwrap_or(0);
            let to_copy = remaining.min(LOGICAL_BLOCK_LEN - in_block);

            let block = self.read_block_with_phys_len(phys_len, block_id)?;
            out.extend_from_slice(&block[in_block..in_block + to_copy]);

            cursor += to_copy as u64;
            remaining -= to_copy;
        }

        Ok(out)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        let mut guard = self
            .lengths
            .write()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;

        let blocks = len.div_ceil(LOGICAL_BLOCK_LEN as u64);
        let phys_len = HEADER_LEN + blocks * PHYSICAL_BLOCK_LEN;
        self.file.set_len(phys_len)?;
        guard.phys_len = phys_len;
        guard.logical_len = len;
        self.write_logical_len(len)
    }

    fn sync_data(&self, _eventual: bool) -> io::Result<()> {
        self.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .lengths
            .write()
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
                self.read_block_with_phys_len(guard.phys_len, block_id)?
            };

            block[in_block..in_block + to_write]
                .copy_from_slice(&data[data_pos..data_pos + to_write]);
            self.write_block(&mut guard, block_id, &block)?;

            cursor += to_write as u64;
            data_pos += to_write;
        }

        let end = offset + data.len() as u64;
        if end > guard.logical_len {
            guard.logical_len = end;
            self.write_logical_len(end)?;
        }

        Ok(())
    }
}
