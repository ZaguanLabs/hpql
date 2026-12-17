#![forbid(unsafe_code)]

//! Authenticated encryption-at-rest `redb::StorageBackend` using `XChaCha20-Poly1305`.
//!
//! Every 4 KiB logical block is encrypted and bound to its block index via AAD,
//! preventing offline inspection, silent bit-rot, and block-swap tampering.
//!
//! On Unix, reads are **completely wait-free** against concurrent writes: `logical_len`
//! and `phys_len` are tracked via `AtomicU64`, and reads use positional `pread`
//! (`FileExt::read_exact_at`) with lock-free parallel AEAD decryption across all CPU cores.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use hpql_crypto::{MasterKey, NONCE_LEN, PageCipher};
use redb::StorageBackend;

const HEADER_MAGIC: &[u8; 8] = b"HPQLENC1";
const HEADER_LEN: u64 = 64;
const LOGICAL_BLOCK_LEN: usize = 4096;
const TAG_LEN: usize = 16;
const PHYSICAL_BLOCK_LEN: u64 = (NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN) as u64;
const PHYSICAL_BLOCK_USIZE: usize = NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN;

/// Encrypted file storage backend for `redb` implementing [`StorageBackend`].
pub struct EncryptedFileBackend {
    cipher: PageCipher,
    file: File,
    logical_len: AtomicU64,
    phys_len: AtomicU64,
    /// Serializes concurrent writers/truncates only — never acquired by `read()` or `len()`.
    write_mu: Mutex<()>,
}

impl std::fmt::Debug for EncryptedFileBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFileBackend")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn physical_length(logical: u64) -> io::Result<u64> {
    logical
        .div_ceil(LOGICAL_BLOCK_LEN as u64)
        .checked_mul(PHYSICAL_BLOCK_LEN)
        .and_then(|bytes| bytes.checked_add(HEADER_LEN))
        .ok_or_else(|| invalid("encrypted database size overflow"))
}

fn lock(file: &File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular database file"));
    }
    fs2::FileExt::try_lock_exclusive(file).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "database is already open (stop hpqld before offline maintenance)",
            )
        } else {
            error
        }
    })
}

// A process could have opened the old inode just before a restore published
// its replacement, then acquired the old lock after the restore exited.
fn check_path(path: &Path, file: &File) -> io::Result<()> {
    let path_meta = path.symlink_metadata()?;
    if !path_meta.is_file() {
        return Err(invalid(
            "database path must be a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        let held = file.metadata()?;
        if (held.dev(), held.ino()) != (path_meta.dev(), path_meta.ino()) {
            return Err(invalid("database path changed while acquiring the lock"));
        }
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

fn open_locked(path: &Path, create: bool) -> io::Result<(File, bool)> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let (file, created) = if create {
        match options.create_new(true).open(path) {
            Ok(file) => (file, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                (options.create_new(false).open(path)?, false)
            }
            Err(e) => return Err(e),
        }
    } else {
        (options.open(path)?, false)
    };
    lock(&file)?;
    check_path(path, &file)?;
    Ok((file, created))
}

/// Holds an existing database's exclusive lock across a staged replacement.
/// A damaged database may still be replaced if it has the HPQL signature.
#[derive(Debug)]
pub struct ReplacementGuard {
    file: File,
    path: PathBuf,
}

impl ReplacementGuard {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        let (mut file, _) = open_locked(path, false)?;
        let mut magic = [0; 8];
        file.read_exact(&mut magic)?;
        if &magic != HEADER_MAGIC {
            return Err(invalid("refusing to replace a non-HPQL file"));
        }
        let guard = Self {
            file,
            path: path.into(),
        };
        guard.check()?;
        Ok(guard)
    }

    pub fn check(&self) -> io::Result<()> {
        check_path(&self.path, &self.file)?;
        #[cfg(unix)]
        if self.file.metadata()?.nlink() != 1 {
            return Err(invalid("refusing to replace a hard-linked database"));
        }
        Ok(())
    }

    /// Keep a root-run recovery from changing the service account's file ownership.
    #[cfg(unix)]
    pub fn preserve_owner(&self, replacement: &File) -> io::Result<()> {
        let old = self.file.metadata()?;
        let new = replacement.metadata()?;
        if (old.uid(), old.gid()) != (new.uid(), new.gid()) {
            std::os::unix::fs::fchown(replacement, Some(old.uid()), Some(old.gid()))?;
        }
        Ok(())
    }
}

impl EncryptedFileBackend {
    /// Exclusively opens or creates an encrypted database at `path`.
    pub fn open(path: impl AsRef<Path>, master_key: &MasterKey) -> io::Result<Self> {
        let path = path.as_ref();
        let (file, created) = open_locked(path, true)?;
        let backend = Self::from_locked(file, master_key, created)?;
        #[cfg(unix)]
        if created {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            File::open(parent)?.sync_all()?;
        }
        Ok(backend)
    }

    pub(crate) fn existing(path: &Path, master_key: &MasterKey) -> io::Result<Self> {
        let (file, _) = open_locked(path, false)?;
        Self::from_locked(file, master_key, false)
    }

    pub(crate) fn initialize(file: File, master_key: &MasterKey) -> io::Result<Self> {
        lock(&file)?;
        Self::from_locked(file, master_key, true)
    }

    fn from_locked(mut file: File, master_key: &MasterKey, created: bool) -> io::Result<Self> {
        let mut phys_len = file.metadata()?.len();
        let logical_len = if created {
            if phys_len != 0 {
                return Err(invalid("expected an empty staging file"));
            }
            let mut header = [0u8; 64];
            header[..8].copy_from_slice(HEADER_MAGIC);
            file.write_all(&header)?;
            file.sync_all()?;
            phys_len = HEADER_LEN;
            0
        } else {
            let mut header = [0u8; 64];
            file.read_exact(&mut header)?;
            if &header[..8] != HEADER_MAGIC || header[16..].iter().any(|&b| b != 0) {
                return Err(invalid("invalid encrypted database header"));
            }
            let len = u64::from_le_bytes(header[8..16].try_into().unwrap());
            if len == 0 || physical_length(len)? != phys_len {
                return Err(invalid(
                    "encrypted database size mismatch or incomplete initialization",
                ));
            }
            len
        };
        Ok(Self {
            cipher: PageCipher::new(master_key),
            file,
            logical_len: AtomicU64::new(logical_len),
            phys_len: AtomicU64::new(phys_len),
            write_mu: Mutex::new(()),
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
    /// Completely wait-free and safe to run concurrently across all CPU cores.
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

    fn write_block(&self, block_id: u64, plain: &[u8; LOGICAL_BLOCK_LEN]) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt_page(block_id, plain)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let phys_offset = HEADER_LEN + block_id * PHYSICAL_BLOCK_LEN;
        self.write_all_pos(phys_offset, &sealed)?;
        let phys_end = phys_offset + PHYSICAL_BLOCK_LEN;
        self.phys_len.fetch_max(phys_end, Ordering::Release);
        Ok(())
    }
}

impl StorageBackend for EncryptedFileBackend {
    fn len(&self) -> io::Result<u64> {
        Ok(self.logical_len.load(Ordering::Acquire))
    }

    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.logical_len.load(Ordering::Acquire))
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read exceeds database length",
            ));
        }
        let phys_len = self.phys_len.load(Ordering::Acquire);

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
        let _guard = self
            .write_mu
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;

        let phys_len = physical_length(len)?;
        let old_len = self.logical_len.load(Ordering::Acquire);
        // Truncate the unused tail of a retained block too. Re-extending the
        // file must not expose bytes from before the truncation.
        if len < old_len && !len.is_multiple_of(LOGICAL_BLOCK_LEN as u64) {
            let id = len / LOGICAL_BLOCK_LEN as u64;
            let mut block =
                self.read_block_with_phys_len(self.phys_len.load(Ordering::Acquire), id)?;
            block[usize::try_from(len % LOGICAL_BLOCK_LEN as u64).unwrap()..].fill(0);
            self.write_block(id, &block)?;
        }
        self.file.set_len(phys_len)?;
        self.write_logical_len(len)?;
        self.phys_len.store(phys_len, Ordering::Release);
        self.logical_len.store(len, Ordering::Release);
        Ok(())
    }

    fn sync_data(&self, _eventual: bool) -> io::Result<()> {
        self.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let _guard = self
            .write_mu
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;

        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("write offset overflow"))?;
        physical_length(end)?;
        let mut data_pos = 0;
        let mut cursor = offset;

        while data_pos < data.len() {
            let block_id = cursor / (LOGICAL_BLOCK_LEN as u64);
            let in_block = usize::try_from(cursor % (LOGICAL_BLOCK_LEN as u64)).unwrap_or(0);
            let to_write = (data.len() - data_pos).min(LOGICAL_BLOCK_LEN - in_block);

            let mut block = if in_block == 0 && to_write == LOGICAL_BLOCK_LEN {
                [0u8; LOGICAL_BLOCK_LEN]
            } else {
                let phys_len = self.phys_len.load(Ordering::Acquire);
                self.read_block_with_phys_len(phys_len, block_id)?
            };

            block[in_block..in_block + to_write]
                .copy_from_slice(&data[data_pos..data_pos + to_write]);
            self.write_block(block_id, &block)?;

            cursor += to_write as u64;
            data_pos += to_write;
        }

        if end > self.logical_len.load(Ordering::Acquire) {
            self.write_logical_len(end)?;
            self.logical_len.store(end, Ordering::Release);
        }

        Ok(())
    }
}
