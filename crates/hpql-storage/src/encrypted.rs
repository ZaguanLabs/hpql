#![forbid(unsafe_code)]

//! Authenticated encryption-at-rest `redb::StorageBackend` using `XChaCha20-Poly1305`.
//!
//! Format `HPQLENC2` (default for all newly created and restored/compacted databases):
//! - Sector 0 (`0..4096`): static header (`HPQLENC2` magic + 128-bit random `db_id`).
//! - Sectors 1–2 (`4096..12288`) & Sectors 3–4 (`12288..20480`): **A/B ping-pong
//!   AEAD-authenticated superblock slots** holding `(generation, logical_len, block_0)`.
//!   Because `redb` stores both of its commit slots inside logical block `0`, alternating
//!   4 KiB-aligned A/B slots guarantees that a torn write or power loss during commit
//!   never corrupts the previous committed state.
//! - Data region (`20480..`): 4 KiB logical blocks `1..` encrypted with domain-separated
//!   subkeys and AAD binding `(version=2, db_id, block_id)`. Sparse extensions write
//!   authenticated encrypted zero blocks so there is no unauthenticated all-zero bypass.
//! - Crash recovery: uncommitted trailing physical blocks beyond `committed_logical_len`
//!   are truncated cleanly on open, while real truncation/tampering is rejected fail-closed.
//! - Concurrency: a 64-stripe `RwLock` array lets readers decrypt distinct blocks in
//!   parallel across all cores while preventing torn AEAD reads against concurrent writes.
//!
//! Legacy `HPQLENC1` databases remain transparently readable and writable (with striped
//! concurrency locking) and upgrade to `HPQLENC2` on `hpql compact` or `hpql restore`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use hpql_crypto::{MasterKey, NONCE_LEN, PageCipher, random_db_id};
use redb::StorageBackend;

use crate::packed::{FEATURE_BLOCK_OFFSET, HeaderFeatures};

const HEADER_MAGIC_V1: &[u8; 8] = b"HPQLENC1";
const HEADER_MAGIC_V2: &[u8; 8] = b"HPQLENC2";
const HEADER_LEN_V1: u64 = 64;
const LOGICAL_BLOCK_LEN: usize = 4096;
const TAG_LEN: usize = 16;
const PHYSICAL_BLOCK_LEN: u64 = (NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN) as u64;
const PHYSICAL_BLOCK_USIZE: usize = NONCE_LEN + LOGICAL_BLOCK_LEN + TAG_LEN;

const V2_HEADER_LEN: u64 = 4096;
const V2_SLOT_A_OFFSET: u64 = 4096;
const V2_SLOT_B_OFFSET: u64 = 12_288;
const V2_DATA_OFFSET: u64 = 20_480;
const V2_SB_PLAIN_LEN: usize = 16 + LOGICAL_BLOCK_LEN;
const V2_SB_SEALED_LEN: usize = NONCE_LEN + V2_SB_PLAIN_LEN + TAG_LEN;

const STRIPE_COUNT: usize = 64;
const V2_PAGE_DOMAIN: &[u8] = b"hpql-storage-v2-pages";
const V2_SUPERBLOCK_DOMAIN: &[u8] = b"hpql-storage-v2-superblock";
const V2_PASSPHRASE_SALT_PREFIX: &[u8] = b"HPQL-KDF1";

fn derive_passphrase_key(passphrase: &[u8], db_id: &[u8; 16]) -> io::Result<MasterKey> {
    let mut salt = [0u8; 25];
    salt[..9].copy_from_slice(V2_PASSPHRASE_SALT_PREFIX);
    salt[9..25].copy_from_slice(db_id);
    MasterKey::derive_from_passphrase(passphrase, &salt)
        .map_err(|e| io::Error::other(e.to_string()))
}

/// Returns `true` if `path` exists and begins with an HPQL encrypted header (`HPQLENC1`/`HPQLENC2`).
pub fn has_encrypted_magic(path: &Path) -> io::Result<bool> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(&magic == HEADER_MAGIC_V1 || &magic == HEADER_MAGIC_V2),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

struct SuperblockMeta {
    db_id: [u8; 16],
    features: HeaderFeatures,
    sb_cipher: PageCipher,
    active_slot: u8,
    generation: u64,
    sb_dirty: bool,
}

enum FormatState {
    V1,
    V2 {
        meta: Mutex<SuperblockMeta>,
        block_0: Box<RwLock<[u8; LOGICAL_BLOCK_LEN]>>,
    },
}

enum EncFile {
    Os(File),
    #[cfg(any(test, feature = "fault-injection"))]
    Sim(crate::fault_sim::SimFile),
}

impl EncFile {
    fn len(&self) -> io::Result<u64> {
        match self {
            Self::Os(f) => Ok(f.metadata()?.len()),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(s) => s.len(),
        }
    }

    fn read_exact_at_raw(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Os(f) => read_exact_pos_raw(f, offset, buf),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(s) => s.read_exact_at(offset, buf),
        }
    }

    fn write_all_at_raw(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Os(f) => f.write_all_at(buf, offset),
            #[cfg(not(unix))]
            Self::Os(f) => {
                let mut clone = f.try_clone()?;
                clone.seek(SeekFrom::Start(offset))?;
                clone.write_all(buf)
            }
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(s) => s.write_all_at(offset, buf),
        }
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        match self {
            Self::Os(f) => f.set_len(len),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(s) => s.set_len(len),
        }
    }

    fn sync_data(&self) -> io::Result<()> {
        match self {
            Self::Os(f) => f.sync_data(),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(s) => s.sync_data(),
        }
    }

    fn sync_all(&self) -> io::Result<()> {
        match self {
            Self::Os(f) => f.sync_all(),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(s) => s.sync_all(),
        }
    }
}

/// Encrypted file storage backend for `redb` implementing [`StorageBackend`].
pub struct EncryptedFileBackend {
    cipher: PageCipher,
    file: EncFile,
    logical_len: AtomicU64,
    phys_len: AtomicU64,
    /// Serializes concurrent writers/truncates; acquired BEFORE `block_locks`.
    write_mu: Mutex<()>,
    /// Striped locks protecting individual physical blocks against torn concurrent AEAD reads.
    block_locks: Box<[RwLock<()>]>,
    #[cfg(not(unix))]
    file_io_mu: Mutex<()>,
    io_failed: std::sync::atomic::AtomicBool,
    format: FormatState,
}

impl Drop for EncryptedFileBackend {
    fn drop(&mut self) {
        // Flush any buffered clean-close superblock update when no prior write/sync failed.
        if !self.io_failed.load(Ordering::Acquire) && matches!(self.format, FormatState::V2 { .. })
        {
            let _ = self.sync_data(false);
        }
    }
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

fn make_stripes() -> Box<[RwLock<()>]> {
    (0..STRIPE_COUNT)
        .map(|_| RwLock::new(()))
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

fn stripe_index(block_id: u64) -> usize {
    #[allow(clippy::cast_possible_truncation)]
    let idx = (block_id as usize) & (STRIPE_COUNT - 1);
    idx
}

fn physical_length_v1(logical: u64) -> io::Result<u64> {
    logical
        .div_ceil(LOGICAL_BLOCK_LEN as u64)
        .checked_mul(PHYSICAL_BLOCK_LEN)
        .and_then(|bytes| bytes.checked_add(HEADER_LEN_V1))
        .ok_or_else(|| invalid("encrypted database size overflow"))
}

fn data_blocks_v2(logical: u64) -> u64 {
    logical.div_ceil(LOGICAL_BLOCK_LEN as u64).saturating_sub(1)
}

fn physical_length_v2(logical: u64) -> io::Result<u64> {
    data_blocks_v2(logical)
        .checked_mul(PHYSICAL_BLOCK_LEN)
        .and_then(|bytes| bytes.checked_add(V2_DATA_OFFSET))
        .ok_or_else(|| invalid("encrypted database size overflow"))
}

fn superblock_aad(db_id: &[u8; 16], slot: u8) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[..11].copy_from_slice(b"HPQLENC2-SB");
    aad[11..27].copy_from_slice(db_id);
    aad[27] = slot;
    aad
}

fn superblock_aad_auth(db_id: &[u8; 16], slot: u8, features: HeaderFeatures) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[..11].copy_from_slice(b"HPQLENC2-SB");
    aad[11..27].copy_from_slice(db_id);
    aad[27] = slot;
    aad[28..32].copy_from_slice(&features.compat.to_le_bytes());
    aad[32..36].copy_from_slice(&features.ro_compat.to_le_bytes());
    aad[36..40].copy_from_slice(&features.incompat.to_le_bytes());
    aad
}

fn slot_offset(slot: u8) -> u64 {
    if slot == 0 {
        V2_SLOT_A_OFFSET
    } else {
        V2_SLOT_B_OFFSET
    }
}

fn decode_superblock(
    sb_cipher: &PageCipher,
    db_id: &[u8; 16],
    slot: u8,
    features: HeaderFeatures,
    sealed: &[u8; V2_SB_SEALED_LEN],
) -> Option<(u64, u64, [u8; LOGICAL_BLOCK_LEN])> {
    let mut plain = [0u8; V2_SB_PLAIN_LEN];
    if features.auth_header() {
        let aad = superblock_aad_auth(db_id, slot, features);
        sb_cipher
            .decrypt_authenticated_into_slice(&aad, sealed, &mut plain)
            .ok()?;
    } else {
        let aad = superblock_aad(db_id, slot);
        sb_cipher
            .decrypt_authenticated_into_slice(&aad, sealed, &mut plain)
            .ok()?;
    }
    let generation = u64::from_le_bytes(plain[0..8].try_into().ok()?);
    if generation == 0 {
        return None;
    }
    let logical_len = u64::from_le_bytes(plain[8..16].try_into().ok()?);
    let mut block_0 = [0u8; LOGICAL_BLOCK_LEN];
    block_0.copy_from_slice(&plain[16..]);
    Some((generation, logical_len, block_0))
}

fn encode_superblock(
    sb_cipher: &PageCipher,
    db_id: &[u8; 16],
    slot: u8,
    features: HeaderFeatures,
    generation: u64,
    logical_len: u64,
    block_0: &[u8; LOGICAL_BLOCK_LEN],
) -> io::Result<[u8; V2_SB_SEALED_LEN]> {
    let mut plain = [0u8; V2_SB_PLAIN_LEN];
    plain[0..8].copy_from_slice(&generation.to_le_bytes());
    plain[8..16].copy_from_slice(&logical_len.to_le_bytes());
    plain[16..].copy_from_slice(block_0);
    let mut sealed = [0u8; V2_SB_SEALED_LEN];
    if features.auth_header() {
        let aad = superblock_aad_auth(db_id, slot, features);
        sb_cipher
            .encrypt_authenticated_into_slice(&aad, &plain, &mut sealed)
            .map_err(|e| io::Error::other(e.to_string()))?;
    } else {
        let aad = superblock_aad(db_id, slot);
        sb_cipher
            .encrypt_authenticated_into_slice(&aad, &plain, &mut sealed)
            .map_err(|e| io::Error::other(e.to_string()))?;
    }
    Ok(sealed)
}

fn lock(file: &File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular database file"));
    }
    fs2::FileExt::try_lock_exclusive(file).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock
            || matches!(error.raw_os_error(), Some(32 | 33))
        {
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

fn resolve_new_file_parent(path: &Path) -> io::Result<PathBuf> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path must include a file name",
        )
    })?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(std::fs::canonicalize(parent)?.join(file_name))
}

fn resolve_storage_path(path: &Path, create: bool) -> io::Result<PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(real) => Ok(real),
        Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.file_type().is_symlink()
            {
                let mut target = std::fs::read_link(path)?;
                if !target.is_absolute() {
                    let base = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    target = base.join(target);
                }
                return resolve_new_file_parent(&target);
            }
            resolve_new_file_parent(path)
        }
        Err(e) => Err(e),
    }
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
        if &magic != HEADER_MAGIC_V1 && &magic != HEADER_MAGIC_V2 {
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
        let resolved = resolve_storage_path(path.as_ref(), true)?;
        let path = resolved.as_path();
        let (file, created) = open_locked(path, true)?;
        let backend = Self::from_locked(EncFile::Os(file), master_key, created)?;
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

    /// Exclusively opens or creates a passphrase-protected `HPQLENC2` database at `path`.
    ///
    /// Derives a per-database 256-bit key via `Argon2id` salted with the file's random 128-bit `db_id`.
    pub fn open_with_passphrase(path: impl AsRef<Path>, passphrase: &[u8]) -> io::Result<Self> {
        let resolved = resolve_storage_path(path.as_ref(), true)?;
        let path = resolved.as_path();
        let (file, created) = open_locked(path, true)?;
        let backend = Self::from_locked_passphrase(file, passphrase, created)?;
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

    pub(crate) fn existing_with_passphrase(path: &Path, passphrase: &[u8]) -> io::Result<Self> {
        let resolved = resolve_storage_path(path, false)?;
        let (file, _) = open_locked(&resolved, false)?;
        Self::from_locked_passphrase(file, passphrase, false)
    }

    pub(crate) fn existing(path: &Path, master_key: &MasterKey) -> io::Result<Self> {
        let resolved = resolve_storage_path(path, false)?;
        let (file, _) = open_locked(&resolved, false)?;
        Self::from_locked(EncFile::Os(file), master_key, false)
    }

    pub(crate) fn initialize(file: File, master_key: &MasterKey) -> io::Result<Self> {
        lock(&file)?;
        Self::from_locked(EncFile::Os(file), master_key, true)
    }

    /// Opens or creates an encrypted backend on a simulated [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_sim(
        fs: &crate::fault_sim::FaultFs,
        path: impl AsRef<Path>,
        master_key: &MasterKey,
    ) -> io::Result<Self> {
        let path = path.as_ref();
        let (sim, created) = fs.open_rw(path, true)?;
        let backend = Self::from_locked(EncFile::Sim(sim), master_key, created)?;
        if created {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs.dir_sync(parent)?;
        }
        Ok(backend)
    }

    /// Opens an existing encrypted backend on a simulated [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn existing_sim(
        fs: &crate::fault_sim::FaultFs,
        path: &Path,
        master_key: &MasterKey,
    ) -> io::Result<Self> {
        let (sim, _) = fs.open_rw(path, false)?;
        Self::from_locked(EncFile::Sim(sim), master_key, false)
    }

    fn from_locked_passphrase(file: File, passphrase: &[u8], created: bool) -> io::Result<Self> {
        let file = EncFile::Os(file);
        let phys_len = file.len()?;
        if created {
            if phys_len != 0 {
                return Err(invalid("expected an empty staging file"));
            }
            let db_id = random_db_id().map_err(|e| io::Error::other(e.to_string()))?;
            let master_key = derive_passphrase_key(passphrase, &db_id)?;
            return Self::create_v2_with_id(file, &master_key, db_id);
        }
        if phys_len < 8 {
            return Err(invalid("truncated encrypted database header"));
        }
        let mut magic = [0u8; 8];
        file.read_exact_at_raw(0, &mut magic)?;
        match &magic {
            HEADER_MAGIC_V2 => Self::open_v2_with_passphrase(file, passphrase, phys_len),
            HEADER_MAGIC_V1 => Err(invalid(
                "passphrase encryption requires HPQLENC2 format (run `hpql compact` to upgrade)",
            )),
            _ => Err(invalid("invalid encrypted database header")),
        }
    }

    fn from_locked(file: EncFile, master_key: &MasterKey, created: bool) -> io::Result<Self> {
        let phys_len = file.len()?;
        if created {
            if phys_len != 0 {
                return Err(invalid("expected an empty staging file"));
            }
            return Self::create_v2(file, master_key);
        }
        if phys_len < 8 {
            return Err(invalid("truncated encrypted database header"));
        }
        let mut magic = [0u8; 8];
        file.read_exact_at_raw(0, &mut magic)?;
        match &magic {
            HEADER_MAGIC_V2 => Self::open_v2(file, master_key, phys_len),
            HEADER_MAGIC_V1 => Self::open_v1(file, master_key, phys_len),
            _ => Err(invalid("invalid encrypted database header")),
        }
    }

    fn create_v2(file: EncFile, master_key: &MasterKey) -> io::Result<Self> {
        let db_id = random_db_id().map_err(|e| io::Error::other(e.to_string()))?;
        Self::create_v2_with_id(file, master_key, db_id)
    }

    fn create_v2_with_id(
        file: EncFile,
        master_key: &MasterKey,
        db_id: [u8; 16],
    ) -> io::Result<Self> {
        let cipher = PageCipher::new_v2(master_key, V2_PAGE_DOMAIN, db_id);
        let sb_cipher = PageCipher::new_v2(master_key, V2_SUPERBLOCK_DOMAIN, db_id);
        let block_0 = [0u8; LOGICAL_BLOCK_LEN];

        let mut prefix = vec![0u8; usize::try_from(V2_DATA_OFFSET).unwrap_or(20_480)];
        prefix[0..8].copy_from_slice(HEADER_MAGIC_V2);
        prefix[8..24].copy_from_slice(&db_id);
        let sealed_slot_a =
            encode_superblock(&sb_cipher, &db_id, 0, HeaderFeatures::ZERO, 1, 0, &block_0)?;
        let slot_a_start = usize::try_from(V2_SLOT_A_OFFSET).unwrap_or(4096);
        prefix[slot_a_start..slot_a_start + V2_SB_SEALED_LEN].copy_from_slice(&sealed_slot_a);
        file.write_all_at_raw(0, &prefix)?;
        file.sync_all()?;

        Ok(Self {
            cipher,
            file,
            logical_len: AtomicU64::new(0),
            phys_len: AtomicU64::new(V2_DATA_OFFSET),
            write_mu: Mutex::new(()),
            block_locks: make_stripes(),
            #[cfg(not(unix))]
            file_io_mu: Mutex::new(()),
            io_failed: std::sync::atomic::AtomicBool::new(false),
            format: FormatState::V2 {
                meta: Mutex::new(SuperblockMeta {
                    db_id,
                    features: HeaderFeatures::ZERO,
                    sb_cipher,
                    active_slot: 0,
                    generation: 1,
                    sb_dirty: false,
                }),
                block_0: Box::new(RwLock::new(block_0)),
            },
        })
    }

    fn read_v2_header(file: &EncFile, phys_len: u64) -> io::Result<([u8; 16], HeaderFeatures)> {
        if phys_len < V2_DATA_OFFSET {
            return Err(invalid("truncated encrypted database superblock"));
        }
        let mut header = vec![0u8; usize::try_from(V2_HEADER_LEN).unwrap_or(4096)];
        file.read_exact_at_raw(0, &mut header)?;
        if &header[0..8] != HEADER_MAGIC_V2 || header[24..28].iter().any(|&b| b != 0) {
            return Err(invalid("invalid encrypted database v2 header"));
        }
        let features = HeaderFeatures::decode_from_header(&header)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        features
            .validate_open(false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut db_id = [0u8; 16];
        db_id.copy_from_slice(&header[8..24]);
        Ok((db_id, features))
    }

    fn open_v2(file: EncFile, master_key: &MasterKey, phys_len: u64) -> io::Result<Self> {
        let (db_id, features) = Self::read_v2_header(&file, phys_len)?;
        Self::open_v2_with_key(file, master_key, db_id, features, phys_len)
    }

    fn open_v2_with_passphrase(
        file: EncFile,
        passphrase: &[u8],
        phys_len: u64,
    ) -> io::Result<Self> {
        let (db_id, features) = Self::read_v2_header(&file, phys_len)?;
        let master_key = derive_passphrase_key(passphrase, &db_id)?;
        Self::open_v2_with_key(file, &master_key, db_id, features, phys_len)
    }

    fn open_v2_with_key(
        file: EncFile,
        master_key: &MasterKey,
        db_id: [u8; 16],
        features: HeaderFeatures,
        mut phys_len: u64,
    ) -> io::Result<Self> {
        let cipher = PageCipher::new_v2(master_key, V2_PAGE_DOMAIN, db_id);
        let sb_cipher = PageCipher::new_v2(master_key, V2_SUPERBLOCK_DOMAIN, db_id);

        let mut primary_buf = [0u8; V2_SB_SEALED_LEN];
        let mut backup_buf = [0u8; V2_SB_SEALED_LEN];
        file.read_exact_at_raw(V2_SLOT_A_OFFSET, &mut primary_buf)?;
        file.read_exact_at_raw(V2_SLOT_B_OFFSET, &mut backup_buf)?;

        let primary_slot = decode_superblock(&sb_cipher, &db_id, 0, features, &primary_buf);
        let backup_slot = decode_superblock(&sb_cipher, &db_id, 1, features, &backup_buf);

        let mut candidates: Vec<(u8, u64, u64, [u8; LOGICAL_BLOCK_LEN])> = Vec::with_capacity(2);
        if let Some((ga, la, ba)) = primary_slot {
            candidates.push((0u8, ga, la, ba));
        }
        if let Some((gb, lb, bb)) = backup_slot {
            candidates.push((1u8, gb, lb, bb));
        }
        if candidates.is_empty() {
            return Err(invalid(
                "encrypted database superblock authentication failed (wrong key or corruption)",
            ));
        }
        candidates.sort_by_key(|b| std::cmp::Reverse(b.1));

        let mut chosen = None;
        let mut last_err = invalid("encrypted database size mismatch or incomplete initialization");
        for (slot, generation, logical_len, block_0) in candidates {
            if logical_len == 0 {
                last_err = invalid("encrypted database size mismatch or incomplete initialization");
                continue;
            }
            let expected_phys = physical_length_v2(logical_len)?;
            if phys_len < expected_phys {
                last_err = invalid("encrypted database truncated below committed logical length");
                continue;
            }
            chosen = Some((slot, generation, logical_len, block_0, expected_phys));
            break;
        }
        let Some((active_slot, generation, logical_len, block_0, expected_phys)) = chosen else {
            return Err(last_err);
        };
        if phys_len > expected_phys {
            // Safely reclaim uncommitted trailing physical blocks after a crash/ENOSPC.
            file.set_len(expected_phys)?;
            file.sync_data()?;
            phys_len = expected_phys;
        }

        Ok(Self {
            cipher,
            file,
            logical_len: AtomicU64::new(logical_len),
            phys_len: AtomicU64::new(phys_len),
            write_mu: Mutex::new(()),
            block_locks: make_stripes(),
            #[cfg(not(unix))]
            file_io_mu: Mutex::new(()),
            io_failed: std::sync::atomic::AtomicBool::new(false),
            format: FormatState::V2 {
                meta: Mutex::new(SuperblockMeta {
                    db_id,
                    features,
                    sb_cipher,
                    active_slot,
                    generation,
                    sb_dirty: false,
                }),
                block_0: Box::new(RwLock::new(block_0)),
            },
        })
    }

    fn open_v1(file: EncFile, master_key: &MasterKey, phys_len: u64) -> io::Result<Self> {
        if phys_len < HEADER_LEN_V1 {
            return Err(invalid("invalid encrypted database header"));
        }
        let mut header_rest = [0u8; 56];
        file.read_exact_at_raw(8, &mut header_rest)?;
        if header_rest[8..].iter().any(|&b| b != 0) {
            return Err(invalid("invalid encrypted database header"));
        }
        let len = u64::from_le_bytes(header_rest[0..8].try_into().unwrap());
        if len == 0 || physical_length_v1(len)? != phys_len {
            return Err(invalid(
                "encrypted database size mismatch or incomplete initialization",
            ));
        }
        Ok(Self {
            cipher: PageCipher::new(master_key),
            file,
            logical_len: AtomicU64::new(len),
            phys_len: AtomicU64::new(phys_len),
            write_mu: Mutex::new(()),
            block_locks: make_stripes(),
            #[cfg(not(unix))]
            file_io_mu: Mutex::new(()),
            io_failed: std::sync::atomic::AtomicBool::new(false),
            format: FormatState::V1,
        })
    }

    #[cfg(unix)]
    fn read_sealed_at(&self, phys_offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at_raw(phys_offset, buf)
    }

    #[cfg(not(unix))]
    fn read_sealed_at(&self, phys_offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let _io = self
            .file_io_mu
            .lock()
            .map_err(|_| io::Error::other("file io lock poisoned"))?;
        self.file.read_exact_at_raw(phys_offset, buf)
    }

    #[cfg(unix)]
    fn write_all_pos(&self, phys_offset: u64, buf: &[u8]) -> io::Result<()> {
        self.file.write_all_at_raw(phys_offset, buf)
    }

    #[cfg(not(unix))]
    fn write_all_pos(&self, phys_offset: u64, buf: &[u8]) -> io::Result<()> {
        let _io = self
            .file_io_mu
            .lock()
            .map_err(|_| io::Error::other("file io lock poisoned"))?;
        self.file.write_all_at_raw(phys_offset, buf)
    }

    fn write_logical_len_v1(&self, logical_len: u64) -> io::Result<()> {
        self.write_all_pos(8, &logical_len.to_le_bytes())
    }

    fn data_offset(&self, block_id: u64) -> u64 {
        match &self.format {
            FormatState::V1 => HEADER_LEN_V1 + block_id * PHYSICAL_BLOCK_LEN,
            FormatState::V2 { .. } => {
                debug_assert!(block_id >= 1);
                V2_DATA_OFFSET + (block_id - 1) * PHYSICAL_BLOCK_LEN
            }
        }
    }

    fn read_block_unlocked(
        &self,
        phys_len: u64,
        block_id: u64,
    ) -> io::Result<[u8; LOGICAL_BLOCK_LEN]> {
        if let FormatState::V2 { block_0, .. } = &self.format
            && block_id == 0
        {
            let guard = block_0
                .read()
                .map_err(|_| io::Error::other("superblock cache lock poisoned"))?;
            return Ok(*guard);
        }

        let phys_offset = self.data_offset(block_id);
        if phys_offset + PHYSICAL_BLOCK_LEN > phys_len {
            return match &self.format {
                FormatState::V1 => Ok([0u8; LOGICAL_BLOCK_LEN]),
                FormatState::V2 { .. } => Err(invalid("missing encrypted data block")),
            };
        }

        let mut sealed = [0u8; PHYSICAL_BLOCK_USIZE];
        self.read_sealed_at(phys_offset, &mut sealed)?;

        if matches!(self.format, FormatState::V1) && sealed.iter().all(|&b| b == 0) {
            return Ok([0u8; LOGICAL_BLOCK_LEN]);
        }

        let mut block = [0u8; LOGICAL_BLOCK_LEN];
        self.cipher
            .decrypt_page_into_slice(block_id, &sealed, &mut block)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(block)
    }

    fn write_data_block_locked(
        &self,
        block_id: u64,
        plain: &[u8; LOGICAL_BLOCK_LEN],
    ) -> io::Result<()> {
        let mut sealed = [0u8; PHYSICAL_BLOCK_USIZE];
        self.cipher
            .encrypt_page_into_slice(block_id, plain, &mut sealed)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let phys_offset = self.data_offset(block_id);
        let _stripe = self.block_locks[stripe_index(block_id)]
            .write()
            .map_err(|_| io::Error::other("block stripe lock poisoned"))?;
        self.write_all_pos(phys_offset, &sealed)?;
        let phys_end = phys_offset + PHYSICAL_BLOCK_LEN;
        self.phys_len.fetch_max(phys_end, Ordering::Release);
        Ok(())
    }

    fn commit_superblock_v2(
        &self,
        new_logical_len: u64,
        new_block_0: &[u8; LOGICAL_BLOCK_LEN],
    ) -> io::Result<()> {
        let FormatState::V2 { meta, block_0 } = &self.format else {
            return Ok(());
        };
        let mut meta = meta
            .lock()
            .map_err(|_| io::Error::other("superblock meta lock poisoned"))?;
        let next_slot = meta.active_slot ^ 1;
        let next_gen = meta
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("superblock generation overflow"))?;
        let sealed = encode_superblock(
            &meta.sb_cipher,
            &meta.db_id,
            next_slot,
            meta.features,
            next_gen,
            new_logical_len,
            new_block_0,
        )?;
        self.write_all_pos(slot_offset(next_slot), &sealed)?;
        meta.active_slot = next_slot;
        meta.generation = next_gen;
        meta.sb_dirty = false;
        let _stripe0 = self.block_locks[0]
            .write()
            .map_err(|_| io::Error::other("block stripe lock poisoned"))?;
        let mut cache = block_0
            .write()
            .map_err(|_| io::Error::other("superblock cache lock poisoned"))?;
        *cache = *new_block_0;
        self.logical_len.store(new_logical_len, Ordering::Release);
        Ok(())
    }

    fn stage_superblock_v2(
        &self,
        new_logical_len: u64,
        new_block_0: &[u8; LOGICAL_BLOCK_LEN],
    ) -> io::Result<()> {
        let FormatState::V2 { meta, block_0 } = &self.format else {
            return Ok(());
        };
        let mut meta = meta
            .lock()
            .map_err(|_| io::Error::other("superblock meta lock poisoned"))?;
        let _stripe0 = self.block_locks[0]
            .write()
            .map_err(|_| io::Error::other("block stripe lock poisoned"))?;
        let mut cache = block_0
            .write()
            .map_err(|_| io::Error::other("superblock cache lock poisoned"))?;
        *cache = *new_block_0;
        self.logical_len.store(new_logical_len, Ordering::Release);
        meta.sb_dirty = true;
        Ok(())
    }

    fn fill_sparse_v2(&self, up_to_block_exclusive: u64) -> io::Result<()> {
        let phys = self.phys_len.load(Ordering::Acquire);
        let allocated_data_blocks = phys.saturating_sub(V2_DATA_OFFSET) / PHYSICAL_BLOCK_LEN;
        let zero_block = [0u8; LOGICAL_BLOCK_LEN];
        for block_id in (allocated_data_blocks + 1)..up_to_block_exclusive {
            if let Err(e) = self.write_data_block_locked(block_id, &zero_block) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Ok(())
    }

    fn set_len_v2(&self, len: u64) -> io::Result<()> {
        let new_phys_len = physical_length_v2(len)?;
        let old_len = self.logical_len.load(Ordering::Acquire);
        let mut b0 = match &self.format {
            FormatState::V2 { block_0, .. } => *block_0
                .read()
                .map_err(|_| io::Error::other("superblock cache lock poisoned"))?,
            FormatState::V1 => unreachable!(),
        };

        if len < old_len {
            if !len.is_multiple_of(LOGICAL_BLOCK_LEN as u64) {
                let id = len / LOGICAL_BLOCK_LEN as u64;
                let tail = usize::try_from(len % LOGICAL_BLOCK_LEN as u64).unwrap_or(0);
                if id == 0 {
                    b0[tail..].fill(0);
                } else {
                    let mut block =
                        self.read_block_unlocked(self.phys_len.load(Ordering::Acquire), id)?;
                    block[tail..].fill(0);
                    if let Err(e) = self.write_data_block_locked(id, &block) {
                        self.io_failed.store(true, Ordering::Release);
                        return Err(e);
                    }
                }
            }
            // Flush modified tail and any pending data blocks BEFORE committing the smaller
            // superblock, then durably commit the superblock BEFORE shrinking the OS file.
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.commit_superblock_v2(len, &b0) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            let mut guards = Vec::with_capacity(STRIPE_COUNT);
            for stripe in &self.block_locks {
                guards.push(
                    stripe
                        .write()
                        .map_err(|_| io::Error::other("block stripe lock poisoned"))?,
                );
            }
            if let Err(e) = self.file.set_len(new_phys_len) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            self.phys_len.store(new_phys_len, Ordering::Release);
            drop(guards);
            let _ = self.file.sync_data();
        } else if len > old_len {
            let new_blocks = data_blocks_v2(len);
            self.fill_sparse_v2(new_blocks + 1)?;
            // Defer superblock persistence until `sync_data()` so data blocks and `i_size`
            // are synced on disk BEFORE the superblock references them!
            self.stage_superblock_v2(len, &b0)?;
        }
        Ok(())
    }

    fn stage_logical_len_v2(&self, new_logical_len: u64) -> io::Result<()> {
        let FormatState::V2 { meta, .. } = &self.format else {
            return Ok(());
        };
        let mut meta = meta
            .lock()
            .map_err(|_| io::Error::other("superblock meta lock poisoned"))?;
        self.logical_len.store(new_logical_len, Ordering::Release);
        meta.sb_dirty = true;
        Ok(())
    }

    fn write_v2(&self, offset: u64, data: &[u8], end: u64) -> io::Result<()> {
        physical_length_v2(end)?;
        let first_block = offset / (LOGICAL_BLOCK_LEN as u64);
        if first_block >= 1 {
            self.fill_sparse_v2(first_block)?;
        }

        // Only lock & copy cached `block_0` when the write actually touches logical block 0.
        let mut b0_opt: Option<[u8; LOGICAL_BLOCK_LEN]> = if first_block == 0 {
            match &self.format {
                FormatState::V2 { block_0, .. } => Some(
                    *block_0
                        .read()
                        .map_err(|_| io::Error::other("superblock cache lock poisoned"))?,
                ),
                FormatState::V1 => unreachable!(),
            }
        } else {
            None
        };
        let mut b0_dirty = false;
        let mut data_pos = 0;
        let mut cursor = offset;

        while data_pos < data.len() {
            let block_id = cursor / (LOGICAL_BLOCK_LEN as u64);
            let in_block = usize::try_from(cursor % (LOGICAL_BLOCK_LEN as u64)).unwrap_or(0);
            let to_write = (data.len() - data_pos).min(LOGICAL_BLOCK_LEN - in_block);

            if block_id == 0 {
                if let Some(ref mut b0) = b0_opt {
                    b0[in_block..in_block + to_write]
                        .copy_from_slice(&data[data_pos..data_pos + to_write]);
                    b0_dirty = true;
                }
            } else {
                let phys_len = self.phys_len.load(Ordering::Acquire);
                let phys_offset = self.data_offset(block_id);
                let mut block = if (in_block == 0 && to_write == LOGICAL_BLOCK_LEN)
                    || phys_offset + PHYSICAL_BLOCK_LEN > phys_len
                {
                    [0u8; LOGICAL_BLOCK_LEN]
                } else {
                    self.read_block_unlocked(phys_len, block_id)?
                };
                block[in_block..in_block + to_write]
                    .copy_from_slice(&data[data_pos..data_pos + to_write]);
                if let Err(e) = self.write_data_block_locked(block_id, &block) {
                    self.io_failed.store(true, Ordering::Release);
                    return Err(e);
                }
            }

            cursor += to_write as u64;
            data_pos += to_write;
        }

        let old_len = self.logical_len.load(Ordering::Acquire);
        let new_len = old_len.max(end);
        if b0_dirty {
            if let Some(ref b0) = b0_opt {
                self.stage_superblock_v2(new_len, b0)?;
            }
        } else if new_len > old_len {
            self.stage_logical_len_v2(new_len)?;
        }
        Ok(())
    }

    /// Returns the `HPQLFT01` feature flags recorded in this encrypted file's header.
    #[must_use]
    pub fn header_features(&self) -> HeaderFeatures {
        match &self.format {
            FormatState::V1 => HeaderFeatures::ZERO,
            FormatState::V2 { meta, .. } => {
                meta.lock().map_or(HeaderFeatures::ZERO, |m| m.features)
            }
        }
    }

    /// Crash-safely ensures that at least `required` feature bits are recorded in `HPQLFT01`
    /// and cryptographically bound into the `HPQLENC2` A/B superblock AEAD when `incompat != 0`.
    #[allow(clippy::too_many_lines)]
    pub fn ensure_header_features(&self, required: HeaderFeatures) -> io::Result<()> {
        let FormatState::V2 { meta, block_0 } = &self.format else {
            return Ok(());
        };
        {
            let m = meta
                .lock()
                .map_err(|_| io::Error::other("superblock meta lock poisoned"))?;
            if m.features.contains(required)
                && (m.features.incompat == 0 || m.features.auth_header())
            {
                return Ok(());
            }
        }
        let _guard = self
            .write_mu
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        let dirty = meta
            .lock()
            .map_err(|_| io::Error::other("superblock meta lock poisoned"))?
            .sb_dirty;
        if dirty {
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            let b0 = *block_0
                .read()
                .map_err(|_| io::Error::other("superblock cache lock poisoned"))?;
            let cur_len = self.logical_len.load(Ordering::Acquire);
            if let Err(e) = self.commit_superblock_v2(cur_len, &b0) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
        }

        let mut m = meta
            .lock()
            .map_err(|_| io::Error::other("superblock meta lock poisoned"))?;
        if m.features.contains(required) && (m.features.incompat == 0 || m.features.auth_header()) {
            return Ok(());
        }
        let prev_features = m.features;
        let next_features = prev_features.union_normalized(required);
        if next_features == prev_features {
            return Ok(());
        }
        let feat_block = next_features.encode_block_bytes();
        let feat_off = u64::try_from(FEATURE_BLOCK_OFFSET).unwrap_or(28);
        let aad_changed = prev_features.sb_auth_features() != next_features.sb_auth_features();
        if aad_changed {
            let b0 = *block_0
                .read()
                .map_err(|_| io::Error::other("superblock cache lock poisoned"))?;
            let cur_len = self.logical_len.load(Ordering::Acquire);
            let prev_slot = m.active_slot;
            let next_slot = prev_slot ^ 1;
            let gen1 = m
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid("superblock generation overflow"))?;
            let sealed1 = encode_superblock(
                &m.sb_cipher,
                &m.db_id,
                next_slot,
                next_features,
                gen1,
                cur_len,
                &b0,
            )?;
            if let Err(e) = self.write_all_pos(slot_offset(next_slot), &sealed1) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.write_all_pos(feat_off, &feat_block) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            let gen2 = gen1
                .checked_add(1)
                .ok_or_else(|| invalid("superblock generation overflow"))?;
            let sealed2 = encode_superblock(
                &m.sb_cipher,
                &m.db_id,
                prev_slot,
                next_features,
                gen2,
                cur_len,
                &b0,
            )?;
            if let Err(e) = self.write_all_pos(slot_offset(prev_slot), &sealed2) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            m.features = next_features;
            m.active_slot = prev_slot;
            m.generation = gen2;
            m.sb_dirty = false;
        } else {
            if let Err(e) = self.write_all_pos(feat_off, &feat_block) {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            m.features = next_features;
        }
        Ok(())
    }
}

/// Shared wrapper allowing [`crate::RedbStorage`] to retain direct access to its
/// [`EncryptedFileBackend`] for `HPQLFT01` header feature inspection and upgrades.
#[derive(Debug, Clone)]
pub(crate) struct SharedEncryptedBackend(pub(crate) Arc<EncryptedFileBackend>);

impl StorageBackend for SharedEncryptedBackend {
    fn len(&self) -> io::Result<u64> {
        self.0.len()
    }

    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.0.read(offset, len)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }

    fn sync_data(&self, eventual: bool) -> io::Result<()> {
        self.0.sync_data(eventual)
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.0.write(offset, data)
    }
}

#[cfg(unix)]
fn read_exact_pos_raw(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn read_exact_pos_raw(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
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

        let mut out = Vec::with_capacity(len);
        let mut remaining = len;
        let mut cursor = offset;

        while remaining > 0 {
            let block_id = cursor / (LOGICAL_BLOCK_LEN as u64);
            let in_block = usize::try_from(cursor % (LOGICAL_BLOCK_LEN as u64)).unwrap_or(0);
            let to_copy = remaining.min(LOGICAL_BLOCK_LEN - in_block);

            let _stripe = self.block_locks[stripe_index(block_id)]
                .read()
                .map_err(|_| io::Error::other("block stripe lock poisoned"))?;
            let phys_len = self.phys_len.load(Ordering::Acquire);
            let block = self.read_block_unlocked(phys_len, block_id)?;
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

        if matches!(self.format, FormatState::V2 { .. }) {
            return self.set_len_v2(len);
        }

        let phys_len = physical_length_v1(len)?;
        let old_len = self.logical_len.load(Ordering::Acquire);
        if len < old_len && !len.is_multiple_of(LOGICAL_BLOCK_LEN as u64) {
            let id = len / LOGICAL_BLOCK_LEN as u64;
            let mut block = self.read_block_unlocked(self.phys_len.load(Ordering::Acquire), id)?;
            block[usize::try_from(len % LOGICAL_BLOCK_LEN as u64).unwrap()..].fill(0);
            self.write_data_block_locked(id, &block)?;
        }
        let mut guards = Vec::with_capacity(STRIPE_COUNT);
        for stripe in &self.block_locks {
            guards.push(
                stripe
                    .write()
                    .map_err(|_| io::Error::other("block stripe lock poisoned"))?,
            );
        }
        self.file.set_len(phys_len)?;
        self.write_logical_len_v1(len)?;
        self.phys_len.store(phys_len, Ordering::Release);
        self.logical_len.store(len, Ordering::Release);
        drop(guards);
        Ok(())
    }

    fn sync_data(&self, _eventual: bool) -> io::Result<()> {
        let _guard = self
            .write_mu
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        if let FormatState::V2 { meta, block_0 } = &self.format {
            // Barrier 1: make all data blocks and file-size growth durable BEFORE flipping
            // the A/B superblock slot so a torn/partial write or crash can never expose a
            // superblock referencing unwritten or torn encrypted data blocks.
            if let Err(e) = self.file.sync_data() {
                self.io_failed.store(true, Ordering::Release);
                return Err(e);
            }
            let dirty = meta
                .lock()
                .map_err(|_| io::Error::other("superblock meta lock poisoned"))?
                .sb_dirty;
            if dirty {
                let b0 = *block_0
                    .read()
                    .map_err(|_| io::Error::other("superblock cache lock poisoned"))?;
                let cur_len = self.logical_len.load(Ordering::Acquire);
                if let Err(e) = self.commit_superblock_v2(cur_len, &b0) {
                    self.io_failed.store(true, Ordering::Release);
                    return Err(e);
                }
                // Barrier 2: make the newly written A/B superblock slot durable before returning.
                if let Err(e) = self.file.sync_data() {
                    self.io_failed.store(true, Ordering::Release);
                    return Err(e);
                }
            }
            return Ok(());
        }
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

        if matches!(self.format, FormatState::V2 { .. }) {
            return self.write_v2(offset, data, end);
        }

        physical_length_v1(end)?;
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
                self.read_block_unlocked(phys_len, block_id)?
            };

            block[in_block..in_block + to_write]
                .copy_from_slice(&data[data_pos..data_pos + to_write]);
            self.write_data_block_locked(block_id, &block)?;

            cursor += to_write as u64;
            data_pos += to_write;
        }

        if end > self.logical_len.load(Ordering::Acquire) {
            self.write_logical_len_v1(end)?;
            self.logical_len.store(end, Ordering::Release);
        }

        Ok(())
    }
}
