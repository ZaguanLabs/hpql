#![forbid(unsafe_code)]

//! Single-file, crash-safe, block-compressed LSM storage engine (`HPQLPK1` / `HPQLPKE1`).
//!
//! Designed for embedded and high-throughput local workloads:
//! - **Single file** with A/B ping-pong crash-safe superblocks (`4 KiB` slots).
//! - **Prefix-compressed + LZ4-compressed 8 KiB sorted data blocks** with restart-point binary search.
//! - **Per-table Bloom filters** (~10 bits/key) for O(1) negative lookups.
//! - **CRC32C checksums on every block, manifest, superblock, and WAL frame** even in unencrypted mode.
//! - **Optional `XChaCha20-Poly1305` AEAD encryption** (raw key or per-file salted `Argon2id` passphrase).
//! - **Parallel sorted bulk-load** (`bulk_put_sorted`) and low-latency append-only WAL incremental writes.
//! - **Bounded 16-shard block cache** keeping resident memory strictly capped.

mod block;
mod bloom;
mod cache;
pub mod codec;
mod segment;
pub mod zonemap;

pub use codec::{
    AlpFloatCodec, BitpackIntCodec, byte_shuffle_4, byte_shuffle_4_into, byte_unshuffle_4,
    byte_unshuffle_4_into,
};
pub use zonemap::{
    BlockReorderer, BlockZoneMap, ColZoneBounds, ColZoneSummary, FlatTableZoneMaps, PruneStats,
    ZoneMapVerdict, ZonePredicate,
};

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use hpql_core::HpqlError;
use hpql_core::budget::charge;
use hpql_crypto::{MasterKey, PageCipher, random_db_id};

use crate::transaction::{Read as TxRead, StagedTable};
use crate::{
    BatchOp, Durability, FlatChangeBatch, KvPairs, PointLookupCursor, ReadView, RowScan,
    RowVisitor, StorageEngine, Transaction,
};

use block::{
    BlockBuilder, BlockData, BlockHit, BlockStreamCursor, BlockView, CompressScratch,
    FLAG_SHUFFLE_LZ4, OUTLIER_SHRINK_TARGET, OUTLIER_SHRINK_THRESHOLD, ReusableBlockCursor,
    compress_block_into, decode_varint, encode_varint, seal_metadata_block, unseal_block,
};
use bloom::BloomFilter;
use cache::{BlockCache, RowCache};
use segment::{
    BlockRef, KeyIndexBuilder, Segment, TableEntries, TableSegment, ZONEMAP_BLOCK_V2_MAGIC,
    build_segment_direct_flat, build_segment_streaming, decode_manifest_with_footers,
    encode_manifest, encode_segment_footer, encode_segment_zonemaps_raw,
    estimate_segment_footer_len, extract_single_table_zonemaps_raw, index_segment_zonemaps,
    shortest_separator, stream_segment_footer, table_uses_bloom, table_uses_zonemap,
    target_block_bytes_for_table,
};
use zonemap::{BlockZoneMapBuilder, StreamingTableZoneMapEncoder};

const MAGIC_PLAIN: &[u8; 8] = b"HPQLPK1\0";
const MAGIC_ENC: &[u8; 8] = b"HPQLPKE1";
const WAL_MAGIC: &[u8; 4] = b"HPWL";
const WAL_MAGIC_V2: &[u8; 4] = b"HPW2";
const FEATURE_BLOCK_MAGIC: &[u8; 8] = b"HPQLFT01";
pub(crate) const FEATURE_BLOCK_OFFSET: usize = 28;
pub(crate) const FEATURE_BLOCK_END: usize = 52;

/// Bit-classed forward/backward-compatibility feature flags persisted in the database
/// file header (`HPQLFT01` block at bytes `28..52` on both `HPQLPK1`/`HPQLPKE1` and `HPQLENC2`).
///
/// - `compat`: optional features safe for older binaries to ignore on both reads and writes
///   (pre-`HPQLFT01` `v0.6.x`–`v0.7.x` binaries still reject any non-zero `28..4096`).
/// - `ro_compat`: features safe for older binaries to ignore on `read_only` opens, but rejected
///   on read-write opens to prevent silent format degradation.
/// - `incompat`: features requiring a newer binary for *both* read-only and read-write opens.
///
/// When all masks are `0` ([`HeaderFeatures::ZERO`]), bytes `28..4096` remain all zeros so files
/// remain 100% byte-compatible with pre-feature-flag `v0.6.x`–`v0.7.x` binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeaderFeatures {
    pub compat: u32,
    pub ro_compat: u32,
    pub incompat: u32,
}

impl HeaderFeatures {
    /// Default zero feature set (byte-identical to `v0.6.x`–`v0.7.x` headers).
    pub const ZERO: Self = Self {
        compat: 0,
        ro_compat: 0,
        incompat: 0,
    };

    /// `compat` bit: one or more data blocks use 4-byte shuffle+LZ4 (`FLAG_SHUFFLE_LZ4 = 0x02`).
    /// Understood by `v0.8.0+`; setting this bit prevents pre-`HPQLFT01` `v0.7.x` binaries from
    /// opening `zone_maps(false)` (`SEG_FOOTER_V1`) files and misparsing `0x02` blocks as raw.
    pub const COMPAT_SHUFFLE_LZ4: u32 = 1 << 0;

    /// `ro_compat` bit: catalog uses write-side schema invariants or metadata (`CHECK` constraints,
    /// `STORED` generated columns, non-zero `user_version`/`application_id`) that older read-only
    /// readers can safely read but older read-write binaries would violate or strip on DDL.
    pub const RO_COMPAT_SCHEMA_META: u32 = 1 << 0;

    /// `incompat` bit: superblock AAD (`HPQLPKE1` / `HPQLENC2`) and CRC32C (`HPQLPK1`)
    /// cryptographically bind all 12 bytes of `(compat, ro_compat, incompat)`, preventing
    /// header flag stripping or tampering. Automatically set whenever any `incompat` bit is active.
    pub const INCOMPAT_AUTH_HEADER: u32 = 1 << 0;

    /// `incompat` bit: one or more segments use `BlockDirectory::Contiguous64` (`dir_kind = 0x02`)
    /// for contiguous tables exceeding 4 GiB.
    pub const INCOMPAT_CONTIGUOUS64_DIR: u32 = 1 << 1;

    /// `incompat` bit: catalog uses post-`v0.8.4` / read-critical schema semantics (`COLLATE NOCASE`
    /// lowercased index keys, `WITHOUT ROWID`, `VIRTUAL` generated columns, or catalog-level
    /// `incompat_features`) that older readers would silently misinterpret.
    pub const INCOMPAT_CATALOG_SEMANTICS: u32 = 1 << 2;

    /// Bitmask of `ro_compat` features understood by this binary.
    pub const KNOWN_RO_COMPAT: u32 = Self::RO_COMPAT_SCHEMA_META;

    /// Bitmask of `incompat` features understood by this binary.
    pub const KNOWN_INCOMPAT: u32 = Self::INCOMPAT_AUTH_HEADER
        | Self::INCOMPAT_CONTIGUOUS64_DIR
        | Self::INCOMPAT_CATALOG_SEMANTICS;

    /// Returns `true` when no feature bits are set.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.compat == 0 && self.ro_compat == 0 && self.incompat == 0
    }

    /// Returns `true` when superblock AAD / CRC32C binds this feature set.
    #[must_use]
    pub const fn auth_header(self) -> bool {
        (self.incompat & Self::INCOMPAT_AUTH_HEADER) != 0
    }

    /// Returns `Some(self)` iff superblock authentication binds `(compat, ro_compat, incompat)`.
    #[must_use]
    pub(crate) const fn sb_auth_features(self) -> Option<Self> {
        if self.auth_header() { Some(self) } else { None }
    }

    /// Returns `true` when every bit set in `required` is already present in `self`.
    #[must_use]
    pub const fn contains(self, required: Self) -> bool {
        (self.compat & required.compat) == required.compat
            && (self.ro_compat & required.ro_compat) == required.ro_compat
            && (self.incompat & required.incompat) == required.incompat
    }

    /// Computes the union of `self` and `required`, automatically enabling
    /// [`Self::INCOMPAT_AUTH_HEADER`] whenever any `incompat` bit is non-zero.
    #[must_use]
    pub const fn union_normalized(self, required: Self) -> Self {
        let compat = self.compat | required.compat;
        let ro_compat = self.ro_compat | required.ro_compat;
        let mut incompat = self.incompat | required.incompat;
        if incompat != 0 {
            incompat |= Self::INCOMPAT_AUTH_HEADER;
        }
        Self {
            compat,
            ro_compat,
            incompat,
        }
    }

    /// Encodes the 24-byte `HPQLFT01` block (`28..52`), or 24 zero bytes when [`Self::is_zero`].
    #[must_use]
    pub(crate) fn encode_block_bytes(self) -> [u8; FEATURE_BLOCK_END - FEATURE_BLOCK_OFFSET] {
        let mut block = [0u8; FEATURE_BLOCK_END - FEATURE_BLOCK_OFFSET];
        if self.is_zero() {
            return block;
        }
        block[0..8].copy_from_slice(FEATURE_BLOCK_MAGIC);
        block[8..12].copy_from_slice(&self.compat.to_le_bytes());
        block[12..16].copy_from_slice(&self.ro_compat.to_le_bytes());
        block[16..20].copy_from_slice(&self.incompat.to_le_bytes());
        let crc = crc32fast::hash(&block[0..20]);
        block[20..24].copy_from_slice(&crc.to_le_bytes());
        block
    }

    /// Writes the feature block into a 4 KiB header buffer, zeroing bytes `28..` first so
    /// [`Self::ZERO`] always clears any stale `HPQLFT01` block and trailing bytes remain zero.
    pub fn encode_into_header(self, header: &mut [u8]) {
        if header.len() < FEATURE_BLOCK_END {
            return;
        }
        header[FEATURE_BLOCK_OFFSET..].fill(0);
        if self.is_zero() {
            return;
        }
        let block = self.encode_block_bytes();
        header[FEATURE_BLOCK_OFFSET..FEATURE_BLOCK_END].copy_from_slice(&block);
    }

    /// Decodes and authenticates the optional feature block from a 4 KiB file header.
    pub fn decode_from_header(header: &[u8]) -> Result<Self, HpqlError> {
        if header.len() < FEATURE_BLOCK_END {
            return Err(HpqlError::Corrupt(
                "truncated packed database header".into(),
            ));
        }
        if header[FEATURE_BLOCK_OFFSET..].iter().all(|&b| b == 0) {
            return Ok(Self::ZERO);
        }
        if &header[FEATURE_BLOCK_OFFSET..FEATURE_BLOCK_OFFSET + 8] != FEATURE_BLOCK_MAGIC {
            return Err(HpqlError::Corrupt(
                "corrupt packed database header trailing bytes".into(),
            ));
        }
        let expected_crc = u32::from_le_bytes([
            header[FEATURE_BLOCK_OFFSET + 20],
            header[FEATURE_BLOCK_OFFSET + 21],
            header[FEATURE_BLOCK_OFFSET + 22],
            header[FEATURE_BLOCK_OFFSET + 23],
        ]);
        let actual_crc = crc32fast::hash(&header[FEATURE_BLOCK_OFFSET..FEATURE_BLOCK_OFFSET + 20]);
        if actual_crc != expected_crc || header[FEATURE_BLOCK_END..].iter().any(|&b| b != 0) {
            return Err(HpqlError::Corrupt(
                "corrupt packed database feature block checksum".into(),
            ));
        }
        Ok(Self {
            compat: u32::from_le_bytes([
                header[FEATURE_BLOCK_OFFSET + 8],
                header[FEATURE_BLOCK_OFFSET + 9],
                header[FEATURE_BLOCK_OFFSET + 10],
                header[FEATURE_BLOCK_OFFSET + 11],
            ]),
            ro_compat: u32::from_le_bytes([
                header[FEATURE_BLOCK_OFFSET + 12],
                header[FEATURE_BLOCK_OFFSET + 13],
                header[FEATURE_BLOCK_OFFSET + 14],
                header[FEATURE_BLOCK_OFFSET + 15],
            ]),
            incompat: u32::from_le_bytes([
                header[FEATURE_BLOCK_OFFSET + 16],
                header[FEATURE_BLOCK_OFFSET + 17],
                header[FEATURE_BLOCK_OFFSET + 18],
                header[FEATURE_BLOCK_OFFSET + 19],
            ]),
        })
    }

    /// Validates whether this binary may safely open a file carrying these feature flags.
    pub fn validate_open(self, read_only: bool) -> Result<(), HpqlError> {
        let unknown_incompat = self.incompat & !Self::KNOWN_INCOMPAT;
        if unknown_incompat != 0 {
            return Err(HpqlError::Storage(format!(
                "database requires unsupported incompatible feature flags 0x{unknown_incompat:08x}; upgrade hpql"
            )));
        }
        let unknown_ro_compat = self.ro_compat & !Self::KNOWN_RO_COMPAT;
        if !read_only && unknown_ro_compat != 0 {
            return Err(HpqlError::Storage(format!(
                "database uses unsupported read-only-compatible feature flags 0x{unknown_ro_compat:08x}; open read-only or upgrade hpql"
            )));
        }
        Ok(())
    }
}

/// Read-only storage telemetry for a [`PackedStorage`] database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StorageStats {
    /// Current on-disk file length in bytes (`0` for in-memory databases).
    pub file_bytes: u64,
    /// Bytes occupied by live header, blocks, zone maps, segment footers, and manifest.
    pub live_bytes: u64,
    /// Reclaimable slack: superseded segments, old manifests/footers, WAL, and preallocation.
    pub dead_bytes: u64,
    /// Active WAL bytes (`wal_end - data_end`).
    pub wal_bytes: u64,
    /// Unflushed in-memory memtable bytes.
    pub mem_bytes: usize,
    /// Active immutable segment count.
    pub segment_count: usize,
    /// Number of table-segments carrying deletion tombstones.
    pub tombstone_tables: usize,
    /// Sealed bytes occupied by out-of-line zone maps across active segments.
    pub zonemap_bytes: u64,
    /// `true` if any segment uses a legacy layout (inline V1/V2 manifest or `SEG_FOOTER_V2`)
    /// or disagrees with the current `zone_maps` / header-feature setting.
    pub needs_format_upgrade: bool,
}

/// On-disk byte-range layout snapshot for deterministic fault-injection bit-flip tests.
#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Clone)]
pub struct PackedLayoutSnapshot {
    pub is_encrypted: bool,
    pub active_slot: u8,
    pub generation: u64,
    pub sb_len: usize,
    pub manifest_offset: u64,
    pub manifest_len: u64,
    pub data_end: u64,
    pub wal_start: u64,
    pub wal_end: u64,
    pub footers: Vec<(u64, u64)>,
    pub zonemaps: Vec<(u64, u64)>,
    pub data_blocks: Vec<(u64, u64)>,
}

impl StorageStats {
    /// Fraction of `file_bytes` that is dead/reclaimable (`0.0..=1.0`).
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn dead_ratio(&self) -> f64 {
        if self.file_bytes == 0 {
            0.0
        } else {
            ((self.dead_bytes as f64) / (self.file_bytes as f64)).clamp(0.0, 1.0)
        }
    }
}

/// Policy thresholds controlling [`PackedStorage::compact_if_needed`] and
/// `Database::compact_if_needed`.
///
/// Compaction runs when `force` is `true` or when any enabled trigger condition is met:
/// - **Dead-space trigger**: when *both* `min_dead_bytes` and `min_dead_ratio` are `Some`,
///   **both** must be satisfied (`dead_bytes >= min_dead_bytes && dead_ratio() >= min_dead_ratio`),
///   preventing both tiny-file thrashing and multi-thousand-x write amplification on multi-GiB
///   databases. When only one of the two is `Some`, that threshold acts independently.
/// - `max_segments`, `min_wal_bytes`, `reclaim_tombstones`, and `upgrade_format` act as
///   independent OR triggers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompactPolicy {
    /// Minimum reclaimable dead bytes before dead-space compaction runs (default: `Some(4 MiB)`).
    /// Combined with `min_dead_ratio` via `AND` when both are `Some`.
    pub min_dead_bytes: Option<u64>,
    /// Minimum reclaimable dead ratio (`0.0..=1.0`) before dead-space compaction runs
    /// (default: `Some(0.20)`). Combined with `min_dead_bytes` via `AND` when both are `Some`.
    pub min_dead_ratio: Option<f64>,
    /// Trigger if `segment_count > max_segments` (default: `Some(8)`).
    pub max_segments: Option<usize>,
    /// Trigger if `wal_bytes > 0 && wal_bytes >= min_wal_bytes` (default: `None`, since
    /// `PackedStorage` auto-flushes WAL at 16 MiB).
    pub min_wal_bytes: Option<u64>,
    /// Trigger if any table-segment carries deletion tombstones (default: `false`).
    pub reclaim_tombstones: bool,
    /// Trigger if `needs_format_upgrade` is `true` (default: `true`).
    pub upgrade_format: bool,
    /// Bypass clean-file checks and unconditionally rewrite the file (default: `false`).
    pub force: bool,
}

impl Default for CompactPolicy {
    fn default() -> Self {
        Self {
            min_dead_bytes: Some(4 * 1024 * 1024),
            min_dead_ratio: Some(0.20),
            max_segments: Some(8),
            min_wal_bytes: None,
            reclaim_tombstones: false,
            upgrade_format: true,
            force: false,
        }
    }
}

impl CompactPolicy {
    /// Returns `true` if `stats` satisfies any trigger condition configured in this policy.
    #[must_use]
    pub fn should_compact(&self, stats: &StorageStats) -> bool {
        if self.force {
            return true;
        }
        if self.upgrade_format && stats.needs_format_upgrade {
            return true;
        }
        if self.reclaim_tombstones && stats.tombstone_tables > 0 {
            return true;
        }
        if stats.dead_bytes > 0 {
            let dead_trigger = match (self.min_dead_bytes, self.min_dead_ratio) {
                (Some(min_dead), Some(min_ratio)) => {
                    stats.dead_bytes >= min_dead && stats.dead_ratio() >= min_ratio
                }
                (Some(min_dead), None) => stats.dead_bytes >= min_dead,
                (None, Some(min_ratio)) => stats.dead_ratio() >= min_ratio,
                (None, None) => false,
            };
            if dead_trigger {
                return true;
            }
        }
        if let Some(max_segs) = self.max_segments
            && stats.segment_count > max_segs
        {
            return true;
        }
        if let Some(min_wal) = self.min_wal_bytes
            && stats.wal_bytes > 0
            && stats.wal_bytes >= min_wal
        {
            return true;
        }
        false
    }
}

const HEADER_LEN: u64 = 4096;
const SLOT_A_OFFSET: u64 = 4096;
const SLOT_B_OFFSET: u64 = 8192;
const DATA_START_OFFSET: u64 = 12_288;
const SB_PLAIN_LEN: usize = 48;
const SB_PLAIN_SEALED_LEN: usize = 4 + SB_PLAIN_LEN;
const SB_ENC_SEALED_LEN: usize = hpql_crypto::NONCE_LEN + SB_PLAIN_LEN + 16;

const DEFAULT_BLOCK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MEM_FLUSH_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on uncheckpointed WAL bytes before forcing a memtable flush, even when
/// hot-key in-place overwrites keep distinct `mem_bytes` below `DEFAULT_MEM_FLUSH_BYTES`.
const DEFAULT_WAL_FLUSH_BYTES: u64 = 16 * 1024 * 1024;
/// Default ceiling before automatic size-tiered L0→L1 minor compaction triggers on file-backed stores.
const DEFAULT_MINOR_COMPACT_SEGMENTS: usize = 32;
/// Maximum number of segments merged in a single minor-compaction pass.
const MAX_MINOR_COMPACT_RUN: usize = 32;
/// Minimum file size before space-amplification (>1.5x live bytes) triggers full in-place reclamation.
const FULL_RECLAIM_MIN_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum dead (WAL + superseded segment) bytes before OLTP auto-reclaim runs when >= 3 segments exist.
const DEFAULT_DEAD_RECLAIM_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum retained capacity of the reusable WAL frame scratch buffer between commits.
const MAX_RETAINED_WAL_BUF_CAP: usize = 256 * 1024;
/// Progressive WAL preallocation chunks for file-backed `Durability::Full` stores so hot
/// OLTP `fdatasync` commits overwrite already-allocated extents without inode size updates.
const WAL_PREALLOC_SMALL: u64 = 64 * 1024;
const WAL_PREALLOC_MEDIUM: u64 = 256 * 1024;
const WAL_PREALLOC_MAX: u64 = 1024 * 1024;
const WAL_PREALLOC_ALIGN: u64 = 4096;
static WAL_ZERO_CHUNK: [u8; 65_536] = [0u8; 65_536];

const PAGE_DOMAIN: &[u8] = b"hpql-packed-v1-blocks";
const SB_DOMAIN: &[u8] = b"hpql-packed-v1-superblock";
const PASSPHRASE_SALT_PREFIX: &[u8] = b"HPQL-KDF1";

/// Inspects an existing file's magic header to identify `PackedStorage` files.
///
/// Returns `Ok(None)` if the file does not exist or is not a `PackedStorage` file,
/// `Ok(Some(false))` for unencrypted `HPQLPK1`, and `Ok(Some(true))` for encrypted `HPQLPKE1`.
pub fn inspect_packed_magic(path: &Path) -> io::Result<Option<bool>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => {
            if &magic == MAGIC_PLAIN {
                Ok(Some(false))
            } else if &magic == MAGIC_ENC {
                Ok(Some(true))
            } else {
                Ok(None)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

fn derive_passphrase_key(passphrase: &[u8], db_id: &[u8; 16]) -> io::Result<MasterKey> {
    let mut salt = [0u8; 25];
    salt[..9].copy_from_slice(PASSPHRASE_SALT_PREFIX);
    salt[9..25].copy_from_slice(db_id);
    MasterKey::derive_from_passphrase(passphrase, &salt)
        .map_err(|e| io::Error::other(e.to_string()))
}

#[derive(Clone, Copy)]
enum KeySource<'a> {
    None,
    Key(&'a MasterKey),
    Passphrase(&'a [u8]),
}

impl KeySource<'_> {
    fn is_encrypted(&self) -> bool {
        !matches!(self, Self::None)
    }

    fn resolve_ciphers(&self, db_id: [u8; 16]) -> io::Result<Option<(PageCipher, PageCipher)>> {
        match self {
            Self::None => Ok(None),
            Self::Key(key) => Ok(Some((
                PageCipher::new_v2(key, PAGE_DOMAIN, db_id),
                PageCipher::new_v2(key, SB_DOMAIN, db_id),
            ))),
            Self::Passphrase(pass) => {
                let key = derive_passphrase_key(pass, &db_id)?;
                Ok(Some((
                    PageCipher::new_v2(&key, PAGE_DOMAIN, db_id),
                    PageCipher::new_v2(&key, SB_DOMAIN, db_id),
                )))
            }
        }
    }
}

type MemPrefixEntries = Vec<(Vec<u8>, Option<Vec<u8>>)>;

struct StorageView {
    store: Arc<BackingStore>,
    segments: SegmentList,
    read_seq: u64,
    flush_gen: u64,
    file_epoch: u64,
    active_views: Option<Arc<AtomicUsize>>,
    reap_inner: Option<Weak<PackedInner>>,
}

impl Drop for StorageView {
    fn drop(&mut self) {
        if let Some(counter) = &self.active_views {
            let prev = counter.fetch_sub(1, Ordering::AcqRel);
            if prev == 1
                && let Some(weak) = &self.reap_inner
                && let Some(inner) = weak.upgrade()
                && inner.has_frozen_mems.load(Ordering::Acquire)
            {
                inner.try_reap_frozen_mems();
            }
        }
    }
}

enum DataSegPlan<'a> {
    Empty,
    Single(&'a TableSegment),
    /// Strictly disjoint, tombstone-free segments sorted by `first_key_0`.
    DisjointSorted(Vec<&'a TableSegment>),
    /// Potentially overlapping segments ordered newest-to-oldest.
    OverlappingRev(Vec<&'a TableSegment>),
}

struct DataLookupCtx<'a> {
    view: &'a StorageView,
    data_table: &'a str,
    plan: DataSegPlan<'a>,
    has_mem_data: bool,
    last_block: Option<(usize, usize, Arc<BlockData>)>,
    scratch_cursor: Option<ReusableBlockCursor>,
    scratch_block_id: Option<(usize, usize)>,
    table_exceeds_cache: bool,
    cache_hits: u32,
    cache_misses: u32,
}

impl<'a> DataLookupCtx<'a> {
    fn new(
        view: &'a StorageView,
        data_table: &'a str,
        is_index: bool,
        has_mem_data: bool,
        cache_limit: usize,
    ) -> Self {
        let mut total_blocks = 0usize;
        let plan = if is_index {
            let mut present: Vec<&'a TableSegment> = Vec::new();
            for seg in view.segments.iter() {
                if let Some(tbl) = seg.tables.get(data_table)
                    && !tbl.is_empty()
                {
                    total_blocks = total_blocks.saturating_add(tbl.num_blocks());
                    present.push(tbl);
                }
            }
            match present.len() {
                0 => DataSegPlan::Empty,
                1 => DataSegPlan::Single(present[0]),
                _ => {
                    if present.iter().all(|t| !t.has_tombstones) {
                        let mut sorted = present.clone();
                        sorted.sort_by(|a, b| a.first_key_0().cmp(b.first_key_0()));
                        if sorted
                            .windows(2)
                            .all(|w| w[0].table_last_key() < w[1].first_key_0())
                        {
                            DataSegPlan::DisjointSorted(sorted)
                        } else {
                            present.reverse();
                            DataSegPlan::OverlappingRev(present)
                        }
                    } else {
                        present.reverse();
                        DataSegPlan::OverlappingRev(present)
                    }
                }
            }
        } else {
            DataSegPlan::Empty
        };
        let table_exceeds_cache =
            cache_limit == 0 || total_blocks.saturating_mul(8 * 1024) > cache_limit;
        Self {
            view,
            data_table,
            plan,
            has_mem_data,
            last_block: None,
            scratch_cursor: None,
            scratch_block_id: None,
            table_exceeds_cache,
            cache_hits: 0,
            cache_misses: 0,
        }
    }
}

/// Zero-allocation binary index heap for K-way streaming scans (`kway_stream_entries`).
/// Compares `sources[i].current_key()` in place (higher `rank` wins on equal keys).
struct KWayIndexHeap {
    nodes: Vec<usize>,
    reverse: bool,
}

impl KWayIndexHeap {
    fn with_capacity(cap: usize, reverse: bool) -> Self {
        Self {
            nodes: Vec::with_capacity(cap),
            reverse,
        }
    }

    #[inline]
    fn is_better(&self, a: usize, b: usize, sources: &[KWaySource<'_>]) -> bool {
        let ka = sources[a].current_key().unwrap_or(&[]);
        let kb = sources[b].current_key().unwrap_or(&[]);
        let ord = if self.reverse { kb.cmp(ka) } else { ka.cmp(kb) };
        match ord {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => sources[a].rank() > sources[b].rank(),
        }
    }

    fn push(&mut self, idx: usize, sources: &[KWaySource<'_>]) {
        let mut pos = self.nodes.len();
        self.nodes.push(idx);
        while pos > 0 {
            let parent = (pos - 1) / 2;
            if self.is_better(self.nodes[pos], self.nodes[parent], sources) {
                self.nodes.swap(pos, parent);
                pos = parent;
            } else {
                break;
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<usize> {
        self.nodes.first().copied()
    }

    fn pop(&mut self, sources: &[KWaySource<'_>]) -> Option<usize> {
        if self.nodes.is_empty() {
            return None;
        }
        let top = self.nodes.swap_remove(0);
        let len = self.nodes.len();
        let mut pos = 0;
        loop {
            let left = 2 * pos + 1;
            let right = left + 1;
            let mut best = pos;
            if left < len && self.is_better(self.nodes[left], self.nodes[best], sources) {
                best = left;
            }
            if right < len && self.is_better(self.nodes[right], self.nodes[best], sources) {
                best = right;
            }
            if best == pos {
                break;
            }
            self.nodes.swap(pos, best);
            pos = best;
        }
        Some(top)
    }
}

enum KWaySource<'a> {
    SegForward {
        tbl: &'a TableSegment,
        next_block: usize,
        end_block: usize,
        cursor: Option<Box<BlockStreamCursor>>,
        rank: usize,
    },
    SegReverse {
        tbl: &'a TableSegment,
        next_block: usize,
        start_block: usize,
        entries: MemPrefixEntries,
        rank: usize,
    },
    MemForward {
        entries: MemPrefixEntries,
        idx: usize,
    },
    MemReverse {
        entries: MemPrefixEntries,
    },
}

impl KWaySource<'_> {
    #[inline]
    fn rank(&self) -> usize {
        match self {
            Self::SegForward { rank, .. } | Self::SegReverse { rank, .. } => *rank,
            Self::MemForward { .. } | Self::MemReverse { .. } => usize::MAX,
        }
    }

    #[inline]
    fn current_key(&self) -> Option<&[u8]> {
        match self {
            Self::SegForward { cursor, .. } => cursor
                .as_deref()
                .filter(|c| c.is_valid())
                .map(BlockStreamCursor::key),
            Self::SegReverse { entries, .. } | Self::MemReverse { entries } => {
                entries.last().map(|(k, _)| k.as_slice())
            }
            Self::MemForward { entries, idx } => entries.get(*idx).map(|(k, _)| k.as_slice()),
        }
    }

    #[inline]
    fn current_val(&self) -> Option<&[u8]> {
        match self {
            Self::SegForward { cursor, .. } => cursor.as_deref().and_then(BlockStreamCursor::val),
            Self::SegReverse { entries, .. } | Self::MemReverse { entries } => {
                entries.last().and_then(|(_, v)| v.as_deref())
            }
            Self::MemForward { entries, idx } => entries.get(*idx).and_then(|(_, v)| v.as_deref()),
        }
    }

    fn init(
        &mut self,
        inner: &PackedInner,
        view: &StorageView,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        prefix: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        match self {
            Self::SegForward {
                tbl,
                next_block,
                end_block,
                cursor,
                ..
            } => {
                while *next_block < *end_block {
                    let block = inner.load_block(
                        &view.store,
                        view.file_epoch,
                        tbl.block_ref(*next_block),
                    )?;
                    *next_block += 1;
                    let c = BlockStreamCursor::seek(block, start_key, end_key, prefix)?;
                    if c.is_valid() {
                        *cursor = Some(Box::new(c));
                        return Ok(true);
                    }
                }
                *cursor = None;
                Ok(false)
            }
            Self::SegReverse {
                tbl,
                next_block,
                start_block,
                entries,
                ..
            } => {
                while entries.is_empty() && *next_block > *start_block {
                    *next_block -= 1;
                    let block = inner.load_block(
                        &view.store,
                        view.file_epoch,
                        tbl.block_ref(*next_block),
                    )?;
                    *entries = match prefix {
                        Some(p) => block.collect_prefix(p)?,
                        None => block.collect_range(start_key, end_key)?,
                    };
                }
                Ok(!entries.is_empty())
            }
            Self::MemForward { entries, idx } => Ok(*idx < entries.len()),
            Self::MemReverse { entries } => Ok(!entries.is_empty()),
        }
    }

    fn advance(
        &mut self,
        inner: &PackedInner,
        view: &StorageView,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        prefix: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        match self {
            Self::SegForward {
                tbl,
                next_block,
                end_block,
                cursor,
                ..
            } => {
                if let Some(c) = cursor
                    && c.advance(end_key, prefix)?
                {
                    return Ok(true);
                }
                while *next_block < *end_block {
                    let block = inner.load_block(
                        &view.store,
                        view.file_epoch,
                        tbl.block_ref(*next_block),
                    )?;
                    *next_block += 1;
                    let c = BlockStreamCursor::seek(block, start_key, end_key, prefix)?;
                    if c.is_valid() {
                        *cursor = Some(Box::new(c));
                        return Ok(true);
                    }
                }
                *cursor = None;
                Ok(false)
            }
            Self::SegReverse {
                tbl,
                next_block,
                start_block,
                entries,
                ..
            } => {
                entries.pop();
                while entries.is_empty() && *next_block > *start_block {
                    *next_block -= 1;
                    let block = inner.load_block(
                        &view.store,
                        view.file_epoch,
                        tbl.block_ref(*next_block),
                    )?;
                    *entries = match prefix {
                        Some(p) => block.collect_prefix(p)?,
                        None => block.collect_range(start_key, end_key)?,
                    };
                }
                Ok(!entries.is_empty())
            }
            Self::MemForward { entries, idx } => {
                *idx += 1;
                Ok(*idx < entries.len())
            }
            Self::MemReverse { entries } => {
                entries.pop();
                Ok(!entries.is_empty())
            }
        }
    }
}

enum BackingStore {
    File {
        file: File,
        #[cfg(not(unix))]
        io_mu: Mutex<()>,
    },
    Memory(RwLock<Vec<u8>>),
    #[cfg(any(test, feature = "fault-injection"))]
    Sim(crate::fault_sim::SimFile),
}

impl std::fmt::Debug for BackingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File { .. } => f.write_str("BackingStore::File"),
            Self::Memory(_) => f.write_str("BackingStore::Memory"),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(_) => f.write_str("BackingStore::Sim"),
        }
    }
}

impl BackingStore {
    #[inline]
    const fn is_file(&self) -> bool {
        match self {
            Self::File { .. } => true,
            Self::Memory(_) => false,
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(_) => true,
        }
    }

    /// Extends a file-backed store from `start` to `end` with real zeroed blocks and syncs
    /// extent/size metadata once so subsequent WAL appends avoid per-commit `i_size` updates.
    fn preallocate_zero_range(&self, start: u64, end: u64) -> io::Result<()> {
        if !self.is_file() || end <= start {
            return Ok(());
        }
        let mut cursor = start;
        while cursor < end {
            let chunk = usize::try_from((end - cursor).min(WAL_ZERO_CHUNK.len() as u64))
                .unwrap_or(WAL_ZERO_CHUNK.len());
            self.write_all_at(cursor, &WAL_ZERO_CHUNK[..chunk])?;
            cursor += chunk as u64;
        }
        self.sync_all()
    }

    fn len(&self) -> io::Result<u64> {
        match self {
            Self::File { file, .. } => Ok(file.metadata()?.len()),
            Self::Memory(buf) => Ok(buf
                .read()
                .map_err(|_| io::Error::other("memory store lock poisoned"))?
                .len() as u64),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => sim.len(),
        }
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::File { file } => file.read_exact_at(buf, offset),
            #[cfg(not(unix))]
            Self::File { file, io_mu } => {
                let _g = io_mu
                    .lock()
                    .map_err(|_| io::Error::other("file io lock poisoned"))?;
                let mut f = file.try_clone()?;
                f.seek(SeekFrom::Start(offset))?;
                f.read_exact(buf)
            }
            Self::Memory(mem) => {
                let guard = mem
                    .read()
                    .map_err(|_| io::Error::other("memory store lock poisoned"))?;
                let start = usize::try_from(offset)
                    .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "offset overflow"))?;
                let end = start
                    .checked_add(buf.len())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "len overflow"))?;
                if end > guard.len() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
                }
                buf.copy_from_slice(&guard[start..end]);
                Ok(())
            }
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => sim.read_exact_at(offset, buf),
        }
    }

    fn write_all_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::File { file } => file.write_all_at(data, offset),
            #[cfg(not(unix))]
            Self::File { file, io_mu } => {
                let _g = io_mu
                    .lock()
                    .map_err(|_| io::Error::other("file io lock poisoned"))?;
                let mut f = file.try_clone()?;
                f.seek(SeekFrom::Start(offset))?;
                f.write_all(data)
            }
            Self::Memory(mem) => {
                let mut guard = mem
                    .write()
                    .map_err(|_| io::Error::other("memory store lock poisoned"))?;
                let start = usize::try_from(offset)
                    .map_err(|_| io::Error::other("memory offset overflow"))?;
                let end = start
                    .checked_add(data.len())
                    .ok_or_else(|| io::Error::other("memory len overflow"))?;
                if end > guard.len() {
                    guard.resize(end, 0);
                }
                guard[start..end].copy_from_slice(data);
                Ok(())
            }
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => sim.write_all_at(offset, data),
        }
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.set_len(len),
            Self::Memory(mem) => {
                let mut guard = mem
                    .write()
                    .map_err(|_| io::Error::other("memory store lock poisoned"))?;
                let new_len =
                    usize::try_from(len).map_err(|_| io::Error::other("memory len overflow"))?;
                guard.resize(new_len, 0);
                Ok(())
            }
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => sim.set_len(len),
        }
    }

    fn sync_data(&self) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.sync_data(),
            Self::Memory(_) => Ok(()),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => sim.sync_data(),
        }
    }

    fn sync_all(&self) -> io::Result<()> {
        match self {
            Self::File { file, .. } => file.sync_all(),
            Self::Memory(_) => Ok(()),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => sim.sync_all(),
        }
    }

    #[cfg(unix)]
    fn file_identity(&self) -> io::Result<Option<(u64, u64)>> {
        match self {
            Self::File { file, .. } => {
                let m = file.metadata()?;
                Ok(Some((m.dev(), m.ino())))
            }
            Self::Memory(_) => Ok(None),
            #[cfg(any(test, feature = "fault-injection"))]
            Self::Sim(sim) => Ok(Some((0, sim.inode_id()))),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Superblock {
    generation: u64,
    manifest_offset: u64,
    manifest_len: u32,
    next_seg_id: u32,
    data_end: u64,
    wal_start: u64,
    commit_seq: u64,
}

impl Superblock {
    fn encode_plain(&self) -> [u8; SB_PLAIN_LEN] {
        let mut out = [0u8; SB_PLAIN_LEN];
        out[0..8].copy_from_slice(&self.generation.to_le_bytes());
        out[8..16].copy_from_slice(&self.manifest_offset.to_le_bytes());
        out[16..20].copy_from_slice(&self.manifest_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.next_seg_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.data_end.to_le_bytes());
        out[32..40].copy_from_slice(&self.wal_start.to_le_bytes());
        out[40..48].copy_from_slice(&self.commit_seq.to_le_bytes());
        out
    }

    fn decode_plain(buf: &[u8]) -> Option<Self> {
        if buf.len() != SB_PLAIN_LEN {
            return None;
        }
        let generation = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        if generation == 0 {
            return None;
        }
        Some(Self {
            generation,
            manifest_offset: u64::from_le_bytes(buf[8..16].try_into().ok()?),
            manifest_len: u32::from_le_bytes(buf[16..20].try_into().ok()?),
            next_seg_id: u32::from_le_bytes(buf[20..24].try_into().ok()?),
            data_end: u64::from_le_bytes(buf[24..32].try_into().ok()?),
            wal_start: u64::from_le_bytes(buf[32..40].try_into().ok()?),
            commit_seq: u64::from_le_bytes(buf[40..48].try_into().ok()?),
        })
    }
}

fn sb_aad(db_id: &[u8; 16], slot: u8) -> [u8; 28] {
    let mut aad = [0u8; 28];
    aad[..11].copy_from_slice(b"HPQLPKE1-SB");
    aad[11..27].copy_from_slice(db_id);
    aad[27] = slot;
    aad
}

fn sb_aad_auth(db_id: &[u8; 16], slot: u8, features: HeaderFeatures) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[..11].copy_from_slice(b"HPQLPKE1-SB");
    aad[11..27].copy_from_slice(db_id);
    aad[27] = slot;
    aad[28..32].copy_from_slice(&features.compat.to_le_bytes());
    aad[32..36].copy_from_slice(&features.ro_compat.to_le_bytes());
    aad[36..40].copy_from_slice(&features.incompat.to_le_bytes());
    aad
}

fn seal_superblock(
    sb: &Superblock,
    db_id: &[u8; 16],
    slot: u8,
    features: HeaderFeatures,
    sb_cipher: Option<&PageCipher>,
) -> Result<Vec<u8>, HpqlError> {
    let plain = sb.encode_plain();
    if let Some(c) = sb_cipher {
        if features.auth_header() {
            let aad = sb_aad_auth(db_id, slot, features);
            c.encrypt_authenticated(&aad, &plain)
        } else {
            let aad = sb_aad(db_id, slot);
            c.encrypt_authenticated(&aad, &plain)
        }
    } else {
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(b"HPQLPK1-SB");
        hasher.update(db_id);
        hasher.update(&[slot]);
        if features.auth_header() {
            hasher.update(&features.compat.to_le_bytes());
            hasher.update(&features.ro_compat.to_le_bytes());
            hasher.update(&features.incompat.to_le_bytes());
        }
        hasher.update(&plain);
        let crc = hasher.finalize();
        let mut out = Vec::with_capacity(SB_PLAIN_SEALED_LEN);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&plain);
        Ok(out)
    }
}

fn unseal_superblock(
    sealed: &[u8],
    db_id: &[u8; 16],
    slot: u8,
    features: HeaderFeatures,
    sb_cipher: Option<&PageCipher>,
) -> Option<Superblock> {
    if let Some(c) = sb_cipher {
        let plain = if features.auth_header() {
            let aad = sb_aad_auth(db_id, slot, features);
            c.decrypt_authenticated(&aad, sealed).ok()?
        } else {
            let aad = sb_aad(db_id, slot);
            c.decrypt_authenticated(&aad, sealed).ok()?
        };
        Superblock::decode_plain(&plain)
    } else {
        if sealed.len() != SB_PLAIN_SEALED_LEN {
            return None;
        }
        let expected_crc = u32::from_le_bytes(sealed[0..4].try_into().ok()?);
        let plain = &sealed[4..];
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(b"HPQLPK1-SB");
        hasher.update(db_id);
        hasher.update(&[slot]);
        if features.auth_header() {
            hasher.update(&features.compat.to_le_bytes());
            hasher.update(&features.ro_compat.to_le_bytes());
            hasher.update(&features.incompat.to_le_bytes());
        }
        hasher.update(plain);
        if hasher.finalize() != expected_crc {
            return None;
        }
        Superblock::decode_plain(plain)
    }
}

/// Computes the full `HeaderFeatures` required by `cur_features` plus all active `segments`.
fn required_storage_features(
    cur_features: HeaderFeatures,
    segments: &[Arc<Segment>],
) -> HeaderFeatures {
    let mut req = HeaderFeatures::ZERO;
    for seg in segments {
        if seg.uses_contiguous64() {
            req.incompat |= HeaderFeatures::INCOMPAT_CONTIGUOUS64_DIR;
        }
        if seg.uses_shuffle_lz4 {
            req.compat |= HeaderFeatures::COMPAT_SHUFFLE_LZ4;
        }
    }
    if cur_features.contains(req) && (cur_features.incompat == 0 || cur_features.auth_header()) {
        cur_features
    } else {
        cur_features.union_normalized(req)
    }
}

fn slot_offset(slot: u8) -> u64 {
    if slot == 0 {
        SLOT_A_OFFSET
    } else {
        SLOT_B_OFFSET
    }
}

/// Windows sharing mask (`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`)
/// so concurrent lock-free readers and `compact_in_place` renames never hit sharing violations.
#[cfg(windows)]
const WINDOWS_SHARE_ALL: u32 = 0x7;

fn map_lock_error(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::WouldBlock || matches!(e.raw_os_error(), Some(32 | 33)) {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "database is already open in another process",
        )
    } else {
        e
    }
}

#[cfg(windows)]
fn sibling_lock_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map_or_else(|| "db".into(), std::ffi::OsStr::to_os_string);
    name.push(".lock");
    path.with_file_name(name)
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

/// Safely resolves symlinks on a database path to its canonical target path before opening
/// with `O_NOFOLLOW`, preserving TOCTOU and regular-file checks on the resolved target.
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

fn open_locked(path: &Path, create: bool) -> io::Result<(File, bool, Option<File>)> {
    #[cfg(windows)]
    let lock_file = {
        if !create && !path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "database file does not exist",
            ));
        }
        let lock_path = sibling_lock_path(path);
        let lf = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .share_mode(WINDOWS_SHARE_ALL)
            .open(&lock_path)
            .map_err(map_lock_error)?;
        fs2::FileExt::try_lock_exclusive(&lf).map_err(map_lock_error)?;
        Some(lf)
    };
    #[cfg(not(windows))]
    let lock_file: Option<File> = None;

    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.share_mode(WINDOWS_SHARE_ALL);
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
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular database file",
        ));
    }
    // On Unix, flock() is advisory so locking the DB file itself never blocks lock-free
    // read-only readers. On Windows, LockFileEx is mandatory so the exclusive lock is
    // held on the sibling `<path>.lock` file above instead of the DB data file.
    #[cfg(not(windows))]
    fs2::FileExt::try_lock_exclusive(&file).map_err(map_lock_error)?;
    let path_meta = path.symlink_metadata()?;
    if !path_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "database path must be a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        let held = file.metadata()?;
        if (held.dev(), held.ino()) != (path_meta.dev(), path_meta.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "database path changed while acquiring lock",
            ));
        }
    }
    Ok((file, created, lock_file))
}

fn open_compact_temp(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(WINDOWS_SHARE_ALL)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        open_locked(path, true).map(|(file, _, _)| file)
    }
}

fn open_read_only_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.share_mode(WINDOWS_SHARE_ALL);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular database file",
        ));
    }
    let path_meta = path.symlink_metadata()?;
    if !path_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "database path must be a regular file, not a symlink",
        ));
    }
    Ok(file)
}

/// Versioned in-memory write buffer (`table -> key -> [(commit_seq, Option<value>)]`).
pub(crate) type OptionalEntries = Vec<(Vec<u8>, Option<Vec<u8>>)>;
pub(crate) type TableEntriesInput = Vec<(String, TableEntries)>;
type SegmentList = Arc<Vec<Arc<Segment>>>;

/// Owned lookup outcome allowing `PackedInner::state` read locks to be released before
/// invoking caller `visitor` closures (zero row byte copy via `Arc<[u8]>`).
enum OwnedBlockHit {
    Value(Arc<[u8]>),
    Tombstone,
    Missing,
}

/// Compact MVCC version list avoiding a separate heap `Vec` allocation in the 99.9% single-version case.
#[derive(Debug, Clone)]
enum MemVersions {
    Single(u64, Option<Arc<[u8]>>),
    Multi(Vec<(u64, Option<Arc<[u8]>>)>),
}

impl MemVersions {
    #[inline]
    fn get_at(&self, read_seq: u64) -> BlockHit<'_> {
        match self {
            Self::Single(seq, val) => {
                if *seq <= read_seq {
                    match val.as_deref() {
                        Some(v) => BlockHit::Value(v),
                        None => BlockHit::Tombstone,
                    }
                } else {
                    BlockHit::Missing
                }
            }
            Self::Multi(versions) => {
                let idx = versions.partition_point(|(seq, _)| *seq <= read_seq);
                if idx == 0 {
                    return BlockHit::Missing;
                }
                match versions[idx - 1].1.as_deref() {
                    Some(v) => BlockHit::Value(v),
                    None => BlockHit::Tombstone,
                }
            }
        }
    }

    #[inline]
    fn get_at_owned(&self, read_seq: u64) -> OwnedBlockHit {
        match self {
            Self::Single(seq, val) => {
                if *seq <= read_seq {
                    match val {
                        Some(v) => OwnedBlockHit::Value(Arc::clone(v)),
                        None => OwnedBlockHit::Tombstone,
                    }
                } else {
                    OwnedBlockHit::Missing
                }
            }
            Self::Multi(versions) => {
                let idx = versions.partition_point(|(seq, _)| *seq <= read_seq);
                if idx == 0 {
                    return OwnedBlockHit::Missing;
                }
                match &versions[idx - 1].1 {
                    Some(v) => OwnedBlockHit::Value(Arc::clone(v)),
                    None => OwnedBlockHit::Tombstone,
                }
            }
        }
    }

    #[inline]
    fn latest(&self) -> Option<&[u8]> {
        match self {
            Self::Single(_, val) => val.as_deref(),
            Self::Multi(versions) => versions.last().and_then(|(_, v)| v.as_deref()),
        }
    }

    fn push(&mut self, seq: u64, val: Option<Arc<[u8]>>) {
        match self {
            Self::Single(s, v) => {
                if *s == seq {
                    *v = val;
                } else {
                    let prev = (*s, v.take());
                    *self = Self::Multi(vec![prev, (seq, val)]);
                }
            }
            Self::Multi(versions) => {
                if let Some(last) = versions.last_mut()
                    && last.0 == seq
                {
                    last.1 = val;
                } else {
                    versions.push((seq, val));
                }
            }
        }
    }

    fn overwrite_single(&mut self, seq: u64, val: Option<Arc<[u8]>>) {
        *self = Self::Single(seq, val);
    }

    /// Overwrites all historical versions with a single latest version and returns the
    /// previously accounted value/version bytes (excluding the single key's base `key.len() + 32`).
    fn overwrite_single_returning_old_bytes(&mut self, seq: u64, val: Option<Arc<[u8]>>) -> usize {
        let old_bytes = match self {
            Self::Single(_, old) => old.as_ref().map_or(0, |b| b.len()),
            Self::Multi(versions) => {
                let vals: usize = versions
                    .iter()
                    .map(|(_, v)| v.as_ref().map_or(0, |b| b.len()))
                    .sum();
                vals.saturating_add(versions.len().saturating_sub(1).saturating_mul(32))
            }
        };
        *self = Self::Single(seq, val);
        old_bytes
    }
}

type VersionedTable = BTreeMap<Box<[u8]>, MemVersions>;
type MemTables = HashMap<String, VersionedTable>;
type WalOp = (String, Vec<u8>, Option<Vec<u8>>);

/// Flushed memtable retained exclusively for older MVCC snapshots (`view.flush_gen < flush_gen`)
/// until `active_views` drains to zero.
struct FrozenMem {
    flush_gen: u64,
    mem: MemTables,
}

struct MutableState {
    store: Arc<BackingStore>,
    db_id: [u8; 16],
    features: HeaderFeatures,
    file_epoch: u64,
    segments: SegmentList,
    mem: MemTables,
    mem_bytes: usize,
    /// Monotonic counter incremented every time `mem` is flushed/cleared into segments so
    /// older snapshots can still resolve pre-flush MVCC entries via `frozen_mems`.
    flush_gen: u64,
    frozen_mems: Vec<FrozenMem>,
    active_slot: u8,
    generation: u64,
    next_seg_id: u32,
    manifest_offset: u64,
    manifest_len: u32,
    data_end: u64,
    wal_end: u64,
    /// Current allocated OS file length (>= `wal_end`) for WAL preallocation tracking.
    allocated_len: u64,
}

impl MutableState {
    fn mem_get(&self, table: &str, key: &[u8], read_seq: u64, flush_gen: u64) -> BlockHit<'_> {
        if let Some(tbl) = self.mem.get(table)
            && let Some(versions) = tbl.get(key)
        {
            let hit = versions.get_at(read_seq);
            if !matches!(hit, BlockHit::Missing) {
                return hit;
            }
        }
        for fm in self.frozen_mems.iter().rev() {
            if fm.flush_gen <= flush_gen {
                break;
            }
            if let Some(tbl) = fm.mem.get(table)
                && let Some(versions) = tbl.get(key)
            {
                let hit = versions.get_at(read_seq);
                if !matches!(hit, BlockHit::Missing) {
                    return hit;
                }
            }
        }
        BlockHit::Missing
    }

    fn mem_get_owned(
        &self,
        table: &str,
        key: &[u8],
        read_seq: u64,
        flush_gen: u64,
    ) -> OwnedBlockHit {
        if let Some(tbl) = self.mem.get(table)
            && let Some(versions) = tbl.get(key)
        {
            let hit = versions.get_at_owned(read_seq);
            if !matches!(hit, OwnedBlockHit::Missing) {
                return hit;
            }
        }
        for fm in self.frozen_mems.iter().rev() {
            if fm.flush_gen <= flush_gen {
                break;
            }
            if let Some(tbl) = fm.mem.get(table)
                && let Some(versions) = tbl.get(key)
            {
                let hit = versions.get_at_owned(read_seq);
                if !matches!(hit, OwnedBlockHit::Missing) {
                    return hit;
                }
            }
        }
        OwnedBlockHit::Missing
    }

    fn table_has_mem_for_view(&self, table: &str, flush_gen: u64) -> bool {
        if self.mem.get(table).is_some_and(|t| !t.is_empty()) {
            return true;
        }
        for fm in self.frozen_mems.iter().rev() {
            if fm.flush_gen <= flush_gen {
                break;
            }
            if fm.mem.get(table).is_some_and(|t| !t.is_empty()) {
                return true;
            }
        }
        false
    }

    fn table_has_mem_prefix_for_view(&self, table: &str, prefix: &[u8], flush_gen: u64) -> bool {
        let map_overlaps = |tbl: &VersionedTable| -> bool {
            if prefix.is_empty() {
                !tbl.is_empty()
            } else {
                tbl.range::<[u8], _>((
                    std::ops::Bound::Included(prefix),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                .is_some_and(|(k, _)| k.starts_with(prefix))
            }
        };
        if self.mem.get(table).is_some_and(map_overlaps) {
            return true;
        }
        for fm in self.frozen_mems.iter().rev() {
            if fm.flush_gen <= flush_gen {
                break;
            }
            if fm.mem.get(table).is_some_and(map_overlaps) {
                return true;
            }
        }
        false
    }

    /// Clears active `mem` after flushing/compacting into segments. When concurrent MVCC views
    /// exist (`active_views > 0`), retains the flushed memtable in `frozen_mems` tagged with the
    /// new `flush_gen` so pre-flush snapshots never lose visibility of committed memtable rows.
    /// Returns `(mem_and_frozen_empty, has_frozen_mems)`.
    fn clear_mem_preserving_active(&mut self, active_views: usize) -> (bool, bool) {
        self.flush_gen = self.flush_gen.wrapping_add(1);
        let next_gen = self.flush_gen;
        self.mem_bytes = 0;
        if active_views > 0 {
            if !self.mem.is_empty() {
                let old_mem = std::mem::take(&mut self.mem);
                self.frozen_mems.push(FrozenMem {
                    flush_gen: next_gen,
                    mem: old_mem,
                });
            }
            let has_frozen = !self.frozen_mems.is_empty();
            (!has_frozen, has_frozen)
        } else {
            self.mem.clear();
            self.frozen_mems.clear();
            (true, false)
        }
    }

    fn apply_mem_op(
        &mut self,
        table: &str,
        key: Vec<u8>,
        value: Option<Vec<u8>>,
        seq: u64,
        can_overwrite: bool,
    ) {
        let val_len = value.as_ref().map_or(0, Vec::len);
        let tbl = if let Some(existing) = self.mem.get_mut(table) {
            existing
        } else {
            self.mem.entry(table.to_owned()).or_default()
        };
        if let Some(versions) = tbl.get_mut(key.as_slice()) {
            let varc = value.map(Arc::<[u8]>::from);
            if can_overwrite {
                let old_bytes = versions.overwrite_single_returning_old_bytes(seq, varc);
                self.mem_bytes = self
                    .mem_bytes
                    .saturating_sub(old_bytes)
                    .saturating_add(val_len);
            } else {
                versions.push(seq, varc);
                self.mem_bytes = self.mem_bytes.saturating_add(val_len + 32);
            }
        } else {
            let added = key.len() + val_len + 32;
            tbl.insert(
                key.into_boxed_slice(),
                MemVersions::Single(seq, value.map(Arc::<[u8]>::from)),
            );
            self.mem_bytes = self.mem_bytes.saturating_add(added);
        }
    }

    /// Startup WAL replay helper: no concurrent readers exist yet, so overwrite the single
    /// latest version in-place instead of retaining superseded MVCC history in RAM.
    fn apply_mem_op_replay(&mut self, table: &str, key: &[u8], value: Option<&[u8]>, seq: u64) {
        let tbl = if let Some(existing) = self.mem.get_mut(table) {
            existing
        } else {
            self.mem.entry(table.to_owned()).or_default()
        };
        let added = Self::apply_mem_op_replay_into(tbl, key, value, seq);
        self.mem_bytes = self.mem_bytes.saturating_add(added);
    }

    #[inline]
    fn apply_mem_op_replay_into(
        tbl: &mut VersionedTable,
        key: &[u8],
        value: Option<&[u8]>,
        seq: u64,
    ) -> usize {
        let varc = value.map(Arc::<[u8]>::from);
        if let Some(versions) = tbl.get_mut(key) {
            versions.overwrite_single(seq, varc);
            0
        } else {
            let added = key.len() + value.map_or(0, <[u8]>::len) + 32;
            tbl.insert(key.into(), MemVersions::Single(seq, varc));
            added
        }
    }
}

struct PackedInner {
    path: Option<PathBuf>,
    read_only: bool,
    /// Holds the sibling `<path>.lock` exclusive lock on Windows for the lifetime of
    /// a writable `PackedStorage` (`None` on Unix and for read-only / in-memory stores).
    _lock_file: Option<File>,
    #[cfg(any(test, feature = "fault-injection"))]
    sim_fs: Option<crate::fault_sim::FaultFs>,
    cipher: Option<PageCipher>,
    sb_cipher: Option<PageCipher>,
    cache: BlockCache,
    row_cache: RowCache,
    state: RwLock<MutableState>,
    write_mu: Mutex<Vec<u8>>,
    commit_seq: Arc<AtomicU64>,
    active_views: Arc<AtomicUsize>,
    mem_empty: AtomicBool,
    has_frozen_mems: AtomicBool,
    flush_retry_needed: AtomicBool,
    durability: AtomicU8,
    defer_manifest: AtomicBool,
    mem_flush_bytes: AtomicUsize,
    auto_compact_segments: AtomicUsize,
    zone_maps_enabled: AtomicBool,
    writer_failed: AtomicBool,
    commit_unknown: AtomicBool,
}

impl std::fmt::Debug for PackedInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackedInner")
            .field("path", &self.path)
            .field("read_only", &self.read_only)
            .field("encrypted", &self.cipher.is_some())
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

impl PackedInner {
    fn try_reap_frozen_mems(&self) {
        if !self.has_frozen_mems.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = self.state.try_write()
            && self.active_views.load(Ordering::Acquire) == 0
            && !guard.frozen_mems.is_empty()
        {
            guard.frozen_mems.clear();
            self.has_frozen_mems.store(false, Ordering::Release);
            if guard.mem.is_empty() {
                self.mem_empty.store(true, Ordering::Release);
            }
        }
    }

    fn current_store(&self) -> Result<Arc<BackingStore>, HpqlError> {
        let guard = self
            .state
            .read()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        Ok(Arc::clone(&guard.store))
    }

    fn load_block_into_cursor(
        &self,
        store: &BackingStore,
        handle: BlockRef,
        cursor: &mut ReusableBlockCursor,
    ) -> Result<(), HpqlError> {
        cursor.load_from_reader(
            handle.len as usize,
            handle.offset,
            self.cipher.as_ref(),
            |buf| store.read_exact_at(handle.offset, buf),
        )
    }

    fn load_block_view_into_cursor(
        &self,
        store: &BackingStore,
        handle: BlockRef,
        cursor: &mut ReusableBlockCursor,
    ) -> Result<(), HpqlError> {
        cursor.load_view_from_reader(
            handle.len as usize,
            handle.offset,
            self.cipher.as_ref(),
            |buf| store.read_exact_at(handle.offset, buf),
        )
    }

    #[inline]
    fn scan_should_bypass_cache(&self, num_blocks: usize) -> bool {
        let cap = self.cache.max_bytes();
        cap == 0 || (num_blocks > 8 && num_blocks.saturating_mul(8 * 1024) > cap / 2)
    }

    #[inline]
    fn with_scan_block_view<R>(
        &self,
        view: &StorageView,
        handle: BlockRef,
        bypass_on_miss: bool,
        scratch: &mut Option<ReusableBlockCursor>,
        f: impl FnOnce(BlockView<'_>) -> Result<R, HpqlError>,
    ) -> Result<R, HpqlError> {
        if let Some(hit) = self.cache.get(view.file_epoch, handle.offset) {
            return f(hit.as_view());
        }
        if bypass_on_miss {
            let cur = scratch.get_or_insert_with(|| ReusableBlockCursor::with_capacity(8 * 1024));
            self.load_block_view_into_cursor(&view.store, handle, cur)?;
            f(cur.as_view())
        } else {
            let blk = self.load_block(&view.store, view.file_epoch, handle)?;
            f(blk.as_view())
        }
    }

    fn load_block_uncached(
        &self,
        store: &BackingStore,
        handle: BlockRef,
    ) -> Result<BlockData, HpqlError> {
        let len = handle.len as usize;
        if len <= 12_288 {
            let mut stack_buf = [0u8; 12_288];
            let sealed = &mut stack_buf[..len];
            store.read_exact_at(handle.offset, sealed).map_err(|e| {
                HpqlError::Storage(format!("block read failed at {}: {e}", handle.offset))
            })?;
            unseal_block(sealed, handle.offset, self.cipher.as_ref())
        } else {
            let file_len = store
                .len()
                .map_err(|e| HpqlError::Storage(format!("block stat failed: {e}")))?;
            let end = handle
                .offset
                .checked_add(u64::from(handle.len))
                .ok_or_else(|| HpqlError::Corrupt("block offset overflow".into()))?;
            if len > MAX_RECORD_DECOMPRESSED_BYTES || end > file_len {
                return Err(HpqlError::Corrupt(format!(
                    "block span {}+{} exceeds file length {file_len}",
                    handle.offset, handle.len
                )));
            }
            let mut sealed = vec![0u8; len];
            store
                .read_exact_at(handle.offset, &mut sealed)
                .map_err(|e| {
                    HpqlError::Storage(format!("block read failed at {}: {e}", handle.offset))
                })?;
            unseal_block(&sealed, handle.offset, self.cipher.as_ref())
        }
    }

    fn load_block(
        &self,
        store: &BackingStore,
        file_epoch: u64,
        handle: BlockRef,
    ) -> Result<Arc<BlockData>, HpqlError> {
        if let Some(hit) = self.cache.get(file_epoch, handle.offset) {
            return Ok(hit);
        }
        let block = Arc::new(self.load_block_uncached(store, handle)?);
        self.cache
            .insert(file_epoch, handle.offset, Arc::clone(&block));
        Ok(block)
    }

    fn get_in_segments(
        &self,
        view: &StorageView,
        table: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, HpqlError> {
        let top_seg_id = view.segments.last().map_or(0, |s| s.id);
        let cache_seg_id = ((view.file_epoch & 0xFFFF_FFFF) << 32) | (top_seg_id & 0xFFFF_FFFF);
        let use_row_cache = top_seg_id != 0 && self.row_cache.is_enabled();
        if use_row_cache
            && let Some(res) = self.row_cache.get_with(cache_seg_id, table, key, |v| {
                charge(v.len(), 1)?;
                Ok::<Option<Vec<u8>>, HpqlError>(Some(v.to_vec()))
            })
        {
            return res;
        }
        for seg in view.segments.iter().rev() {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            if tbl.is_empty() || key < tbl.first_key_0() || key > tbl.table_last_key() {
                continue;
            }
            if !tbl.bloom.may_contain(key) {
                continue;
            }
            let Some(blk_idx) = tbl.locate_block(key) else {
                continue;
            };
            let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(blk_idx))?;
            match block.get(key)? {
                BlockHit::Value(v) => {
                    if use_row_cache {
                        self.row_cache.insert(cache_seg_id, table, key, v);
                    }
                    charge(v.len(), 1)?;
                    return Ok(Some(v.to_vec()));
                }
                BlockHit::Tombstone => return Ok(None),
                BlockHit::Missing => {}
            }
        }
        Ok(None)
    }

    fn get_with_at(
        &self,
        view: &StorageView,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if !self.mem_empty.load(Ordering::Acquire) {
            // Release `state.read()` BEFORE invoking `visitor` so re-entrant writes or reads
            // inside caller callbacks cannot self-deadlock or starve writers.
            let hit = {
                let guard = self
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                guard.mem_get_owned(table, key, view.read_seq, view.flush_gen)
            };
            match hit {
                OwnedBlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    visitor(&v)?;
                    return Ok(true);
                }
                OwnedBlockHit::Tombstone => return Ok(false),
                OwnedBlockHit::Missing => {}
            }
        }
        let top_seg_id = view.segments.last().map_or(0, |s| s.id);
        let cache_seg_id = ((view.file_epoch & 0xFFFF_FFFF) << 32) | (top_seg_id & 0xFFFF_FFFF);
        let use_row_cache = top_seg_id != 0 && self.row_cache.is_enabled();
        if use_row_cache
            && let Some(res) = self.row_cache.get_with(cache_seg_id, table, key, |v| {
                charge(v.len(), 1)?;
                visitor(v)?;
                Ok::<bool, HpqlError>(true)
            })
        {
            return res;
        }
        for seg in view.segments.iter().rev() {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            if tbl.is_empty() || key < tbl.first_key_0() || key > tbl.table_last_key() {
                continue;
            }
            if !tbl.bloom.may_contain(key) {
                continue;
            }
            let Some(blk_idx) = tbl.locate_block(key) else {
                continue;
            };
            let handle = tbl.block_ref(blk_idx);
            let block = self.load_block(&view.store, view.file_epoch, handle)?;
            match block.get(key)? {
                BlockHit::Value(v) => {
                    if use_row_cache {
                        self.row_cache.insert(cache_seg_id, table, key, v);
                    }
                    charge(v.len(), 1)?;
                    visitor(v)?;
                    return Ok(true);
                }
                BlockHit::Tombstone => return Ok(false),
                BlockHit::Missing => {}
            }
        }
        Ok(false)
    }

    fn get_at(
        &self,
        view: &StorageView,
        table: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, HpqlError> {
        if !self.mem_empty.load(Ordering::Acquire) {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            match guard.mem_get(table, key, view.read_seq, view.flush_gen) {
                BlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    return Ok(Some(v.to_vec()));
                }
                BlockHit::Tombstone => return Ok(None),
                BlockHit::Missing => {}
            }
        }
        self.get_in_segments(view, table, key)
    }

    fn matches_value_at(
        &self,
        view: &StorageView,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        charge(0, 1)?;
        if !self.mem_empty.load(Ordering::Acquire) {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            match guard.mem_get(table, key, view.read_seq, view.flush_gen) {
                BlockHit::Value(v) => return Ok(expected == Some(v)),
                BlockHit::Tombstone => return Ok(expected.is_none()),
                BlockHit::Missing => {}
            }
        }
        for seg in view.segments.iter().rev() {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            if tbl.is_empty() || key < tbl.first_key_0() || key > tbl.table_last_key() {
                continue;
            }
            if !tbl.bloom.may_contain(key) {
                continue;
            }
            let Some(blk_idx) = tbl.locate_block(key) else {
                continue;
            };
            let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(blk_idx))?;
            match block.get(key)? {
                BlockHit::Value(v) => return Ok(expected == Some(v)),
                BlockHit::Tombstone => return Ok(expected.is_none()),
                BlockHit::Missing => {}
            }
        }
        Ok(expected.is_none())
    }

    /// Returns the single `TableSegment` if `table` lives in at most one segment and `mem`
    /// contains NO entries matching `prefix` (so incremental edits to other files/keys never
    /// force unrelated queries off the zero-merge fast path!).
    fn single_clean_table_for_prefix<'a>(
        &self,
        segments: &'a [Arc<Segment>],
        flush_gen: u64,
        table: &str,
        prefix: &[u8],
    ) -> Result<Option<&'a TableSegment>, HpqlError> {
        if !self.mem_empty.load(Ordering::Acquire) {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            if guard.table_has_mem_prefix_for_view(table, prefix, flush_gen) {
                return Ok(None);
            }
        }
        let mut found: Option<&'a TableSegment> = None;
        for seg in segments {
            if let Some(tbl) = seg.tables.get(table) {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(tbl);
            }
        }
        Ok(found)
    }

    /// Returns `Some(None)` if `table` is in 0 matching segments, `Some(Some(tbl))` if `table`
    /// is in 1 clean segment overlapping `prefix`, or `None` otherwise.
    #[allow(clippy::option_option)]
    fn single_clean_or_empty_for_prefix<'a>(
        segments: &'a [Arc<Segment>],
        table: &str,
        prefix: &[u8],
    ) -> Option<Option<&'a TableSegment>> {
        // O(1) zero-alloc fast path for the common single-segment steady state!
        if segments.len() == 1 {
            return match segments[0].tables.get(table) {
                Some(tbl) if tbl.has_tombstones => None,
                other => Some(other),
            };
        }
        let mut found: Option<&'a TableSegment> = None;
        for seg in segments {
            if let Some(tbl) = seg.tables.get(table) {
                if !prefix.is_empty() {
                    let (s, e) = tbl.block_range_for_prefix(prefix);
                    if s >= e {
                        continue;
                    }
                }
                if found.is_some() || tbl.has_tombstones {
                    return None;
                }
                found = Some(tbl);
            }
        }
        Some(found)
    }

    fn single_clean_table<'a>(
        &self,
        segments: &'a [Arc<Segment>],
        flush_gen: u64,
        table: &str,
    ) -> Result<Option<&'a TableSegment>, HpqlError> {
        self.single_clean_table_for_prefix(segments, flush_gen, table, &[])
    }

    fn single_clean_table_with_segment<'a>(
        &self,
        segments: &'a [Arc<Segment>],
        flush_gen: u64,
        table: &str,
    ) -> Result<Option<(&'a Segment, &'a TableSegment)>, HpqlError> {
        if !self.mem_empty.load(Ordering::Acquire) {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            if guard.table_has_mem_for_view(table, flush_gen) {
                return Ok(None);
            }
        }
        let mut found: Option<(&'a Segment, &'a TableSegment)> = None;
        for seg in segments {
            if let Some(tbl) = seg.tables.get(table) {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some((seg.as_ref(), tbl));
            }
        }
        Ok(found)
    }

    /// Collects merged live `(key, value)` entries in `[prefix, prefix_end)` across mem + all segments.
    fn merged_prefix(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, HpqlError> {
        // Walk oldest -> newest so newer entries overwrite older ones and tombstones delete.
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for seg in view.segments.iter() {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            let (start, end) = tbl.block_range_for_prefix(prefix);
            for bi in start..end {
                let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(bi))?;
                let cont = block.visit_prefix(prefix, &mut |k, v| {
                    charge(32 + k.len() + v.map_or(0, <[u8]>::len), 1)?;
                    if let Some(val) = v {
                        merged.insert(k.to_vec(), val.to_vec());
                    } else {
                        merged.remove(k);
                    }
                    Ok(true)
                })?;
                if !cont {
                    break;
                }
            }
        }
        if !self.mem_empty.load(Ordering::Acquire) {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let apply_tbl = |tbl: &VersionedTable,
                             merged: &mut BTreeMap<Vec<u8>, Vec<u8>>|
             -> Result<(), HpqlError> {
                let iter = tbl.range::<[u8], _>((
                    std::ops::Bound::Included(prefix),
                    std::ops::Bound::Unbounded,
                ));
                for (k, versions) in iter {
                    if !k.starts_with(prefix) {
                        break;
                    }
                    match versions.get_at(view.read_seq) {
                        BlockHit::Missing => {}
                        BlockHit::Value(val) => {
                            charge(32 + k.len() + val.len(), 1)?;
                            merged.insert(k.to_vec(), val.to_vec());
                        }
                        BlockHit::Tombstone => {
                            merged.remove(k.as_ref());
                        }
                    }
                }
                Ok(())
            };
            for fm in &guard.frozen_mems {
                if fm.flush_gen > view.flush_gen
                    && let Some(tbl) = fm.mem.get(table)
                {
                    apply_tbl(tbl, &mut merged)?;
                }
            }
            if let Some(tbl) = guard.mem.get(table) {
                apply_tbl(tbl, &mut merged)?;
            }
        }
        Ok(merged)
    }

    fn scan_prefix_at(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
    ) -> Result<KvPairs, HpqlError> {
        if let Some(tbl) =
            self.single_clean_table_for_prefix(&view.segments, view.flush_gen, table, prefix)?
        {
            let mut out = Vec::new();
            let (start, end) = tbl.block_range_for_prefix(prefix);
            for bi in start..end {
                let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(bi))?;
                let cont = block.visit_prefix(prefix, &mut |k, v| {
                    if let Some(val) = v {
                        charge(64 + k.len() + val.len(), 1)?;
                        out.push((k.to_vec(), val.to_vec()));
                    }
                    Ok(true)
                })?;
                if !cont {
                    break;
                }
            }
            return Ok(out);
        }
        Ok(self
            .merged_prefix(view, table, prefix)?
            .into_iter()
            .collect())
    }

    fn visit_prefix_at(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        self.walk_prefix_raw_at(view, table, prefix, false, &mut |k, v| {
            visitor(k, v)?;
            Ok(true)
        })
    }

    /// Collects only the memtable entries for `(table, prefix)` visible at `(read_seq, flush_gen)`,
    /// in sorted key order.
    fn collect_mem_prefix_from_state(
        state: &MutableState,
        read_seq: u64,
        flush_gen: u64,
        table: &str,
        prefix: &[u8],
    ) -> MemPrefixEntries {
        let has_frozen = state
            .frozen_mems
            .last()
            .is_some_and(|fm| fm.flush_gen > flush_gen);
        if !has_frozen {
            let Some(tbl) = state.mem.get(table) else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for (k, versions) in tbl.range::<[u8], _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            )) {
                if !k.starts_with(prefix) {
                    break;
                }
                match versions.get_at(read_seq) {
                    BlockHit::Missing => {}
                    BlockHit::Value(val) => out.push((k.to_vec(), Some(val.to_vec()))),
                    BlockHit::Tombstone => out.push((k.to_vec(), None)),
                }
            }
            return out;
        }
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut apply_tbl = |tbl: &VersionedTable| {
            for (k, versions) in tbl.range::<[u8], _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            )) {
                if !k.starts_with(prefix) {
                    break;
                }
                match versions.get_at(read_seq) {
                    BlockHit::Missing => {}
                    BlockHit::Value(val) => {
                        merged.insert(k.to_vec(), Some(val.to_vec()));
                    }
                    BlockHit::Tombstone => {
                        merged.insert(k.to_vec(), None);
                    }
                }
            }
        };
        for fm in &state.frozen_mems {
            if fm.flush_gen > flush_gen
                && let Some(tbl) = fm.mem.get(table)
            {
                apply_tbl(tbl);
            }
        }
        if let Some(tbl) = state.mem.get(table) {
            apply_tbl(tbl);
        }
        merged.into_iter().collect()
    }

    /// Helper for [`Self::get_data_row_cached`] that checks `BlockCache` first and switches
    /// to a reusable [`ReusableBlockCursor`] when the data table exceeds cache capacity and
    /// the cache is already thrashing, avoiding ~8 KiB/row allocations on non-covering index scans.
    #[allow(clippy::too_many_arguments)]
    fn lookup_in_data_block(
        &self,
        ctx: &mut DataLookupCtx<'_>,
        seg_pos: usize,
        blk_idx: usize,
        handle: BlockRef,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
        update_last_block: bool,
    ) -> Result<Option<bool>, HpqlError> {
        if ctx.scratch_block_id == Some((seg_pos, blk_idx))
            && let Some(cur) = ctx.scratch_cursor.as_ref()
        {
            return match cur.as_view().get(key)? {
                BlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    visitor(v)?;
                    Ok(Some(true))
                }
                BlockHit::Tombstone => Ok(Some(false)),
                BlockHit::Missing => Ok(None),
            };
        }
        if let Some(hit) = self.cache.get(ctx.view.file_epoch, handle.offset) {
            ctx.cache_hits = ctx.cache_hits.saturating_add(1);
            if update_last_block {
                ctx.last_block = Some((seg_pos, blk_idx, Arc::clone(&hit)));
            }
            return match hit.get(key)? {
                BlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    visitor(v)?;
                    Ok(Some(true))
                }
                BlockHit::Tombstone => Ok(Some(false)),
                BlockHit::Missing => Ok(None),
            };
        }
        ctx.cache_misses = ctx.cache_misses.saturating_add(1);
        let bypass = self.cache.max_bytes() == 0
            || (ctx.table_exceeds_cache
                && self.cache.is_nearly_full()
                && ctx.cache_misses >= 16
                && ctx.cache_hits.saturating_mul(3) < ctx.cache_misses);
        if bypass {
            let cur = ctx
                .scratch_cursor
                .get_or_insert_with(|| ReusableBlockCursor::with_capacity(8 * 1024));
            self.load_block_view_into_cursor(&ctx.view.store, handle, cur)?;
            ctx.scratch_block_id = Some((seg_pos, blk_idx));
            return match cur.as_view().get(key)? {
                BlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    visitor(v)?;
                    Ok(Some(true))
                }
                BlockHit::Tombstone => Ok(Some(false)),
                BlockHit::Missing => Ok(None),
            };
        }
        let loaded = self.load_block(&ctx.view.store, ctx.view.file_epoch, handle)?;
        if update_last_block {
            ctx.last_block = Some((seg_pos, blk_idx, Arc::clone(&loaded)));
        }
        match loaded.get(key)? {
            BlockHit::Value(v) => {
                charge(v.len(), 1)?;
                visitor(v)?;
                Ok(Some(true))
            }
            BlockHit::Tombstone => Ok(Some(false)),
            BlockHit::Missing => Ok(None),
        }
    }

    /// Point lookup inside hoisted `TableSegment`s using a 1-slot local block cache and
    /// O(log K) binary search over disjoint segments so consecutive index-scan hits skip
    /// `HashMap` lookups, Bloom hashing, `locate_block`, and `BlockCache` locking.
    #[allow(clippy::too_many_lines)]
    fn get_data_row_cached(
        &self,
        ctx: &mut DataLookupCtx<'_>,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if ctx.has_mem_data {
            let hit = {
                let guard = self
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                guard.mem_get_owned(ctx.data_table, key, ctx.view.read_seq, ctx.view.flush_gen)
            };
            match hit {
                OwnedBlockHit::Missing => {}
                OwnedBlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    visitor(&v)?;
                    return Ok(true);
                }
                OwnedBlockHit::Tombstone => return Ok(false),
            }
        }
        match &ctx.plan {
            DataSegPlan::Empty => Ok(false),
            DataSegPlan::Single(tbl) => {
                let tbl = *tbl;
                if let Some((_, cached_idx, ref blk)) = ctx.last_block
                    && tbl.block_contains_key(cached_idx, key)
                {
                    return match blk.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            Ok(true)
                        }
                        BlockHit::Tombstone | BlockHit::Missing => Ok(false),
                    };
                }
                if key < tbl.first_key_0()
                    || key > tbl.table_last_key()
                    || !tbl.bloom.may_contain(key)
                {
                    return Ok(false);
                }
                let Some(blk_idx) = tbl.locate_block(key) else {
                    return Ok(false);
                };
                let handle = tbl.block_ref(blk_idx);
                Ok(self
                    .lookup_in_data_block(ctx, 0, blk_idx, handle, key, visitor, true)?
                    .unwrap_or(false))
            }
            DataSegPlan::DisjointSorted(sorted) => {
                if let Some((cached_seg, cached_blk, ref blk)) = ctx.last_block
                    && sorted[cached_seg].block_contains_key(cached_blk, key)
                {
                    return match blk.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            Ok(true)
                        }
                        BlockHit::Tombstone | BlockHit::Missing => Ok(false),
                    };
                }
                let pos = sorted.partition_point(|t| t.first_key_0() <= key);
                if pos == 0 {
                    return Ok(false);
                }
                let seg_pos = pos - 1;
                let tbl = sorted[seg_pos];
                if key > tbl.table_last_key() || !tbl.bloom.may_contain(key) {
                    return Ok(false);
                }
                let Some(blk_idx) = tbl.locate_block(key) else {
                    return Ok(false);
                };
                let handle = tbl.block_ref(blk_idx);
                Ok(self
                    .lookup_in_data_block(ctx, seg_pos, blk_idx, handle, key, visitor, true)?
                    .unwrap_or(false))
            }
            DataSegPlan::OverlappingRev(rev) => {
                let mut skip_newest = false;
                if let Some((0, cached_blk, ref blk)) = ctx.last_block
                    && rev[0].block_contains_key(cached_blk, key)
                {
                    match blk.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            return Ok(true);
                        }
                        BlockHit::Tombstone => return Ok(false),
                        BlockHit::Missing => skip_newest = true,
                    }
                }
                let start = usize::from(skip_newest);
                let len = rev.len();
                for pos in start..len {
                    let tbl = match &ctx.plan {
                        DataSegPlan::OverlappingRev(r) => r[pos],
                        _ => unreachable!(),
                    };
                    if key < tbl.first_key_0()
                        || key > tbl.table_last_key()
                        || !tbl.bloom.may_contain(key)
                    {
                        continue;
                    }
                    let Some(blk_idx) = tbl.locate_block(key) else {
                        continue;
                    };
                    let handle = tbl.block_ref(blk_idx);
                    if let Some(found) = self.lookup_in_data_block(
                        ctx,
                        pos,
                        blk_idx,
                        handle,
                        key,
                        visitor,
                        pos == 0,
                    )? {
                        return Ok(found);
                    }
                }
                Ok(false)
            }
        }
    }

    #[inline]
    fn emit_walk_row(
        &self,
        ctx: &mut DataLookupCtx<'_>,
        is_index: bool,
        k: &[u8],
        val: &[u8],
        visitor: &mut RowVisitor<'_>,
    ) -> Result<bool, HpqlError> {
        charge(0, 1)?;
        if is_index {
            let pk = crate::index_value_pk(val);
            let mut cont_inner = true;
            let _ = self.get_data_row_cached(ctx, pk, &mut |raw| {
                cont_inner = visitor(pk, raw)?;
                Ok(())
            })?;
            Ok(cont_inner)
        } else {
            visitor(k, val)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn walk_rows_pruned_at(
        &self,
        view: &StorageView,
        scan: RowScan<'_>,
        pred: &ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        if scan.index.is_none()
            && let Some((seg, tbl)) =
                self.single_clean_table_with_segment(&view.segments, view.flush_gen, scan.data)?
            && let Some(zonemaps) = seg.get_or_load_table_zonemaps(
                |off, len| read_unsealed_record(&view.store, self.cipher.as_ref(), off, len),
                scan.data,
            )?
        {
            let n = tbl.num_blocks();
            let mut stats = PruneStats {
                blocks_total: n as u64,
                blocks_skipped: 0,
            };
            let bypass = self.scan_should_bypass_cache(n);
            let mut scratch: Option<ReusableBlockCursor> = None;
            if scan.reverse {
                for bi in (0..n).rev() {
                    hpql_core::budget::check_interrupt()?;
                    if pred.eval_cols(zonemaps.block_cols(bi)) == ZoneMapVerdict::AlwaysFalse {
                        stats.blocks_skipped += 1;
                        continue;
                    }
                    let mut stopped = false;
                    self.with_scan_block_view(
                        view,
                        tbl.block_ref(bi),
                        bypass,
                        &mut scratch,
                        |block| {
                            let _ = block.visit_prefix_rev(&[], &mut |k, v| {
                                charge(0, 1)?;
                                if let Some(val) = v
                                    && !visitor(k, val)?
                                {
                                    stopped = true;
                                    return Ok(false);
                                }
                                Ok(true)
                            })?;
                            Ok(())
                        },
                    )?;
                    if stopped {
                        return Ok(stats);
                    }
                }
            } else {
                for bi in 0..n {
                    hpql_core::budget::check_interrupt()?;
                    if pred.eval_cols(zonemaps.block_cols(bi)) == ZoneMapVerdict::AlwaysFalse {
                        stats.blocks_skipped += 1;
                        continue;
                    }
                    let mut stopped = false;
                    self.with_scan_block_view(
                        view,
                        tbl.block_ref(bi),
                        bypass,
                        &mut scratch,
                        |block| {
                            let _ = block.visit_prefix(&[], &mut |k, v| {
                                charge(0, 1)?;
                                if let Some(val) = v
                                    && !visitor(k, val)?
                                {
                                    stopped = true;
                                    return Ok(false);
                                }
                                Ok(true)
                            })?;
                            Ok(())
                        },
                    )?;
                    if stopped {
                        return Ok(stats);
                    }
                }
            }
            return Ok(stats);
        }
        self.walk_rows_at(view, scan, visitor)?;
        Ok(PruneStats::default())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn walk_rows_top_n_ordered_at(
        &self,
        view: &StorageView,
        scan: RowScan<'_>,
        sort_col: usize,
        desc: bool,
        pred: Option<&ZonePredicate>,
        can_skip_block: &mut dyn FnMut(&BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        if scan.index.is_none()
            && let Some((seg, tbl)) =
                self.single_clean_table_with_segment(&view.segments, view.flush_gen, scan.data)?
            && let Some(zonemaps) = seg.get_or_load_table_zonemaps(
                |off, len| read_unsealed_record(&view.store, self.cipher.as_ref(), off, len),
                scan.data,
            )?
        {
            let order = BlockReorderer::order_flat(&zonemaps, sort_col, desc);
            let mut stats = PruneStats {
                blocks_total: order.len() as u64,
                blocks_skipped: 0,
            };
            let bypass = self.scan_should_bypass_cache(order.len());
            let mut scratch: Option<ReusableBlockCursor> = None;
            let mut tmp_zm = BlockZoneMap::unprunable();
            for bi in order {
                hpql_core::budget::check_interrupt()?;
                let cols = zonemaps.block_cols(bi);
                if pred.is_some_and(|p| p.eval_cols(cols) == ZoneMapVerdict::AlwaysFalse) {
                    stats.blocks_skipped += 1;
                    continue;
                }
                tmp_zm.copy_from_slice(cols);
                if can_skip_block(&tmp_zm) {
                    stats.blocks_skipped += 1;
                    continue;
                }
                let mut stopped = false;
                self.with_scan_block_view(
                    view,
                    tbl.block_ref(bi),
                    bypass,
                    &mut scratch,
                    |block| {
                        let _ = block.visit_prefix(&[], &mut |k, v| {
                            charge(0, 1)?;
                            if let Some(val) = v
                                && !visitor(k, val)?
                            {
                                stopped = true;
                                return Ok(false);
                            }
                            Ok(true)
                        })?;
                        Ok(())
                    },
                )?;
                if stopped {
                    break;
                }
            }
            return Ok(stats);
        }
        self.walk_rows_at(view, scan, visitor)?;
        Ok(PruneStats::default())
    }

    #[allow(clippy::too_many_lines)]
    fn walk_rows_at(
        &self,
        view: &StorageView,
        scan: RowScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let (source_tbl, prefix) = scan.index.unwrap_or((scan.data, &[]));
        let is_index = scan.index.is_some();
        // Streaming path whenever base segment is clean and at most 4 delta segments overlay it.
        if let Some((seg_tbl, overlay_segs)) =
            Self::base_and_small_overlay(&view.segments, source_tbl)
        {
            {
                // Snapshot memtable entries and release `state.read()` BEFORE scanning segments
                // or invoking `visitor`, preventing re-entrant callback deadlocks and writer starvation.
                let (mem_only, has_mem_data) = if self.mem_empty.load(Ordering::Acquire) {
                    (Vec::new(), false)
                } else {
                    let guard = self
                        .state
                        .read()
                        .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                    let mem_only = Self::collect_mem_prefix_from_state(
                        &guard,
                        view.read_seq,
                        view.flush_gen,
                        source_tbl,
                        prefix,
                    );
                    let has_mem_data =
                        is_index && guard.table_has_mem_for_view(scan.data, view.flush_gen);
                    (mem_only, has_mem_data)
                };
                let mem_entries = if overlay_segs.is_empty() {
                    mem_only
                } else {
                    self.collect_overlay_entries(
                        &view.store,
                        view.file_epoch,
                        overlay_segs,
                        mem_only,
                        source_tbl,
                        prefix,
                    )?
                };
                let mut ctx = DataLookupCtx::new(
                    view,
                    scan.data,
                    is_index,
                    has_mem_data,
                    self.cache.max_bytes(),
                );
                if let Some(tbl) = seg_tbl {
                    let (start, end) = tbl.block_range_for_prefix(prefix);
                    let bypass = self.scan_should_bypass_cache(end.saturating_sub(start));
                    let mut scratch: Option<ReusableBlockCursor> = None;
                    if scan.reverse {
                        let mut mi = mem_entries.len();
                        for bi in (start..end).rev() {
                            let mut stopped = false;
                            let cont = self.with_scan_block_view(
                                view,
                                tbl.block_ref(bi),
                                bypass,
                                &mut scratch,
                                |block| {
                                    block.visit_prefix_rev(prefix, &mut |k, v| {
                                        while mi > 0 && mem_entries[mi - 1].0.as_slice() > k {
                                            mi -= 1;
                                            if let Some(mv) = &mem_entries[mi].1
                                                && !self.emit_walk_row(
                                                    &mut ctx,
                                                    is_index,
                                                    &mem_entries[mi].0,
                                                    mv,
                                                    visitor,
                                                )?
                                            {
                                                stopped = true;
                                                return Ok(false);
                                            }
                                        }
                                        if mi > 0 && mem_entries[mi - 1].0.as_slice() == k {
                                            mi -= 1;
                                            if let Some(mv) = &mem_entries[mi].1
                                                && !self.emit_walk_row(
                                                    &mut ctx,
                                                    is_index,
                                                    &mem_entries[mi].0,
                                                    mv,
                                                    visitor,
                                                )?
                                            {
                                                stopped = true;
                                                return Ok(false);
                                            }
                                        } else if let Some(val) = v
                                            && !self.emit_walk_row(
                                                &mut ctx, is_index, k, val, visitor,
                                            )?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                        Ok(true)
                                    })
                                },
                            )?;
                            if stopped {
                                return Ok(());
                            }
                            if !cont {
                                break;
                            }
                        }
                        while mi > 0 {
                            mi -= 1;
                            if let Some(mv) = &mem_entries[mi].1
                                && !self.emit_walk_row(
                                    &mut ctx,
                                    is_index,
                                    &mem_entries[mi].0,
                                    mv,
                                    visitor,
                                )?
                            {
                                return Ok(());
                            }
                        }
                    } else if mem_entries.is_empty() {
                        for bi in start..end {
                            let mut stopped = false;
                            let cont = self.with_scan_block_view(
                                view,
                                tbl.block_ref(bi),
                                bypass,
                                &mut scratch,
                                |block| {
                                    block.visit_prefix(prefix, &mut |k, v| {
                                        let Some(val) = v else {
                                            return Ok(true);
                                        };
                                        let keep = self
                                            .emit_walk_row(&mut ctx, is_index, k, val, visitor)?;
                                        if !keep {
                                            stopped = true;
                                        }
                                        Ok(keep)
                                    })
                                },
                            )?;
                            if stopped || !cont {
                                return Ok(());
                            }
                        }
                    } else {
                        let mut mi = 0usize;
                        for bi in start..end {
                            let mut stopped = false;
                            let cont = self.with_scan_block_view(
                                view,
                                tbl.block_ref(bi),
                                bypass,
                                &mut scratch,
                                |block| {
                                    block.visit_prefix(prefix, &mut |k, v| {
                                        while mi < mem_entries.len()
                                            && mem_entries[mi].0.as_slice() < k
                                        {
                                            if let Some(mv) = &mem_entries[mi].1
                                                && !self.emit_walk_row(
                                                    &mut ctx,
                                                    is_index,
                                                    &mem_entries[mi].0,
                                                    mv,
                                                    visitor,
                                                )?
                                            {
                                                stopped = true;
                                                return Ok(false);
                                            }
                                            mi += 1;
                                        }
                                        if mi < mem_entries.len()
                                            && mem_entries[mi].0.as_slice() == k
                                        {
                                            let keep = if let Some(mv) = &mem_entries[mi].1 {
                                                self.emit_walk_row(
                                                    &mut ctx,
                                                    is_index,
                                                    &mem_entries[mi].0,
                                                    mv,
                                                    visitor,
                                                )?
                                            } else {
                                                true
                                            };
                                            mi += 1;
                                            if !keep {
                                                stopped = true;
                                            }
                                            return Ok(keep);
                                        }
                                        if let Some(val) = v {
                                            let keep = self.emit_walk_row(
                                                &mut ctx, is_index, k, val, visitor,
                                            )?;
                                            if !keep {
                                                stopped = true;
                                            }
                                            return Ok(keep);
                                        }
                                        Ok(true)
                                    })
                                },
                            )?;
                            if stopped {
                                return Ok(());
                            }
                            if !cont {
                                break;
                            }
                        }
                        while mi < mem_entries.len() {
                            if let Some(mv) = &mem_entries[mi].1
                                && !self.emit_walk_row(
                                    &mut ctx,
                                    is_index,
                                    &mem_entries[mi].0,
                                    mv,
                                    visitor,
                                )?
                            {
                                return Ok(());
                            }
                            mi += 1;
                        }
                    }
                } else if scan.reverse {
                    for (k, v) in mem_entries.iter().rev() {
                        if let Some(mv) = v
                            && !self.emit_walk_row(&mut ctx, is_index, k, mv, visitor)?
                        {
                            return Ok(());
                        }
                    }
                } else {
                    for (k, v) in &mem_entries {
                        if let Some(mv) = v
                            && !self.emit_walk_row(&mut ctx, is_index, k, mv, visitor)?
                        {
                            return Ok(());
                        }
                    }
                }
                return Ok(());
            }
        }

        // General streaming k-way merge across arbitrary segments + memtable (O(K) memory).
        let (mem_entries, has_mem_data) = if self.mem_empty.load(Ordering::Acquire) {
            (Vec::new(), false)
        } else {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let mem_entries = Self::collect_mem_prefix_from_state(
                &guard,
                view.read_seq,
                view.flush_gen,
                source_tbl,
                prefix,
            );
            let has_mem_data = is_index && guard.table_has_mem_for_view(scan.data, view.flush_gen);
            (mem_entries, has_mem_data)
        };
        let mut ctx = DataLookupCtx::new(
            view,
            scan.data,
            is_index,
            has_mem_data,
            self.cache.max_bytes(),
        );
        self.kway_stream_entries(
            view,
            source_tbl,
            prefix,
            None,
            Some(prefix),
            scan.reverse,
            mem_entries,
            &mut |k, v| self.emit_walk_row(&mut ctx, is_index, k, v, visitor),
        )
    }

    fn collect_mem_range_from_state(
        state: &MutableState,
        read_seq: u64,
        flush_gen: u64,
        table: &str,
        start_key: &[u8],
        end_key: Option<&[u8]>,
    ) -> MemPrefixEntries {
        let has_frozen = state
            .frozen_mems
            .last()
            .is_some_and(|fm| fm.flush_gen > flush_gen);
        if !has_frozen {
            let Some(tbl) = state.mem.get(table) else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for (k, versions) in tbl.range::<[u8], _>((
                std::ops::Bound::Included(start_key),
                std::ops::Bound::Unbounded,
            )) {
                if let Some(end) = end_key
                    && k.as_ref() >= end
                {
                    break;
                }
                match versions.get_at(read_seq) {
                    BlockHit::Missing => {}
                    BlockHit::Value(val) => out.push((k.to_vec(), Some(val.to_vec()))),
                    BlockHit::Tombstone => out.push((k.to_vec(), None)),
                }
            }
            return out;
        }
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut apply_tbl = |tbl: &VersionedTable| {
            for (k, versions) in tbl.range::<[u8], _>((
                std::ops::Bound::Included(start_key),
                std::ops::Bound::Unbounded,
            )) {
                if let Some(end) = end_key
                    && k.as_ref() >= end
                {
                    break;
                }
                match versions.get_at(read_seq) {
                    BlockHit::Missing => {}
                    BlockHit::Value(val) => {
                        merged.insert(k.to_vec(), Some(val.to_vec()));
                    }
                    BlockHit::Tombstone => {
                        merged.insert(k.to_vec(), None);
                    }
                }
            }
        };
        for fm in &state.frozen_mems {
            if fm.flush_gen > flush_gen
                && let Some(tbl) = fm.mem.get(table)
            {
                apply_tbl(tbl);
            }
        }
        if let Some(tbl) = state.mem.get(table) {
            apply_tbl(tbl);
        }
        merged.into_iter().collect()
    }

    fn collect_overlay_range_entries(
        &self,
        view: &StorageView,
        overlay_segs: &[Arc<Segment>],
        mem_entries: MemPrefixEntries,
        table: &str,
        start_key: &[u8],
        end_key: Option<&[u8]>,
    ) -> Result<MemPrefixEntries, HpqlError> {
        let mut any_overlay = false;
        let mut delta: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for seg in overlay_segs {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            let (start, end) = tbl.block_range_for_bounds(start_key, end_key);
            for bi in start..end {
                let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(bi))?;
                let cont = block.visit_range(start_key, end_key, &mut |k, v| {
                    any_overlay = true;
                    delta.insert(k.to_vec(), v.map(<[u8]>::to_vec));
                    Ok(true)
                })?;
                if !cont {
                    break;
                }
            }
        }
        if !any_overlay {
            return Ok(mem_entries);
        }
        for (k, v) in mem_entries {
            delta.insert(k, v);
        }
        Ok(delta.into_iter().collect())
    }

    #[allow(clippy::too_many_lines)]
    fn walk_rows_range_at(
        &self,
        view: &StorageView,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if let Some(end) = scan.end_key
            && scan.start_key >= end
        {
            return Ok(());
        }
        let source_tbl = scan.index.unwrap_or(scan.data);
        let is_index = scan.index.is_some();
        if let Some((seg_tbl, overlay_segs)) =
            Self::base_and_small_overlay(&view.segments, source_tbl)
        {
            let (mem_only, has_mem_data) = if self.mem_empty.load(Ordering::Acquire) {
                (Vec::new(), false)
            } else {
                let guard = self
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                let mem_only = Self::collect_mem_range_from_state(
                    &guard,
                    view.read_seq,
                    view.flush_gen,
                    source_tbl,
                    scan.start_key,
                    scan.end_key,
                );
                let has_mem_data =
                    is_index && guard.table_has_mem_for_view(scan.data, view.flush_gen);
                (mem_only, has_mem_data)
            };
            let mem_entries = if overlay_segs.is_empty() {
                mem_only
            } else {
                self.collect_overlay_range_entries(
                    view,
                    overlay_segs,
                    mem_only,
                    source_tbl,
                    scan.start_key,
                    scan.end_key,
                )?
            };
            let mut ctx = DataLookupCtx::new(
                view,
                scan.data,
                is_index,
                has_mem_data,
                self.cache.max_bytes(),
            );
            if let Some(tbl) = seg_tbl {
                let (start, end) = tbl.block_range_for_bounds(scan.start_key, scan.end_key);
                let bypass = self.scan_should_bypass_cache(end.saturating_sub(start));
                let mut scratch: Option<ReusableBlockCursor> = None;
                if scan.reverse {
                    let mut mi = mem_entries.len();
                    for bi in (start..end).rev() {
                        let mut stopped = false;
                        let cont = self.with_scan_block_view(
                            view,
                            tbl.block_ref(bi),
                            bypass,
                            &mut scratch,
                            |block| {
                                block.visit_range_rev(scan.start_key, scan.end_key, &mut |k, v| {
                                    while mi > 0 && mem_entries[mi - 1].0.as_slice() > k {
                                        mi -= 1;
                                        if let Some(mv) = &mem_entries[mi].1
                                            && !self.emit_walk_row(
                                                &mut ctx,
                                                is_index,
                                                &mem_entries[mi].0,
                                                mv,
                                                visitor,
                                            )?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                    }
                                    if mi > 0 && mem_entries[mi - 1].0.as_slice() == k {
                                        mi -= 1;
                                        if let Some(mv) = &mem_entries[mi].1
                                            && !self.emit_walk_row(
                                                &mut ctx,
                                                is_index,
                                                &mem_entries[mi].0,
                                                mv,
                                                visitor,
                                            )?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                    } else if let Some(val) = v
                                        && !self
                                            .emit_walk_row(&mut ctx, is_index, k, val, visitor)?
                                    {
                                        stopped = true;
                                        return Ok(false);
                                    }
                                    Ok(true)
                                })
                            },
                        )?;
                        if stopped {
                            return Ok(());
                        }
                        if !cont {
                            break;
                        }
                    }
                    while mi > 0 {
                        mi -= 1;
                        if let Some(mv) = &mem_entries[mi].1
                            && !self.emit_walk_row(
                                &mut ctx,
                                is_index,
                                &mem_entries[mi].0,
                                mv,
                                visitor,
                            )?
                        {
                            return Ok(());
                        }
                    }
                } else if mem_entries.is_empty() {
                    for bi in start..end {
                        let mut stopped = false;
                        let cont = self.with_scan_block_view(
                            view,
                            tbl.block_ref(bi),
                            bypass,
                            &mut scratch,
                            |block| {
                                block.visit_range(scan.start_key, scan.end_key, &mut |k, v| {
                                    let Some(val) = v else {
                                        return Ok(true);
                                    };
                                    let keep =
                                        self.emit_walk_row(&mut ctx, is_index, k, val, visitor)?;
                                    if !keep {
                                        stopped = true;
                                    }
                                    Ok(keep)
                                })
                            },
                        )?;
                        if stopped || !cont {
                            return Ok(());
                        }
                    }
                } else {
                    let mut mi = 0usize;
                    for bi in start..end {
                        let mut stopped = false;
                        let cont = self.with_scan_block_view(
                            view,
                            tbl.block_ref(bi),
                            bypass,
                            &mut scratch,
                            |block| {
                                block.visit_range(scan.start_key, scan.end_key, &mut |k, v| {
                                    while mi < mem_entries.len() && mem_entries[mi].0.as_slice() < k
                                    {
                                        if let Some(mv) = &mem_entries[mi].1
                                            && !self.emit_walk_row(
                                                &mut ctx,
                                                is_index,
                                                &mem_entries[mi].0,
                                                mv,
                                                visitor,
                                            )?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                        mi += 1;
                                    }
                                    if mi < mem_entries.len() && mem_entries[mi].0.as_slice() == k {
                                        let keep = if let Some(mv) = &mem_entries[mi].1 {
                                            self.emit_walk_row(
                                                &mut ctx,
                                                is_index,
                                                &mem_entries[mi].0,
                                                mv,
                                                visitor,
                                            )?
                                        } else {
                                            true
                                        };
                                        mi += 1;
                                        if !keep {
                                            stopped = true;
                                        }
                                        return Ok(keep);
                                    }
                                    if let Some(val) = v {
                                        let keep = self
                                            .emit_walk_row(&mut ctx, is_index, k, val, visitor)?;
                                        if !keep {
                                            stopped = true;
                                        }
                                        return Ok(keep);
                                    }
                                    Ok(true)
                                })
                            },
                        )?;
                        if stopped {
                            return Ok(());
                        }
                        if !cont {
                            break;
                        }
                    }
                    while mi < mem_entries.len() {
                        if let Some(mv) = &mem_entries[mi].1
                            && !self.emit_walk_row(
                                &mut ctx,
                                is_index,
                                &mem_entries[mi].0,
                                mv,
                                visitor,
                            )?
                        {
                            return Ok(());
                        }
                        mi += 1;
                    }
                }
            } else if scan.reverse {
                for (k, v) in mem_entries.iter().rev() {
                    if let Some(mv) = v
                        && !self.emit_walk_row(&mut ctx, is_index, k, mv, visitor)?
                    {
                        return Ok(());
                    }
                }
            } else {
                for (k, v) in &mem_entries {
                    if let Some(mv) = v
                        && !self.emit_walk_row(&mut ctx, is_index, k, mv, visitor)?
                    {
                        return Ok(());
                    }
                }
            }
            return Ok(());
        }

        let (mem_entries, has_mem_data) = if self.mem_empty.load(Ordering::Acquire) {
            (Vec::new(), false)
        } else {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let mem_entries = Self::collect_mem_range_from_state(
                &guard,
                view.read_seq,
                view.flush_gen,
                source_tbl,
                scan.start_key,
                scan.end_key,
            );
            let has_mem_data = is_index && guard.table_has_mem_for_view(scan.data, view.flush_gen);
            (mem_entries, has_mem_data)
        };
        let mut ctx = DataLookupCtx::new(
            view,
            scan.data,
            is_index,
            has_mem_data,
            self.cache.max_bytes(),
        );
        self.kway_stream_entries(
            view,
            source_tbl,
            scan.start_key,
            scan.end_key,
            None,
            scan.reverse,
            mem_entries,
            &mut |k, v| self.emit_walk_row(&mut ctx, is_index, k, v, visitor),
        )
    }

    /// Streams live `(key, value)` entries in `[start_key, end_key)` (or matching `prefix`)
    /// across arbitrary numbers of segments + `mem_entries` using per-segment key-range pruning
    /// and an O(K)-memory streaming k-way merge (never materializing a full-table `BTreeMap`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn kway_stream_entries(
        &self,
        view: &StorageView,
        table: &str,
        start_key: &[u8],
        end_key: Option<&[u8]>,
        prefix: Option<&[u8]>,
        reverse: bool,
        mem_entries: MemPrefixEntries,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if let Some(end) = end_key
            && start_key >= end
        {
            return Ok(());
        }

        // Per-segment key-range pruning: skip segments whose key range cannot overlap.
        let mut matching: Vec<(usize, &TableSegment, usize, usize)> = Vec::new();
        for (seg_idx, seg) in view.segments.iter().enumerate() {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            let (b_start, b_end) = match prefix {
                Some(p) => tbl.block_range_for_prefix(p),
                None => tbl.block_range_for_bounds(start_key, end_key),
            };
            if b_start < b_end {
                matching.push((seg_idx, tbl, b_start, b_end));
            }
        }

        // 0 matching segments -> stream memtable entries directly.
        if matching.is_empty() {
            if reverse {
                for (k, v) in mem_entries.iter().rev() {
                    hpql_core::budget::check_interrupt()?;
                    if let Some(mv) = v
                        && !visitor(k, mv)?
                    {
                        break;
                    }
                }
            } else {
                for (k, v) in &mem_entries {
                    hpql_core::budget::check_interrupt()?;
                    if let Some(mv) = v
                        && !visitor(k, mv)?
                    {
                        break;
                    }
                }
            }
            return Ok(());
        }

        // 1 matching segment -> zero-heap single-segment + memtable streaming merge!
        if matching.len() == 1 {
            let (_, tbl, b_start, b_end) = matching[0];
            let bypass = self.scan_should_bypass_cache(b_end.saturating_sub(b_start));
            let mut scratch: Option<ReusableBlockCursor> = None;
            if reverse {
                let mut mi = mem_entries.len();
                for bi in (b_start..b_end).rev() {
                    let mut stopped = false;
                    let cont = self.with_scan_block_view(
                        view,
                        tbl.block_ref(bi),
                        bypass,
                        &mut scratch,
                        |block| {
                            let mut on_entry =
                                |k: &[u8], v: Option<&[u8]>| -> Result<bool, HpqlError> {
                                    while mi > 0 && mem_entries[mi - 1].0.as_slice() > k {
                                        mi -= 1;
                                        if let Some(mv) = &mem_entries[mi].1
                                            && !visitor(&mem_entries[mi].0, mv)?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                    }
                                    if mi > 0 && mem_entries[mi - 1].0.as_slice() == k {
                                        mi -= 1;
                                        if let Some(mv) = &mem_entries[mi].1
                                            && !visitor(&mem_entries[mi].0, mv)?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                    } else if let Some(val) = v
                                        && !visitor(k, val)?
                                    {
                                        stopped = true;
                                        return Ok(false);
                                    }
                                    Ok(true)
                                };
                            match prefix {
                                Some(p) => block.visit_prefix_rev(p, &mut on_entry),
                                None => block.visit_range_rev(start_key, end_key, &mut on_entry),
                            }
                        },
                    )?;
                    if stopped {
                        return Ok(());
                    }
                    if !cont {
                        break;
                    }
                }
                while mi > 0 {
                    mi -= 1;
                    if let Some(mv) = &mem_entries[mi].1
                        && !visitor(&mem_entries[mi].0, mv)?
                    {
                        return Ok(());
                    }
                }
            } else if mem_entries.is_empty() {
                for bi in b_start..b_end {
                    let mut stopped = false;
                    let cont = self.with_scan_block_view(
                        view,
                        tbl.block_ref(bi),
                        bypass,
                        &mut scratch,
                        |block| {
                            let mut on_entry =
                                |k: &[u8], v: Option<&[u8]>| -> Result<bool, HpqlError> {
                                    let Some(val) = v else {
                                        return Ok(true);
                                    };
                                    let keep = visitor(k, val)?;
                                    if !keep {
                                        stopped = true;
                                    }
                                    Ok(keep)
                                };
                            match prefix {
                                Some(p) => block.visit_prefix(p, &mut on_entry),
                                None => block.visit_range(start_key, end_key, &mut on_entry),
                            }
                        },
                    )?;
                    if stopped || !cont {
                        return Ok(());
                    }
                }
            } else {
                let mut mi = 0usize;
                for bi in b_start..b_end {
                    let mut stopped = false;
                    let cont = self.with_scan_block_view(
                        view,
                        tbl.block_ref(bi),
                        bypass,
                        &mut scratch,
                        |block| {
                            let mut on_entry =
                                |k: &[u8], v: Option<&[u8]>| -> Result<bool, HpqlError> {
                                    while mi < mem_entries.len() && mem_entries[mi].0.as_slice() < k
                                    {
                                        if let Some(mv) = &mem_entries[mi].1
                                            && !visitor(&mem_entries[mi].0, mv)?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                        mi += 1;
                                    }
                                    if mi < mem_entries.len() && mem_entries[mi].0.as_slice() == k {
                                        let keep = if let Some(mv) = &mem_entries[mi].1 {
                                            visitor(&mem_entries[mi].0, mv)?
                                        } else {
                                            true
                                        };
                                        mi += 1;
                                        if !keep {
                                            stopped = true;
                                        }
                                        return Ok(keep);
                                    }
                                    if let Some(val) = v {
                                        let keep = visitor(k, val)?;
                                        if !keep {
                                            stopped = true;
                                        }
                                        return Ok(keep);
                                    }
                                    Ok(true)
                                };
                            match prefix {
                                Some(p) => block.visit_prefix(p, &mut on_entry),
                                None => block.visit_range(start_key, end_key, &mut on_entry),
                            }
                        },
                    )?;
                    if stopped {
                        return Ok(());
                    }
                    if !cont {
                        break;
                    }
                }
                while mi < mem_entries.len() {
                    if let Some(mv) = &mem_entries[mi].1
                        && !visitor(&mem_entries[mi].0, mv)?
                    {
                        return Ok(());
                    }
                    mi += 1;
                }
            }
            return Ok(());
        }

        // K >= 2 matching segments -> O(K)-memory streaming k-way merge with zero-alloc index heap.
        let mut sources: Vec<KWaySource<'_>> = Vec::with_capacity(matching.len() + 1);
        for (rank, tbl, b_start, b_end) in matching {
            let mut src = if reverse {
                KWaySource::SegReverse {
                    tbl,
                    next_block: b_end,
                    start_block: b_start,
                    entries: Vec::new(),
                    rank,
                }
            } else {
                KWaySource::SegForward {
                    tbl,
                    next_block: b_start,
                    end_block: b_end,
                    cursor: None,
                    rank,
                }
            };
            if src.init(self, view, start_key, end_key, prefix)? && src.current_key().is_some() {
                sources.push(src);
            }
        }
        if !mem_entries.is_empty() {
            let src = if reverse {
                KWaySource::MemReverse {
                    entries: mem_entries,
                }
            } else {
                KWaySource::MemForward {
                    entries: mem_entries,
                    idx: 0,
                }
            };
            if src.current_key().is_some() {
                sources.push(src);
            }
        }

        let mut heap = KWayIndexHeap::with_capacity(sources.len(), reverse);
        for idx in 0..sources.len() {
            heap.push(idx, &sources);
        }

        let mut cur_key: Vec<u8> = Vec::with_capacity(64);
        while let Some(win_idx) = heap.pop(&sources) {
            let Some(k) = sources[win_idx].current_key() else {
                continue;
            };
            if let Some(v) = sources[win_idx].current_val()
                && !visitor(k, v)?
            {
                break;
            }
            cur_key.clear();
            cur_key.extend_from_slice(k);
            if sources[win_idx].advance(self, view, start_key, end_key, prefix)?
                && sources[win_idx].current_key().is_some()
            {
                heap.push(win_idx, &sources);
            }
            while let Some(dup_idx) = heap.peek() {
                if sources[dup_idx].current_key() != Some(cur_key.as_slice()) {
                    break;
                }
                let _ = heap.pop(&sources);
                if sources[dup_idx].advance(self, view, start_key, end_key, prefix)?
                    && sources[dup_idx].current_key().is_some()
                {
                    heap.push(dup_idx, &sources);
                }
            }
        }
        Ok(())
    }

    /// Collects matching entries for `(table, prefix)` across `overlay_segs` (oldest-to-newest)
    /// and merges `mem_entries` on top, returning a sorted deduplicated delta list.
    ///
    /// For typical small delta segments (e.g. flushed WAL), 98%+ of prefixes have zero matches
    /// in `overlay_segs`, allowing the base segment `segments[0]` to stream with zero allocation!
    fn collect_overlay_entries(
        &self,
        store: &BackingStore,
        file_epoch: u64,
        overlay_segs: &[Arc<Segment>],
        mem_entries: MemPrefixEntries,
        table: &str,
        prefix: &[u8],
    ) -> Result<MemPrefixEntries, HpqlError> {
        let mut any_overlay = false;
        let mut delta: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for seg in overlay_segs {
            let Some(tbl) = seg.tables.get(table) else {
                continue;
            };
            if tbl.is_empty()
                || (!prefix.is_empty()
                    && (prefix > tbl.table_last_key()
                        || (!tbl.first_key_0().starts_with(prefix) && prefix < tbl.first_key_0())))
            {
                continue;
            }
            let (start, end) = tbl.block_range_for_prefix(prefix);
            for bi in start..end {
                let block = self.load_block(store, file_epoch, tbl.block_ref(bi))?;
                let cont = block.visit_prefix(prefix, &mut |k, v| {
                    any_overlay = true;
                    delta.insert(k.to_vec(), v.map(<[u8]>::to_vec));
                    Ok(true)
                })?;
                if !cont {
                    break;
                }
            }
        }
        if !any_overlay {
            return Ok(mem_entries);
        }
        for (k, v) in mem_entries {
            delta.insert(k, v);
        }
        Ok(delta.into_iter().collect())
    }

    /// Returns `Some((base_opt, overlay_segs))` when the oldest segment containing `table` is a
    /// clean base segment (no tombstones) and at most 4 small delta segments (`< 16` blocks each)
    /// overlay it, enabling zero-allocation streaming merges even after WAL flushes.
    /// Larger overlays fall through to the true O(K)-memory streaming k-way merge.
    fn base_and_small_overlay<'a>(
        segments: &'a [Arc<Segment>],
        table: &str,
    ) -> Option<(Option<&'a TableSegment>, &'a [Arc<Segment>])> {
        let Some(first_idx) = segments.iter().position(|s| s.tables.contains_key(table)) else {
            return Some((None, &[]));
        };
        let overlay = &segments[first_idx + 1..];
        let mut overlay_with_table = 0usize;
        for seg in overlay {
            if let Some(t) = seg.tables.get(table) {
                overlay_with_table += 1;
                if overlay_with_table > 4 || t.num_blocks() >= 16 {
                    return None;
                }
            }
        }
        let base = segments[first_idx].tables.get(table)?;
        if base.has_tombstones {
            return None;
        }
        Some((Some(base), overlay))
    }

    /// Streams raw `(key, value)` pairs for `(table, prefix)` without any secondary data-table lookup.
    /// Uses the single-segment + memtable streaming merge with early stop when possible.
    #[allow(clippy::too_many_lines)]
    fn walk_prefix_raw_at(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        if let Some((seg_tbl, overlay_segs)) = Self::base_and_small_overlay(&view.segments, table) {
            {
                let mem_guard = if self.mem_empty.load(Ordering::Acquire) {
                    None
                } else {
                    Some(
                        self.state
                            .read()
                            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?,
                    )
                };
                let mem_only = mem_guard.as_ref().map_or_else(Vec::new, |g| {
                    Self::collect_mem_prefix_from_state(
                        g,
                        view.read_seq,
                        view.flush_gen,
                        table,
                        prefix,
                    )
                });
                drop(mem_guard);
                let mem_entries = if overlay_segs.is_empty() {
                    mem_only
                } else {
                    self.collect_overlay_entries(
                        &view.store,
                        view.file_epoch,
                        overlay_segs,
                        mem_only,
                        table,
                        prefix,
                    )?
                };
                if let Some(tbl) = seg_tbl {
                    let (start, end) = tbl.block_range_for_prefix(prefix);
                    let bypass = self.scan_should_bypass_cache(end.saturating_sub(start));
                    let mut scratch: Option<ReusableBlockCursor> = None;
                    if reverse {
                        let mut mi = mem_entries.len();
                        for bi in (start..end).rev() {
                            hpql_core::budget::check_interrupt()?;
                            let mut stopped = false;
                            let cont = self.with_scan_block_view(
                                view,
                                tbl.block_ref(bi),
                                bypass,
                                &mut scratch,
                                |block| {
                                    block.visit_prefix_rev(prefix, &mut |k, v| {
                                        charge(0, 1)?;
                                        while mi > 0 && mem_entries[mi - 1].0.as_slice() > k {
                                            mi -= 1;
                                            if let Some(mv) = &mem_entries[mi].1
                                                && !visitor(&mem_entries[mi].0, mv)?
                                            {
                                                stopped = true;
                                                return Ok(false);
                                            }
                                        }
                                        if mi > 0 && mem_entries[mi - 1].0.as_slice() == k {
                                            mi -= 1;
                                            if let Some(mv) = &mem_entries[mi].1
                                                && !visitor(&mem_entries[mi].0, mv)?
                                            {
                                                stopped = true;
                                                return Ok(false);
                                            }
                                        } else if let Some(val) = v
                                            && !visitor(k, val)?
                                        {
                                            stopped = true;
                                            return Ok(false);
                                        }
                                        Ok(true)
                                    })
                                },
                            )?;
                            if stopped {
                                return Ok(());
                            }
                            if !cont {
                                break;
                            }
                        }
                        while mi > 0 {
                            mi -= 1;
                            charge(0, 1)?;
                            if let Some(mv) = &mem_entries[mi].1
                                && !visitor(&mem_entries[mi].0, mv)?
                            {
                                return Ok(());
                            }
                        }
                    } else if mem_entries.is_empty() {
                        for bi in start..end {
                            hpql_core::budget::check_interrupt()?;
                            let mut stopped = false;
                            let cont = self.with_scan_block_view(
                                view,
                                tbl.block_ref(bi),
                                bypass,
                                &mut scratch,
                                |block| {
                                    block.visit_prefix(prefix, &mut |k, v| {
                                        charge(0, 1)?;
                                        let Some(val) = v else {
                                            return Ok(true);
                                        };
                                        let keep = visitor(k, val)?;
                                        if !keep {
                                            stopped = true;
                                        }
                                        Ok(keep)
                                    })
                                },
                            )?;
                            if stopped || !cont {
                                return Ok(());
                            }
                        }
                    } else {
                        let mut mi = 0usize;
                        for bi in start..end {
                            hpql_core::budget::check_interrupt()?;
                            let mut stopped = false;
                            let cont = self.with_scan_block_view(
                                view,
                                tbl.block_ref(bi),
                                bypass,
                                &mut scratch,
                                |block| {
                                    block.visit_prefix(prefix, &mut |k, v| {
                                        charge(0, 1)?;
                                        while mi < mem_entries.len()
                                            && mem_entries[mi].0.as_slice() < k
                                        {
                                            charge(0, 1)?;
                                            if let Some(mv) = &mem_entries[mi].1
                                                && !visitor(&mem_entries[mi].0, mv)?
                                            {
                                                stopped = true;
                                                return Ok(false);
                                            }
                                            mi += 1;
                                        }
                                        if mi < mem_entries.len()
                                            && mem_entries[mi].0.as_slice() == k
                                        {
                                            let keep = if let Some(mv) = &mem_entries[mi].1 {
                                                visitor(&mem_entries[mi].0, mv)?
                                            } else {
                                                true
                                            };
                                            mi += 1;
                                            if !keep {
                                                stopped = true;
                                            }
                                            return Ok(keep);
                                        }
                                        if let Some(val) = v {
                                            let keep = visitor(k, val)?;
                                            if !keep {
                                                stopped = true;
                                            }
                                            return Ok(keep);
                                        }
                                        Ok(true)
                                    })
                                },
                            )?;
                            if stopped {
                                return Ok(());
                            }
                            if !cont {
                                break;
                            }
                        }
                        while mi < mem_entries.len() {
                            charge(0, 1)?;
                            if let Some(mv) = &mem_entries[mi].1
                                && !visitor(&mem_entries[mi].0, mv)?
                            {
                                return Ok(());
                            }
                            mi += 1;
                        }
                    }
                } else if reverse {
                    for (k, v) in mem_entries.iter().rev() {
                        charge(0, 1)?;
                        if let Some(mv) = v
                            && !visitor(k, mv)?
                        {
                            return Ok(());
                        }
                    }
                } else {
                    for (k, v) in &mem_entries {
                        charge(0, 1)?;
                        if let Some(mv) = v
                            && !visitor(k, mv)?
                        {
                            return Ok(());
                        }
                    }
                }
                return Ok(());
            }
        }
        let mem_entries = if self.mem_empty.load(Ordering::Acquire) {
            Vec::new()
        } else {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            Self::collect_mem_prefix_from_state(
                &guard,
                view.read_seq,
                view.flush_gen,
                table,
                prefix,
            )
        };
        self.kway_stream_entries(
            view,
            table,
            prefix,
            None,
            Some(prefix),
            reverse,
            mem_entries,
            &mut |k, v| {
                charge(0, 1)?;
                visitor(k, v)
            },
        )
    }

    #[allow(clippy::too_many_lines)]
    fn prefix_exists_at(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
    ) -> Result<bool, HpqlError> {
        // Fast check against memtable (+ frozen MVCC mems) + single segment, releasing
        // `state.read()` BEFORE loading blocks from disk!
        if let Some(seg_tbl) = Self::single_clean_or_empty_for_prefix(&view.segments, table, prefix)
        {
            let deleted_in_mem: Option<Vec<Vec<u8>>> = if self.mem_empty.load(Ordering::Acquire) {
                None
            } else {
                let guard = self
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                let mem_entries = Self::collect_mem_prefix_from_state(
                    &guard,
                    view.read_seq,
                    view.flush_gen,
                    table,
                    prefix,
                );
                let mut dels = Vec::new();
                for (k, v) in mem_entries {
                    if v.is_some() {
                        return Ok(true);
                    }
                    dels.push(k);
                }
                (!dels.is_empty()).then_some(dels)
            };
            if let Some(tbl) = seg_tbl {
                let (start, end) = tbl.block_range_for_prefix(prefix);
                for bi in start..end {
                    hpql_core::budget::check_interrupt()?;
                    let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(bi))?;
                    let mut found = false;
                    let cont = block.visit_prefix(prefix, &mut |k, v| {
                        hpql_core::budget::check_interrupt()?;
                        if v.is_some() {
                            let hidden = deleted_in_mem.as_ref().is_some_and(|dels| {
                                dels.binary_search_by(|d| d.as_slice().cmp(k)).is_ok()
                            });
                            if !hidden {
                                found = true;
                                return Ok(false);
                            }
                        }
                        Ok(true)
                    })?;
                    if found {
                        return Ok(true);
                    }
                    if !cont {
                        break;
                    }
                }
            }
            return Ok(false);
        }
        // Fast multi-segment check when memtable is empty and all segments for `table` are
        // tombstone-free: probe only range-overlapping segments one-by-one without opening a
        // K-way streaming merge heap!
        if self.mem_empty.load(Ordering::Acquire)
            && view
                .segments
                .iter()
                .filter_map(|s| s.tables.get(table))
                .all(|t| !t.has_tombstones)
        {
            for seg in view.segments.iter().rev() {
                let Some(tbl) = seg.tables.get(table) else {
                    continue;
                };
                if tbl.is_empty() {
                    continue;
                }
                if !prefix.is_empty() {
                    if tbl.table_last_key() < prefix {
                        continue;
                    }
                    let fk0 = tbl.first_key_0();
                    if fk0 > prefix && !fk0.starts_with(prefix) {
                        continue;
                    }
                }
                let (start, end) = tbl.block_range_for_prefix(prefix);
                for bi in start..end {
                    hpql_core::budget::check_interrupt()?;
                    let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(bi))?;
                    let mut found = false;
                    let cont = block.visit_prefix(prefix, &mut |_, v| {
                        hpql_core::budget::check_interrupt()?;
                        if v.is_some() {
                            found = true;
                            return Ok(false);
                        }
                        Ok(true)
                    })?;
                    if found {
                        return Ok(true);
                    }
                    if !cont {
                        break;
                    }
                }
            }
            return Ok(false);
        }
        let mut found = false;
        self.walk_prefix_raw_at(view, table, prefix, false, &mut |_, _| {
            found = true;
            Ok(false)
        })?;
        Ok(found)
    }

    fn count_prefix_at(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
    ) -> Result<u64, HpqlError> {
        if prefix.is_empty() {
            return self.row_count_at(view, table);
        }
        if let Some(tbl) =
            self.single_clean_table_for_prefix(&view.segments, view.flush_gen, table, prefix)?
        {
            let mut count = 0_u64;
            let (start, end) = tbl.block_range_for_prefix(prefix);
            for bi in start..end {
                hpql_core::budget::check_interrupt()?;
                let block = self.load_block(&view.store, view.file_epoch, tbl.block_ref(bi))?;
                let (blk_count, keep_going) = block.count_prefix(prefix)?;
                count += blk_count;
                charge(0, usize::try_from(blk_count).unwrap_or(usize::MAX).max(1))?;
                if !keep_going {
                    break;
                }
            }
            return Ok(count);
        }
        let mut count = 0_u64;
        self.walk_prefix_raw_at(view, table, prefix, false, &mut |_, _| {
            count += 1;
            Ok(true)
        })?;
        Ok(count)
    }

    fn row_count_at(&self, view: &StorageView, table: &str) -> Result<u64, HpqlError> {
        charge(0, 1)?;
        if let Some(tbl) = self.single_clean_table(&view.segments, view.flush_gen, table)?
            && !tbl.has_tombstones
        {
            return Ok(tbl.live_count);
        }
        // O(K) fast path for multi-segment cold builds with clean, strictly disjoint segments.
        let mem_empty_for_table = if self.mem_empty.load(Ordering::Acquire) {
            true
        } else {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            !guard.table_has_mem_for_view(table, view.flush_gen)
        };
        if mem_empty_for_table {
            let mut segs: Vec<&TableSegment> = view
                .segments
                .iter()
                .filter_map(|s| s.tables.get(table).filter(|t| !t.is_empty()))
                .collect();
            if segs.is_empty() {
                return Ok(0);
            }
            if segs.iter().all(|t| !t.has_tombstones) {
                segs.sort_by(|a, b| a.first_key_0().cmp(b.first_key_0()));
                if segs
                    .windows(2)
                    .all(|w| w[0].table_last_key() < w[1].first_key_0())
                {
                    return Ok(segs.iter().map(|t| t.live_count).sum());
                }
            }
        }
        let mut count = 0u64;
        self.walk_prefix_raw_at(view, table, &[], false, &mut |_, _| {
            count += 1;
            Ok(true)
        })?;
        Ok(count)
    }

    fn estimate_prefix_at(
        &self,
        view: &StorageView,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        if cap == 0 {
            return Ok(Some(0));
        }
        let mut count = 0usize;
        self.walk_prefix_raw_at(view, table, prefix, false, &mut |_, _| {
            count += 1;
            Ok(count < cap)
        })?;
        Ok(Some(count))
    }

    fn encode_wal_staged_into(grouped: &[(String, StagedTable, usize)], out: &mut Vec<u8>) {
        encode_varint(grouped.len(), out);
        for (table, staged, count) in grouped {
            encode_varint(table.len(), out);
            out.extend_from_slice(table.as_bytes());
            encode_varint(*count, out);
            for (key, val) in staged.iter_range(&[], None, false) {
                encode_varint(key.len(), out);
                out.extend_from_slice(key);
                match val {
                    None => encode_varint(0, out),
                    Some(v) => {
                        encode_varint(v.len() + 1, out);
                        out.extend_from_slice(v);
                    }
                }
            }
        }
    }

    fn encode_wal_ops_into(ops: &[WalOp], out: &mut Vec<u8>) {
        encode_varint(ops.len(), out);
        for (table, key, val) in ops {
            encode_varint(table.len(), out);
            out.extend_from_slice(table.as_bytes());
            encode_varint(key.len(), out);
            out.extend_from_slice(key);
            match val {
                None => encode_varint(0, out),
                Some(v) => {
                    encode_varint(v.len() + 1, out);
                    out.extend_from_slice(v);
                }
            }
        }
    }

    fn decode_wal_ops(mut input: &[u8]) -> Result<Vec<WalOp>, HpqlError> {
        let err = || HpqlError::Corrupt("corrupt WAL frame".into());
        let (count, rest) = decode_varint(input).ok_or_else(err)?;
        input = rest;
        let mut out = Vec::with_capacity(count.min(input.len() / 3));
        for _ in 0..count {
            let (tlen, rest) = decode_varint(input).ok_or_else(err)?;
            if rest.len() < tlen {
                return Err(err());
            }
            let (tbytes, rest) = rest.split_at(tlen);
            let table = String::from_utf8(tbytes.to_vec()).map_err(|_| err())?;
            let (klen, rest) = decode_varint(rest).ok_or_else(err)?;
            if rest.len() < klen {
                return Err(err());
            }
            let (kbytes, rest) = rest.split_at(klen);
            let (vtag, rest) = decode_varint(rest).ok_or_else(err)?;
            let (val, rest) = if vtag == 0 {
                (None, rest)
            } else {
                let vlen = vtag - 1;
                if rest.len() < vlen {
                    return Err(err());
                }
                let (vbytes, tail) = rest.split_at(vlen);
                (Some(vbytes.to_vec()), tail)
            };
            out.push((table, kbytes.to_vec(), val));
            input = rest;
        }
        if !input.is_empty() {
            return Err(err());
        }
        Ok(out)
    }

    fn ensure_writer_healthy(&self) -> Result<(), HpqlError> {
        if self.writer_failed.load(Ordering::Acquire) {
            return Err(HpqlError::Storage(
                "storage writer halted after previous I/O failure; reopen required".into(),
            ));
        }
        Ok(())
    }

    /// Truncates uncommitted bytes written beyond `base_offset` after a pre-superblock I/O error
    /// so subsequent WAL appends cannot leave non-zero garbage past `wal_end`. If truncation
    /// itself fails, halts the writer so recovery remains clean.
    fn rollback_uncommitted_tail(&self, store: &BackingStore, base_offset: u64) {
        match store.set_len(base_offset) {
            Ok(()) => {
                let _ = store.sync_data();
                if let Ok(mut guard) = self.state.write() {
                    guard.allocated_len = guard.allocated_len.min(base_offset);
                }
            }
            Err(_) => {
                self.writer_failed.store(true, Ordering::Release);
            }
        }
    }

    /// Commits a superblock transition and any newly required `HPQLFT01` header feature flags
    /// crash-safely. Caller MUST hold `self.write_mu`.
    ///
    /// - When `next_features == prev_features`: single A/B superblock flip (`prev_slot ^ 1`).
    /// - When `next_features` changes superblock AAD/CRC (`INCOMPAT_AUTH_HEADER` added or any bit
    ///   changed while `INCOMPAT_AUTH_HEADER` is active):
    ///   1. Write `next_slot` (`gen = prev_gen + 1`) sealed with `next_features` + sync.
    ///   2. Write `HPQLFT01` (`28..52`) for `next_features` + sync.
    ///   3. Write `prev_slot` (`gen = prev_gen + 2`) sealed with `next_features` + sync.
    ///
    ///   Crash before Step 2 recovers cleanly to `prev_slot` (`prev_features`); crash after Step 2
    ///   recovers cleanly to `next_slot` (`next_features`) with older readers rejected at header check.
    /// - When `next_features` keeps the legacy superblock AAD/CRC (adding `compat` or `ro_compat`
    ///   without `INCOMPAT_AUTH_HEADER`):
    ///   1. Write `HPQLFT01` (`28..52`) + sync.
    ///   2. Write `next_slot` (`gen = prev_gen + 1`) + sync.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn commit_superblock_with_features_locked(
        &self,
        store: &BackingStore,
        db_id: &[u8; 16],
        prev_slot: u8,
        prev_gen: u64,
        prev_features: HeaderFeatures,
        next_features: HeaderFeatures,
        sb_template: Superblock,
        durability: Durability,
        context: &str,
    ) -> Result<(u8, u64), HpqlError> {
        let next_slot = prev_slot ^ 1;
        let next_gen = prev_gen
            .checked_add(1)
            .ok_or_else(|| HpqlError::Storage("superblock generation overflow".into()))?;
        let sb1 = Superblock {
            generation: next_gen,
            ..sb_template
        };
        let _suppress = hpql_core::budget::suppress_interrupts();
        if next_features == prev_features {
            let sb_sealed = seal_superblock(
                &sb1,
                db_id,
                next_slot,
                next_features,
                self.sb_cipher.as_ref(),
            )?;
            if let Err(e) = store.write_all_at(slot_offset(next_slot), &sb_sealed) {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} superblock write failed: {e}"
                )));
            }
            if durability == Durability::Full
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} superblock sync failed after write: {e}"
                )));
            }
            return Ok((next_slot, next_gen));
        }

        let feat_block = next_features.encode_block_bytes();
        let feat_offset = u64::try_from(FEATURE_BLOCK_OFFSET).unwrap_or(28);
        let aad_changed = prev_features.sb_auth_features() != next_features.sb_auth_features();
        if aad_changed {
            let sb1_sealed = seal_superblock(
                &sb1,
                db_id,
                next_slot,
                next_features,
                self.sb_cipher.as_ref(),
            )?;
            if let Err(e) = store.write_all_at(slot_offset(next_slot), &sb1_sealed) {
                self.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!(
                    "{context} feature-upgrade superblock write failed: {e}"
                )));
            }
            if durability != Durability::None
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!(
                    "{context} feature-upgrade superblock sync failed: {e}"
                )));
            }
            if let Err(e) = store.write_all_at(feat_offset, &feat_block) {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} header feature write failed: {e}"
                )));
            }
            if durability != Durability::None
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} header feature sync failed after write: {e}"
                )));
            }
            let gen2 = next_gen
                .checked_add(1)
                .ok_or_else(|| HpqlError::Storage("superblock generation overflow".into()))?;
            let sb2 = Superblock {
                generation: gen2,
                ..sb_template
            };
            let sb2_sealed = seal_superblock(
                &sb2,
                db_id,
                prev_slot,
                next_features,
                self.sb_cipher.as_ref(),
            )?;
            if let Err(e) = store.write_all_at(slot_offset(prev_slot), &sb2_sealed) {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} secondary superblock reseal write failed: {e}"
                )));
            }
            if durability != Durability::None
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} secondary superblock reseal sync failed: {e}"
                )));
            }
            Ok((prev_slot, gen2))
        } else {
            if let Err(e) = store.write_all_at(feat_offset, &feat_block) {
                self.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!(
                    "{context} header feature write failed: {e}"
                )));
            }
            if durability != Durability::None
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!(
                    "{context} header feature sync failed: {e}"
                )));
            }
            let sb1_sealed = seal_superblock(
                &sb1,
                db_id,
                next_slot,
                next_features,
                self.sb_cipher.as_ref(),
            )?;
            if let Err(e) = store.write_all_at(slot_offset(next_slot), &sb1_sealed) {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} superblock write failed: {e}"
                )));
            }
            if durability == Durability::Full
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "{context} superblock sync failed after write: {e}"
                )));
            }
            Ok((next_slot, next_gen))
        }
    }

    /// Direct borrowed-arena segment writer (skips `FlatBlocks` intermediate copy and allows
    /// callers to reuse `FlatKvTable` buffers across streaming chunks).
    #[allow(clippy::too_many_lines)]
    fn write_segment_direct_flat_locked(
        &self,
        tables_input: &[(&str, &crate::FlatKvTable)],
        new_seq: u64,
    ) -> Result<(), HpqlError> {
        self.ensure_writer_healthy()?;
        let (store, db_id, prev_features, base_offset, seg_id, prev_segments, prev_slot, prev_gen) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (
                Arc::clone(&guard.store),
                guard.db_id,
                guard.features,
                guard.wal_end,
                u64::from(guard.next_seg_id),
                Arc::clone(&guard.segments),
                guard.active_slot,
                guard.generation,
            )
        };

        // With MANIFEST_V3 per-segment footers, Bloom filters are stored once per segment
        // footer rather than repeated in the top-level manifest — always build them so
        // bulk-load uniqueness probes and post-ingest resolution queries stay fast!
        let (mut segment, seg_total_bytes) = match build_segment_direct_flat(
            seg_id,
            tables_input,
            base_offset,
            self.cipher.as_ref(),
            false,
            self.zone_maps_enabled.load(Ordering::Acquire),
            |off, bytes| {
                store
                    .write_all_at(off, bytes)
                    .map_err(|e| HpqlError::Storage(format!("segment write failed: {e}")))
            },
        ) {
            Ok(v) => v,
            Err(e) => {
                self.rollback_uncommitted_tail(&store, base_offset);
                return Err(e);
            }
        };
        let mut cursor = base_offset + seg_total_bytes;
        if !segment.tables.is_empty() {
            match write_segment_footer(&store, self.cipher.as_ref(), cursor, &mut segment) {
                Ok(next) => cursor = next,
                Err(e) => {
                    self.rollback_uncommitted_tail(&store, base_offset);
                    return Err(e);
                }
            }
        }
        let manifest_offset = cursor;

        let mut next_segments = (*prev_segments).clone();
        if !segment.tables.is_empty() {
            next_segments.push(Arc::new(segment));
        }
        let next_seg_id = u32::try_from(seg_id + 1)
            .map_err(|_| HpqlError::Storage("segment id overflow".into()))?;

        if self.defer_manifest.load(Ordering::Acquire) {
            let mut guard = self
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            guard.segments = Arc::new(next_segments);
            guard.next_seg_id = next_seg_id;
            guard.data_end = manifest_offset;
            guard.wal_end = manifest_offset;
            guard.allocated_len = guard.allocated_len.max(manifest_offset);
            self.commit_seq.store(new_seq, Ordering::Release);
            return Ok(());
        }

        let manifest_raw = encode_manifest(&next_segments);
        let manifest_sealed =
            seal_metadata_block(&manifest_raw, manifest_offset, self.cipher.as_ref())?;
        let manifest_len = u32::try_from(manifest_sealed.len())
            .map_err(|_| HpqlError::Storage("manifest exceeds 4 GiB".into()))?;
        if let Err(e) = store.write_all_at(manifest_offset, &manifest_sealed) {
            self.rollback_uncommitted_tail(&store, base_offset);
            return Err(HpqlError::Storage(format!("manifest write failed: {e}")));
        }

        let new_data_end = manifest_offset + u64::from(manifest_len);
        let durability = Durability::from_u8(self.durability.load(Ordering::Acquire));
        if durability != Durability::None
            && let Err(e) = store.sync_data()
        {
            self.rollback_uncommitted_tail(&store, base_offset);
            return Err(HpqlError::Storage(format!("segment sync failed: {e}")));
        }

        let next_features = required_storage_features(prev_features, &next_segments);
        let sb_template = Superblock {
            generation: 0,
            manifest_offset,
            manifest_len,
            next_seg_id,
            data_end: new_data_end,
            wal_start: new_data_end,
            commit_seq: new_seq,
        };
        let (final_slot, final_gen) = self.commit_superblock_with_features_locked(
            &store,
            &db_id,
            prev_slot,
            prev_gen,
            prev_features,
            next_features,
            sb_template,
            durability,
            "segment",
        )?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        guard.features = next_features;
        guard.segments = Arc::new(next_segments);
        guard.active_slot = final_slot;
        guard.generation = final_gen;
        guard.next_seg_id = next_seg_id;
        guard.manifest_offset = manifest_offset;
        guard.manifest_len = manifest_len;
        guard.data_end = new_data_end;
        guard.wal_end = new_data_end;
        guard.allocated_len = guard.allocated_len.max(new_data_end);
        self.commit_seq.store(new_seq, Ordering::Release);
        Ok(())
    }

    /// Writes a new segment + updated manifest and flips the A/B superblock atomically.
    /// Caller MUST hold `self.write_mu`.
    #[allow(clippy::too_many_lines)]
    fn write_segment_locked(
        &self,
        tables_input: TableEntriesInput,
        clear_mem: bool,
        new_seq: u64,
    ) -> Result<(), HpqlError> {
        self.ensure_writer_healthy()?;
        let (store, db_id, prev_features, base_offset, seg_id, prev_segments, prev_slot, prev_gen) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (
                Arc::clone(&guard.store),
                guard.db_id,
                guard.features,
                guard.wal_end,
                u64::from(guard.next_seg_id),
                Arc::clone(&guard.segments),
                guard.active_slot,
                guard.generation,
            )
        };

        let (mut segment, seg_total_bytes) = match build_segment_streaming(
            seg_id,
            tables_input,
            base_offset,
            self.cipher.as_ref(),
            self.zone_maps_enabled.load(Ordering::Acquire),
            |chunk_off, chunk_bytes| {
                store
                    .write_all_at(chunk_off, chunk_bytes)
                    .map_err(|e| HpqlError::Storage(format!("segment write failed: {e}")))
            },
        ) {
            Ok(v) => v,
            Err(e) => {
                self.rollback_uncommitted_tail(&store, base_offset);
                return Err(e);
            }
        };
        let mut cursor = base_offset + seg_total_bytes;
        if !segment.tables.is_empty() {
            match write_segment_footer(&store, self.cipher.as_ref(), cursor, &mut segment) {
                Ok(next) => cursor = next,
                Err(e) => {
                    self.rollback_uncommitted_tail(&store, base_offset);
                    return Err(e);
                }
            }
        }
        let manifest_offset = cursor;

        let mut next_segments = (*prev_segments).clone();
        if !segment.tables.is_empty() {
            next_segments.push(Arc::new(segment));
        }
        let next_seg_id = u32::try_from(seg_id + 1)
            .map_err(|_| HpqlError::Storage("segment id overflow".into()))?;

        // During multi-chunk streaming bulk loads, defer manifest serialization & superblock
        // flips until the final chunk so we avoid O(N^2) manifest rewrites and keep crashes
        // 100% atomic against the previous committed superblock.
        if self.defer_manifest.load(Ordering::Acquire) {
            let mut guard = self
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            guard.segments = Arc::new(next_segments);
            if clear_mem {
                let (all_empty, has_frozen) =
                    guard.clear_mem_preserving_active(self.active_views.load(Ordering::Acquire));
                self.has_frozen_mems.store(has_frozen, Ordering::Release);
                self.mem_empty.store(all_empty, Ordering::Release);
            }
            guard.next_seg_id = next_seg_id;
            guard.data_end = manifest_offset;
            guard.wal_end = manifest_offset;
            guard.allocated_len = guard.allocated_len.max(manifest_offset);
            self.commit_seq.store(new_seq, Ordering::Release);
            return Ok(());
        }

        let manifest_raw = encode_manifest(&next_segments);
        let manifest_sealed =
            seal_metadata_block(&manifest_raw, manifest_offset, self.cipher.as_ref())?;
        let manifest_len = u32::try_from(manifest_sealed.len())
            .map_err(|_| HpqlError::Storage("manifest exceeds 4 GiB".into()))?;
        if let Err(e) = store.write_all_at(manifest_offset, &manifest_sealed) {
            self.rollback_uncommitted_tail(&store, base_offset);
            return Err(HpqlError::Storage(format!("manifest write failed: {e}")));
        }

        let new_data_end = manifest_offset + u64::from(manifest_len);
        let durability = Durability::from_u8(self.durability.load(Ordering::Acquire));
        if durability != Durability::None
            && let Err(e) = store.sync_data()
        {
            self.rollback_uncommitted_tail(&store, base_offset);
            return Err(HpqlError::Storage(format!("segment sync failed: {e}")));
        }

        let next_features = required_storage_features(prev_features, &next_segments);
        let sb_template = Superblock {
            generation: 0,
            manifest_offset,
            manifest_len,
            next_seg_id,
            data_end: new_data_end,
            wal_start: new_data_end,
            commit_seq: new_seq,
        };
        let (final_slot, final_gen) = self.commit_superblock_with_features_locked(
            &store,
            &db_id,
            prev_slot,
            prev_gen,
            prev_features,
            next_features,
            sb_template,
            durability,
            "segment",
        )?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        guard.features = next_features;
        guard.segments = Arc::new(next_segments);
        if clear_mem {
            let (all_empty, has_frozen) =
                guard.clear_mem_preserving_active(self.active_views.load(Ordering::Acquire));
            self.has_frozen_mems.store(has_frozen, Ordering::Release);
            self.mem_empty.store(all_empty, Ordering::Release);
        }
        guard.active_slot = final_slot;
        guard.generation = final_gen;
        guard.next_seg_id = next_seg_id;
        guard.manifest_offset = manifest_offset;
        guard.manifest_len = manifest_len;
        guard.data_end = new_data_end;
        guard.wal_end = new_data_end;
        guard.allocated_len = guard.allocated_len.max(new_data_end);
        self.commit_seq.store(new_seq, Ordering::Release);
        Ok(())
    }

    /// Preallocates zero-filled extents ahead of `needed_end` for file-backed `Durability::Full`
    /// stores so subsequent WAL commits overwrite existing disk blocks and `fdatasync` avoids
    /// inode size metadata flushes. Caller MUST hold `self.write_mu`.
    fn ensure_wal_preallocated_locked(
        &self,
        store: &BackingStore,
        needed_end: u64,
    ) -> Result<(), HpqlError> {
        if !store.is_file()
            || Durability::from_u8(self.durability.load(Ordering::Acquire)) != Durability::Full
        {
            return Ok(());
        }
        let (data_end, allocated_len) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (guard.data_end, guard.allocated_len)
        };
        if needed_end <= allocated_len {
            return Ok(());
        }
        let wal_span = needed_end.saturating_sub(data_end);
        let chunk = if wal_span <= WAL_PREALLOC_SMALL {
            WAL_PREALLOC_SMALL
        } else if wal_span <= WAL_PREALLOC_MEDIUM {
            WAL_PREALLOC_MEDIUM
        } else {
            WAL_PREALLOC_MAX
        };
        let raw_target = needed_end.max(allocated_len.saturating_add(chunk));
        let target = raw_target
            .saturating_add(WAL_PREALLOC_ALIGN - 1)
            .checked_div(WAL_PREALLOC_ALIGN)
            .map_or(raw_target, |pages| pages.saturating_mul(WAL_PREALLOC_ALIGN));
        store
            .preallocate_zero_range(allocated_len, target)
            .map_err(|e| HpqlError::Storage(format!("WAL preallocation failed: {e}")))?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        guard.allocated_len = guard.allocated_len.max(target);
        Ok(())
    }

    /// Flushes the in-memory WAL buffer into an immutable compressed segment.
    /// Packs each sorted `VersionedTable` directly into a contiguous [`FlatChangeBatch`]
    /// (2 allocations/table instead of `2 * N` small `Vec<u8>` clones), eliminating
    /// shutdown-flush heap spikes and allocator arena fragmentation.
    /// Caller MUST hold `self.write_mu`.
    fn flush_mem_locked(&self) -> Result<(), HpqlError> {
        let (tables_input, cur_seq) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            if guard.mem.is_empty() {
                self.flush_retry_needed.store(false, Ordering::Release);
                return Ok(());
            }
            let mut tables = Vec::with_capacity(guard.mem.len());
            for (name, map) in &guard.mem {
                if map.is_empty() {
                    continue;
                }
                let est_bytes: usize = map
                    .iter()
                    .map(|(k, v)| k.len() + v.latest().map_or(0, <[u8]>::len))
                    .sum();
                let mut flat = FlatChangeBatch::with_capacity(map.len(), est_bytes);
                for (k, versions) in map {
                    match versions.latest() {
                        Some(v) => flat.push_put(k, v)?,
                        None => flat.push_delete(k)?,
                    }
                }
                tables.push((name.clone(), TableEntries::FlatChanges(flat)));
            }
            (tables, self.commit_seq.load(Ordering::Acquire))
        };
        if tables_input.is_empty() {
            self.flush_retry_needed.store(false, Ordering::Release);
            return Ok(());
        }
        self.write_segment_locked(tables_input, true, cur_seq)?;
        self.flush_retry_needed.store(false, Ordering::Release);
        Ok(())
    }

    /// Appends staged transaction changes directly to WAL (`HPW2`) and `MemTable` without
    /// materializing intermediate `Vec<(Vec<u8>, Option<Vec<u8>>)>` copies.
    /// Caller MUST hold `self.write_mu`.
    #[allow(clippy::too_many_lines)]
    fn commit_staged_changes_locked(
        &self,
        changes: BTreeMap<String, StagedTable>,
        wal_buf: &mut Vec<u8>,
    ) -> Result<(), HpqlError> {
        let mut grouped: Vec<(String, StagedTable, usize)> = Vec::with_capacity(changes.len());
        let mut est_payload = 8usize;
        for (table, staged) in changes {
            let count = staged.merged_len();
            if count > 0 {
                est_payload = est_payload.saturating_add(table.len() + 16 + staged.approx_bytes());
                grouped.push((table, staged, count));
            }
        }
        if grouped.is_empty() {
            return Ok(());
        }
        if self.writer_failed.load(Ordering::Acquire) {
            return Err(HpqlError::Storage(
                "storage writer halted after previous I/O failure; reopen required".into(),
            ));
        }
        // Apply hard backpressure if a prior opportunistic memtable flush failed: retry
        // flushing BEFORE appending more WAL/MemTable bytes so memory & WAL stay bounded.
        if self.flush_retry_needed.load(Ordering::Acquire) {
            self.flush_mem_locked()?;
        }
        let next_seq = self.commit_seq.load(Ordering::Acquire) + 1;

        let (store, wal_offset) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (Arc::clone(&guard.store), guard.wal_end)
        };

        wal_buf.clear();
        if let Some(c) = self.cipher.as_ref() {
            let mut raw_ops = Vec::with_capacity(est_payload);
            Self::encode_wal_staged_into(&grouped, &mut raw_ops);
            let sealed_len_usize =
                hpql_crypto::NONCE_LEN + 1 + raw_ops.len() + hpql_crypto::TAG_LEN;
            let sealed_len = u32::try_from(sealed_len_usize)
                .map_err(|_| HpqlError::Storage("WAL frame exceeds 4 GiB".into()))?;
            let needed = 16 + sealed_len_usize;
            if wal_buf.capacity() < needed {
                wal_buf.reserve(needed - wal_buf.len());
            }
            wal_buf.extend_from_slice(WAL_MAGIC_V2);
            wal_buf.extend_from_slice(&sealed_len.to_le_bytes());
            wal_buf.extend_from_slice(&next_seq.to_le_bytes());
            c.encrypt_page_with_flag_into(wal_offset + 16, 0x00, &raw_ops, wal_buf)?;
        } else {
            let est = 25 + est_payload;
            if wal_buf.capacity() < est {
                wal_buf.reserve(est - wal_buf.len());
            }
            wal_buf.extend_from_slice(WAL_MAGIC_V2);
            wal_buf.extend_from_slice(&0u32.to_le_bytes()); // sealed_len placeholder
            wal_buf.extend_from_slice(&next_seq.to_le_bytes());
            wal_buf.push(0x00u8); // FLAG_RAW
            wal_buf.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder
            Self::encode_wal_staged_into(&grouped, wal_buf);
            let sealed_len = u32::try_from(wal_buf.len() - 16)
                .map_err(|_| HpqlError::Storage("WAL frame exceeds 4 GiB".into()))?;
            wal_buf[4..8].copy_from_slice(&sealed_len.to_le_bytes());
            let mut crc = crc32fast::Hasher::new();
            crc.update(&[0x00u8]);
            crc.update(&(wal_offset + 16).to_le_bytes());
            crc.update(&wal_buf[21..]);
            wal_buf[17..21].copy_from_slice(&crc.finalize().to_le_bytes());
        }

        let frame_len = wal_buf.len() as u64;
        self.ensure_wal_preallocated_locked(&store, wal_offset.saturating_add(frame_len))?;
        let should_flush = {
            let _suppress = hpql_core::budget::suppress_interrupts();
            let write_err = store.write_all_at(wal_offset, wal_buf);
            wal_buf.clear();
            if wal_buf.capacity() > MAX_RETAINED_WAL_BUF_CAP {
                wal_buf.shrink_to(MAX_RETAINED_WAL_BUF_CAP);
            }
            if let Err(e) = write_err {
                self.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!("WAL write failed: {e}")));
            }
            if Durability::from_u8(self.durability.load(Ordering::Acquire)) == Durability::Full
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "WAL sync failed after write: {e}"
                )));
            }

            let mut guard = self
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let state = &mut *guard;
            // Safe to overwrite superseded MVCC history in place when zero snapshots/views exist.
            let can_overwrite = self.active_views.load(Ordering::Acquire) == 0;
            if can_overwrite && !state.frozen_mems.is_empty() {
                state.frozen_mems.clear();
                self.has_frozen_mems.store(false, Ordering::Release);
            }
            for (table, staged, _) in grouped {
                let tbl_map = state.mem.entry(table).or_default();
                for (key, val) in staged.iter_range(&[], None, false) {
                    let val_len = val.map_or(0, <[u8]>::len);
                    let varc = val.map(Arc::<[u8]>::from);
                    if let Some(versions) = tbl_map.get_mut(key) {
                        if can_overwrite {
                            let old_bytes =
                                versions.overwrite_single_returning_old_bytes(next_seq, varc);
                            state.mem_bytes = state
                                .mem_bytes
                                .saturating_sub(old_bytes)
                                .saturating_add(val_len);
                        } else {
                            versions.push(next_seq, varc);
                            state.mem_bytes = state.mem_bytes.saturating_add(val_len + 32);
                        }
                    } else {
                        let added = key.len() + val_len + 32;
                        tbl_map.insert(Box::<[u8]>::from(key), MemVersions::Single(next_seq, varc));
                        state.mem_bytes = state.mem_bytes.saturating_add(added);
                    }
                }
            }
            state.wal_end = wal_offset + frame_len;
            state.allocated_len = state.allocated_len.max(state.wal_end);
            self.mem_empty.store(false, Ordering::Release);
            self.commit_seq.store(next_seq, Ordering::Release);
            state.mem_bytes >= self.mem_flush_bytes.load(Ordering::Acquire)
                || state.wal_end.saturating_sub(state.data_end) >= DEFAULT_WAL_FLUSH_BYTES
        };

        if should_flush && let Err(err) = self.flush_mem_locked() {
            self.flush_retry_needed.store(true, Ordering::Release);
            tracing::warn!(
                error = %err,
                "opportunistic memtable flush failed after durable WAL commit; next write will require flush"
            );
        }
        Ok(())
    }

    /// Appends incremental ops to WAL and `MemTable`; auto-flushes when `MemTable` exceeds threshold.
    /// Caller MUST hold `self.write_mu`.
    #[allow(clippy::too_many_lines)]
    fn commit_ops_locked(&self, ops: Vec<WalOp>, wal_buf: &mut Vec<u8>) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        self.ensure_writer_healthy()?;
        if self.flush_retry_needed.load(Ordering::Acquire) {
            self.flush_mem_locked()?;
        }
        let next_seq = self.commit_seq.load(Ordering::Acquire) + 1;
        let (store, wal_offset) = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (Arc::clone(&guard.store), guard.wal_end)
        };

        wal_buf.clear();
        if let Some(c) = self.cipher.as_ref() {
            let mut raw_ops = Vec::with_capacity(ops.len() * 64 + 8);
            Self::encode_wal_ops_into(&ops, &mut raw_ops);
            let sealed_len_usize =
                hpql_crypto::NONCE_LEN + 1 + raw_ops.len() + hpql_crypto::TAG_LEN;
            let sealed_len = u32::try_from(sealed_len_usize)
                .map_err(|_| HpqlError::Storage("WAL frame exceeds 4 GiB".into()))?;
            let needed = 16 + sealed_len_usize;
            if wal_buf.capacity() < needed {
                wal_buf.reserve(needed - wal_buf.len());
            }
            wal_buf.extend_from_slice(WAL_MAGIC);
            wal_buf.extend_from_slice(&sealed_len.to_le_bytes());
            wal_buf.extend_from_slice(&next_seq.to_le_bytes());
            c.encrypt_page_with_flag_into(wal_offset + 16, 0x00, &raw_ops, wal_buf)?;
        } else {
            let est: usize = 25
                + ops
                    .iter()
                    .map(|(t, k, v)| t.len() + k.len() + v.as_ref().map_or(0, Vec::len) + 16)
                    .sum::<usize>();
            if wal_buf.capacity() < est {
                wal_buf.reserve(est - wal_buf.len());
            }
            wal_buf.extend_from_slice(WAL_MAGIC);
            wal_buf.extend_from_slice(&0u32.to_le_bytes());
            wal_buf.extend_from_slice(&next_seq.to_le_bytes());
            wal_buf.push(0x00u8); // FLAG_RAW
            wal_buf.extend_from_slice(&0u32.to_le_bytes());
            Self::encode_wal_ops_into(&ops, wal_buf);
            let sealed_len = u32::try_from(wal_buf.len() - 16)
                .map_err(|_| HpqlError::Storage("WAL frame exceeds 4 GiB".into()))?;
            wal_buf[4..8].copy_from_slice(&sealed_len.to_le_bytes());
            let mut crc = crc32fast::Hasher::new();
            crc.update(&[0x00u8]);
            crc.update(&(wal_offset + 16).to_le_bytes());
            crc.update(&wal_buf[21..]);
            wal_buf[17..21].copy_from_slice(&crc.finalize().to_le_bytes());
        }

        let frame_len = wal_buf.len() as u64;
        self.ensure_wal_preallocated_locked(&store, wal_offset.saturating_add(frame_len))?;
        let should_flush = {
            let _suppress = hpql_core::budget::suppress_interrupts();
            let write_err = store.write_all_at(wal_offset, wal_buf);
            wal_buf.clear();
            if wal_buf.capacity() > MAX_RETAINED_WAL_BUF_CAP {
                wal_buf.shrink_to(MAX_RETAINED_WAL_BUF_CAP);
            }
            if let Err(e) = write_err {
                self.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!("WAL write failed: {e}")));
            }
            if Durability::from_u8(self.durability.load(Ordering::Acquire)) == Durability::Full
                && let Err(e) = store.sync_data()
            {
                self.writer_failed.store(true, Ordering::Release);
                self.commit_unknown.store(true, Ordering::Release);
                return Err(HpqlError::CommitOutcomeUnknown(format!(
                    "WAL sync failed after write: {e}"
                )));
            }

            let mut guard = self
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let can_overwrite = self.active_views.load(Ordering::Acquire) == 0;
            if can_overwrite && !guard.frozen_mems.is_empty() {
                guard.frozen_mems.clear();
                self.has_frozen_mems.store(false, Ordering::Release);
            }
            for (table, key, val) in ops {
                guard.apply_mem_op(&table, key, val, next_seq, can_overwrite);
            }
            guard.wal_end = wal_offset + frame_len;
            guard.allocated_len = guard.allocated_len.max(guard.wal_end);
            self.mem_empty.store(false, Ordering::Release);
            self.commit_seq.store(next_seq, Ordering::Release);
            guard.mem_bytes >= self.mem_flush_bytes.load(Ordering::Acquire)
                || guard.wal_end.saturating_sub(guard.data_end) >= DEFAULT_WAL_FLUSH_BYTES
        };

        if should_flush && let Err(err) = self.flush_mem_locked() {
            self.flush_retry_needed.store(true, Ordering::Release);
            tracing::warn!(
                error = %err,
                "opportunistic memtable flush failed after durable WAL commit; next write will require flush"
            );
        }
        Ok(())
    }

    fn validate_tx_locked(&self, tx: &mut Transaction) -> Result<(), HpqlError> {
        let cur_seq = self.commit_seq.load(Ordering::Acquire);
        if tx
            .revision
            .as_ref()
            .is_some_and(|(src, pinned)| Arc::ptr_eq(src, &self.commit_seq) && *pinned == cur_seq)
        {
            return Ok(());
        }
        // Exclusive/no-read-tracking transactions fail closed whenever another commit intervened.
        if !tx.track_reads {
            return Err(HpqlError::TransactionConflict);
        }
        let view = {
            let guard = self
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            StorageView {
                store: Arc::clone(&guard.store),
                segments: Arc::clone(&guard.segments),
                read_seq: cur_seq,
                flush_gen: guard.flush_gen,
                file_epoch: guard.file_epoch,
                active_views: None,
                reap_inner: None,
            }
        };
        let reads = tx
            .reads
            .get_mut()
            .map_err(|_| HpqlError::Storage("transaction read set lock poisoned".into()))?;
        for read in &reads.entries {
            match read {
                TxRead::Key(table, key) => {
                    let current = self.get_at(&view, table, key)?;
                    if !tx.snapshot.matches_value(table, key, current.as_deref())? {
                        return Err(HpqlError::TransactionConflict);
                    }
                }
                TxRead::Prefix(table, prefix) => {
                    let live = self.scan_prefix_at(&view, table, prefix)?;
                    let snap = tx.snapshot.scan_prefix(table, prefix)?;
                    if live != snap {
                        return Err(HpqlError::TransactionConflict);
                    }
                }
            }
        }
        // When `track_write_reads` is disabled, validate every written key directly on conflict.
        if !tx.track_write_reads {
            for (table, changes) in &tx.changes {
                for (key, _) in changes.iter_range(&[], None, false) {
                    let current = self.get_at(&view, table, key)?;
                    if !tx.snapshot.matches_value(table, key, current.as_deref())? {
                        return Err(HpqlError::TransactionConflict);
                    }
                }
            }
        }
        Ok(())
    }
}

enum TableLookupPlan {
    Empty,
    Single(usize),
    /// Strictly disjoint, tombstone-free segments sorted by `first_key_0`.
    DisjointSorted(Vec<usize>),
    /// Potentially overlapping segments ordered newest-to-oldest.
    OverlappingRev(Vec<usize>),
}

struct PackedPointCursor<'a> {
    inner: Arc<PackedInner>,
    view: StorageView,
    table: &'a str,
    plan: TableLookupPlan,
    last_block: Option<(usize, usize, Arc<BlockData>)>,
}

impl<'a> PackedPointCursor<'a> {
    fn new(inner: Arc<PackedInner>, view: StorageView, table: &'a str) -> Self {
        let mut present: Vec<(usize, bool)> = Vec::new();
        for (si, seg) in view.segments.iter().enumerate() {
            if let Some(tbl) = seg.tables.get(table)
                && !tbl.is_empty()
            {
                present.push((si, tbl.has_tombstones));
            }
        }
        let plan = match present.len() {
            0 => TableLookupPlan::Empty,
            1 => TableLookupPlan::Single(present[0].0),
            _ => {
                if present.iter().all(|(_, has_tomb)| !has_tomb) {
                    let mut sorted: Vec<usize> = present.iter().map(|(si, _)| *si).collect();
                    sorted.sort_by(|&a, &b| {
                        let ta = &view.segments[a].tables[table];
                        let tb = &view.segments[b].tables[table];
                        ta.first_key_0().cmp(tb.first_key_0())
                    });
                    let disjoint = sorted.windows(2).all(|w| {
                        let t0 = &view.segments[w[0]].tables[table];
                        let t1 = &view.segments[w[1]].tables[table];
                        t0.table_last_key() < t1.first_key_0()
                    });
                    if disjoint {
                        TableLookupPlan::DisjointSorted(sorted)
                    } else {
                        TableLookupPlan::OverlappingRev(
                            present.into_iter().rev().map(|(si, _)| si).collect(),
                        )
                    }
                } else {
                    TableLookupPlan::OverlappingRev(
                        present.into_iter().rev().map(|(si, _)| si).collect(),
                    )
                }
            }
        };
        Self {
            inner,
            view,
            table,
            plan,
            last_block: None,
        }
    }
}

impl Drop for PackedPointCursor<'_> {
    fn drop(&mut self) {
        if let Some(counter) = self.view.active_views.take()
            && counter.fetch_sub(1, Ordering::AcqRel) == 1
        {
            self.inner.try_reap_frozen_mems();
        }
    }
}

impl PointLookupCursor for PackedPointCursor<'_> {
    #[allow(clippy::too_many_lines)]
    fn get_with(
        &mut self,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        if !self.inner.mem_empty.load(Ordering::Acquire) {
            let hit = {
                let guard = self
                    .inner
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                guard.mem_get_owned(self.table, key, self.view.read_seq, self.view.flush_gen)
            };
            match hit {
                OwnedBlockHit::Value(v) => {
                    charge(v.len(), 1)?;
                    visitor(&v)?;
                    return Ok(true);
                }
                OwnedBlockHit::Tombstone => return Ok(false),
                OwnedBlockHit::Missing => {}
            }
        }

        match &self.plan {
            TableLookupPlan::Empty => Ok(false),
            TableLookupPlan::Single(seg_idx) => {
                let seg_idx = *seg_idx;
                let Some(tbl) = self.view.segments[seg_idx].tables.get(self.table) else {
                    return Ok(false);
                };
                if let Some((cached_seg, cached_blk, ref blk)) = self.last_block
                    && cached_seg == seg_idx
                    && tbl.block_contains_key(cached_blk, key)
                {
                    return match blk.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            Ok(true)
                        }
                        BlockHit::Tombstone | BlockHit::Missing => Ok(false),
                    };
                }
                if key < tbl.first_key_0()
                    || key > tbl.table_last_key()
                    || !tbl.bloom.may_contain(key)
                {
                    return Ok(false);
                }
                let Some(blk_idx) = tbl.locate_block(key) else {
                    return Ok(false);
                };
                let block = self.inner.load_block(
                    &self.view.store,
                    self.view.file_epoch,
                    tbl.block_ref(blk_idx),
                )?;
                self.last_block = Some((seg_idx, blk_idx, Arc::clone(&block)));
                match block.get(key)? {
                    BlockHit::Value(v) => {
                        charge(v.len(), 1)?;
                        visitor(v)?;
                        Ok(true)
                    }
                    BlockHit::Tombstone | BlockHit::Missing => Ok(false),
                }
            }
            TableLookupPlan::DisjointSorted(sorted) => {
                if let Some((cached_seg, cached_blk, ref blk)) = self.last_block
                    && let Some(tbl) = self.view.segments[cached_seg].tables.get(self.table)
                    && tbl.block_contains_key(cached_blk, key)
                {
                    return match blk.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            Ok(true)
                        }
                        BlockHit::Tombstone | BlockHit::Missing => Ok(false),
                    };
                }
                let pos = sorted.partition_point(|&si| {
                    self.view.segments[si]
                        .tables
                        .get(self.table)
                        .is_some_and(|t| t.first_key_0() <= key)
                });
                if pos == 0 {
                    return Ok(false);
                }
                let seg_idx = sorted[pos - 1];
                let Some(tbl) = self.view.segments[seg_idx].tables.get(self.table) else {
                    return Ok(false);
                };
                if key > tbl.table_last_key() || !tbl.bloom.may_contain(key) {
                    return Ok(false);
                }
                let Some(blk_idx) = tbl.locate_block(key) else {
                    return Ok(false);
                };
                let block = self.inner.load_block(
                    &self.view.store,
                    self.view.file_epoch,
                    tbl.block_ref(blk_idx),
                )?;
                self.last_block = Some((seg_idx, blk_idx, Arc::clone(&block)));
                match block.get(key)? {
                    BlockHit::Value(v) => {
                        charge(v.len(), 1)?;
                        visitor(v)?;
                        Ok(true)
                    }
                    BlockHit::Tombstone | BlockHit::Missing => Ok(false),
                }
            }
            TableLookupPlan::OverlappingRev(rev) => {
                let newest = rev[0];
                let mut skip_newest = false;
                if let Some((cached_seg, cached_blk, ref blk)) = self.last_block
                    && cached_seg == newest
                    && let Some(tbl) = self.view.segments[newest].tables.get(self.table)
                    && tbl.block_contains_key(cached_blk, key)
                {
                    match blk.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            return Ok(true);
                        }
                        BlockHit::Tombstone => return Ok(false),
                        BlockHit::Missing => skip_newest = true,
                    }
                }
                let slice = if skip_newest { &rev[1..] } else { &rev[..] };
                for &seg_idx in slice {
                    let Some(tbl) = self.view.segments[seg_idx].tables.get(self.table) else {
                        continue;
                    };
                    if key < tbl.first_key_0()
                        || key > tbl.table_last_key()
                        || !tbl.bloom.may_contain(key)
                    {
                        continue;
                    }
                    let Some(blk_idx) = tbl.locate_block(key) else {
                        continue;
                    };
                    let block = self.inner.load_block(
                        &self.view.store,
                        self.view.file_epoch,
                        tbl.block_ref(blk_idx),
                    )?;
                    if seg_idx == newest {
                        self.last_block = Some((seg_idx, blk_idx, Arc::clone(&block)));
                    }
                    match block.get(key)? {
                        BlockHit::Value(v) => {
                            charge(v.len(), 1)?;
                            visitor(v)?;
                            return Ok(true);
                        }
                        BlockHit::Tombstone => return Ok(false),
                        BlockHit::Missing => {}
                    }
                }
                Ok(false)
            }
        }
    }
}

/// Pinned MVCC snapshot view into [`PackedStorage`].
struct PackedSnapshot {
    inner: Arc<PackedInner>,
    view: StorageView,
}

impl Drop for PackedSnapshot {
    fn drop(&mut self) {
        if let Some(counter) = self.view.active_views.take()
            && counter.fetch_sub(1, Ordering::AcqRel) == 1
        {
            self.inner.try_reap_frozen_mems();
        }
    }
}

impl ReadView for PackedSnapshot {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        self.inner.get_at(&self.view, table, key)
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        self.inner.get_with_at(&self.view, table, key, visitor)
    }

    fn point_cursor_opt<'a>(
        &'a self,
        table: &'a str,
    ) -> Result<Option<Box<dyn PointLookupCursor + 'a>>, HpqlError> {
        self.inner.active_views.fetch_add(1, Ordering::AcqRel);
        Ok(Some(Box::new(PackedPointCursor::new(
            Arc::clone(&self.inner),
            StorageView {
                store: Arc::clone(&self.view.store),
                segments: Arc::clone(&self.view.segments),
                read_seq: self.view.read_seq,
                flush_gen: self.view.flush_gen,
                file_epoch: self.view.file_epoch,
                active_views: Some(Arc::clone(&self.inner.active_views)),
                reap_inner: Some(Arc::downgrade(&self.inner)),
            },
            table,
        ))))
    }

    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        self.inner
            .matches_value_at(&self.view, table, key, expected)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        self.inner.scan_prefix_at(&self.view, table, prefix)
    }

    fn estimate_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        self.inner
            .estimate_prefix_at(&self.view, table, prefix, cap)
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        self.inner.walk_rows_at(&self.view, scan, visitor)
    }

    fn walk_rows_pruned(
        &self,
        scan: RowScan<'_>,
        pred: &ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        self.inner
            .walk_rows_pruned_at(&self.view, scan, pred, visitor)
    }

    fn walk_rows_top_n_ordered(
        &self,
        scan: RowScan<'_>,
        sort_col: usize,
        desc: bool,
        pred: Option<&ZonePredicate>,
        can_skip_block: &mut dyn FnMut(&BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        self.inner.walk_rows_top_n_ordered_at(
            &self.view,
            scan,
            sort_col,
            desc,
            pred,
            can_skip_block,
            visitor,
        )
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.inner.walk_rows_range_at(&self.view, scan, visitor)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        self.inner
            .walk_prefix_raw_at(&self.view, table, prefix, reverse, visitor)
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        self.inner.prefix_exists_at(&self.view, table, prefix)
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        self.inner.count_prefix_at(&self.view, table, prefix)
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        self.inner.row_count_at(&self.view, table)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }

    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        self.inner
            .visit_prefix_at(&self.view, table, prefix, visitor)
    }

    fn visit(&self, table: &str, visitor: &mut crate::Visitor<'_>) -> Result<(), HpqlError> {
        self.visit_prefix(table, &[], visitor)
    }
}

/// High-performance single-file block-compressed LSM [`StorageEngine`].
#[derive(Debug)]
pub struct PackedStorage {
    inner: Arc<PackedInner>,
}

impl Drop for PackedStorage {
    fn drop(&mut self) {
        // Mirror SQLite WAL automatic checkpoint-on-close: when the last handle drops cleanly
        // with a substantial pending WAL (>= 256 KiB), flush it into a compact compressed
        // segment so the next process opens instantaneously with zero WAL replay RAM.
        const CLEAN_CLOSE_WAL_THRESHOLD: usize = 256 * 1024;
        if self.inner.read_only {
            return;
        }
        if Arc::strong_count(&self.inner) == 1
            && !self.inner.mem_empty.load(Ordering::Acquire)
            && !self.inner.writer_failed.load(Ordering::Acquire)
            && !self.inner.defer_manifest.load(Ordering::Acquire)
        {
            let should_flush = self
                .inner
                .state
                .read()
                .is_ok_and(|g| g.mem_bytes >= CLEAN_CLOSE_WAL_THRESHOLD);
            if should_flush {
                let _ = self.flush_no_auto_compact();
            }
        }
        // Trim any unused preallocated WAL tail on clean last-handle shutdown and persist.
        let dur = Durability::from_u8(self.inner.durability.load(Ordering::Acquire));
        if !self.inner.writer_failed.load(Ordering::Acquire) {
            let mut trimmed = false;
            if Arc::strong_count(&self.inner) == 1
                && let Ok(mut guard) = self.inner.state.write()
                && guard.store.is_file()
                && guard.allocated_len > guard.wal_end
                && guard.store.set_len(guard.wal_end).is_ok()
            {
                guard.allocated_len = guard.wal_end;
                trimmed = true;
            }
            if dur != Durability::None
                && let Ok(store) = self.inner.current_store()
            {
                if trimmed {
                    let _ = store.sync_all();
                } else {
                    let _ = store.sync_data();
                }
            }
        }
    }
}

impl PackedStorage {
    /// Creates an ephemeral in-memory `PackedStorage` instance.
    pub fn in_memory() -> Result<Self, HpqlError> {
        Self::in_memory_with_cache(DEFAULT_BLOCK_CACHE_BYTES)
    }

    /// Creates an ephemeral in-memory `PackedStorage` with an explicit block cache byte limit.
    pub fn in_memory_with_cache(cache_bytes: usize) -> Result<Self, HpqlError> {
        let store = BackingStore::Memory(RwLock::new(Vec::new()));
        let inner = Self::init_new(
            None,
            None,
            store,
            KeySource::None,
            cache_bytes,
            Durability::Normal,
        )?;
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Opens or creates an **unencrypted** `HPQLPK1` database file (still CRC32C-checksummed!).
    pub fn open_unencrypted(
        path: impl AsRef<Path>,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
    ) -> Result<Self, HpqlError> {
        Self::open_internal(
            path.as_ref(),
            KeySource::None,
            cache_bytes,
            durability,
            create_if_missing,
            false,
        )
    }

    /// Opens an existing **unencrypted** `HPQLPK1` database file in concurrent **read-only** mode
    /// without acquiring an exclusive OS file lock.
    pub fn open_unencrypted_read_only(
        path: impl AsRef<Path>,
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        Self::open_internal(
            path.as_ref(),
            KeySource::None,
            cache_bytes,
            Durability::None,
            false,
            true,
        )
    }

    /// Opens or creates an **encrypted** `HPQLPKE1` database file using a 256-bit [`MasterKey`].
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        key: &MasterKey,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
    ) -> Result<Self, HpqlError> {
        Self::open_internal(
            path.as_ref(),
            KeySource::Key(key),
            cache_bytes,
            durability,
            create_if_missing,
            false,
        )
    }

    /// Opens an existing **encrypted** `HPQLPKE1` database file in concurrent **read-only** mode.
    pub fn open_encrypted_read_only(
        path: impl AsRef<Path>,
        key: &MasterKey,
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        Self::open_internal(
            path.as_ref(),
            KeySource::Key(key),
            cache_bytes,
            Durability::None,
            false,
            true,
        )
    }

    /// Opens or creates a **passphrase-protected** `HPQLPKE1` database file (`Argon2id` KDF).
    pub fn open_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: &[u8],
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
    ) -> Result<Self, HpqlError> {
        Self::open_internal(
            path.as_ref(),
            KeySource::Passphrase(passphrase),
            cache_bytes,
            durability,
            create_if_missing,
            false,
        )
    }

    /// Opens an existing **passphrase-protected** `HPQLPKE1` database file in concurrent **read-only** mode.
    pub fn open_with_passphrase_read_only(
        path: impl AsRef<Path>,
        passphrase: &[u8],
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        Self::open_internal(
            path.as_ref(),
            KeySource::Passphrase(passphrase),
            cache_bytes,
            Durability::None,
            false,
            true,
        )
    }

    /// Opens or creates an unencrypted `PackedStorage` backed by [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_sim_unencrypted(
        fs: &crate::fault_sim::FaultFs,
        path: impl AsRef<Path>,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
    ) -> Result<Self, HpqlError> {
        Self::open_internal_sim(
            fs,
            path.as_ref(),
            KeySource::None,
            cache_bytes,
            durability,
            create_if_missing,
            false,
        )
    }

    /// Opens an existing unencrypted `PackedStorage` read-only on [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_sim_unencrypted_read_only(
        fs: &crate::fault_sim::FaultFs,
        path: impl AsRef<Path>,
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        Self::open_internal_sim(
            fs,
            path.as_ref(),
            KeySource::None,
            cache_bytes,
            Durability::None,
            false,
            true,
        )
    }

    /// Opens or creates an encrypted `PackedStorage` backed by [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_sim_encrypted(
        fs: &crate::fault_sim::FaultFs,
        path: impl AsRef<Path>,
        key: &MasterKey,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
    ) -> Result<Self, HpqlError> {
        Self::open_internal_sim(
            fs,
            path.as_ref(),
            KeySource::Key(key),
            cache_bytes,
            durability,
            create_if_missing,
            false,
        )
    }

    /// Opens an existing encrypted `PackedStorage` read-only on [`crate::fault_sim::FaultFs`].
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn open_sim_encrypted_read_only(
        fs: &crate::fault_sim::FaultFs,
        path: impl AsRef<Path>,
        key: &MasterKey,
        cache_bytes: usize,
    ) -> Result<Self, HpqlError> {
        Self::open_internal_sim(
            fs,
            path.as_ref(),
            KeySource::Key(key),
            cache_bytes,
            Durability::None,
            false,
            true,
        )
    }

    /// Overrides the in-memory memtable auto-flush threshold (bytes) for deterministic tests.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn set_mem_flush_bytes_for_test(&self, bytes: usize) {
        self.inner
            .mem_flush_bytes
            .store(bytes.max(1), Ordering::Release);
    }

    /// Returns exact on-disk byte ranges of active headers, superblocks, segments, footers,
    /// zone maps, data blocks, manifest, and WAL region for deterministic bit-flip testing.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn debug_layout_snapshot(&self) -> Result<PackedLayoutSnapshot, HpqlError> {
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        let is_encrypted = self.inner.cipher.is_some();
        let sb_len = if is_encrypted {
            SB_ENC_SEALED_LEN
        } else {
            SB_PLAIN_SEALED_LEN
        };
        let mut footers = Vec::new();
        let mut zonemaps = Vec::new();
        let mut data_blocks = Vec::new();
        for seg in guard.segments.iter() {
            if seg.footer_len > 0 {
                footers.push((seg.footer_offset, u64::from(seg.footer_len)));
            }
            if let Some((zm_off, zm_len)) = seg.out_of_line_zonemap_ref() {
                zonemaps.push((zm_off, u64::from(zm_len)));
            }
            for tbl in seg.tables.values() {
                for bi in 0..tbl.num_blocks() {
                    let br = tbl.block_ref(bi);
                    data_blocks.push((br.offset, u64::from(br.len)));
                }
            }
        }
        Ok(PackedLayoutSnapshot {
            is_encrypted,
            active_slot: guard.active_slot,
            generation: guard.generation,
            sb_len,
            manifest_offset: guard.manifest_offset,
            manifest_len: u64::from(guard.manifest_len),
            data_end: guard.data_end,
            wal_start: guard.data_end,
            wal_end: guard.wal_end,
            footers,
            zonemaps,
            data_blocks,
        })
    }

    #[cfg(any(test, feature = "fault-injection"))]
    fn open_internal_sim(
        fs: &crate::fault_sim::FaultFs,
        path: &Path,
        key_source: KeySource<'_>,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
        read_only: bool,
    ) -> Result<Self, HpqlError> {
        let (sim_file, created) = if read_only {
            let f = fs.open_read_only(path).map_err(|e| {
                HpqlError::Storage(format!("failed to open `{}`: {e}", path.display()))
            })?;
            (f, false)
        } else {
            fs.open_rw(path, create_if_missing).map_err(|e| {
                HpqlError::Storage(format!("failed to open `{}`: {e}", path.display()))
            })?
        };
        let store = BackingStore::Sim(sim_file);
        let mut inner = if created {
            let inner = Self::init_new(
                Some(path.to_path_buf()),
                None,
                store,
                key_source,
                cache_bytes,
                durability,
            )?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let _ = fs.dir_sync(parent);
            inner
        } else {
            Self::open_existing(
                Some(path.to_path_buf()),
                None,
                store,
                key_source,
                cache_bytes,
                durability,
                read_only,
            )?
        };
        inner.sim_fs = Some(fs.clone());
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Returns whether this storage handle was opened in read-only mode.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.inner.read_only
    }

    /// Compares file length and the 12 KiB `(header || slot A || slot B)` prefix of two
    /// backing stores to detect atomic-rename replacement on platforms without Unix inode IDs.
    #[cfg(any(test, not(unix)))]
    fn stores_differ_at_prefix(a: &BackingStore, b: &BackingStore) -> bool {
        let Ok(len_a) = a.len() else {
            return true;
        };
        let Ok(len_b) = b.len() else {
            return true;
        };
        if len_a != len_b {
            return true;
        }
        let prefix_len = usize::try_from(DATA_START_OFFSET).unwrap_or(12_288);
        if len_a < DATA_START_OFFSET {
            return true;
        }
        let mut buf_a = vec![0u8; prefix_len];
        let mut buf_b = vec![0u8; prefix_len];
        if a.read_exact_at(0, &mut buf_a).is_err() || b.read_exact_at(0, &mut buf_b).is_err() {
            return true;
        }
        buf_a != buf_b
    }

    fn read_packed_header(
        store: &BackingStore,
    ) -> Result<(bool, [u8; 16], HeaderFeatures), HpqlError> {
        #[allow(clippy::cast_possible_truncation)]
        let mut header = [0u8; HEADER_LEN as usize];
        store
            .read_exact_at(0, &mut header)
            .map_err(|e| HpqlError::Storage(format!("failed to read database header: {e}")))?;
        let magic = &header[0..8];
        let is_encrypted_file = if magic == MAGIC_ENC {
            true
        } else if magic == MAGIC_PLAIN {
            false
        } else if magic == b"HPQLENC1" || magic == b"HPQLENC2" {
            return Err(HpqlError::Storage(
                "database uses legacy HPQLENC format (open with RedbStorage or migrate)".into(),
            ));
        } else {
            return Err(HpqlError::Corrupt("invalid packed database header".into()));
        };
        let expected_crc = u32::from_le_bytes([header[24], header[25], header[26], header[27]]);
        if crc32fast::hash(&header[0..24]) != expected_crc {
            return Err(HpqlError::Corrupt(
                "corrupt packed database header checksum".into(),
            ));
        }
        let features = HeaderFeatures::decode_from_header(&header)?;
        let mut db_id = [0u8; 16];
        db_id.copy_from_slice(&header[8..24]);
        Ok((is_encrypted_file, db_id, features))
    }

    /// Re-checks the on-disk file (including inode replacement after compaction, superblock
    /// generation advances, and newly appended WAL frames) and refreshes the visible snapshot
    /// if another process committed new data.
    ///
    /// Returns `Ok(true)` if new state was loaded, or `Ok(false)` if already up to date.
    #[allow(clippy::too_many_lines)]
    pub fn refresh_snapshot(&self) -> Result<bool, HpqlError> {
        let Some(path) = self.inner.path.as_deref() else {
            return Ok(false);
        };
        if !self.inner.read_only {
            return Ok(false);
        }
        let _w = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        let (cur_store, cur_db_id, cur_features, cur_gen, cur_wal_end) = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (
                Arc::clone(&guard.store),
                guard.db_id,
                guard.features,
                guard.generation,
                guard.wal_end,
            )
        };

        #[allow(unused_mut)]
        let mut preopened_replacement: Option<Arc<BackingStore>> = None;
        let inode_changed = {
            #[cfg(any(test, feature = "fault-injection"))]
            if let Some(ref fs) = self.inner.sim_fs {
                fs.file_identity(path)
                    .zip(cur_store.file_identity().ok().flatten())
                    .is_some_and(|(cur, held)| cur != held)
            } else {
                #[cfg(unix)]
                {
                    path.symlink_metadata()
                        .ok()
                        .filter(std::fs::Metadata::is_file)
                        .zip(cur_store.file_identity().ok().flatten())
                        .is_some_and(|(path_meta, (dev, ino))| {
                            (dev, ino) != (path_meta.dev(), path_meta.ino())
                        })
                }
                #[cfg(not(unix))]
                {
                    if let Ok(file) = open_read_only_file(path) {
                        let probe = Arc::new(BackingStore::File {
                            file,
                            io_mu: Mutex::new(()),
                        });
                        if Self::stores_differ_at_prefix(&cur_store, &probe) {
                            preopened_replacement = Some(probe);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
            }
            #[cfg(not(any(test, feature = "fault-injection")))]
            {
                #[cfg(unix)]
                {
                    path.symlink_metadata()
                        .ok()
                        .filter(std::fs::Metadata::is_file)
                        .zip(cur_store.file_identity().ok().flatten())
                        .is_some_and(|(path_meta, (dev, ino))| {
                            (dev, ino) != (path_meta.dev(), path_meta.ino())
                        })
                }
                #[cfg(not(unix))]
                {
                    if let Ok(file) = open_read_only_file(path) {
                        let probe = Arc::new(BackingStore::File {
                            file,
                            io_mu: Mutex::new(()),
                        });
                        if Self::stores_differ_at_prefix(&cur_store, &probe) {
                            preopened_replacement = Some(probe);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
            }
        };

        if inode_changed {
            let new_store = if let Some(probe) = preopened_replacement {
                probe
            } else {
                #[cfg(any(test, feature = "fault-injection"))]
                if let Some(ref fs) = self.inner.sim_fs {
                    let sim = fs.open_read_only(path).map_err(|e| {
                        HpqlError::Storage(format!("failed to reopen `{}`: {e}", path.display()))
                    })?;
                    Arc::new(BackingStore::Sim(sim))
                } else {
                    let file = open_read_only_file(path).map_err(|e| {
                        HpqlError::Storage(format!("failed to reopen `{}`: {e}", path.display()))
                    })?;
                    Arc::new(BackingStore::File {
                        file,
                        #[cfg(not(unix))]
                        io_mu: Mutex::new(()),
                    })
                }
                #[cfg(not(any(test, feature = "fault-injection")))]
                {
                    let file = open_read_only_file(path).map_err(|e| {
                        HpqlError::Storage(format!("failed to reopen `{}`: {e}", path.display()))
                    })?;
                    Arc::new(BackingStore::File {
                        file,
                        #[cfg(not(unix))]
                        io_mu: Mutex::new(()),
                    })
                }
            };
            let file_len = new_store
                .len()
                .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
            if file_len < DATA_START_OFFSET {
                return Err(HpqlError::Corrupt(
                    "truncated packed database header or superblock".into(),
                ));
            }
            let (is_encrypted_file, new_db_id, mut features) =
                Self::read_packed_header(&new_store)?;
            if is_encrypted_file != self.inner.cipher.is_some() {
                return Err(HpqlError::Storage(
                    "database encryption mode changed; reopen required".into(),
                ));
            }
            if is_encrypted_file && new_db_id != cur_db_id {
                return Err(HpqlError::Storage(
                    "encrypted database identity changed; reopen required".into(),
                ));
            }
            features.validate_open(self.inner.read_only)?;
            let (active_slot, sb, segments) = match Self::load_active_superblock_and_manifest(
                &new_store,
                &new_db_id,
                is_encrypted_file,
                features,
                self.inner.sb_cipher.as_ref(),
                self.inner.cipher.as_ref(),
                file_len,
                &[],
            ) {
                Ok(v) => v,
                Err(first_err) => {
                    let (enc2, db_id2, features2) = Self::read_packed_header(&new_store)?;
                    if enc2 == is_encrypted_file && db_id2 == new_db_id && features2 != features {
                        features2.validate_open(self.inner.read_only)?;
                        features = features2;
                        let file_len2 = new_store.len().map_err(|e| {
                            HpqlError::Storage(format!("failed to stat database: {e}"))
                        })?;
                        Self::load_active_superblock_and_manifest(
                            &new_store,
                            &new_db_id,
                            is_encrypted_file,
                            features,
                            self.inner.sb_cipher.as_ref(),
                            self.inner.cipher.as_ref(),
                            file_len2,
                            &[],
                        )?
                    } else {
                        return Err(first_err);
                    }
                }
            };
            let mut next_state = MutableState {
                store: new_store,
                db_id: new_db_id,
                features,
                file_epoch: 0,
                segments: Arc::new(segments),
                mem: HashMap::new(),
                mem_bytes: 0,
                flush_gen: 0,
                frozen_mems: Vec::new(),
                active_slot,
                generation: sb.generation,
                next_seg_id: sb.next_seg_id,
                manifest_offset: sb.manifest_offset,
                manifest_len: sb.manifest_len,
                data_end: sb.data_end,
                wal_end: sb.wal_start,
                allocated_len: file_len,
            };
            let mut commit_seq = sb.commit_seq;
            Self::replay_wal_into_state(
                &Arc::clone(&next_state.store),
                self.inner.cipher.as_ref(),
                sb.wal_start,
                file_len,
                &mut next_state,
                &mut commit_seq,
                true,
            )?;
            {
                let mut guard = self
                    .inner
                    .state
                    .write()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                next_state.file_epoch = guard.file_epoch.wrapping_add(1);
                next_state.flush_gen = guard.flush_gen.wrapping_add(1);
                if self.inner.active_views.load(Ordering::Acquire) > 0 {
                    next_state.frozen_mems = std::mem::take(&mut guard.frozen_mems);
                    if !guard.mem.is_empty() {
                        next_state.frozen_mems.push(FrozenMem {
                            flush_gen: next_state.flush_gen,
                            mem: std::mem::take(&mut guard.mem),
                        });
                    }
                }
                let has_frozen = !next_state.frozen_mems.is_empty();
                let mem_empty = next_state.mem.is_empty() && !has_frozen;
                *guard = next_state;
                self.inner
                    .has_frozen_mems
                    .store(has_frozen, Ordering::Release);
                self.inner.mem_empty.store(mem_empty, Ordering::Release);
                self.inner.commit_seq.store(commit_seq, Ordering::Release);
            }
            self.inner.cache.clear();
            self.inner.row_cache.clear();
            return Ok(true);
        }

        let file_len = cur_store
            .len()
            .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
        if file_len < DATA_START_OFFSET {
            return Err(HpqlError::Corrupt(
                "truncated packed database header or superblock".into(),
            ));
        }
        let (is_encrypted_file, disk_db_id, mut disk_features) =
            Self::read_packed_header(&cur_store)?;
        if is_encrypted_file != self.inner.cipher.is_some() {
            return Err(HpqlError::Storage(
                "database encryption mode changed; reopen required".into(),
            ));
        }
        if is_encrypted_file && disk_db_id != cur_db_id {
            return Err(HpqlError::Storage(
                "encrypted database identity changed; reopen required".into(),
            ));
        }
        disk_features.validate_open(self.inner.read_only)?;
        let candidates = match Self::read_superblock_candidates(
            &cur_store,
            &cur_db_id,
            is_encrypted_file,
            disk_features,
            self.inner.sb_cipher.as_ref(),
        ) {
            Ok(c) => c,
            Err(first_err) => {
                // Re-read header once in case a concurrent writer completed an in-place
                // Case A feature upgrade between our header read and superblock read.
                let (enc2, db_id2, features2) = Self::read_packed_header(&cur_store)?;
                if enc2 == is_encrypted_file
                    && (!is_encrypted_file || db_id2 == cur_db_id)
                    && features2 != disk_features
                {
                    features2.validate_open(self.inner.read_only)?;
                    disk_features = features2;
                    Self::read_superblock_candidates(
                        &cur_store,
                        &cur_db_id,
                        is_encrypted_file,
                        disk_features,
                        self.inner.sb_cipher.as_ref(),
                    )?
                } else {
                    return Err(first_err);
                }
            }
        };
        let (active_slot, sb) = candidates[0];
        if sb.generation == cur_gen && file_len == cur_wal_end {
            if disk_features != cur_features {
                let mut guard = self
                    .inner
                    .state
                    .write()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                guard.features = disk_features;
                return Ok(true);
            }
            return Ok(false);
        }
        if sb.generation == cur_gen
            && sb.data_end <= file_len
            && sb.wal_start >= DATA_START_OFFSET
            && file_len > cur_wal_end
        {
            // Incremental WAL tail replay on the same superblock generation.
            let mut commit_seq = self.inner.commit_seq.load(Ordering::Acquire);
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let start_wal = guard.wal_end;
            let prev_seq = commit_seq;
            let prev_features = guard.features;
            guard.features = disk_features;
            Self::replay_wal_into_state(
                &cur_store,
                self.inner.cipher.as_ref(),
                start_wal,
                file_len,
                &mut guard,
                &mut commit_seq,
                true,
            )?;
            if guard.wal_end == start_wal
                && commit_seq == prev_seq
                && prev_features == disk_features
            {
                return Ok(false);
            }
            let mem_empty = guard.mem.is_empty() && guard.frozen_mems.is_empty();
            self.inner.mem_empty.store(mem_empty, Ordering::Release);
            self.inner.commit_seq.store(commit_seq, Ordering::Release);
            return Ok(true);
        }

        // Superblock generation advanced (or file length shrank after tail truncation): reload manifest + WAL.
        let prev_segments = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            Arc::clone(&guard.segments)
        };
        let _ = active_slot;
        let (active_slot, sb, segments) = match Self::load_active_superblock_and_manifest(
            &cur_store,
            &cur_db_id,
            is_encrypted_file,
            disk_features,
            self.inner.sb_cipher.as_ref(),
            self.inner.cipher.as_ref(),
            file_len,
            &prev_segments,
        ) {
            Ok(v) => v,
            Err(first_err) => {
                let (enc2, db_id2, features2) = Self::read_packed_header(&cur_store)?;
                if enc2 == is_encrypted_file
                    && (!is_encrypted_file || db_id2 == cur_db_id)
                    && features2 != disk_features
                {
                    features2.validate_open(self.inner.read_only)?;
                    disk_features = features2;
                    let file_len2 = cur_store
                        .len()
                        .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
                    Self::load_active_superblock_and_manifest(
                        &cur_store,
                        &cur_db_id,
                        is_encrypted_file,
                        disk_features,
                        self.inner.sb_cipher.as_ref(),
                        self.inner.cipher.as_ref(),
                        file_len2,
                        &prev_segments,
                    )?
                } else {
                    return Err(first_err);
                }
            }
        };
        let mut next_state = MutableState {
            store: cur_store,
            db_id: cur_db_id,
            features: disk_features,
            file_epoch: 0,
            segments: Arc::new(segments),
            mem: HashMap::new(),
            mem_bytes: 0,
            flush_gen: 0,
            frozen_mems: Vec::new(),
            active_slot,
            generation: sb.generation,
            next_seg_id: sb.next_seg_id,
            manifest_offset: sb.manifest_offset,
            manifest_len: sb.manifest_len,
            data_end: sb.data_end,
            wal_end: sb.wal_start,
            allocated_len: file_len,
        };
        let mut commit_seq = sb.commit_seq;
        Self::replay_wal_into_state(
            &Arc::clone(&next_state.store),
            self.inner.cipher.as_ref(),
            sb.wal_start,
            file_len,
            &mut next_state,
            &mut commit_seq,
            true,
        )?;
        {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            next_state.file_epoch = guard.file_epoch;
            next_state.flush_gen = guard.flush_gen.wrapping_add(1);
            if self.inner.active_views.load(Ordering::Acquire) > 0 {
                next_state.frozen_mems = std::mem::take(&mut guard.frozen_mems);
                if !guard.mem.is_empty() {
                    next_state.frozen_mems.push(FrozenMem {
                        flush_gen: next_state.flush_gen,
                        mem: std::mem::take(&mut guard.mem),
                    });
                }
            }
            let has_frozen = !next_state.frozen_mems.is_empty();
            let mem_empty = next_state.mem.is_empty() && !has_frozen;
            *guard = next_state;
            self.inner
                .has_frozen_mems
                .store(has_frozen, Ordering::Release);
            self.inner.mem_empty.store(mem_empty, Ordering::Release);
            self.inner.commit_seq.store(commit_seq, Ordering::Release);
        }
        Ok(true)
    }

    /// Returns the active commit durability mode.
    #[must_use]
    pub fn durability(&self) -> Durability {
        Durability::from_u8(self.inner.durability.load(Ordering::Acquire))
    }

    /// Updates the commit durability mode for subsequent writes.
    pub fn set_durability(&self, durability: Durability) {
        self.inner
            .durability
            .store(durability.to_u8(), Ordering::Release);
    }

    fn require_writable(&self) -> Result<(), HpqlError> {
        if self.inner.read_only {
            return Err(HpqlError::Storage(
                "database is open in read-only mode".into(),
            ));
        }
        self.inner.ensure_writer_healthy()
    }

    /// Flushes any pending in-memory WAL entries into a compressed sorted segment.
    pub fn flush(&self) -> Result<(), HpqlError> {
        self.flush_no_auto_compact()?;
        if let Err(err) = self.maybe_auto_compact() {
            tracing::warn!(error = %err, "opportunistic auto-compaction failed after durable commit");
        }
        Ok(())
    }

    /// Flushes any pending in-memory WAL entries into a compressed sorted segment without
    /// triggering opportunistic auto-compaction (used when callers explicitly control compaction).
    pub fn flush_no_auto_compact(&self) -> Result<(), HpqlError> {
        self.require_writable()?;
        let _w = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        self.inner.flush_mem_locked()
    }

    /// Returns the bit-classed format feature flags stored in this database's file header.
    #[must_use]
    pub fn header_features(&self) -> HeaderFeatures {
        self.inner
            .state
            .read()
            .map_or(HeaderFeatures::ZERO, |g| g.features)
    }

    /// Durably ensures that at least `required` format feature bits are recorded in `HPQLFT01`
    /// (and authenticated in the superblock AAD/CRC whenever any `incompat` bit is present)
    /// without changing `commit_seq`.
    #[allow(clippy::too_many_lines)]
    pub fn ensure_header_features(&self, required: HeaderFeatures) -> Result<(), HpqlError> {
        {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            if guard.features.contains(required)
                && (guard.features.incompat == 0 || guard.features.auth_header())
            {
                return Ok(());
            }
        }
        self.require_writable()?;
        let _w = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            if guard.features.contains(required)
                && (guard.features.incompat == 0 || guard.features.auth_header())
            {
                return Ok(());
            }
        }
        if !self.inner.mem_empty.load(Ordering::Acquire) {
            self.inner.flush_mem_locked()?;
        }
        let (
            store,
            db_id,
            prev_features,
            prev_slot,
            prev_gen,
            mut manifest_offset,
            mut manifest_len,
            next_seg_id,
            mut data_end,
            wal_end,
            segments,
            cur_seq,
        ) = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (
                Arc::clone(&guard.store),
                guard.db_id,
                guard.features,
                guard.active_slot,
                guard.generation,
                guard.manifest_offset,
                guard.manifest_len,
                guard.next_seg_id,
                guard.data_end,
                guard.wal_end,
                Arc::clone(&guard.segments),
                self.inner.commit_seq.load(Ordering::Acquire),
            )
        };
        let next_features = prev_features.union_normalized(required);
        if next_features == prev_features {
            return Ok(());
        }
        let durability = Durability::from_u8(self.inner.durability.load(Ordering::Acquire));
        let deferred = self.inner.defer_manifest.load(Ordering::Acquire);
        if deferred {
            let manifest_raw = encode_manifest(&segments);
            let manifest_sealed =
                seal_metadata_block(&manifest_raw, wal_end, self.inner.cipher.as_ref())?;
            let new_mlen = u32::try_from(manifest_sealed.len())
                .map_err(|_| HpqlError::Storage("manifest exceeds 4 GiB".into()))?;
            if let Err(e) = store.write_all_at(wal_end, &manifest_sealed) {
                self.inner.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!(
                    "feature-upgrade manifest write failed: {e}"
                )));
            }
            if durability != Durability::None
                && let Err(e) = store.sync_data()
            {
                self.inner.writer_failed.store(true, Ordering::Release);
                return Err(HpqlError::Storage(format!(
                    "feature-upgrade manifest sync failed: {e}"
                )));
            }
            manifest_offset = wal_end;
            manifest_len = new_mlen;
            data_end = wal_end + u64::from(new_mlen);
        }
        let sb_template = Superblock {
            generation: 0,
            manifest_offset,
            manifest_len,
            next_seg_id,
            data_end,
            wal_start: data_end,
            commit_seq: cur_seq,
        };
        let (final_slot, final_gen) = self.inner.commit_superblock_with_features_locked(
            &store,
            &db_id,
            prev_slot,
            prev_gen,
            prev_features,
            next_features,
            sb_template,
            durability,
            "feature upgrade",
        )?;
        let mut guard = self
            .inner
            .state
            .write()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        guard.features = next_features;
        guard.active_slot = final_slot;
        guard.generation = final_gen;
        if deferred {
            guard.manifest_offset = manifest_offset;
            guard.manifest_len = manifest_len;
            guard.data_end = data_end;
            guard.wal_end = data_end;
            guard.allocated_len = guard.allocated_len.max(data_end);
        }
        Ok(())
    }

    /// Returns the number of immutable compressed segments currently active in this store.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.inner
            .state
            .read()
            .map_or(0, |guard| guard.segments.len())
    }

    /// Returns the sealed byte length of the active top-level manifest on disk.
    #[must_use]
    pub fn manifest_len(&self) -> u32 {
        self.inner
            .state
            .read()
            .map_or(0, |guard| guard.manifest_len)
    }

    /// Returns read-only `O(segments)` storage telemetry (live vs. dead bytes, WAL bytes,
    /// segment count, tombstones, zone-map bytes, and format-upgrade status).
    ///
    /// Performs at most a single `fstat` for `file_bytes` on file-backed stores (`0` for
    /// in-memory stores) with zero disk reads. Works on both read-only and read-write handles.
    pub fn storage_stats(&self) -> Result<StorageStats, HpqlError> {
        let zm_enabled = self.inner.zone_maps_enabled.load(Ordering::Acquire);
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        let file_bytes = if self.inner.path.is_some() {
            guard
                .store
                .len()
                .map_err(|e| HpqlError::Storage(format!("storage_stats stat failed: {e}")))?
        } else {
            0
        };
        let target_features = required_storage_features(guard.features, &guard.segments);
        Ok(compute_storage_stats(
            &guard,
            file_bytes,
            zm_enabled,
            target_features,
        ))
    }

    /// Configures an optional automatic L0 compaction threshold (`Some(n)` runs size-tiered
    /// minor compaction whenever active segments exceed `n` after a flush, bulk publish, or
    /// commit; `None` falls back to the built-in 32-segment minor compaction safety ceiling on
    /// file-backed stores).
    pub fn set_auto_compact_segments(&self, max_segments: Option<usize>) {
        let val = max_segments.map_or(0, |n| n.max(2));
        self.inner
            .auto_compact_segments
            .store(val, Ordering::Release);
    }

    /// Returns the currently configured automatic compaction segment threshold, if enabled.
    #[must_use]
    pub fn auto_compact_segments(&self) -> Option<usize> {
        let val = self.inner.auto_compact_segments.load(Ordering::Acquire);
        (val > 0).then_some(val)
    }

    /// Controls whether newly written and compacted `:tbl:` segments build out-of-line
    /// per-block column zone maps (default: `true`).
    ///
    /// Disabling zone maps skips per-row min/max tracking on bulk loads and compactions
    /// (writing compact `SEG_FOOTER_V1` footers) for strict-index workloads that never
    /// execute unindexed full-table scans. Existing segments with zone maps remain readable.
    pub fn set_zone_maps_enabled(&self, enabled: bool) {
        self.inner
            .zone_maps_enabled
            .store(enabled, Ordering::Release);
    }

    /// Returns whether zone-map construction is enabled for newly written segments.
    #[must_use]
    pub fn zone_maps_enabled(&self) -> bool {
        self.inner.zone_maps_enabled.load(Ordering::Acquire)
    }

    fn maybe_auto_compact(&self) -> Result<(), HpqlError> {
        if self.inner.read_only || self.inner.defer_manifest.load(Ordering::Acquire) {
            return Ok(());
        }
        let configured = self.inner.auto_compact_segments.load(Ordering::Acquire);
        let threshold = if configured > 0 {
            configured
        } else if self.inner.path.is_some() {
            DEFAULT_MINOR_COMPACT_SEGMENTS
        } else {
            return Ok(());
        };
        if self.inner.path.is_some() {
            let (seg_count, live_bytes, base_bytes, file_len) = {
                let guard = self
                    .inner
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                let segs = &guard.segments;
                let live: u64 = segs
                    .iter()
                    .map(|s| s.data_bytes)
                    .fold(0u64, u64::saturating_add);
                let base = segs.first().map_or(0, |s| s.data_bytes);
                let flen = guard.wal_end;
                (segs.len(), live, base, flen)
            };
            // When many uncompacted segments accumulate at once (e.g. after a multi-chunk
            // deferred-manifest BulkLoader::finish()) without a dominant base segment, jump
            // directly to one full compact_in_place() instead of looping append-only
            // compact_minor() passes that multiply file size before reclaiming.
            if seg_count > threshold.saturating_add(MAX_MINOR_COMPACT_RUN)
                && base_bytes.saturating_mul(2) < live_bytes
            {
                let _ = self.compact_in_place()?;
                return Ok(());
            }
            // Sustained OLTP in-place updates leave dead WAL + superseded segment bytes behind
            // on each flush. Reclaim early once dead bytes exceed max(50% live, 32 MiB) across
            // >= 3 segments, capping disk amplification and shrinking compaction merge pauses.
            let dead_bytes = file_len.saturating_sub(live_bytes);
            if seg_count >= 3 && dead_bytes >= (live_bytes / 2).max(DEFAULT_DEAD_RECLAIM_BYTES) {
                let _ = self.compact_in_place()?;
                return Ok(());
            }
        }
        while self.segment_count() > threshold {
            if !self.compact_minor()? {
                break;
            }
        }
        Ok(())
    }

    /// Runs one size-tiered L0→L1 minor compaction pass, merging a contiguous slice of
    /// similarly sized segments into one replacement segment without rewriting huge base
    /// segments. Falls back to full [`Self::compact_in_place`] when all segments belong
    /// to one tier, the chosen run would rewrite >=50% of live bytes, or appending the
    /// merged run would push file space amplification past 1.5x live data (above 64 MiB).
    #[allow(clippy::too_many_lines)]
    pub fn compact_minor(&self) -> Result<bool, HpqlError> {
        struct UncommittedTailGuard<'a> {
            inner: &'a PackedInner,
            store: &'a BackingStore,
            base_offset: u64,
            armed: bool,
        }
        impl Drop for UncommittedTailGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.inner
                        .rollback_uncommitted_tail(self.store, self.base_offset);
                }
            }
        }
        self.require_writable()?;
        hpql_core::budget::check_interrupt_now()?;
        let write_guard = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        if !self.inner.mem_empty.load(Ordering::Acquire) {
            self.inner.flush_mem_locked()?;
        }
        let (
            store,
            db_id,
            prev_features,
            base_offset,
            seg_id,
            prev_segments,
            prev_slot,
            prev_gen,
            cur_seq,
        ) = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (
                Arc::clone(&guard.store),
                guard.db_id,
                guard.features,
                guard.wal_end,
                u64::from(guard.next_seg_id),
                Arc::clone(&guard.segments),
                guard.active_slot,
                guard.generation,
                self.inner.commit_seq.load(Ordering::Acquire),
            )
        };
        if prev_segments.len() < 2 {
            return Ok(false);
        }
        let Some((lo, hi)) = pick_minor_compaction_range(&prev_segments) else {
            return Ok(false);
        };
        let live_bytes: u64 = prev_segments
            .iter()
            .map(|s| s.data_bytes)
            .fold(0u64, u64::saturating_add);
        let merged_bytes: u64 = prev_segments[lo..=hi]
            .iter()
            .map(|s| s.data_bytes)
            .fold(0u64, u64::saturating_add);
        let file_len = store
            .len()
            .map_err(|e| HpqlError::Storage(format!("minor compact stat failed: {e}")))?;
        let max_amp_bytes = live_bytes
            .saturating_add(live_bytes / 2)
            .max(FULL_RECLAIM_MIN_FILE_BYTES);
        let need_full_reclaim = self.inner.path.is_some()
            && ((lo == 0 && hi + 1 == prev_segments.len())
                || merged_bytes.saturating_mul(2) >= live_bytes
                || file_len.saturating_add(merged_bytes) > max_amp_bytes);
        if need_full_reclaim {
            drop(write_guard);
            let _ = self.compact_in_place()?;
            return Ok(true);
        }

        // Preserve tombstones whenever older segments (`0..lo`) exist beneath the merged tier.
        let mut tail_guard = UncommittedTailGuard {
            inner: &self.inner,
            store: &store,
            base_offset,
            armed: true,
        };
        let drop_tombstones = lo == 0;
        let mut by_table: HashMap<&str, Vec<(usize, &TableSegment)>> = HashMap::new();
        for (rel_idx, seg) in prev_segments[lo..=hi].iter().enumerate() {
            for (name, tbl) in &seg.tables {
                if !tbl.is_empty() {
                    by_table
                        .entry(name.as_str())
                        .or_default()
                        .push((rel_idx, tbl));
                }
            }
        }
        let mut table_names: Vec<&str> = by_table.keys().copied().collect();
        table_names.sort_unstable();

        let zm_enabled = self.inner.zone_maps_enabled.load(Ordering::Acquire);
        let mut cursor = base_offset;
        let mut merged_uses_shuffle_lz4 = false;
        let mut merged_tables: HashMap<String, TableSegment> =
            HashMap::with_capacity(table_names.len());
        let mut merged_pending_zms: HashMap<String, Vec<u8>> = HashMap::new();
        let mut old_zm_blobs: Vec<Option<Vec<u8>>> = vec![None; hi - lo + 1];
        let mut compress_scratch = CompressScratch::with_capacity(block::TARGET_BLOCK_BYTES + 512);
        let mut plain_buf = Vec::with_capacity(block::TARGET_BLOCK_BYTES + 512);
        let mut write_buf = Vec::with_capacity(64 * 1024 + block::TARGET_BLOCK_BYTES + 512);

        for name in table_names {
            let Some(tbl_segs) = by_table.remove(name) else {
                continue;
            };
            // Single-segment table with no tombstones to drop: reuse immutable blocks in-place!
            if tbl_segs.len() == 1 && (!drop_tombstones || !tbl_segs[0].1.has_tombstones) {
                let (rel_idx, tbl) = tbl_segs[0];
                if prev_segments[lo + rel_idx].uses_shuffle_lz4 {
                    merged_uses_shuffle_lz4 = true;
                }
                if zm_enabled
                    && table_uses_zonemap(name)
                    && prev_segments[lo + rel_idx].has_zonemaps()
                {
                    if old_zm_blobs[rel_idx].is_none() {
                        old_zm_blobs[rel_idx] = prev_segments[lo + rel_idx]
                            .load_raw_zonemaps_blob(|off, len| {
                                read_unsealed_record(&store, self.inner.cipher.as_ref(), off, len)
                            })?;
                    }
                    if let Some(blob) = old_zm_blobs[rel_idx].as_deref()
                        && let Some(slice) = extract_single_table_zonemaps_raw(blob, name)?
                        && decode_varint(slice).is_some_and(|(n, _)| n == tbl.num_blocks())
                    {
                        merged_pending_zms.insert(name.to_owned(), slice.to_vec());
                    }
                }
                merged_tables.insert(name.to_owned(), tbl.clone());
                continue;
            }
            let target_bytes = target_block_bytes_for_table(name);
            let want_bloom = table_uses_bloom(name);
            let est_live: usize = tbl_segs
                .iter()
                .map(|(_, t)| usize::try_from(t.live_count).unwrap_or(usize::MAX))
                .fold(0usize, usize::saturating_add);
            let mut bloom = if want_bloom {
                BloomFilter::with_capacity(est_live)
            } else {
                BloomFilter::with_capacity(0)
            };

            let mut sources: Vec<CompactCursor<'_>> = Vec::with_capacity(tbl_segs.len());
            for &(prio, tbl) in &tbl_segs {
                let c = CompactCursor::from_segment(&self.inner, &store, tbl, prio, target_bytes)?;
                if c.peek_key().is_some() {
                    sources.push(c);
                }
            }
            let mut heap = CompactIndexHeap::with_capacity(sources.len());
            for idx in 0..sources.len() {
                heap.push(idx, &sources);
            }

            let mut builder = BlockBuilder::new();
            let is_data_table = table_uses_zonemap(name);
            let want_zm = zm_enabled && is_data_table;
            let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
            let mut zonemaps = StreamingTableZoneMapEncoder::new();
            let mut key_builder = KeyIndexBuilder::new();
            let mut block_offsets: Vec<u64> = Vec::new();
            let mut block_lens: Vec<u32> = Vec::new();
            let mut prev_last_key: Vec<u8> = Vec::new();
            let mut cur_key: Vec<u8> = Vec::new();
            let mut last_key: Vec<u8> = Vec::new();
            let mut live_count = 0u64;
            let mut has_tombstones = false;
            let mut batch_start = cursor;
            write_buf.clear();

            let mut flush_block = |builder: &mut BlockBuilder,
                                   zm_builder: &mut Option<BlockZoneMapBuilder>,
                                   zonemaps: &mut StreamingTableZoneMapEncoder,
                                   compress_scratch: &mut CompressScratch,
                                   plain_buf: &mut Vec<u8>,
                                   write_buf: &mut Vec<u8>,
                                   batch_start: &mut u64,
                                   cursor: &mut u64,
                                   key_builder: &mut KeyIndexBuilder,
                                   block_offsets: &mut Vec<u64>,
                                   block_lens: &mut Vec<u32>,
                                   prev_last_key: &mut Vec<u8>|
             -> Result<(), HpqlError> {
                let (first, raw) = builder.finish_borrow();
                let sep = shortest_separator(prev_last_key, first);
                key_builder.push(sep);
                if let Some(zb) = zm_builder.as_mut() {
                    zb.finish_into_stream(zonemaps);
                }
                let (flag, body) = compress_block_into(raw, compress_scratch, is_data_table);
                if (flag & FLAG_SHUFFLE_LZ4) != 0 {
                    merged_uses_shuffle_lz4 = true;
                }
                let before = write_buf.len();
                segment::seal_precompressed_into(
                    flag,
                    body,
                    *cursor,
                    self.inner.cipher.as_ref(),
                    plain_buf,
                    write_buf,
                )?;
                compress_scratch.trim_oversized();
                let len_u32 = u32::try_from(write_buf.len() - before)
                    .map_err(|_| HpqlError::Storage("block exceeds 4 GiB limit".into()))?;
                block_offsets.push(*cursor);
                block_lens.push(len_u32);
                *cursor = cursor
                    .checked_add(u64::from(len_u32))
                    .ok_or_else(|| HpqlError::Storage("minor compact offset overflow".into()))?;
                prev_last_key.clear();
                prev_last_key.extend_from_slice(builder.last_key());
                builder.reset();
                if write_buf.len() >= 64 * 1024 {
                    store.write_all_at(*batch_start, write_buf).map_err(|e| {
                        HpqlError::Storage(format!("minor compact write failed: {e}"))
                    })?;
                    write_buf.clear();
                    if write_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                        write_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                    }
                    if plain_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                        plain_buf.clear();
                        plain_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                    }
                    *batch_start = *cursor;
                }
                Ok(())
            };

            while let Some(win_idx) = heap.pop(&sources) {
                let Some(k) = sources[win_idx].peek_key() else {
                    continue;
                };
                let val_slice = sources[win_idx].peek_val();
                if val_slice.is_some() || !drop_tombstones {
                    let val_len = val_slice.map_or(0, <[u8]>::len);
                    if !builder.is_empty()
                        && builder.estimated_size() + k.len() + val_len + 16 > target_bytes
                    {
                        flush_block(
                            &mut builder,
                            &mut zm_builder,
                            &mut zonemaps,
                            &mut compress_scratch,
                            &mut plain_buf,
                            &mut write_buf,
                            &mut batch_start,
                            &mut cursor,
                            &mut key_builder,
                            &mut block_offsets,
                            &mut block_lens,
                            &mut prev_last_key,
                        )?;
                    }
                    if want_bloom {
                        bloom.insert_key(k);
                    }
                    if val_slice.is_some() {
                        live_count += 1;
                    } else {
                        has_tombstones = true;
                    }
                    last_key.clear();
                    last_key.extend_from_slice(k);
                    if let Some(zb) = zm_builder.as_mut() {
                        zb.observe_entry(val_slice);
                    }
                    builder.add(k, val_slice);
                }
                cur_key.clear();
                cur_key.extend_from_slice(k);
                sources[win_idx].advance()?;
                if sources[win_idx].peek_key().is_some() {
                    heap.push(win_idx, &sources);
                }
                while let Some(next_idx) = heap.peek() {
                    if sources[next_idx].peek_key() != Some(cur_key.as_slice()) {
                        break;
                    }
                    let dup_idx = heap.pop(&sources).unwrap();
                    sources[dup_idx].advance()?;
                    if sources[dup_idx].peek_key().is_some() {
                        heap.push(dup_idx, &sources);
                    }
                }
            }

            if !builder.is_empty() {
                flush_block(
                    &mut builder,
                    &mut zm_builder,
                    &mut zonemaps,
                    &mut compress_scratch,
                    &mut plain_buf,
                    &mut write_buf,
                    &mut batch_start,
                    &mut cursor,
                    &mut key_builder,
                    &mut block_offsets,
                    &mut block_lens,
                    &mut prev_last_key,
                )?;
            }
            if !write_buf.is_empty() {
                store
                    .write_all_at(batch_start, &write_buf)
                    .map_err(|e| HpqlError::Storage(format!("minor compact write failed: {e}")))?;
                write_buf.clear();
            }
            if !block_offsets.is_empty() {
                if want_zm && zonemaps.len() == block_offsets.len() {
                    merged_pending_zms.insert(name.to_owned(), zonemaps.finish_with_header());
                }
                merged_tables.insert(
                    name.to_owned(),
                    TableSegment::from_key_index(
                        key_builder.finish(&last_key),
                        block_offsets,
                        block_lens,
                        bloom,
                        live_count,
                        has_tombstones,
                    ),
                );
            }
        }
        drop(old_zm_blobs);

        let mut merged_seg =
            Segment::with_pending_zonemaps(seg_id, merged_tables, merged_pending_zms);
        merged_seg.uses_shuffle_lz4 = merged_uses_shuffle_lz4;
        if !merged_seg.tables.is_empty() {
            cursor =
                write_segment_footer(&store, self.inner.cipher.as_ref(), cursor, &mut merged_seg)?;
        }
        let manifest_offset = cursor;

        let mut next_segments = Vec::with_capacity(prev_segments.len() - (hi - lo));
        next_segments.extend_from_slice(&prev_segments[..lo]);
        if !merged_seg.tables.is_empty() {
            next_segments.push(Arc::new(merged_seg));
        }
        next_segments.extend_from_slice(&prev_segments[hi + 1..]);

        let next_seg_id = u32::try_from(seg_id + 1)
            .map_err(|_| HpqlError::Storage("segment id overflow".into()))?;
        let manifest_raw = encode_manifest(&next_segments);
        let manifest_sealed =
            seal_metadata_block(&manifest_raw, manifest_offset, self.inner.cipher.as_ref())?;
        let manifest_len = u32::try_from(manifest_sealed.len())
            .map_err(|_| HpqlError::Storage("manifest exceeds 4 GiB".into()))?;
        store
            .write_all_at(manifest_offset, &manifest_sealed)
            .map_err(|e| HpqlError::Storage(format!("minor compact manifest write failed: {e}")))?;

        let new_data_end = manifest_offset + u64::from(manifest_len);
        let durability = Durability::from_u8(self.inner.durability.load(Ordering::Acquire));
        if durability != Durability::None {
            store
                .sync_data()
                .map_err(|e| HpqlError::Storage(format!("minor compact sync failed: {e}")))?;
        }
        let next_features = required_storage_features(prev_features, &next_segments);
        let sb_template = Superblock {
            generation: 0,
            manifest_offset,
            manifest_len,
            next_seg_id,
            data_end: new_data_end,
            wal_start: new_data_end,
            commit_seq: cur_seq,
        };
        tail_guard.armed = false;
        let (final_slot, final_gen) = self.inner.commit_superblock_with_features_locked(
            &store,
            &db_id,
            prev_slot,
            prev_gen,
            prev_features,
            next_features,
            sb_template,
            durability,
            "minor compact",
        )?;

        let mut guard = self
            .inner
            .state
            .write()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        guard.features = next_features;
        guard.segments = Arc::new(next_segments);
        guard.active_slot = final_slot;
        guard.generation = final_gen;
        guard.next_seg_id = next_seg_id;
        guard.manifest_offset = manifest_offset;
        guard.manifest_len = manifest_len;
        guard.data_end = new_data_end;
        guard.wal_end = new_data_end;
        guard.allocated_len = guard.allocated_len.max(new_data_end);
        Ok(true)
    }

    /// Ensures all previously written data is synced to durable storage.
    pub fn sync_durable(&self) -> Result<(), HpqlError> {
        self.require_writable()?;
        self.inner
            .current_store()?
            .sync_data()
            .map_err(|e| HpqlError::Storage(format!("storage sync failed: {e}")))
    }

    /// Controls whether intermediate bulk segment writes defer manifest serialization and
    /// superblock flips until [`Self::publish_deferred_manifest`] (or the final segment write).
    pub fn set_bulk_defer_manifest(&self, defer: bool) {
        self.inner.defer_manifest.store(defer, Ordering::Release);
    }

    /// Publishes any segments written while `defer_manifest` was enabled by writing one manifest
    /// and atomically flipping the A/B superblock, then running opportunistic auto-compaction.
    pub fn publish_deferred_manifest(&self) -> Result<(), HpqlError> {
        self.publish_deferred_manifest_with_auto_compact(true)
    }

    /// Publishes any segments written while `defer_manifest` was enabled, flushing any pending
    /// in-memory entries (e.g. deferred catalog/sequence updates) atomically into the published
    /// manifest before advancing `wal_start`. When `run_auto_compact` is `false`, skips
    /// opportunistic compaction so callers (such as `import_sqlite_native(..., compact: false)`
    /// or post-bulk trigger installers) stay in full control of when compaction runs.
    pub fn publish_deferred_manifest_with_auto_compact(
        &self,
        run_auto_compact: bool,
    ) -> Result<(), HpqlError> {
        self.require_writable()?;
        hpql_core::budget::check_interrupt_now()?;
        let write_guard = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        if !self.inner.mem_empty.load(Ordering::Acquire)
            && let Err(e) = self.inner.flush_mem_locked()
        {
            self.inner.writer_failed.store(true, Ordering::Release);
            return Err(e);
        }
        let (
            store,
            db_id,
            prev_features,
            manifest_offset,
            segments,
            prev_slot,
            prev_gen,
            next_seg_id,
            cur_seq,
        ) = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            (
                Arc::clone(&guard.store),
                guard.db_id,
                guard.features,
                guard.wal_end,
                Arc::clone(&guard.segments),
                guard.active_slot,
                guard.generation,
                guard.next_seg_id,
                self.inner.commit_seq.load(Ordering::Acquire),
            )
        };
        let manifest_raw = encode_manifest(&segments);
        let manifest_sealed =
            seal_metadata_block(&manifest_raw, manifest_offset, self.inner.cipher.as_ref())?;
        let manifest_len = u32::try_from(manifest_sealed.len())
            .map_err(|_| HpqlError::Storage("manifest exceeds 4 GiB".into()))?;
        // Any I/O failure here leaves in-memory deferred `segments` and `wal_end` diverged
        // from the on-disk superblock; halt the writer so no subsequent commit can write
        // WAL frames at an unreachable offset and silently vanish on recovery.
        if let Err(e) = store.write_all_at(manifest_offset, &manifest_sealed) {
            self.inner.writer_failed.store(true, Ordering::Release);
            return Err(HpqlError::Storage(format!("manifest write failed: {e}")));
        }

        let new_data_end = manifest_offset + u64::from(manifest_len);
        let durability = Durability::from_u8(self.inner.durability.load(Ordering::Acquire));
        if durability != Durability::None
            && let Err(e) = store.sync_data()
        {
            self.inner.writer_failed.store(true, Ordering::Release);
            return Err(HpqlError::Storage(format!("manifest sync failed: {e}")));
        }
        let next_features = required_storage_features(prev_features, &segments);
        let sb_template = Superblock {
            generation: 0,
            manifest_offset,
            manifest_len,
            next_seg_id,
            data_end: new_data_end,
            wal_start: new_data_end,
            commit_seq: cur_seq,
        };
        let (final_slot, final_gen) = self.inner.commit_superblock_with_features_locked(
            &store,
            &db_id,
            prev_slot,
            prev_gen,
            prev_features,
            next_features,
            sb_template,
            durability,
            "deferred manifest",
        )?;
        self.inner.defer_manifest.store(false, Ordering::Release);
        {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            guard.features = next_features;
            guard.active_slot = final_slot;
            guard.generation = final_gen;
            guard.manifest_offset = manifest_offset;
            guard.manifest_len = manifest_len;
            guard.data_end = new_data_end;
            guard.wal_end = new_data_end;
            guard.allocated_len = guard.allocated_len.max(new_data_end);
        }
        drop(write_guard);
        if run_auto_compact && let Err(err) = self.maybe_auto_compact() {
            tracing::warn!(error = %err, "opportunistic auto-compaction failed after durable commit");
        }
        Ok(())
    }

    /// Offline crash-safe compaction: merges all segments and WAL into one optimal-density
    /// single-segment file via atomic sibling rename, reclaiming all tombstones and slack space.
    pub fn compact_unencrypted(path: impl AsRef<Path>) -> Result<bool, HpqlError> {
        Self::compact_file(path.as_ref(), KeySource::None)
    }

    /// Offline crash-safe compaction for a key-encrypted `HPQLPKE1` database file.
    pub fn compact_encrypted(path: impl AsRef<Path>, key: &MasterKey) -> Result<bool, HpqlError> {
        Self::compact_file(path.as_ref(), KeySource::Key(key))
    }

    /// Offline crash-safe compaction for a passphrase-protected `HPQLPKE1` database file.
    pub fn compact_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<bool, HpqlError> {
        Self::compact_file(path.as_ref(), KeySource::Passphrase(passphrase))
    }

    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn compact_file(path: &Path, key_source: KeySource<'_>) -> Result<bool, HpqlError> {
        // Use 0-byte BlockCache during sequential uncached compaction so peak RSS stays minimal!
        let src = Self::open_internal(path, key_source, 0, Durability::Normal, false, false)?;
        src.compact_in_place()
    }

    /// Online crash-safe in-place compaction (`&self`) with zero exclusive-lock gap.
    ///
    /// Acquires `write_mu` (serializing writers while concurrent reads continue against the old
    /// `Arc<BackingStore>`). When the database is already a single clean segment with zero
    /// pending memtable/WAL bytes, zero tombstones, matching format/zone-map settings, and zero
    /// dead space, returns `Ok(false)` in `O(1)` with zero disk writes, no cache eviction, and
    /// unchanged `file_epoch`/inode (or truncates trailing WAL preallocation slack in `O(1)` and
    /// returns `Ok(true)`).
    ///
    /// Otherwise streams all segments and WAL into a locked sibling temp file using the same
    /// `db_id` and ciphers, atomically renames over the original path, and swaps the active
    /// store and segment manifest. Returns `Ok(true)` if the on-disk file shrank, or `Ok(false)`
    /// for in-memory databases, already-clean files, or non-shrinking rewrites.
    pub fn compact_in_place(&self) -> Result<bool, HpqlError> {
        match self.compact_in_place_inner(false)? {
            CompactOutcome::Skipped => Ok(false),
            CompactOutcome::Truncated => Ok(true),
            CompactOutcome::Rewritten { shrank } => Ok(shrank),
        }
    }

    /// Policy-gated online in-place compaction (`&self`).
    ///
    /// Evaluates [`Self::storage_stats`] against `policy` and skips compaction with zero disk
    /// writes when below all configured thresholds (unless `policy.force` is `true`). Returns
    /// `Ok(true)` if compaction ran (full rewrite or `O(1)` trailing-slack truncation), or
    /// `Ok(false)` if skipped or called on an in-memory database.
    pub fn compact_if_needed(&self, policy: CompactPolicy) -> Result<bool, HpqlError> {
        self.require_writable()?;
        if self.inner.path.is_none() {
            return Ok(false);
        }
        if !policy.force {
            let stats = self.storage_stats()?;
            if !policy.should_compact(&stats) {
                return Ok(false);
            }
        }
        match self.compact_in_place_inner(policy.force)? {
            CompactOutcome::Skipped => Ok(false),
            CompactOutcome::Truncated | CompactOutcome::Rewritten { .. } => Ok(true),
        }
    }

    #[allow(clippy::too_many_lines, clippy::type_complexity)]
    fn compact_in_place_inner(&self, force: bool) -> Result<CompactOutcome, HpqlError> {
        struct CompactTempGuard<'a> {
            tmp_path: PathBuf,
            armed: bool,
            #[cfg(any(test, feature = "fault-injection"))]
            sim_fs: Option<&'a crate::fault_sim::FaultFs>,
            #[cfg(not(any(test, feature = "fault-injection")))]
            _marker: std::marker::PhantomData<&'a ()>,
        }
        impl Drop for CompactTempGuard<'_> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                #[cfg(any(test, feature = "fault-injection"))]
                if let Some(fs) = self.sim_fs {
                    let _ = fs.remove_file(&self.tmp_path);
                    return;
                }
                let _ = std::fs::remove_file(&self.tmp_path);
            }
        }
        self.require_writable()?;
        hpql_core::budget::check_interrupt_now()?;
        let Some(path) = self.inner.path.as_deref() else {
            return Ok(CompactOutcome::Skipped);
        };
        let _w = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        let zm_enabled = self.inner.zone_maps_enabled.load(Ordering::Acquire);

        // O(1) clean-file short-circuit before cloning TableSegments, creating a sibling temp
        // file, spawning worker threads, evicting caches, or bumping `file_epoch`/inode.
        let (old_store, prev_file_len, cur_features) = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let store = Arc::clone(&guard.store);
            let file_len = store
                .len()
                .map_err(|e| HpqlError::Storage(format!("compact stat failed: {e}")))?;
            let cur_features = guard.features;
            let required_features = required_storage_features(cur_features, &guard.segments);
            if !force {
                let stats = compute_storage_stats(&guard, file_len, zm_enabled, required_features);
                let mem_is_empty = guard.mem.values().all(BTreeMap::is_empty);
                let has_empty_tables = guard
                    .segments
                    .iter()
                    .any(|seg| seg.tables.values().any(TableSegment::is_empty));
                let is_structurally_clean = guard.segments.len() <= 1
                    && mem_is_empty
                    && stats.wal_bytes == 0
                    && !stats.needs_format_upgrade
                    && stats.tombstone_tables == 0
                    && !has_empty_tables;
                if is_structurally_clean {
                    if file_len <= stats.live_bytes {
                        return Ok(CompactOutcome::Skipped);
                    }
                    if guard.wal_end == stats.live_bytes {
                        // Only trailing WAL preallocation slack exists beyond `wal_end`:
                        // truncate in O(1) without rewriting the file or evicting caches.
                        drop(guard);
                        let durability =
                            Durability::from_u8(self.inner.durability.load(Ordering::Acquire));
                        store.set_len(stats.live_bytes).map_err(|e| {
                            HpqlError::Storage(format!("compact truncate failed: {e}"))
                        })?;
                        if durability != Durability::None {
                            store.sync_data().map_err(|e| {
                                HpqlError::Storage(format!("compact truncate sync failed: {e}"))
                            })?;
                        }
                        let mut wguard =
                            self.inner.state.write().map_err(|_| {
                                HpqlError::Storage("packed state lock poisoned".into())
                            })?;
                        wguard.allocated_len = stats.live_bytes;
                        return Ok(CompactOutcome::Truncated);
                    }
                }
            }
            (store, file_len, cur_features)
        };

        let (
            old_db_id,
            old_slot,
            old_gen,
            old_segs,
            mut per_table_seg_indices,
            num_segs,
            cur_seq,
            all_table_names,
        ) = {
            let guard = self
                .inner
                .state
                .read()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            let old_segs = Arc::clone(&guard.segments);
            let num_segs = old_segs.len();
            let mut names: BTreeSet<String> = BTreeSet::new();
            let mut by_table: HashMap<String, Vec<usize>> = HashMap::new();
            for (seg_idx, seg) in old_segs.iter().enumerate() {
                for (name, tbl) in &seg.tables {
                    if !tbl.is_empty() {
                        names.insert(name.clone());
                        by_table.entry(name.clone()).or_default().push(seg_idx);
                    }
                }
            }
            for name in guard.mem.keys() {
                names.insert(name.clone());
            }
            (
                guard.db_id,
                guard.active_slot,
                guard.generation,
                old_segs,
                by_table,
                num_segs,
                self.inner.commit_seq.load(Ordering::Acquire),
                names,
            )
        };

        // Open and exclusively lock the sibling temp file BEFORE rename so there is zero lock gap.
        // RAII guard declared BEFORE `dst_store` so on error `dst_store` closes first and the
        // sibling `.compact.tmp` file is automatically removed (preventing ENOSPC disk leaks).
        let tmp_path = sibling_temp_path(path);
        let mut tmp_guard = CompactTempGuard {
            tmp_path: tmp_path.clone(),
            armed: false,
            #[cfg(any(test, feature = "fault-injection"))]
            sim_fs: self.inner.sim_fs.as_ref(),
            #[cfg(not(any(test, feature = "fault-injection")))]
            _marker: std::marker::PhantomData,
        };
        let dst_store = Arc::new({
            #[cfg(any(test, feature = "fault-injection"))]
            if let Some(ref fs) = self.inner.sim_fs {
                let _ = fs.remove_file(&tmp_path);
                let tmp_sim = fs.create_new(&tmp_path).map_err(|e| {
                    HpqlError::Storage(format!(
                        "failed to create compact temp `{}`: {e}",
                        tmp_path.display()
                    ))
                })?;
                tmp_guard.armed = true;
                BackingStore::Sim(tmp_sim)
            } else {
                let _ = std::fs::remove_file(&tmp_path);
                let tmp_file = open_compact_temp(&tmp_path).map_err(|e| {
                    HpqlError::Storage(format!(
                        "failed to create compact temp `{}`: {e}",
                        tmp_path.display()
                    ))
                })?;
                tmp_guard.armed = true;
                BackingStore::File {
                    file: tmp_file,
                    #[cfg(not(unix))]
                    io_mu: Mutex::new(()),
                }
            }
            #[cfg(not(any(test, feature = "fault-injection")))]
            {
                let _ = std::fs::remove_file(&tmp_path);
                let tmp_file = open_compact_temp(&tmp_path).map_err(|e| {
                    HpqlError::Storage(format!(
                        "failed to create compact temp `{}`: {e}",
                        tmp_path.display()
                    ))
                })?;
                tmp_guard.armed = true;
                BackingStore::File {
                    file: tmp_file,
                    #[cfg(not(unix))]
                    io_mu: Mutex::new(()),
                }
            }
        });
        let is_encrypted = self.inner.cipher.is_some();
        let mut prefix = vec![0u8; usize::try_from(DATA_START_OFFSET).unwrap_or(12_288)];
        let magic = if is_encrypted { MAGIC_ENC } else { MAGIC_PLAIN };
        prefix[0..8].copy_from_slice(magic);
        prefix[8..24].copy_from_slice(&old_db_id);
        let hdr_crc = crc32fast::hash(&prefix[0..24]);
        prefix[24..28].copy_from_slice(&hdr_crc.to_le_bytes());
        cur_features.encode_into_header(&mut prefix[..usize::try_from(HEADER_LEN).unwrap_or(4096)]);
        dst_store
            .write_all_at(0, &prefix)
            .map_err(|e| HpqlError::Storage(format!("compact header write failed: {e}")))?;

        let next_file_off = Arc::new(Mutex::new(DATA_START_OFFSET));
        let compact_uses_shuffle = Arc::new(AtomicBool::new(false));
        let table_names: Vec<String> = all_table_names.into_iter().collect();

        let compact_inner = Arc::clone(&self.inner);
        let compact_old_store = Arc::clone(&old_store);
        let compact_dst_store = Arc::clone(&dst_store);
        let compact_old_segs = Arc::clone(&old_segs);
        let compact_next_off = Arc::clone(&next_file_off);
        let compact_shuffle = Arc::clone(&compact_uses_shuffle);
        let compact_one_table = move |(name, seg_indices): (String, Vec<usize>)| -> Result<
            Option<(String, TableSegment, CompactTableZoneMaps)>,
            HpqlError,
        > {
            let mut tbl_segs: Vec<(usize, &TableSegment)> = seg_indices
                .into_iter()
                .filter_map(|seg_idx| {
                    compact_old_segs[seg_idx]
                        .tables
                        .get(&name)
                        .filter(|t| !t.is_empty())
                        .map(|t| (seg_idx, t))
                })
                .collect();
            let target_bytes = target_block_bytes_for_table(&name);
            let mem_entries = {
                let guard = compact_inner
                    .state
                    .read()
                    .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
                // Compaction reads all `old_segs`, so only unflushed `guard.mem` overlays them.
                PackedInner::collect_mem_prefix_from_state(&guard, cur_seq, u64::MAX, &name, &[])
            };
            let want_bloom = table_uses_bloom(&name);
            let need_build_zonemaps = zm_enabled
                && table_uses_zonemap(&name)
                && !tbl_segs
                    .iter()
                    .all(|(seg_idx, _)| compact_old_segs[*seg_idx].has_zonemaps());

            // FAST PATH: If all source segments for this table have zero tombstones, zero
            // memtable overrides, strictly disjoint key ranges (`seg[i].last < seg[i+1].first`),
            // and do not need zone maps built from scratch (e.g. legacy SEG_FOOTER_V1 upgrade),
            // pass pre-compressed blocks straight through with ZERO BlockBuilder & ZERO LZ4!
            if mem_entries.is_empty()
                && !need_build_zonemaps
                && !tbl_segs.is_empty()
                && tbl_segs
                    .iter()
                    .all(|(_, t)| !t.has_tombstones && !t.is_empty())
            {
                tbl_segs.sort_by(|a, b| a.1.first_key_0().cmp(b.1.first_key_0()));
                let strictly_disjoint = tbl_segs
                    .windows(2)
                    .all(|w| w[0].1.table_last_key() < w[1].1.first_key_0());
                if strictly_disjoint {
                    let est_live: usize = tbl_segs
                        .iter()
                        .map(|(_, t)| usize::try_from(t.live_count).unwrap_or(usize::MAX))
                        .fold(0usize, usize::saturating_add);
                    let total_blocks: usize = tbl_segs.iter().map(|(_, t)| t.num_blocks()).sum();
                    // When a table lives in a single clean segment, reuse its existing Bloom
                    // filter directly so we copy pre-compressed blocks with ZERO decompression!
                    let reuse_single_bloom = want_bloom && tbl_segs.len() == 1;
                    let mut bloom = if reuse_single_bloom {
                        tbl_segs[0].1.bloom.clone()
                    } else if want_bloom {
                        BloomFilter::with_capacity(est_live)
                    } else {
                        BloomFilter::with_capacity(0)
                    };
                    let mut key_builder = KeyIndexBuilder::with_capacity(total_blocks);
                    let mut fk_scratch: Vec<u8> = Vec::with_capacity(64);
                    let mut block_offsets: Vec<u64> = Vec::with_capacity(total_blocks);
                    let mut block_lens: Vec<u32> = Vec::with_capacity(total_blocks);
                    let mut live_count = 0u64;
                    let mut cursor_opt = (want_bloom && !reuse_single_bloom)
                        .then(|| ReusableBlockCursor::with_capacity(0));

                    let overhead = if is_encrypted {
                        hpql_crypto::NONCE_LEN + 1 + 16
                    } else {
                        5
                    };
                    let batch_flush_bytes: usize = 64 * 1024;
                    let mut read_buf: Vec<u8> = Vec::with_capacity(target_bytes + 1024);
                    let mut plain_buf: Vec<u8> = Vec::with_capacity(target_bytes + 512);
                    let mut write_buf: Vec<u8> = Vec::with_capacity(batch_flush_bytes + 32 * 1024);
                    let mut batch_start = {
                        let total_est: u64 =
                            tbl_segs.iter().map(|(_, t)| t.total_sealed_bytes()).sum();
                        let mut off = compact_next_off.lock().map_err(|_| {
                            HpqlError::Storage("compact offset lock poisoned".into())
                        })?;
                        let start = *off;
                        *off = start
                            .checked_add(total_est)
                            .ok_or_else(|| HpqlError::Storage("compact offset overflow".into()))?;
                        start
                    };
                    let mut cur_off = batch_start;
                    let mut prev_seg_last: &[u8] = &[];

                    for (_, tbl) in &tbl_segs {
                        live_count = live_count.saturating_add(tbl.live_count);
                        for bi in 0..tbl.num_blocks() {
                            hpql_core::budget::check_interrupt()?;
                            if bi == 0 && !prev_seg_last.is_empty() {
                                let sep = shortest_separator(prev_seg_last, tbl.first_key_0());
                                key_builder.push(sep);
                            } else if bi == 0 {
                                key_builder.push(tbl.first_key_0());
                            } else {
                                tbl.keys.decode_key_into(bi, &mut fk_scratch);
                                key_builder.push(&fk_scratch);
                            }

                            let handle = tbl.block_ref(bi);
                            let block_len = handle.len as usize;
                            let old_file_len = compact_old_store.len().map_err(|e| {
                                HpqlError::Storage(format!("compact stat failed: {e}"))
                            })?;
                            if block_len > MAX_RECORD_DECOMPRESSED_BYTES
                                || handle
                                    .offset
                                    .checked_add(u64::from(handle.len))
                                    .is_none_or(|end| end > old_file_len)
                            {
                                return Err(HpqlError::Corrupt(format!(
                                    "compact block span {}+{} exceeds file length {old_file_len}",
                                    handle.offset, handle.len
                                )));
                            }
                            read_buf.resize(block_len, 0);
                            compact_old_store
                                .read_exact_at(handle.offset, &mut read_buf)
                                .map_err(|e| {
                                    HpqlError::Storage(format!(
                                        "compact passthrough read failed at {}: {e}",
                                        handle.offset
                                    ))
                                })?;

                            let (flag, body): (u8, &[u8]) = if let Some(c) =
                                compact_inner.cipher.as_ref()
                            {
                                c.decrypt_page_into(handle.offset, &read_buf, &mut plain_buf)?;
                                let (&flag, rest) = plain_buf.split_first().ok_or_else(|| {
                                    HpqlError::Corrupt("empty encrypted block".into())
                                })?;
                                (flag, rest)
                            } else {
                                if read_buf.len() < 5 {
                                    return Err(HpqlError::Corrupt("truncated data block".into()));
                                }
                                let flag = read_buf[0];
                                let expected_crc = u32::from_le_bytes([
                                    read_buf[1],
                                    read_buf[2],
                                    read_buf[3],
                                    read_buf[4],
                                ]);
                                let body = &read_buf[5..];
                                let mut hasher = crc32fast::Hasher::new();
                                hasher.update(&[flag]);
                                hasher.update(&handle.offset.to_le_bytes());
                                hasher.update(body);
                                if hasher.finalize() != expected_crc {
                                    return Err(HpqlError::Corrupt(format!(
                                        "data block checksum mismatch at offset {} (corruption detected)",
                                        handle.offset
                                    )));
                                }
                                (flag, body)
                            };
                            if (flag & FLAG_SHUFFLE_LZ4) != 0 {
                                compact_shuffle.store(true, Ordering::Relaxed);
                            }

                            if let Some(cur) = cursor_opt.as_mut() {
                                cur.load_body(flag, body)?;
                                while cur.is_valid() {
                                    bloom.insert_key(cur.key());
                                    cur.advance()?;
                                }
                            }

                            let sealed_len = body.len() + overhead;
                            let len_u32 = u32::try_from(sealed_len).map_err(|_| {
                                HpqlError::Storage("block exceeds 4 GiB limit".into())
                            })?;
                            if let Some(c) = compact_inner.cipher.as_ref() {
                                c.encrypt_page_with_flag_into(cur_off, flag, body, &mut write_buf)?;
                            } else {
                                write_buf.push(flag);
                                let mut crc = crc32fast::Hasher::new();
                                crc.update(&[flag]);
                                crc.update(&cur_off.to_le_bytes());
                                crc.update(body);
                                write_buf.extend_from_slice(&crc.finalize().to_le_bytes());
                                write_buf.extend_from_slice(body);
                            }
                            block_offsets.push(cur_off);
                            block_lens.push(len_u32);
                            cur_off += u64::from(len_u32);

                            if write_buf.len() >= batch_flush_bytes {
                                compact_dst_store
                                    .write_all_at(batch_start, &write_buf)
                                    .map_err(|e| {
                                        HpqlError::Storage(format!(
                                            "compact passthrough write failed: {e}"
                                        ))
                                    })?;
                                write_buf.clear();
                                if write_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                                    write_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                                }
                                if read_buf.capacity() > OUTLIER_SHRINK_THRESHOLD
                                    && read_buf.len().saturating_mul(4) < read_buf.capacity()
                                {
                                    read_buf.clear();
                                    read_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                                }
                                if plain_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                                    plain_buf.clear();
                                    plain_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                                }
                                batch_start = cur_off;
                            }
                        }
                        prev_seg_last = tbl.table_last_key();
                    }
                    if !write_buf.is_empty() {
                        compact_dst_store
                            .write_all_at(batch_start, &write_buf)
                            .map_err(|e| {
                                HpqlError::Storage(format!("compact passthrough write failed: {e}"))
                            })?;
                    }
                    let last_key = tbl_segs.last().map_or(&[][..], |(_, t)| t.table_last_key());
                    // Never read or decode segment zone maps on parallel compaction workers:
                    // record `(old_seg_idx, num_blocks)` references and splice once on the main
                    // thread (or raw-reseal the whole out-of-line block with 0 decode!).
                    let pass_zonemaps = if zm_enabled
                        && table_uses_zonemap(&name)
                        && tbl_segs
                            .iter()
                            .all(|(seg_idx, _)| compact_old_segs[*seg_idx].has_zonemaps())
                    {
                        CompactTableZoneMaps::PassThrough(
                            tbl_segs
                                .iter()
                                .map(|(seg_idx, t)| (*seg_idx, t.num_blocks()))
                                .collect(),
                        )
                    } else {
                        CompactTableZoneMaps::None
                    };
                    return Ok(Some((
                        name,
                        TableSegment::from_key_index(
                            key_builder.finish(last_key),
                            block_offsets,
                            block_lens,
                            bloom,
                            live_count,
                            false,
                        ),
                        pass_zonemaps,
                    )));
                }
            }

            let mut sources: Vec<CompactCursor<'_>> = Vec::with_capacity(tbl_segs.len() + 1);
            let mut est_live: usize = 0;
            for (seg_idx, tbl) in &tbl_segs {
                est_live =
                    est_live.saturating_add(usize::try_from(tbl.live_count).unwrap_or(usize::MAX));
                let c = CompactCursor::from_segment(
                    &compact_inner,
                    &compact_old_store,
                    tbl,
                    *seg_idx,
                    0,
                )?;
                if c.peek_key().is_some() {
                    sources.push(c);
                }
            }
            if !mem_entries.is_empty() {
                est_live = est_live.saturating_add(mem_entries.len());
                sources.push(CompactCursor::from_mem(mem_entries, num_segs + 1));
            }
            if sources.is_empty() {
                return Ok(None);
            }
            let mut builder = BlockBuilder::new();
            let is_data_table = table_uses_zonemap(&name);
            let want_zm = zm_enabled && is_data_table;
            let mut zm_builder = want_zm.then(BlockZoneMapBuilder::new);
            let mut zonemaps = StreamingTableZoneMapEncoder::new();
            let mut compress_scratch = CompressScratch::with_capacity(target_bytes + 512);
            let mut plain_buf = Vec::with_capacity(target_bytes + 512);
            let mut last_key: Vec<u8> = Vec::new();
            let mut prev_block_last_key: Vec<u8> = Vec::new();
            let mut key_builder = KeyIndexBuilder::new();
            let mut block_offsets: Vec<u64> = Vec::new();
            let mut block_lens: Vec<u32> = Vec::new();
            let mut bloom = if want_bloom {
                BloomFilter::with_capacity(est_live)
            } else {
                BloomFilter::with_capacity(0)
            };
            let mut live_count = 0u64;

            // Batched write arena (~64 KiB per flush => fewer pwrite syscalls & tiny RSS!).
            let batch_flush_bytes: usize = 64 * 1024;
            let mut pending_bodies: Vec<u8> = Vec::with_capacity(batch_flush_bytes + 16 * 1024);
            let mut pending_meta: Vec<(u32, u32, u8)> = Vec::with_capacity(64);
            let mut write_buf: Vec<u8> = Vec::with_capacity(batch_flush_bytes + 32 * 1024);

            let mut heap = CompactIndexHeap::with_capacity(sources.len());
            for (idx, c) in sources.iter().enumerate() {
                if c.peek_key().is_some() {
                    heap.push(idx, &sources);
                }
            }
            let mut winner_key: Vec<u8> = Vec::with_capacity(64);

            let overhead = if is_encrypted {
                hpql_crypto::NONCE_LEN + 1 + 16
            } else {
                5
            };
            let flush_batch = |pending_bodies: &mut Vec<u8>,
                               pending_meta: &mut Vec<(u32, u32, u8)>,
                               write_buf: &mut Vec<u8>,
                               plain_buf: &mut Vec<u8>,
                               block_offsets: &mut Vec<u64>,
                               block_lens: &mut Vec<u32>|
             -> Result<(), HpqlError> {
                if pending_meta.is_empty() {
                    return Ok(());
                }
                let total_sealed: u64 = pending_meta
                    .iter()
                    .map(|&(_, blen, _)| (blen as usize + overhead) as u64)
                    .sum();
                let batch_start = {
                    let mut off = compact_next_off
                        .lock()
                        .map_err(|_| HpqlError::Storage("compact offset lock poisoned".into()))?;
                    let cur = *off;
                    *off = cur
                        .checked_add(total_sealed)
                        .ok_or_else(|| HpqlError::Storage("compact offset overflow".into()))?;
                    cur
                };
                write_buf.clear();
                let mut cur_off = batch_start;
                for &(boff, blen, flag) in pending_meta.iter() {
                    let body = &pending_bodies[boff as usize..boff as usize + blen as usize];
                    let sealed_len = body.len() + overhead;
                    let len_u32 = u32::try_from(sealed_len)
                        .map_err(|_| HpqlError::Storage("block exceeds 4 GiB limit".into()))?;
                    if let Some(c) = compact_inner.cipher.as_ref() {
                        c.encrypt_page_with_flag_into(cur_off, flag, body, write_buf)?;
                    } else {
                        write_buf.push(flag);
                        let mut crc = crc32fast::Hasher::new();
                        crc.update(&[flag]);
                        crc.update(&cur_off.to_le_bytes());
                        crc.update(body);
                        write_buf.extend_from_slice(&crc.finalize().to_le_bytes());
                        write_buf.extend_from_slice(body);
                    }
                    block_offsets.push(cur_off);
                    block_lens.push(len_u32);
                    cur_off += u64::from(len_u32);
                }
                compact_dst_store
                    .write_all_at(batch_start, write_buf)
                    .map_err(|e| HpqlError::Storage(format!("compact block write failed: {e}")))?;
                pending_bodies.clear();
                pending_meta.clear();
                if pending_bodies.capacity() > OUTLIER_SHRINK_THRESHOLD {
                    pending_bodies.shrink_to(OUTLIER_SHRINK_TARGET);
                }
                if write_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                    write_buf.clear();
                    write_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                }
                if plain_buf.capacity() > OUTLIER_SHRINK_THRESHOLD {
                    plain_buf.clear();
                    plain_buf.shrink_to(OUTLIER_SHRINK_TARGET);
                }
                Ok(())
            };

            let push_built_block = |builder: &mut BlockBuilder,
                                    zm_builder: &mut Option<BlockZoneMapBuilder>,
                                    zonemaps: &mut StreamingTableZoneMapEncoder,
                                    compress_scratch: &mut CompressScratch,
                                    key_builder: &mut KeyIndexBuilder,
                                    prev_block_last_key: &mut Vec<u8>,
                                    pending_bodies: &mut Vec<u8>,
                                    pending_meta: &mut Vec<(u32, u32, u8)>,
                                    write_buf: &mut Vec<u8>,
                                    plain_buf: &mut Vec<u8>,
                                    block_offsets: &mut Vec<u64>,
                                    block_lens: &mut Vec<u32>|
             -> Result<(), HpqlError> {
                let (fk, raw) = builder.finish_borrow();
                let sep = shortest_separator(prev_block_last_key, fk);
                key_builder.push(sep);
                if let Some(zb) = zm_builder.as_mut() {
                    zb.finish_into_stream(zonemaps);
                }
                let (flag, body) = compress_block_into(raw, compress_scratch, is_data_table);
                if (flag & FLAG_SHUFFLE_LZ4) != 0 {
                    compact_shuffle.store(true, Ordering::Relaxed);
                }
                let boff = u32::try_from(pending_bodies.len()).unwrap_or(u32::MAX);
                let blen = u32::try_from(body.len()).unwrap_or(u32::MAX);
                pending_bodies.extend_from_slice(body);
                pending_meta.push((boff, blen, flag));
                compress_scratch.trim_oversized();
                prev_block_last_key.clear();
                prev_block_last_key.extend_from_slice(builder.last_key());
                builder.reset();
                if pending_bodies.len() >= batch_flush_bytes {
                    flush_batch(
                        pending_bodies,
                        pending_meta,
                        write_buf,
                        plain_buf,
                        block_offsets,
                        block_lens,
                    )?;
                }
                Ok(())
            };

            while let Some(top_idx) = heap.pop(&sources) {
                winner_key.clear();
                if let Some(k) = sources[top_idx].peek_key() {
                    winner_key.extend_from_slice(k);
                } else {
                    continue;
                }
                if let Some(val) = sources[top_idx].peek_val() {
                    if !builder.is_empty()
                        && builder.estimated_size() + winner_key.len() + val.len() + 16
                            > target_bytes
                    {
                        push_built_block(
                            &mut builder,
                            &mut zm_builder,
                            &mut zonemaps,
                            &mut compress_scratch,
                            &mut key_builder,
                            &mut prev_block_last_key,
                            &mut pending_bodies,
                            &mut pending_meta,
                            &mut write_buf,
                            &mut plain_buf,
                            &mut block_offsets,
                            &mut block_lens,
                        )?;
                    }
                    if want_bloom {
                        bloom.insert_key(&winner_key);
                    }
                    if let Some(zb) = zm_builder.as_mut() {
                        zb.observe_entry(Some(val));
                    }
                    builder.add(&winner_key, Some(val));
                    last_key.clear();
                    last_key.extend_from_slice(&winner_key);
                    live_count += 1;
                }
                sources[top_idx].advance()?;
                if sources[top_idx].peek_key().is_some() {
                    heap.push(top_idx, &sources);
                }
                while let Some(next_idx) = heap.peek()
                    && sources[next_idx].peek_key() == Some(winner_key.as_slice())
                {
                    let dup_idx = heap.pop(&sources).expect("peeked index");
                    sources[dup_idx].advance()?;
                    if sources[dup_idx].peek_key().is_some() {
                        heap.push(dup_idx, &sources);
                    }
                }
            }
            if !builder.is_empty() {
                push_built_block(
                    &mut builder,
                    &mut zm_builder,
                    &mut zonemaps,
                    &mut compress_scratch,
                    &mut key_builder,
                    &mut prev_block_last_key,
                    &mut pending_bodies,
                    &mut pending_meta,
                    &mut write_buf,
                    &mut plain_buf,
                    &mut block_offsets,
                    &mut block_lens,
                )?;
            }
            flush_batch(
                &mut pending_bodies,
                &mut pending_meta,
                &mut write_buf,
                &mut plain_buf,
                &mut block_offsets,
                &mut block_lens,
            )?;
            if block_offsets.is_empty() {
                return Ok(None);
            }
            let zm_out = if want_zm && zonemaps.len() == block_offsets.len() {
                let (num_blocks, body) = zonemaps.finish_parts();
                CompactTableZoneMaps::Encoded { num_blocks, body }
            } else {
                CompactTableZoneMaps::None
            };
            Ok(Some((
                name,
                TableSegment::from_key_index(
                    key_builder.finish(&last_key),
                    block_offsets,
                    block_lens,
                    bloom,
                    live_count,
                    false,
                ),
                zm_out,
            )))
        };

        // Compact tables in parallel across up to 4 cores (LPT order: largest tables first)
        // when the total sealed volume is >= 4 MiB, cutting multi-segment merge/copy latency
        // by 3-4x while keeping per-thread scratch memory bounded and borrowing `&TableSegment`
        // directly from `old_segs` with zero metadata cloning.
        let mut work_items: Vec<(u64, String, Vec<usize>)> = table_names
            .into_iter()
            .map(|name| {
                let seg_indices = per_table_seg_indices.remove(&name).unwrap_or_default();
                let est_bytes: u64 = seg_indices
                    .iter()
                    .filter_map(|&si| old_segs[si].tables.get(&name))
                    .map(TableSegment::total_sealed_bytes)
                    .sum();
                (est_bytes, name, seg_indices)
            })
            .collect();
        let total_sealed_bytes: u64 = work_items.iter().map(|(b, _, _)| *b).sum();
        let run_parallel = work_items.len() >= 2
            && total_sealed_bytes >= 4 * 1024 * 1024
            && crate::work_pool::max_parallelism() > 1;

        let mut table_map: HashMap<String, TableSegment> = HashMap::with_capacity(work_items.len());
        let mut compact_zms: HashMap<String, CompactTableZoneMaps> = HashMap::new();
        if run_parallel {
            // Descending by est_bytes so the persistent pool dispatches largest tables first (LPT).
            work_items.sort_by_key(|(b, _, _)| std::cmp::Reverse(*b));
            let jobs: Vec<(String, Vec<usize>)> = work_items
                .into_iter()
                .map(|(_, name, segs)| (name, segs))
                .collect();
            let results = crate::work_pool::map_parallel(jobs, compact_one_table);
            for res in results {
                if let Some((k, v, zm)) = res? {
                    if !matches!(zm, CompactTableZoneMaps::None) {
                        compact_zms.insert(k.clone(), zm);
                    }
                    table_map.insert(k, v);
                }
            }
        } else {
            for (_, name, tbl_segs) in work_items {
                if let Some((k, v, zm)) = compact_one_table((name, tbl_segs))? {
                    if !matches!(zm, CompactTableZoneMaps::None) {
                        compact_zms.insert(k.clone(), zm);
                    }
                    table_map.insert(k, v);
                }
            }
        }
        let mut cursor = *next_file_off
            .lock()
            .map_err(|_| HpqlError::Storage("compact offset lock poisoned".into()))?;

        let next_segments: Vec<Arc<Segment>> = if table_map.is_empty() {
            Vec::new()
        } else {
            let mut seg = Segment::new(1, table_map);
            seg.uses_shuffle_lz4 = compact_uses_shuffle.load(Ordering::Acquire);
            let old_tbl_zm_count = old_segs.first().map_or(0, |s| {
                s.tables
                    .iter()
                    .filter(|(n, t)| table_uses_zonemap(n) && !t.is_empty())
                    .count()
            });
            let can_reseal_whole_zm = zm_enabled
                && old_segs.len() == 1
                && old_segs[0].out_of_line_zonemap_ref().is_some()
                && old_tbl_zm_count > 0
                && {
                    let mut pass_count = 0usize;
                    let mut all_match = true;
                    for name in seg.tables.keys() {
                        if !table_uses_zonemap(name) {
                            continue;
                        }
                        match compact_zms.get(name) {
                            Some(CompactTableZoneMaps::PassThrough(srcs))
                                if srcs.len() == 1 && srcs[0].0 == 0 =>
                            {
                                pass_count += 1;
                            }
                            _ => {
                                all_match = false;
                                break;
                            }
                        }
                    }
                    all_match && pass_count == old_tbl_zm_count
                };

            if can_reseal_whole_zm {
                // Single untouched out-of-line segment: re-seal compressed zone-map payload
                // directly at `cursor` (0 decompress, 0 decode, 0 recompress!).
                let (old_zm_off, old_zm_len) = old_segs[0]
                    .out_of_line_zonemap_ref()
                    .expect("verified out_of_line_zonemap_ref");
                drop(compact_zms);
                let zm_offset = cursor;
                let zm_len = reseal_raw_record(
                    &old_store,
                    &dst_store,
                    self.inner.cipher.as_ref(),
                    old_zm_off,
                    old_zm_len,
                    zm_offset,
                )?;
                cursor = cursor
                    .checked_add(u64::from(zm_len))
                    .ok_or_else(|| HpqlError::Storage("segment zone-map offset overflow".into()))?;
                seg.set_out_of_line_zonemaps(zm_offset, zm_len);
            } else if zm_enabled && !compact_zms.is_empty() {
                // Partial-edit, multi-segment, or legacy SEG_FOOTER_V2: read each referenced old
                // segment's zone-map blob AT MOST ONCE on this single thread and splice raw wire
                // slices into a ZM_V2 block with zero FlatTableZoneMaps decoding.
                cursor = splice_and_write_compacted_zonemaps(
                    &old_store,
                    &dst_store,
                    self.inner.cipher.as_ref(),
                    &old_segs,
                    &mut seg,
                    compact_zms,
                    cursor,
                )?;
            } else {
                drop(compact_zms);
            }
            cursor =
                write_segment_footer(&dst_store, self.inner.cipher.as_ref(), cursor, &mut seg)?;
            vec![Arc::new(seg)]
        };
        let manifest_offset = cursor;
        let manifest_raw = encode_manifest(&next_segments);
        let manifest_sealed =
            seal_metadata_block(&manifest_raw, manifest_offset, self.inner.cipher.as_ref())?;
        let manifest_len = u32::try_from(manifest_sealed.len())
            .map_err(|_| HpqlError::Storage("manifest exceeds 4 GiB".into()))?;
        dst_store
            .write_all_at(manifest_offset, &manifest_sealed)
            .map_err(|e| HpqlError::Storage(format!("compact manifest write failed: {e}")))?;
        let new_data_end = manifest_offset + u64::from(manifest_len);

        let durability = Durability::from_u8(self.inner.durability.load(Ordering::Acquire));

        let next_slot = old_slot ^ 1;
        let next_gen = old_gen.saturating_add(1).max(2);
        let next_seg_id = if next_segments.is_empty() { 1 } else { 2 };
        let next_commit_seq = cur_seq.max(1);
        let final_features = required_storage_features(cur_features, &next_segments);
        if final_features != cur_features {
            let feat_block = final_features.encode_block_bytes();
            dst_store
                .write_all_at(
                    u64::try_from(FEATURE_BLOCK_OFFSET).unwrap_or(28),
                    &feat_block,
                )
                .map_err(|e| {
                    HpqlError::Storage(format!("compact header feature write failed: {e}"))
                })?;
        }
        let sb = Superblock {
            generation: next_gen,
            manifest_offset,
            manifest_len,
            next_seg_id,
            data_end: new_data_end,
            wal_start: new_data_end,
            commit_seq: next_commit_seq,
        };
        let sb_sealed = seal_superblock(
            &sb,
            &old_db_id,
            next_slot,
            final_features,
            self.inner.sb_cipher.as_ref(),
        )?;
        dst_store
            .write_all_at(slot_offset(next_slot), &sb_sealed)
            .map_err(|e| HpqlError::Storage(format!("compact superblock write failed: {e}")))?;
        if durability != Durability::None {
            dst_store
                .sync_all()
                .map_err(|e| HpqlError::Storage(format!("compact sync failed: {e}")))?;
        }
        let new_len = dst_store
            .len()
            .map_err(|e| HpqlError::Storage(format!("compact len failed: {e}")))?;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        #[cfg(any(test, feature = "fault-injection"))]
        if let Some(ref fs) = self.inner.sim_fs {
            fs.rename(&tmp_path, path)
                .map_err(|e| HpqlError::Storage(format!("compact rename failed: {e}")))?;
            tmp_guard.armed = false;
            if durability != Durability::None {
                let _ = fs.dir_sync(parent);
            }
        } else {
            std::fs::rename(&tmp_path, path)
                .map_err(|e| HpqlError::Storage(format!("compact rename failed: {e}")))?;
            tmp_guard.armed = false;
            #[cfg(unix)]
            if durability != Durability::None
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
        }
        #[cfg(not(any(test, feature = "fault-injection")))]
        {
            std::fs::rename(&tmp_path, path)
                .map_err(|e| HpqlError::Storage(format!("compact rename failed: {e}")))?;
            tmp_guard.armed = false;
            #[cfg(unix)]
            if durability != Durability::None
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
        }

        {
            let mut guard = self
                .inner
                .state
                .write()
                .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
            guard.store = dst_store;
            guard.features = final_features;
            guard.file_epoch = guard.file_epoch.wrapping_add(1);
            guard.segments = Arc::new(next_segments);
            let (all_empty, has_frozen) =
                guard.clear_mem_preserving_active(self.inner.active_views.load(Ordering::Acquire));
            guard.active_slot = next_slot;
            guard.generation = next_gen;
            guard.next_seg_id = next_seg_id;
            guard.manifest_offset = manifest_offset;
            guard.manifest_len = manifest_len;
            guard.data_end = new_data_end;
            guard.wal_end = new_data_end;
            guard.allocated_len = new_len;
            self.inner
                .has_frozen_mems
                .store(has_frozen, Ordering::Release);
            self.inner.mem_empty.store(all_empty, Ordering::Release);
            self.inner
                .flush_retry_needed
                .store(false, Ordering::Release);
            self.inner
                .commit_seq
                .store(next_commit_seq, Ordering::Release);
        }
        self.inner.cache.clear();
        self.inner.row_cache.clear();
        drop(old_store);
        Ok(CompactOutcome::Rewritten {
            shrank: new_len < prev_file_len,
        })
    }

    fn open_internal(
        path: &Path,
        key_source: KeySource<'_>,
        cache_bytes: usize,
        durability: Durability,
        create_if_missing: bool,
        read_only: bool,
    ) -> Result<Self, HpqlError> {
        let resolved_path = resolve_storage_path(path, create_if_missing && !read_only)
            .map_err(|e| HpqlError::Storage(format!("failed to open `{}`: {e}", path.display())))?;
        let path = resolved_path.as_path();
        let (file, created, lock_file) = if read_only {
            let file = open_read_only_file(path).map_err(|e| {
                HpqlError::Storage(format!("failed to open `{}`: {e}", path.display()))
            })?;
            (file, false, None)
        } else {
            open_locked(path, create_if_missing).map_err(|e| {
                HpqlError::Storage(format!("failed to open `{}`: {e}", path.display()))
            })?
        };
        let store = BackingStore::File {
            file,
            #[cfg(not(unix))]
            io_mu: Mutex::new(()),
        };
        let inner = if created {
            let inner = Self::init_new(
                Some(path.to_path_buf()),
                lock_file,
                store,
                key_source,
                cache_bytes,
                durability,
            )?;
            #[cfg(unix)]
            {
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            inner
        } else {
            Self::open_existing(
                Some(path.to_path_buf()),
                lock_file,
                store,
                key_source,
                cache_bytes,
                durability,
                read_only,
            )?
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    fn init_new(
        path: Option<PathBuf>,
        lock_file: Option<File>,
        store: BackingStore,
        key_source: KeySource<'_>,
        cache_bytes: usize,
        durability: Durability,
    ) -> Result<PackedInner, HpqlError> {
        let db_id = random_db_id()?;
        let encrypted = key_source.is_encrypted();
        let ciphers = key_source
            .resolve_ciphers(db_id)
            .map_err(|e| HpqlError::Crypto(e.to_string()))?;
        let (cipher, sb_cipher) = match ciphers {
            Some((c, s)) => (Some(c), Some(s)),
            None => (None, None),
        };

        let mut prefix = vec![0u8; usize::try_from(DATA_START_OFFSET).unwrap_or(12_288)];
        let magic = if encrypted { MAGIC_ENC } else { MAGIC_PLAIN };
        prefix[0..8].copy_from_slice(magic);
        prefix[8..24].copy_from_slice(&db_id);
        let hdr_crc = crc32fast::hash(&prefix[0..24]);
        prefix[24..28].copy_from_slice(&hdr_crc.to_le_bytes());

        let sb = Superblock {
            generation: 1,
            manifest_offset: 0,
            manifest_len: 0,
            next_seg_id: 1,
            data_end: DATA_START_OFFSET,
            wal_start: DATA_START_OFFSET,
            commit_seq: 0,
        };
        let sb_sealed = seal_superblock(&sb, &db_id, 0, HeaderFeatures::ZERO, sb_cipher.as_ref())?;
        let slot_a = usize::try_from(SLOT_A_OFFSET).unwrap_or(4096);
        prefix[slot_a..slot_a + sb_sealed.len()].copy_from_slice(&sb_sealed);

        store
            .write_all_at(0, &prefix)
            .map_err(|e| HpqlError::Storage(format!("header init write failed: {e}")))?;
        if durability != Durability::None {
            store
                .sync_all()
                .map_err(|e| HpqlError::Storage(format!("header init sync failed: {e}")))?;
        }

        let row_cache_bytes = (cache_bytes * 2 / 7).min(1_179_648);
        let block_cache_bytes = cache_bytes.saturating_sub(row_cache_bytes);
        Ok(PackedInner {
            path,
            read_only: false,
            _lock_file: lock_file,
            #[cfg(any(test, feature = "fault-injection"))]
            sim_fs: None,
            cipher,
            sb_cipher,
            cache: BlockCache::new(block_cache_bytes),
            row_cache: RowCache::new(row_cache_bytes),
            state: RwLock::new(MutableState {
                store: Arc::new(store),
                db_id,
                features: HeaderFeatures::ZERO,
                file_epoch: 0,
                segments: Arc::new(Vec::new()),
                mem: HashMap::new(),
                mem_bytes: 0,
                flush_gen: 0,
                frozen_mems: Vec::new(),
                active_slot: 0,
                generation: 1,
                next_seg_id: 1,
                manifest_offset: 0,
                manifest_len: 0,
                data_end: DATA_START_OFFSET,
                wal_end: DATA_START_OFFSET,
                allocated_len: DATA_START_OFFSET,
            }),
            write_mu: Mutex::new(Vec::new()),
            commit_seq: Arc::new(AtomicU64::new(0)),
            active_views: Arc::new(AtomicUsize::new(0)),
            mem_empty: AtomicBool::new(true),
            has_frozen_mems: AtomicBool::new(false),
            flush_retry_needed: AtomicBool::new(false),
            durability: AtomicU8::new(durability.to_u8()),
            defer_manifest: AtomicBool::new(false),
            mem_flush_bytes: AtomicUsize::new(DEFAULT_MEM_FLUSH_BYTES),
            auto_compact_segments: AtomicUsize::new(0),
            zone_maps_enabled: AtomicBool::new(true),
            writer_failed: AtomicBool::new(false),
            commit_unknown: AtomicBool::new(false),
        })
    }

    fn read_superblock_candidates(
        store: &BackingStore,
        db_id: &[u8; 16],
        is_encrypted_file: bool,
        features: HeaderFeatures,
        sb_cipher: Option<&PageCipher>,
    ) -> Result<Vec<(u8, Superblock)>, HpqlError> {
        let sb_len = if is_encrypted_file {
            SB_ENC_SEALED_LEN
        } else {
            SB_PLAIN_SEALED_LEN
        };
        let mut primary_arr = [0u8; SB_ENC_SEALED_LEN];
        let mut backup_arr = [0u8; SB_ENC_SEALED_LEN];
        let primary_buf = &mut primary_arr[..sb_len];
        let backup_buf = &mut backup_arr[..sb_len];
        store
            .read_exact_at(SLOT_A_OFFSET, primary_buf)
            .map_err(|e| HpqlError::Storage(format!("failed to read superblock A: {e}")))?;
        store
            .read_exact_at(SLOT_B_OFFSET, backup_buf)
            .map_err(|e| HpqlError::Storage(format!("failed to read superblock B: {e}")))?;

        let sb_a = unseal_superblock(primary_buf, db_id, 0, features, sb_cipher);
        let sb_b = unseal_superblock(backup_buf, db_id, 1, features, sb_cipher);
        match (sb_a, sb_b) {
            (Some(a), Some(b)) => {
                if b.generation > a.generation {
                    Ok(vec![(1u8, b), (0u8, a)])
                } else {
                    Ok(vec![(0u8, a), (1u8, b)])
                }
            }
            (Some(a), None) => Ok(vec![(0u8, a)]),
            (None, Some(b)) => Ok(vec![(1u8, b)]),
            (None, None) => Err(if is_encrypted_file {
                HpqlError::Crypto(
                    "superblock authentication failed (wrong key/passphrase or corruption)".into(),
                )
            } else {
                HpqlError::Corrupt("superblock checksum failed (corruption detected)".into())
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn load_active_superblock_and_manifest(
        store: &BackingStore,
        db_id: &[u8; 16],
        is_encrypted_file: bool,
        features: HeaderFeatures,
        sb_cipher: Option<&PageCipher>,
        cipher: Option<&PageCipher>,
        file_len: u64,
        reuse: &[Arc<Segment>],
    ) -> Result<(u8, Superblock, Vec<Arc<Segment>>), HpqlError> {
        let candidates =
            Self::read_superblock_candidates(store, db_id, is_encrypted_file, features, sb_cipher)?;
        let has_fallback = candidates.len() > 1;
        let mut first_err: Option<HpqlError> = None;

        for (idx, &(slot, sb)) in candidates.iter().enumerate() {
            if sb.wal_start < DATA_START_OFFSET {
                return Err(HpqlError::Corrupt(
                    "packed database superblock has invalid wal_start".into(),
                ));
            }
            if sb.data_end > file_len {
                let err = HpqlError::Corrupt(
                    "packed database truncated below committed data boundary".into(),
                );
                if idx == 0 && has_fallback {
                    first_err = Some(err);
                    continue;
                }
                return Err(first_err.unwrap_or(err));
            }
            match Self::load_manifest(store, &sb, cipher, reuse) {
                Ok(segments) => return Ok((slot, sb, segments)),
                Err(err) => {
                    // Only fall back to the alternate A/B slot when the higher-generation slot's
                    // manifest region is completely unwritten (all zeros from preallocated space
                    // after an out-of-order fsync barrier). Any non-zero corrupted manifest or
                    // segment footer fails closed immediately so bit-flips never silently roll back.
                    let manifest_unwritten = sb.manifest_len > 0
                        && sb
                            .manifest_offset
                            .checked_add(u64::from(sb.manifest_len))
                            .is_some_and(|end| {
                                end <= file_len
                                    && Self::trailing_is_all_zero(store, sb.manifest_offset, end)
                            });
                    if idx == 0 && has_fallback && manifest_unwritten {
                        first_err = Some(err);
                        continue;
                    }
                    return Err(first_err.unwrap_or(err));
                }
            }
        }
        Err(first_err.unwrap_or_else(|| {
            HpqlError::Corrupt("failed to load active superblock and manifest".into())
        }))
    }

    fn load_manifest(
        store: &BackingStore,
        sb: &Superblock,
        cipher: Option<&PageCipher>,
        reuse: &[Arc<Segment>],
    ) -> Result<Vec<Arc<Segment>>, HpqlError> {
        if sb.manifest_len == 0 {
            return Ok(Vec::new());
        }
        let file_len = store
            .len()
            .map_err(|e| HpqlError::Storage(format!("failed to stat manifest: {e}")))?;
        let m_len = sb.manifest_len as usize;
        let m_end = sb
            .manifest_offset
            .checked_add(u64::from(sb.manifest_len))
            .ok_or_else(|| HpqlError::Corrupt("manifest offset overflow".into()))?;
        if m_len > MAX_RECORD_DECOMPRESSED_BYTES || m_end > file_len {
            return Err(HpqlError::Corrupt(format!(
                "manifest span {}+{} exceeds file length {file_len}",
                sb.manifest_offset, sb.manifest_len
            )));
        }
        let mut m_sealed = vec![0u8; m_len];
        store
            .read_exact_at(sb.manifest_offset, &mut m_sealed)
            .map_err(|e| HpqlError::Storage(format!("failed to read manifest: {e}")))?;
        let m_raw = unseal_raw(&m_sealed, sb.manifest_offset, cipher)?;
        let mut footer_buf: Vec<u8> = Vec::new();
        decode_manifest_with_footers(&m_raw, reuse, |footer_offset, footer_len| {
            let end = footer_offset
                .checked_add(u64::from(footer_len))
                .ok_or_else(|| HpqlError::Corrupt("segment footer offset overflow".into()))?;
            if footer_offset < DATA_START_OFFSET || end > sb.manifest_offset {
                return Err(HpqlError::Corrupt(
                    "segment footer pointer out of bounds".into(),
                ));
            }
            footer_buf.resize(footer_len as usize, 0);
            store
                .read_exact_at(footer_offset, &mut footer_buf)
                .map_err(|e| HpqlError::Storage(format!("failed to read segment footer: {e}")))?;
            unseal_raw(&footer_buf, footer_offset, cipher)
        })
    }

    fn trailing_is_all_zero(store: &BackingStore, start: u64, end: u64) -> bool {
        let mut cursor = start;
        let mut buf = [0u8; 8192];
        while cursor < end {
            let chunk = usize::try_from((end - cursor).min(buf.len() as u64)).unwrap_or(buf.len());
            if store.read_exact_at(cursor, &mut buf[..chunk]).is_err() {
                return false;
            }
            if buf[..chunk].iter().any(|&b| b != 0) {
                return false;
            }
            cursor += chunk as u64;
        }
        true
    }

    /// Scans `[start..file_len]` in bounded 64 KiB windows to detect whether any valid
    /// authenticated WAL frame (`HPWL`/`HPW2`, `frame_seq > min_seq`, valid CRC32C/AEAD)
    /// exists past an invalid/corrupt header at `cursor`. Only invoked on non-EOF/non-zero
    /// WAL termination paths so normal recovery pays zero overhead.
    fn has_valid_wal_frame_after(
        store: &BackingStore,
        cipher: Option<&PageCipher>,
        start: u64,
        file_len: u64,
        min_seq: u64,
    ) -> bool {
        const CHUNK: usize = 64 * 1024;
        const OVERLAP: usize = 16;
        if start.saturating_add(16) > file_len {
            return false;
        }
        let mut pos = start;
        let mut buf = vec![0u8; CHUNK + OVERLAP];
        let mut payload_buf: Vec<u8> = Vec::new();
        let max_verify_bytes = file_len
            .saturating_sub(start)
            .saturating_mul(4)
            .max(4 * 1024 * 1024);
        let mut verified_bytes = 0u64;
        while pos + 16 <= file_len {
            let to_read =
                usize::try_from((file_len - pos).min(buf.len() as u64)).unwrap_or(buf.len());
            if store.read_exact_at(pos, &mut buf[..to_read]).is_err() {
                return false;
            }
            let scan_limit = to_read.saturating_sub(15);
            for i in 0..scan_limit {
                if buf[i] == b'H'
                    && buf[i + 1] == b'P'
                    && buf[i + 2] == b'W'
                    && (buf[i + 3] == b'2' || buf[i + 3] == b'L')
                {
                    let frame_off = pos + i as u64;
                    let sealed_len =
                        u32::from_le_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]])
                            as usize;
                    let frame_seq = u64::from_le_bytes([
                        buf[i + 8],
                        buf[i + 9],
                        buf[i + 10],
                        buf[i + 11],
                        buf[i + 12],
                        buf[i + 13],
                        buf[i + 14],
                        buf[i + 15],
                    ]);
                    let frame_end = frame_off
                        .saturating_add(16)
                        .saturating_add(sealed_len as u64);
                    if sealed_len > 0
                        && sealed_len <= MAX_RECORD_DECOMPRESSED_BYTES
                        && frame_end <= file_len
                        && frame_seq > min_seq
                    {
                        if verified_bytes.saturating_add(sealed_len as u64) > max_verify_bytes {
                            // Fail closed: crafted corrupt tail cannot force O(N^2) WAL verification.
                            return true;
                        }
                        verified_bytes = verified_bytes.saturating_add(sealed_len as u64);
                        payload_buf.resize(sealed_len, 0);
                        if store
                            .read_exact_at(frame_off + 16, &mut payload_buf)
                            .is_ok()
                            && !matches!(
                                unseal_raw_classified(&payload_buf, frame_off + 16, cipher),
                                Err(UnsealRawError::Integrity(_))
                            )
                        {
                            return true;
                        }
                    }
                }
            }
            if to_read < buf.len() {
                break;
            }
            pos += (to_read - OVERLAP) as u64;
        }
        false
    }

    #[allow(clippy::too_many_lines)]
    fn replay_wal_into_state(
        store: &BackingStore,
        cipher: Option<&PageCipher>,
        start_cursor: u64,
        file_len: u64,
        state: &mut MutableState,
        commit_seq: &mut u64,
        read_only: bool,
    ) -> Result<(), HpqlError> {
        let mut cursor = start_cursor;
        let mut sealed_buf: Vec<u8> = Vec::new();
        while cursor + 16 <= file_len {
            let mut fhdr = [0u8; 16];
            if store.read_exact_at(cursor, &mut fhdr).is_err() {
                break;
            }
            let is_v2 = &fhdr[0..4] == WAL_MAGIC_V2;
            if !is_v2 && &fhdr[0..4] != WAL_MAGIC {
                if &fhdr[0..3] == b"HPW" {
                    let sealed_len =
                        u32::from_le_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]) as usize;
                    let frame_seq = u64::from_le_bytes(fhdr[8..16].try_into().unwrap_or([0; 8]));
                    let expected_seq = commit_seq.checked_add(1);
                    let frame_end = cursor.saturating_add(16).saturating_add(sealed_len as u64);
                    if sealed_len > 0 && frame_end <= file_len && expected_seq == Some(frame_seq) {
                        sealed_buf.resize(sealed_len, 0);
                        let payload_authenticated =
                            store.read_exact_at(cursor + 16, &mut sealed_buf).is_ok()
                                && !matches!(
                                    unseal_raw_classified(&sealed_buf, cursor + 16, cipher),
                                    Err(UnsealRawError::Integrity(_))
                                );
                        if payload_authenticated || fhdr[3].is_ascii_alphanumeric() {
                            return Err(HpqlError::Storage(format!(
                                "unsupported WAL frame format `{}{}{}{}` at offset {cursor}; upgrade HPQL before opening",
                                fhdr[0] as char, fhdr[1] as char, fhdr[2] as char, fhdr[3] as char,
                            )));
                        }
                    }
                }
                if !Self::trailing_is_all_zero(store, cursor, file_len)
                    && Self::has_valid_wal_frame_after(
                        store,
                        cipher,
                        cursor + 4,
                        file_len,
                        *commit_seq,
                    )
                {
                    return Err(HpqlError::Corrupt(
                        "WAL frame header corrupted before subsequent committed frame".into(),
                    ));
                }
                break;
            }
            let sealed_len = u32::from_le_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]) as usize;
            let frame_seq = u64::from_le_bytes(fhdr[8..16].try_into().unwrap_or([0; 8]));
            let expected_seq = commit_seq
                .checked_add(1)
                .ok_or_else(|| HpqlError::Corrupt("WAL commit sequence overflow".into()))?;
            let frame_end = cursor.saturating_add(16).saturating_add(sealed_len as u64);
            if frame_end > file_len {
                if Self::has_valid_wal_frame_after(store, cipher, cursor + 4, file_len, *commit_seq)
                {
                    return Err(HpqlError::Corrupt(
                        "WAL frame length corrupted before subsequent committed frame".into(),
                    ));
                }
                break;
            }
            sealed_buf.resize(sealed_len, 0);
            if store.read_exact_at(cursor + 16, &mut sealed_buf).is_err() {
                break;
            }
            let raw_ops = match unseal_raw_classified(&sealed_buf, cursor + 16, cipher) {
                Ok(raw) => raw,
                Err(UnsealRawError::UnsupportedFormat(err)) => {
                    // Authenticated frame uses a newer compression/encoding flag: fail closed
                    // immediately so neither RO silently drops it nor RW truncates it away!
                    return Err(err);
                }
                Err(UnsealRawError::Integrity(_)) => {
                    // If non-zero bytes or another valid WAL frame follow this frame, this is
                    // mid-WAL corruption -> fail closed. An all-zero tail is a preallocated WAL
                    // extent after a torn final frame.
                    if (frame_end < file_len
                        && !Self::trailing_is_all_zero(store, frame_end, file_len))
                        || Self::has_valid_wal_frame_after(
                            store,
                            cipher,
                            cursor + 4,
                            file_len,
                            *commit_seq,
                        )
                    {
                        return Err(HpqlError::Corrupt(
                            "WAL frame integrity verification failed (corruption or tampering)"
                                .into(),
                        ));
                    }
                    break;
                }
            };
            // Authenticated payload succeeded; enforce contiguous `frame_seq == expected_seq`
            // so any bit-flip in the unencrypted 8-byte sequence header fails closed rather
            // than silently corrupting `commit_seq` or dropping subsequent WAL frames.
            if frame_seq != expected_seq {
                return Err(HpqlError::Corrupt(format!(
                    "WAL frame sequence mismatch: expected {expected_seq}, got {frame_seq}"
                )));
            }
            if is_v2 {
                // Decode WAL2 directly into `state.mem` without allocating an intermediate Vec.
                let err = || HpqlError::Corrupt("corrupt WAL v2 frame".into());
                let (table_count, mut input) = decode_varint(&raw_ops).ok_or_else(err)?;
                for _ in 0..table_count {
                    let (tlen, r) = decode_varint(input).ok_or_else(err)?;
                    if r.len() < tlen {
                        return Err(err());
                    }
                    let (tbytes, r) = r.split_at(tlen);
                    let table = std::str::from_utf8(tbytes).map_err(|_| err())?;
                    let (op_count, mut rest) = decode_varint(r).ok_or_else(err)?;
                    let tbl_map = if let Some(existing) = state.mem.get_mut(table) {
                        existing
                    } else {
                        state.mem.entry(table.to_owned()).or_default()
                    };
                    let mut added_bytes = 0usize;
                    for _ in 0..op_count {
                        let (klen, r2) = decode_varint(rest).ok_or_else(err)?;
                        if r2.len() < klen {
                            return Err(err());
                        }
                        let (kbytes, r2) = r2.split_at(klen);
                        let (vtag, r2) = decode_varint(r2).ok_or_else(err)?;
                        let (val, r2) = if vtag == 0 {
                            (None, r2)
                        } else {
                            let vlen = vtag - 1;
                            if r2.len() < vlen {
                                return Err(err());
                            }
                            let (vbytes, tail) = r2.split_at(vlen);
                            (Some(vbytes), tail)
                        };
                        added_bytes = added_bytes.saturating_add(
                            MutableState::apply_mem_op_replay_into(tbl_map, kbytes, val, frame_seq),
                        );
                        rest = r2;
                    }
                    state.mem_bytes = state.mem_bytes.saturating_add(added_bytes);
                    input = rest;
                }
                if !input.is_empty() {
                    return Err(err());
                }
            } else {
                let ops = PackedInner::decode_wal_ops(&raw_ops)?;
                for (table, key, val) in ops {
                    state.apply_mem_op_replay(&table, &key, val.as_deref(), frame_seq);
                }
            }
            *commit_seq = frame_seq;
            cursor = frame_end;
        }
        state.wal_end = cursor;
        if !read_only && cursor < file_len {
            // Reclaim uncommitted/torn trailing bytes or preallocated zero tail after crash
            // and sync the truncated boundary so a subsequent crash cannot resurrect stale tail bytes.
            store
                .set_len(cursor)
                .map_err(|e| HpqlError::Storage(format!("WAL tail truncate failed: {e}")))?;
            let _ = store.sync_data();
            state.allocated_len = cursor;
        } else {
            state.allocated_len = file_len.max(cursor);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn open_existing(
        path: Option<PathBuf>,
        lock_file: Option<File>,
        store: BackingStore,
        key_source: KeySource<'_>,
        cache_bytes: usize,
        durability: Durability,
        read_only: bool,
    ) -> Result<PackedInner, HpqlError> {
        let file_len = store
            .len()
            .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
        if file_len < DATA_START_OFFSET {
            return Err(HpqlError::Corrupt(
                "truncated packed database header or superblock".into(),
            ));
        }

        let (is_encrypted_file, db_id, mut features) = Self::read_packed_header(&store)?;

        if is_encrypted_file && !key_source.is_encrypted() {
            return Err(HpqlError::Storage(
                "database is encrypted; supply a master key or passphrase to open it".into(),
            ));
        }
        if !is_encrypted_file && key_source.is_encrypted() {
            return Err(HpqlError::Storage(
                "database is unencrypted; open without an encryption key or passphrase".into(),
            ));
        }
        features.validate_open(read_only)?;

        let ciphers = key_source
            .resolve_ciphers(db_id)
            .map_err(|e| HpqlError::Crypto(e.to_string()))?;
        let (cipher, sb_cipher) = match ciphers {
            Some((c, s)) => (Some(c), Some(s)),
            None => (None, None),
        };

        let (active_slot, sb, segments) = match Self::load_active_superblock_and_manifest(
            &store,
            &db_id,
            is_encrypted_file,
            features,
            sb_cipher.as_ref(),
            cipher.as_ref(),
            file_len,
            &[],
        ) {
            Ok(v) => v,
            Err(first_err) if read_only => {
                let (enc2, db_id2, features2) = Self::read_packed_header(&store)?;
                if enc2 == is_encrypted_file && db_id2 == db_id && features2 != features {
                    features2.validate_open(read_only)?;
                    features = features2;
                    let file_len2 = store
                        .len()
                        .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
                    Self::load_active_superblock_and_manifest(
                        &store,
                        &db_id,
                        is_encrypted_file,
                        features,
                        sb_cipher.as_ref(),
                        cipher.as_ref(),
                        file_len2,
                        &[],
                    )?
                } else {
                    return Err(first_err);
                }
            }
            Err(first_err) => return Err(first_err),
        };

        let store = Arc::new(store);
        let mut state = MutableState {
            store: Arc::clone(&store),
            db_id,
            features,
            file_epoch: 0,
            segments: Arc::new(segments),
            mem: HashMap::new(),
            mem_bytes: 0,
            flush_gen: 0,
            frozen_mems: Vec::new(),
            active_slot,
            generation: sb.generation,
            next_seg_id: sb.next_seg_id,
            manifest_offset: sb.manifest_offset,
            manifest_len: sb.manifest_len,
            data_end: sb.data_end,
            wal_end: sb.wal_start,
            allocated_len: file_len,
        };
        let mut commit_seq = sb.commit_seq;
        Self::replay_wal_into_state(
            &store,
            cipher.as_ref(),
            sb.wal_start,
            file_len,
            &mut state,
            &mut commit_seq,
            read_only,
        )?;
        let mem_empty = state.mem.is_empty();

        let row_cache_bytes = (cache_bytes * 2 / 7).min(1_179_648);
        let block_cache_bytes = cache_bytes.saturating_sub(row_cache_bytes);
        Ok(PackedInner {
            path,
            read_only,
            _lock_file: lock_file,
            #[cfg(any(test, feature = "fault-injection"))]
            sim_fs: None,
            cipher,
            sb_cipher,
            cache: BlockCache::new(block_cache_bytes),
            row_cache: RowCache::new(row_cache_bytes),
            state: RwLock::new(state),
            write_mu: Mutex::new(Vec::new()),
            commit_seq: Arc::new(AtomicU64::new(commit_seq)),
            active_views: Arc::new(AtomicUsize::new(0)),
            mem_empty: AtomicBool::new(mem_empty),
            has_frozen_mems: AtomicBool::new(false),
            flush_retry_needed: AtomicBool::new(false),
            durability: AtomicU8::new(durability.to_u8()),
            defer_manifest: AtomicBool::new(false),
            mem_flush_bytes: AtomicUsize::new(DEFAULT_MEM_FLUSH_BYTES),
            auto_compact_segments: AtomicUsize::new(0),
            zone_maps_enabled: AtomicBool::new(true),
            writer_failed: AtomicBool::new(false),
            commit_unknown: AtomicBool::new(false),
        })
    }

    fn current_view(&self) -> Result<StorageView, HpqlError> {
        if self.inner.commit_unknown.load(Ordering::Acquire) {
            return Err(HpqlError::CommitOutcomeUnknown(
                "database state uncertain after failed commit; reopen required".into(),
            ));
        }
        let guard = self
            .inner
            .state
            .read()
            .map_err(|_| HpqlError::Storage("packed state lock poisoned".into()))?;
        self.inner.active_views.fetch_add(1, Ordering::AcqRel);
        let read_seq = self.inner.commit_seq.load(Ordering::Acquire);
        Ok(StorageView {
            store: Arc::clone(&guard.store),
            segments: Arc::clone(&guard.segments),
            read_seq,
            flush_gen: guard.flush_gen,
            file_epoch: guard.file_epoch,
            active_views: Some(Arc::clone(&self.inner.active_views)),
            reap_inner: Some(Arc::downgrade(&self.inner)),
        })
    }
}

/// Zero-allocation binary min-heap of source indices for K-way streaming compaction.
/// Compares `sources[i].peek_key()` in place (higher `priority` wins on equal keys).
struct CompactIndexHeap {
    nodes: Vec<usize>,
}

impl CompactIndexHeap {
    fn with_capacity(cap: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn is_better(a: usize, b: usize, sources: &[CompactCursor<'_>]) -> bool {
        let ka = sources[a].peek_key().unwrap_or(&[]);
        let kb = sources[b].peek_key().unwrap_or(&[]);
        match ka.cmp(kb) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => {
                sources[a].priority > sources[b].priority
                    || (sources[a].priority == sources[b].priority && a > b)
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<usize> {
        self.nodes.first().copied()
    }

    fn push(&mut self, src_idx: usize, sources: &[CompactCursor<'_>]) {
        let mut i = self.nodes.len();
        self.nodes.push(src_idx);
        while i > 0 {
            let parent = (i - 1) >> 1;
            if Self::is_better(self.nodes[i], self.nodes[parent], sources) {
                self.nodes.swap(i, parent);
                i = parent;
            } else {
                break;
            }
        }
    }

    fn pop(&mut self, sources: &[CompactCursor<'_>]) -> Option<usize> {
        if self.nodes.is_empty() {
            return None;
        }
        let top = self.nodes.swap_remove(0);
        let n = self.nodes.len();
        let mut i = 0usize;
        loop {
            let left = (i << 1) + 1;
            if left >= n {
                break;
            }
            let right = left + 1;
            let best = if right < n && Self::is_better(self.nodes[right], self.nodes[left], sources)
            {
                right
            } else {
                left
            };
            if Self::is_better(self.nodes[best], self.nodes[i], sources) {
                self.nodes.swap(i, best);
                i = best;
            } else {
                break;
            }
        }
        Some(top)
    }
}

enum CompactSource<'a> {
    Segment {
        inner: &'a PackedInner,
        store: &'a BackingStore,
        tbl: &'a TableSegment,
        next_block: usize,
        cursor: ReusableBlockCursor,
    },
    Mem {
        entries: MemPrefixEntries,
        pos: usize,
    },
}

struct CompactCursor<'a> {
    source: CompactSource<'a>,
    priority: usize,
}

impl<'a> CompactCursor<'a> {
    fn from_segment(
        inner: &'a PackedInner,
        store: &'a BackingStore,
        tbl: &'a TableSegment,
        priority: usize,
        raw_cap: usize,
    ) -> Result<Self, HpqlError> {
        let mut cursor = Self {
            source: CompactSource::Segment {
                inner,
                store,
                tbl,
                next_block: 0,
                cursor: ReusableBlockCursor::with_capacity(raw_cap),
            },
            priority,
        };
        cursor.refill()?;
        Ok(cursor)
    }

    fn from_mem(entries: MemPrefixEntries, priority: usize) -> Self {
        Self {
            source: CompactSource::Mem { entries, pos: 0 },
            priority,
        }
    }

    fn refill(&mut self) -> Result<(), HpqlError> {
        let CompactSource::Segment {
            inner,
            store,
            tbl,
            next_block,
            cursor,
        } = &mut self.source
        else {
            return Ok(());
        };
        while !cursor.is_valid() {
            if *next_block >= tbl.num_blocks() {
                cursor.release_buffers();
                break;
            }
            let handle = tbl.block_ref(*next_block);
            *next_block += 1;
            inner.load_block_into_cursor(store, handle, cursor)?;
        }
        Ok(())
    }

    #[inline]
    fn peek_key(&self) -> Option<&[u8]> {
        match &self.source {
            CompactSource::Segment { cursor, .. } => cursor.is_valid().then(|| cursor.key()),
            CompactSource::Mem { entries, pos } => entries.get(*pos).map(|(k, _)| k.as_slice()),
        }
    }

    #[inline]
    fn peek_val(&self) -> Option<&[u8]> {
        match &self.source {
            CompactSource::Segment { cursor, .. } => {
                if cursor.is_valid() {
                    cursor.val()
                } else {
                    None
                }
            }
            CompactSource::Mem { entries, pos } => {
                entries.get(*pos).and_then(|(_, v)| v.as_deref())
            }
        }
    }

    fn advance(&mut self) -> Result<(), HpqlError> {
        match &mut self.source {
            CompactSource::Segment { cursor, .. } => {
                if !cursor.advance()? {
                    self.refill()?;
                }
            }
            CompactSource::Mem { entries, pos } => {
                if *pos < entries.len() {
                    *pos += 1;
                }
            }
        }
        Ok(())
    }
}

fn read_unsealed_record(
    store: &BackingStore,
    cipher: Option<&PageCipher>,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, HpqlError> {
    let file_len = store
        .len()
        .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
    let end = offset
        .checked_add(u64::from(len))
        .ok_or_else(|| HpqlError::Corrupt("record pointer offset overflow".into()))?;
    if offset < DATA_START_OFFSET || end > file_len {
        return Err(HpqlError::Corrupt("record pointer out of bounds".into()));
    }
    let mut sealed = vec![0u8; len as usize];
    store
        .read_exact_at(offset, &mut sealed)
        .map_err(|e| HpqlError::Storage(format!("failed to read record at {offset}: {e}")))?;
    unseal_raw(&sealed, offset, cipher)
}

enum CompactOutcome {
    Skipped,
    Truncated,
    Rewritten { shrank: bool },
}

fn compute_storage_stats(
    guard: &MutableState,
    file_bytes: u64,
    zm_enabled: bool,
    target_features: HeaderFeatures,
) -> StorageStats {
    let mut seg_live_bytes: u64 = 0;
    let mut zonemap_bytes: u64 = 0;
    let mut tombstone_tables: usize = 0;
    let mut needs_format_upgrade = guard.features != target_features;

    for seg in guard.segments.iter() {
        let zm_len = u64::from(seg.out_of_line_zonemap_ref().map_or(0, |(_, len)| len));
        zonemap_bytes = zonemap_bytes.saturating_add(zm_len);
        seg_live_bytes = seg_live_bytes
            .saturating_add(seg.data_bytes)
            .saturating_add(zm_len)
            .saturating_add(u64::from(seg.footer_len));

        let mut seg_has_data_tables = false;
        for (name, tbl) in &seg.tables {
            if tbl.has_tombstones {
                tombstone_tables += 1;
            }
            if !tbl.is_empty() && table_uses_zonemap(name) {
                seg_has_data_tables = true;
            }
        }
        if seg.footer_len == 0
            || seg.has_legacy_or_pending_zonemaps()
            || (!zm_enabled && seg.has_zonemaps())
            || (zm_enabled && seg_has_data_tables && !seg.has_zonemaps())
        {
            needs_format_upgrade = true;
        }
    }

    let live_bytes = DATA_START_OFFSET
        .saturating_add(seg_live_bytes)
        .saturating_add(u64::from(guard.manifest_len));
    let dead_bytes = file_bytes.saturating_sub(live_bytes);
    let wal_bytes = guard.wal_end.saturating_sub(guard.data_end);

    StorageStats {
        file_bytes,
        live_bytes,
        dead_bytes,
        wal_bytes,
        mem_bytes: guard.mem_bytes,
        segment_count: guard.segments.len(),
        tombstone_tables,
        zonemap_bytes,
        needs_format_upgrade,
    }
}

enum CompactTableZoneMaps {
    None,
    Encoded {
        num_blocks: usize,
        body: Vec<u8>,
    },
    /// Untouched pass-through table referencing `(old_seg_idx, expected_blocks)` slices
    /// in sorted disjoint order.
    PassThrough(Vec<(usize, usize)>),
}

const RESEAL_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_METADATA_THRESHOLD_BYTES: usize = 8 * 1024 * 1024;
const STREAM_METADATA_BUF_BYTES: usize = 64 * 1024;

#[inline]
const fn varint_encoded_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

/// Streams an unencrypted `FLAG_RAW` (`0x00`) metadata record directly to `store` in bounded
/// `64 KiB` chunks while computing its offset-bound CRC32C incrementally, then patches the
/// 4-byte checksum header at `start_offset + 1`.
struct StreamingRawRecordWriter<'a> {
    store: &'a BackingStore,
    start_offset: u64,
    write_pos: u64,
    crc: crc32fast::Hasher,
    buf: Vec<u8>,
}

impl<'a> StreamingRawRecordWriter<'a> {
    fn new(store: &'a BackingStore, start_offset: u64) -> Self {
        let mut crc = crc32fast::Hasher::new();
        crc.update(&[0x00u8]);
        crc.update(&start_offset.to_le_bytes());
        let mut buf = Vec::with_capacity(STREAM_METADATA_BUF_BYTES);
        // Reserve 5-byte sealed header: [flag=0x00][crc32c placeholder: 4B]
        buf.extend_from_slice(&[0u8; 5]);
        Self {
            store,
            start_offset,
            write_pos: start_offset,
            crc,
            buf,
        }
    }

    fn flush_buf(&mut self) -> Result<(), HpqlError> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.store
            .write_all_at(self.write_pos, &self.buf)
            .map_err(|e| HpqlError::Storage(format!("streaming metadata write failed: {e}")))?;
        self.write_pos = self
            .write_pos
            .checked_add(self.buf.len() as u64)
            .ok_or_else(|| HpqlError::Storage("streaming metadata offset overflow".into()))?;
        self.buf.clear();
        Ok(())
    }

    fn write_all(&mut self, mut bytes: &[u8]) -> Result<(), HpqlError> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.crc.update(bytes);
        while !bytes.is_empty() {
            let space = STREAM_METADATA_BUF_BYTES.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_buf()?;
                continue;
            }
            let take = bytes.len().min(space);
            self.buf.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buf.len() >= STREAM_METADATA_BUF_BYTES {
                self.flush_buf()?;
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<u32, HpqlError> {
        let Self {
            store,
            start_offset,
            mut write_pos,
            crc,
            mut buf,
        } = self;
        let crc_bytes = crc.finalize().to_le_bytes();
        if write_pos == start_offset {
            buf[1..5].copy_from_slice(&crc_bytes);
            if !buf.is_empty() {
                store.write_all_at(write_pos, &buf).map_err(|e| {
                    HpqlError::Storage(format!("streaming metadata write failed: {e}"))
                })?;
                write_pos = write_pos.checked_add(buf.len() as u64).ok_or_else(|| {
                    HpqlError::Storage("streaming metadata offset overflow".into())
                })?;
            }
        } else {
            if !buf.is_empty() {
                store.write_all_at(write_pos, &buf).map_err(|e| {
                    HpqlError::Storage(format!("streaming metadata write failed: {e}"))
                })?;
                write_pos = write_pos.checked_add(buf.len() as u64).ok_or_else(|| {
                    HpqlError::Storage("streaming metadata offset overflow".into())
                })?;
            }
            store
                .write_all_at(start_offset + 1, &crc_bytes)
                .map_err(|e| {
                    HpqlError::Storage(format!("streaming metadata crc patch failed: {e}"))
                })?;
        }
        let total = write_pos
            .checked_sub(start_offset)
            .ok_or_else(|| HpqlError::Storage("streaming metadata length underflow".into()))?;
        u32::try_from(total)
            .map_err(|_| HpqlError::Storage("streaming metadata record exceeds 4 GiB".into()))
    }
}

/// Seals and writes a metadata record (`raw`) at `offset`, avoiding a duplicate `sealed: Vec<u8>`
/// allocation on large unencrypted records by writing `[flag][crc]` + compressed `body` directly
/// from `CompressScratch`.
fn write_sealed_metadata_direct(
    store: &BackingStore,
    cipher: Option<&PageCipher>,
    offset: u64,
    raw: &[u8],
) -> Result<u32, HpqlError> {
    if cipher.is_some() {
        let sealed = seal_metadata_block(raw, offset, cipher)?;
        let len = u32::try_from(sealed.len())
            .map_err(|_| HpqlError::Storage("metadata record exceeds 4 GiB".into()))?;
        store
            .write_all_at(offset, &sealed)
            .map_err(|e| HpqlError::Storage(format!("metadata write failed: {e}")))?;
        return Ok(len);
    }
    let mut scratch = CompressScratch::default();
    let (flag, body) = compress_block_into(raw, &mut scratch, false);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&[flag]);
    hasher.update(&offset.to_le_bytes());
    hasher.update(body);
    let crc = hasher.finalize().to_le_bytes();
    let total = 5usize
        .checked_add(body.len())
        .ok_or_else(|| HpqlError::Storage("metadata length overflow".into()))?;
    let len_u32 = u32::try_from(total)
        .map_err(|_| HpqlError::Storage("metadata record exceeds 4 GiB".into()))?;
    if total <= STREAM_METADATA_BUF_BYTES {
        let mut out = Vec::with_capacity(total);
        out.push(flag);
        out.extend_from_slice(&crc);
        out.extend_from_slice(body);
        store
            .write_all_at(offset, &out)
            .map_err(|e| HpqlError::Storage(format!("metadata write failed: {e}")))?;
    } else {
        let mut hdr = [0u8; 5];
        hdr[0] = flag;
        hdr[1..5].copy_from_slice(&crc);
        store
            .write_all_at(offset, &hdr)
            .map_err(|e| HpqlError::Storage(format!("metadata header write failed: {e}")))?;
        store
            .write_all_at(offset + 5, body)
            .map_err(|e| HpqlError::Storage(format!("metadata body write failed: {e}")))?;
    }
    Ok(len_u32)
}

/// Copies a sealed metadata record from `(old_store, old_offset, old_len)` to
/// `(dst_store, new_offset)` by verifying its CRC32C / AEAD tag and re-sealing the already-
/// compressed `(flag, body)` at `new_offset` — zero LZ4 decompression and zero recompression.
///
/// For unencrypted databases, streams in a fixed `64 KiB` buffer (`O(64 KiB)` peak RAM
/// regardless of record size) and patches the 4-byte CRC header after verifying the source.
fn reseal_raw_record(
    old_store: &BackingStore,
    dst_store: &BackingStore,
    cipher: Option<&PageCipher>,
    old_offset: u64,
    old_len: u32,
    new_offset: u64,
) -> Result<u32, HpqlError> {
    let file_len = old_store
        .len()
        .map_err(|e| HpqlError::Storage(format!("failed to stat database: {e}")))?;
    let end = old_offset
        .checked_add(u64::from(old_len))
        .ok_or_else(|| HpqlError::Corrupt("record pointer offset overflow".into()))?;
    if old_offset < DATA_START_OFFSET || end > file_len {
        return Err(HpqlError::Corrupt("record pointer out of bounds".into()));
    }
    let total = old_len as usize;
    if let Some(c) = cipher {
        let mut sealed = vec![0u8; total];
        old_store
            .read_exact_at(old_offset, &mut sealed)
            .map_err(|e| {
                HpqlError::Storage(format!("failed to read record at {old_offset}: {e}"))
            })?;
        let plain = c.decrypt_page(old_offset, &sealed)?;
        if plain.is_empty() {
            return Err(HpqlError::Corrupt("empty encrypted record".into()));
        }
        drop(sealed);
        let resealed = c.encrypt_page(new_offset, &plain)?;
        let new_len = u32::try_from(resealed.len())
            .map_err(|_| HpqlError::Storage("resealed record exceeds 4 GiB".into()))?;
        dst_store
            .write_all_at(new_offset, &resealed)
            .map_err(|e| HpqlError::Storage(format!("resealed record write failed: {e}")))?;
        return Ok(new_len);
    }

    if total < 5 {
        return Err(HpqlError::Corrupt("truncated record".into()));
    }
    let first_len = total.min(RESEAL_STREAM_CHUNK_BYTES);
    let mut buf = vec![0u8; first_len];
    old_store
        .read_exact_at(old_offset, &mut buf)
        .map_err(|e| HpqlError::Storage(format!("failed to read record at {old_offset}: {e}")))?;
    let flag = buf[0];
    let expected_crc = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let mut old_crc = crc32fast::Hasher::new();
    old_crc.update(&[flag]);
    old_crc.update(&old_offset.to_le_bytes());
    old_crc.update(&buf[5..]);

    let mut new_crc = crc32fast::Hasher::new();
    new_crc.update(&[flag]);
    new_crc.update(&new_offset.to_le_bytes());
    new_crc.update(&buf[5..]);

    if first_len == total {
        if old_crc.finalize() != expected_crc {
            return Err(HpqlError::Corrupt(format!(
                "record checksum mismatch at offset {old_offset} (corruption detected)"
            )));
        }
        buf[1..5].copy_from_slice(&new_crc.finalize().to_le_bytes());
        dst_store
            .write_all_at(new_offset, &buf)
            .map_err(|e| HpqlError::Storage(format!("resealed record write failed: {e}")))?;
        return Ok(old_len);
    }

    dst_store
        .write_all_at(new_offset, &buf)
        .map_err(|e| HpqlError::Storage(format!("resealed record write failed: {e}")))?;
    let mut pos = first_len;
    while pos < total {
        let n = (total - pos).min(buf.len());
        let off_delta = pos as u64;
        old_store
            .read_exact_at(old_offset + off_delta, &mut buf[..n])
            .map_err(|e| {
                HpqlError::Storage(format!("failed to read record at {old_offset}: {e}"))
            })?;
        old_crc.update(&buf[..n]);
        new_crc.update(&buf[..n]);
        dst_store
            .write_all_at(new_offset + off_delta, &buf[..n])
            .map_err(|e| HpqlError::Storage(format!("resealed record write failed: {e}")))?;
        pos += n;
    }
    if old_crc.finalize() != expected_crc {
        return Err(HpqlError::Corrupt(format!(
            "record checksum mismatch at offset {old_offset} (corruption detected)"
        )));
    }
    dst_store
        .write_all_at(new_offset + 1, &new_crc.finalize().to_le_bytes())
        .map_err(|e| HpqlError::Storage(format!("resealed record crc patch failed: {e}")))?;
    Ok(old_len)
}

fn splice_and_write_compacted_zonemaps(
    old_store: &BackingStore,
    dst_store: &BackingStore,
    cipher: Option<&PageCipher>,
    old_segs: &[Arc<Segment>],
    seg: &mut Segment,
    compact_zms: HashMap<String, CompactTableZoneMaps>,
    cursor: u64,
) -> Result<u64, HpqlError> {
    splice_and_write_compacted_zonemaps_with_threshold(
        old_store,
        dst_store,
        cipher,
        old_segs,
        seg,
        compact_zms,
        cursor,
        STREAM_METADATA_THRESHOLD_BYTES,
    )
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn splice_and_write_compacted_zonemaps_with_threshold(
    old_store: &BackingStore,
    dst_store: &BackingStore,
    cipher: Option<&PageCipher>,
    old_segs: &[Arc<Segment>],
    seg: &mut Segment,
    mut compact_zms: HashMap<String, CompactTableZoneMaps>,
    cursor: u64,
    stream_threshold: usize,
) -> Result<u64, HpqlError> {
    fn load_cached_blob<'a>(
        cached: &'a mut Option<(usize, Vec<u8>)>,
        old_segs: &[Arc<Segment>],
        old_store: &BackingStore,
        cipher: Option<&PageCipher>,
        seg_idx: usize,
    ) -> Result<&'a [u8], HpqlError> {
        let needs_load = !matches!(cached, Some((cur_idx, _)) if *cur_idx == seg_idx);
        if needs_load {
            // Drop previous blob BEFORE allocating the next so at most 1 segment blob is resident.
            *cached = None;
            let blob = old_segs[seg_idx]
                .load_raw_zonemaps_blob(|off, len| {
                    read_unsealed_record(old_store, cipher, off, len)
                })?
                .ok_or_else(|| {
                    HpqlError::Corrupt("missing expected segment zone-map blob".into())
                })?;
            *cached = Some((seg_idx, blob));
        }
        Ok(cached.as_ref().expect("cached blob populated").1.as_slice())
    }

    // Pass 1 (O(1 old segment blob) RAM): discover exact raw slice lengths for every
    // PassThrough table without retaining all old segments' zone-map blobs simultaneously.
    let mut seg_refs: HashMap<usize, Vec<(String, usize)>> = HashMap::new();
    for (name, zm) in &compact_zms {
        let expected_total = seg.tables.get(name).map_or(0, TableSegment::num_blocks);
        if expected_total == 0 {
            continue;
        }
        if let CompactTableZoneMaps::PassThrough(srcs) = zm {
            for &(seg_idx, expected_blocks) in srcs {
                seg_refs
                    .entry(seg_idx)
                    .or_default()
                    .push((name.clone(), expected_blocks));
            }
        }
    }

    let mut ordered_seg_ids: Vec<usize> = seg_refs.keys().copied().collect();
    ordered_seg_ids.sort_unstable();
    // Map `(seg_idx, table_name) -> (full_slice_len, body_len_after_count_varint)`
    let mut slice_lens: HashMap<(usize, String), (usize, usize)> = HashMap::new();
    // Keep the most recently loaded segment blob (O(1) slot) so 1-segment partial-edit
    // compactions never re-read that single blob in Pass 2!
    let mut cached_blob: Option<(usize, Vec<u8>)> = None;

    for seg_idx in ordered_seg_ids {
        if !old_segs[seg_idx].has_zonemaps() {
            continue;
        }
        let Some(blob) = old_segs[seg_idx]
            .load_raw_zonemaps_blob(|off, len| read_unsealed_record(old_store, cipher, off, len))?
        else {
            continue;
        };
        let idx = index_segment_zonemaps(&blob)?;
        if let Some(tables_needed) = seg_refs.get(&seg_idx) {
            for (name, expected_blocks) in tables_needed {
                if let Some(&slice) = idx.get(name.as_str())
                    && let Some((n, body)) = decode_varint(slice)
                    && n == *expected_blocks
                {
                    slice_lens.insert((seg_idx, name.clone()), (slice.len(), body.len()));
                }
            }
        }
        drop(idx);
        cached_blob = Some((seg_idx, blob));
    }
    drop(seg_refs);

    // Build verified entry list with exact payload byte lengths.
    let mut valid_entries: Vec<(String, usize, usize)> = Vec::with_capacity(compact_zms.len());
    let mut body_sum_bytes: usize = 0;
    let mut table_names: Vec<String> = compact_zms.keys().cloned().collect();
    table_names.sort();
    for name in table_names {
        let expected_total = seg.tables.get(&name).map_or(0, TableSegment::num_blocks);
        if expected_total == 0 {
            continue;
        }
        let Some(zm) = compact_zms.get(&name) else {
            continue;
        };
        match zm {
            CompactTableZoneMaps::None => {}
            CompactTableZoneMaps::Encoded { num_blocks, body } => {
                if *num_blocks == expected_total {
                    let payload_len = varint_encoded_len(*num_blocks) + body.len();
                    body_sum_bytes += varint_encoded_len(name.len())
                        + name.len()
                        + varint_encoded_len(payload_len)
                        + payload_len;
                    valid_entries.push((name, payload_len, expected_total));
                }
            }
            CompactTableZoneMaps::PassThrough(srcs) if srcs.len() == 1 => {
                let (seg_idx, expected_blocks) = srcs[0];
                if expected_blocks == expected_total
                    && let Some(&(full_len, _)) = slice_lens.get(&(seg_idx, name.clone()))
                {
                    body_sum_bytes += varint_encoded_len(name.len())
                        + name.len()
                        + varint_encoded_len(full_len)
                        + full_len;
                    valid_entries.push((name, full_len, expected_total));
                }
            }
            CompactTableZoneMaps::PassThrough(srcs) => {
                let mut total_blocks = 0usize;
                let mut concat_body_len = 0usize;
                let mut ok = !srcs.is_empty();
                for &(seg_idx, expected_blocks) in srcs {
                    if let Some(&(_, blen)) = slice_lens.get(&(seg_idx, name.clone())) {
                        total_blocks += expected_blocks;
                        concat_body_len += blen;
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && total_blocks == expected_total {
                    let payload_len = varint_encoded_len(total_blocks) + concat_body_len;
                    body_sum_bytes += varint_encoded_len(name.len())
                        + name.len()
                        + varint_encoded_len(payload_len)
                        + payload_len;
                    valid_entries.push((name, payload_len, expected_total));
                }
            }
        }
    }
    drop(slice_lens);

    if valid_entries.is_empty() {
        return Ok(cursor);
    }

    let total_raw_bytes =
        ZONEMAP_BLOCK_V2_MAGIC.len() + varint_encoded_len(valid_entries.len()) + body_sum_bytes;

    let zm_len = if cipher.is_none() && total_raw_bytes >= stream_threshold {
        // Streaming O(1)-RAM path for large unencrypted zone-map containers: streams directly
        // to `dst_store` in 64 KiB chunks with running CRC32C (`FLAG_RAW`), never holding
        // `zm_raw`, `CompressScratch`, or `zm_sealed` in memory.
        let mut writer = StreamingRawRecordWriter::new(dst_store, cursor);
        let mut hdr = Vec::with_capacity(64);
        hdr.extend_from_slice(ZONEMAP_BLOCK_V2_MAGIC);
        encode_varint(valid_entries.len(), &mut hdr);
        writer.write_all(&hdr)?;

        for (name, payload_len, expected_total) in valid_entries {
            let Some(zm) = compact_zms.remove(&name) else {
                continue;
            };
            hdr.clear();
            encode_varint(name.len(), &mut hdr);
            hdr.extend_from_slice(name.as_bytes());
            encode_varint(payload_len, &mut hdr);
            writer.write_all(&hdr)?;

            match zm {
                CompactTableZoneMaps::None => {}
                CompactTableZoneMaps::Encoded { num_blocks, body } => {
                    hdr.clear();
                    encode_varint(num_blocks, &mut hdr);
                    writer.write_all(&hdr)?;
                    writer.write_all(&body)?;
                    drop(body);
                }
                CompactTableZoneMaps::PassThrough(srcs) if srcs.len() == 1 => {
                    let blob =
                        load_cached_blob(&mut cached_blob, old_segs, old_store, cipher, srcs[0].0)?;
                    let slice = extract_single_table_zonemaps_raw(blob, &name)?
                        .ok_or_else(|| HpqlError::Corrupt("missing table zone-map slice".into()))?;
                    writer.write_all(slice)?;
                }
                CompactTableZoneMaps::PassThrough(srcs) => {
                    hdr.clear();
                    encode_varint(expected_total, &mut hdr);
                    writer.write_all(&hdr)?;
                    for (seg_idx, _) in srcs {
                        let blob = load_cached_blob(
                            &mut cached_blob,
                            old_segs,
                            old_store,
                            cipher,
                            seg_idx,
                        )?;
                        let slice =
                            extract_single_table_zonemaps_raw(blob, &name)?.ok_or_else(|| {
                                HpqlError::Corrupt("missing table zone-map slice".into())
                            })?;
                        let (_, body) = decode_varint(slice).ok_or_else(|| {
                            HpqlError::Corrupt("corrupt table zone-map block count".into())
                        })?;
                        writer.write_all(body)?;
                    }
                }
            }
        }
        drop(cached_blob);
        drop(compact_zms);
        writer.finish()?
    } else {
        // Compact LZ4-compressed path for small/medium or encrypted zone maps, still loading
        // at most 1 old segment blob at a time and dropping `Encoded` payloads as they copy.
        let mut zm_raw = Vec::with_capacity(total_raw_bytes);
        zm_raw.extend_from_slice(ZONEMAP_BLOCK_V2_MAGIC);
        encode_varint(valid_entries.len(), &mut zm_raw);
        for (name, payload_len, expected_total) in valid_entries {
            let Some(zm) = compact_zms.remove(&name) else {
                continue;
            };
            encode_varint(name.len(), &mut zm_raw);
            zm_raw.extend_from_slice(name.as_bytes());
            encode_varint(payload_len, &mut zm_raw);
            match zm {
                CompactTableZoneMaps::None => {}
                CompactTableZoneMaps::Encoded { num_blocks, body } => {
                    encode_varint(num_blocks, &mut zm_raw);
                    zm_raw.extend_from_slice(&body);
                    drop(body);
                }
                CompactTableZoneMaps::PassThrough(srcs) if srcs.len() == 1 => {
                    let blob =
                        load_cached_blob(&mut cached_blob, old_segs, old_store, cipher, srcs[0].0)?;
                    let slice = extract_single_table_zonemaps_raw(blob, &name)?
                        .ok_or_else(|| HpqlError::Corrupt("missing table zone-map slice".into()))?;
                    zm_raw.extend_from_slice(slice);
                }
                CompactTableZoneMaps::PassThrough(srcs) => {
                    encode_varint(expected_total, &mut zm_raw);
                    for (seg_idx, _) in srcs {
                        let blob = load_cached_blob(
                            &mut cached_blob,
                            old_segs,
                            old_store,
                            cipher,
                            seg_idx,
                        )?;
                        let slice =
                            extract_single_table_zonemaps_raw(blob, &name)?.ok_or_else(|| {
                                HpqlError::Corrupt("missing table zone-map slice".into())
                            })?;
                        let (_, body) = decode_varint(slice).ok_or_else(|| {
                            HpqlError::Corrupt("corrupt table zone-map block count".into())
                        })?;
                        zm_raw.extend_from_slice(body);
                    }
                }
            }
        }
        drop(cached_blob);
        drop(compact_zms);
        let written = write_sealed_metadata_direct(dst_store, cipher, cursor, &zm_raw)?;
        drop(zm_raw);
        written
    };

    let zm_offset = cursor;
    let next_cursor = cursor
        .checked_add(u64::from(zm_len))
        .ok_or_else(|| HpqlError::Storage("segment zone-map offset overflow".into()))?;
    seg.set_out_of_line_zonemaps(zm_offset, zm_len);
    Ok(next_cursor)
}

fn write_segment_footer(
    store: &BackingStore,
    cipher: Option<&PageCipher>,
    start_offset: u64,
    seg: &mut Segment,
) -> Result<u64, HpqlError> {
    write_segment_footer_with_threshold(
        store,
        cipher,
        start_offset,
        seg,
        STREAM_METADATA_THRESHOLD_BYTES,
    )
}

fn write_segment_footer_with_threshold(
    store: &BackingStore,
    cipher: Option<&PageCipher>,
    start_offset: u64,
    seg: &mut Segment,
    stream_threshold: usize,
) -> Result<u64, HpqlError> {
    if seg.tables.is_empty() {
        return Ok(start_offset);
    }
    let mut cursor = start_offset;
    let zm_ref = if let Some(pending) = seg.take_pending_zonemaps() {
        let est_zm: usize = 8 + pending
            .iter()
            .map(|(n, p)| 12 + n.len() + p.len())
            .sum::<usize>();
        let zm_len = if cipher.is_none() && est_zm >= stream_threshold {
            let mut writer = StreamingRawRecordWriter::new(store, cursor);
            let mut hdr = Vec::with_capacity(64);
            hdr.extend_from_slice(ZONEMAP_BLOCK_V2_MAGIC);
            encode_varint(pending.len(), &mut hdr);
            writer.write_all(&hdr)?;
            for (name, payload) in pending {
                hdr.clear();
                encode_varint(name.len(), &mut hdr);
                hdr.extend_from_slice(name.as_bytes());
                encode_varint(payload.len(), &mut hdr);
                writer.write_all(&hdr)?;
                writer.write_all(&payload)?;
                drop(payload);
            }
            writer.finish()?
        } else {
            let zm_raw = encode_segment_zonemaps_raw(&pending);
            drop(pending);
            let written = write_sealed_metadata_direct(store, cipher, cursor, &zm_raw)?;
            drop(zm_raw);
            written
        };
        let zm_offset = cursor;
        cursor = cursor
            .checked_add(u64::from(zm_len))
            .ok_or_else(|| HpqlError::Storage("segment zone-map offset overflow".into()))?;
        seg.set_out_of_line_zonemaps(zm_offset, zm_len);
        Some((zm_offset, zm_len))
    } else {
        seg.out_of_line_zonemap_ref()
    };

    let footer_offset = cursor;
    let est_footer = estimate_segment_footer_len(seg);
    let footer_len = if cipher.is_none() && est_footer >= stream_threshold {
        let mut writer = StreamingRawRecordWriter::new(store, footer_offset);
        stream_segment_footer(seg, zm_ref, &mut |bytes| writer.write_all(bytes))?;
        writer.finish()?
    } else {
        let footer_raw = encode_segment_footer(seg, zm_ref);
        write_sealed_metadata_direct(store, cipher, footer_offset, &footer_raw)?
    };
    seg.footer_offset = footer_offset;
    seg.footer_len = footer_len;
    footer_offset
        .checked_add(u64::from(footer_len))
        .ok_or_else(|| HpqlError::Storage("segment footer offset overflow".into()))
}

/// Picks a contiguous slice `lo..=hi` of similarly sized segments for size-tiered minor
/// compaction so small L0/L1 batches merge without rewriting a much larger base segment.
fn pick_minor_compaction_range(segments: &[Arc<Segment>]) -> Option<(usize, usize)> {
    let n = segments.len();
    if n < 2 {
        return None;
    }
    let sz = |i: usize| segments[i].data_bytes.max(1);
    for hi in (1..n).rev() {
        let hi_sz = sz(hi);
        let mut lo = hi;
        while lo > 0 && (hi - lo + 1) < MAX_MINOR_COMPACT_RUN {
            let prev_sz = sz(lo - 1);
            if prev_sz <= hi_sz.saturating_mul(4) && hi_sz <= prev_sz.saturating_mul(4) {
                lo -= 1;
            } else {
                break;
            }
        }
        if lo < hi {
            return Some((lo, hi));
        }
    }
    // Strictly exponential pyramid (no two adjacent tiers within 4x): merge the smallest adjacent pair.
    let mut best_i = n - 2;
    let mut best_sum = sz(best_i).saturating_add(sz(best_i + 1));
    for i in 0..n - 1 {
        let s = sz(i).saturating_add(sz(i + 1));
        if s < best_sum {
            best_sum = s;
            best_i = i;
        }
    }
    Some((best_i, best_i + 1))
}

#[cfg(test)]
fn seal_raw_uncompressed(
    raw: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
) -> Result<Vec<u8>, HpqlError> {
    const FLAG_RAW: u8 = 0x00;
    if let Some(c) = cipher {
        let mut plain = Vec::with_capacity(1 + raw.len());
        plain.push(FLAG_RAW);
        plain.extend_from_slice(raw);
        c.encrypt_page(offset, &plain)
    } else {
        let mut out = Vec::with_capacity(5 + raw.len());
        out.push(FLAG_RAW);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&[FLAG_RAW]);
        hasher.update(&offset.to_le_bytes());
        hasher.update(raw);
        out.extend_from_slice(&hasher.finalize().to_le_bytes());
        out.extend_from_slice(raw);
        Ok(out)
    }
}

const MAX_RECORD_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

fn decompress_lz4_record_bounded(body: &[u8], label: &str) -> Result<Vec<u8>, UnsealRawError> {
    if body.len() < 4 {
        return Err(UnsealRawError::Integrity(HpqlError::Corrupt(format!(
            "truncated {label} record header"
        ))));
    }
    let expected_len = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if expected_len > MAX_RECORD_DECOMPRESSED_BYTES
        || expected_len > body.len().saturating_mul(256).saturating_add(1024)
    {
        return Err(UnsealRawError::Integrity(HpqlError::Corrupt(format!(
            "{label} declared decompressed size {expected_len} exceeds bounds"
        ))));
    }
    let mut out = vec![0u8; expected_len];
    let n = lz4_flex::block::decompress_into(&body[4..], &mut out).map_err(|e| {
        UnsealRawError::Integrity(HpqlError::Corrupt(format!(
            "{label} decompression failed: {e}"
        )))
    })?;
    out.truncate(n);
    Ok(out)
}

enum UnsealRawError {
    Integrity(HpqlError),
    UnsupportedFormat(HpqlError),
}

fn unseal_raw_classified<'a>(
    sealed: &'a [u8],
    offset: u64,
    cipher: Option<&PageCipher>,
) -> Result<Cow<'a, [u8]>, UnsealRawError> {
    if let Some(c) = cipher {
        let mut decrypted = c
            .decrypt_page(offset, sealed)
            .map_err(UnsealRawError::Integrity)?;
        let (&flag, body) = decrypted.split_first().ok_or_else(|| {
            UnsealRawError::Integrity(HpqlError::Corrupt("empty encrypted record".into()))
        })?;
        if (flag & !0x03) != 0 {
            return Err(UnsealRawError::UnsupportedFormat(HpqlError::Storage(
                format!(
                    "unsupported record compression flags 0x{flag:02x}; upgrade HPQL to read this database"
                ),
            )));
        }
        return if (flag & 0x02) != 0 {
            let shuffled = decompress_lz4_record_bounded(body, "LZ4 shuffle")?;
            Ok(Cow::Owned(codec::byte_unshuffle_4(&shuffled)))
        } else if (flag & 0x01) != 0 {
            decompress_lz4_record_bounded(body, "LZ4").map(Cow::Owned)
        } else {
            decrypted.remove(0);
            Ok(Cow::Owned(decrypted))
        };
    }

    if sealed.len() < 5 {
        return Err(UnsealRawError::Integrity(HpqlError::Corrupt(
            "truncated record".into(),
        )));
    }
    let flag = sealed[0];
    let expected_crc = u32::from_le_bytes([sealed[1], sealed[2], sealed[3], sealed[4]]);
    let body = &sealed[5..];
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&[flag]);
    hasher.update(&offset.to_le_bytes());
    hasher.update(body);
    if hasher.finalize() != expected_crc {
        return Err(UnsealRawError::Integrity(HpqlError::Corrupt(format!(
            "record checksum mismatch at offset {offset} (corruption detected)"
        ))));
    }
    if (flag & !0x03) != 0 {
        return Err(UnsealRawError::UnsupportedFormat(HpqlError::Storage(
            format!(
                "unsupported record compression flags 0x{flag:02x}; upgrade HPQL to read this database"
            ),
        )));
    }
    if (flag & 0x02) != 0 {
        let shuffled = decompress_lz4_record_bounded(body, "LZ4 shuffle")?;
        Ok(Cow::Owned(codec::byte_unshuffle_4(&shuffled)))
    } else if (flag & 0x01) != 0 {
        decompress_lz4_record_bounded(body, "LZ4").map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(body))
    }
}

fn unseal_raw(
    sealed: &[u8],
    offset: u64,
    cipher: Option<&PageCipher>,
) -> Result<Vec<u8>, HpqlError> {
    unseal_raw_classified(sealed, offset, cipher)
        .map(Cow::into_owned)
        .map_err(|e| match e {
            UnsealRawError::Integrity(err) | UnsealRawError::UnsupportedFormat(err) => err,
        })
}

fn sibling_temp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map_or_else(|| "db".into(), std::ffi::OsStr::to_os_string);
    name.push(".compact.tmp");
    path.with_file_name(name)
}

impl ReadView for PackedStorage {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, HpqlError> {
        let view = self.current_view()?;
        self.inner.get_at(&view, table, key)
    }

    fn get_with(
        &self,
        table: &str,
        key: &[u8],
        visitor: &mut dyn FnMut(&[u8]) -> Result<(), HpqlError>,
    ) -> Result<bool, HpqlError> {
        let view = self.current_view()?;
        self.inner.get_with_at(&view, table, key, visitor)
    }

    fn point_cursor_opt<'a>(
        &'a self,
        table: &'a str,
    ) -> Result<Option<Box<dyn PointLookupCursor + 'a>>, HpqlError> {
        let view = self.current_view()?;
        Ok(Some(Box::new(PackedPointCursor::new(
            Arc::clone(&self.inner),
            view,
            table,
        ))))
    }

    fn matches_value(
        &self,
        table: &str,
        key: &[u8],
        expected: Option<&[u8]>,
    ) -> Result<bool, HpqlError> {
        let view = self.current_view()?;
        self.inner.matches_value_at(&view, table, key, expected)
    }

    fn scan_prefix(&self, table: &str, prefix: &[u8]) -> Result<KvPairs, HpqlError> {
        let view = self.current_view()?;
        self.inner.scan_prefix_at(&view, table, prefix)
    }

    fn estimate_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        cap: usize,
    ) -> Result<Option<usize>, HpqlError> {
        let view = self.current_view()?;
        self.inner.estimate_prefix_at(&view, table, prefix, cap)
    }

    fn walk_rows(&self, scan: RowScan<'_>, visitor: &mut RowVisitor<'_>) -> Result<(), HpqlError> {
        let view = self.current_view()?;
        self.inner.walk_rows_at(&view, scan, visitor)
    }

    fn walk_rows_pruned(
        &self,
        scan: RowScan<'_>,
        pred: &ZonePredicate,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        let view = self.current_view()?;
        self.inner.walk_rows_pruned_at(&view, scan, pred, visitor)
    }

    fn walk_rows_top_n_ordered(
        &self,
        scan: RowScan<'_>,
        sort_col: usize,
        desc: bool,
        pred: Option<&ZonePredicate>,
        can_skip_block: &mut dyn FnMut(&BlockZoneMap) -> bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<PruneStats, HpqlError> {
        let view = self.current_view()?;
        self.inner.walk_rows_top_n_ordered_at(
            &view,
            scan,
            sort_col,
            desc,
            pred,
            can_skip_block,
            visitor,
        )
    }

    fn walk_rows_range(
        &self,
        scan: crate::RowRangeScan<'_>,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let view = self.current_view()?;
        self.inner.walk_rows_range_at(&view, scan, visitor)
    }

    fn walk_prefix_raw(
        &self,
        table: &str,
        prefix: &[u8],
        reverse: bool,
        visitor: &mut RowVisitor<'_>,
    ) -> Result<(), HpqlError> {
        let view = self.current_view()?;
        self.inner
            .walk_prefix_raw_at(&view, table, prefix, reverse, visitor)
    }

    fn prefix_exists(&self, table: &str, prefix: &[u8]) -> Result<bool, HpqlError> {
        let view = self.current_view()?;
        self.inner.prefix_exists_at(&view, table, prefix)
    }

    fn count_prefix(&self, table: &str, prefix: &[u8]) -> Result<u64, HpqlError> {
        let view = self.current_view()?;
        self.inner.count_prefix_at(&view, table, prefix)
    }

    fn row_count(&self, table: &str) -> Result<u64, HpqlError> {
        let view = self.current_view()?;
        self.inner.row_count_at(&view, table)
    }

    fn scan_all(&self, table: &str) -> Result<KvPairs, HpqlError> {
        self.scan_prefix(table, &[])
    }

    fn visit_prefix(
        &self,
        table: &str,
        prefix: &[u8],
        visitor: &mut crate::Visitor<'_>,
    ) -> Result<(), HpqlError> {
        let view = self.current_view()?;
        self.inner.visit_prefix_at(&view, table, prefix, visitor)
    }

    fn visit(&self, table: &str, visitor: &mut crate::Visitor<'_>) -> Result<(), HpqlError> {
        self.visit_prefix(table, &[], visitor)
    }
}

impl StorageEngine for PackedStorage {
    fn writer_healthy(&self) -> bool {
        !self.inner.writer_failed.load(Ordering::Acquire)
    }

    fn is_read_only(&self) -> bool {
        self.inner.read_only
    }

    fn header_features(&self) -> HeaderFeatures {
        PackedStorage::header_features(self)
    }

    fn ensure_header_features(&self, required: HeaderFeatures) -> Result<(), HpqlError> {
        PackedStorage::ensure_header_features(self, required)
    }

    fn begin_transaction(&self) -> Result<Transaction, HpqlError> {
        let view = self.current_view()?;
        let read_seq = view.read_seq;
        let snap = PackedSnapshot {
            inner: Arc::clone(&self.inner),
            view,
        };
        let mut tx = Transaction::new(Box::new(snap));
        tx.revision = Some((Arc::clone(&self.inner.commit_seq), read_seq));
        tx.track_write_reads = false;
        Ok(tx)
    }

    fn commit(&self, mut tx: Transaction) -> Result<(), HpqlError> {
        if !tx.has_writes() {
            return Ok(());
        }
        self.require_writable()?;
        {
            let mut wal_buf = self
                .inner
                .write_mu
                .lock()
                .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
            self.inner.validate_tx_locked(&mut tx)?;
            let changes = std::mem::take(&mut tx.changes);
            // Release this transaction's own pinned StorageView before applying writes so
            // single-writer OLTP commits can overwrite hot keys in-place in MemTable.
            drop(tx);
            let total_bytes: usize = changes
                .iter()
                .map(|(t, st)| t.len() + st.approx_mem_bytes())
                .sum();
            if total_bytes >= self.inner.mem_flush_bytes.load(Ordering::Acquire) {
                if self.inner.writer_failed.load(Ordering::Acquire) {
                    return Err(HpqlError::Storage(
                        "storage writer halted after previous I/O failure; reopen required".into(),
                    ));
                }
                let next_seq = self.inner.commit_seq.load(Ordering::Acquire) + 1;
                if !self.inner.mem_empty.load(Ordering::Acquire) {
                    self.inner.flush_mem_locked()?;
                }
                let mut tables_input: TableEntriesInput = Vec::with_capacity(changes.len());
                for (table, staged) in changes {
                    let flat = staged.into_flat()?;
                    if !flat.is_empty() {
                        tables_input.push((table, TableEntries::FlatChanges(flat)));
                    }
                }
                if !tables_input.is_empty() {
                    self.inner
                        .write_segment_locked(tables_input, false, next_seq)?;
                }
            } else {
                self.inner
                    .commit_staged_changes_locked(changes, &mut wal_buf)?;
            }
        }
        if let Err(err) = self.maybe_auto_compact() {
            tracing::warn!(error = %err, "opportunistic auto-compaction failed after durable commit");
        }
        Ok(())
    }

    fn put(&self, table: &str, key: &[u8], value: &[u8]) -> Result<(), HpqlError> {
        self.require_writable()?;
        let mut wal_buf = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        self.inner.commit_ops_locked(
            vec![(table.to_owned(), key.to_vec(), Some(value.to_vec()))],
            &mut wal_buf,
        )
    }

    fn delete(&self, table: &str, key: &[u8]) -> Result<bool, HpqlError> {
        self.require_writable()?;
        let mut wal_buf = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        let view = self.current_view()?;
        let existed = self.inner.get_with_at(&view, table, key, &mut |_| Ok(()))?;
        drop(view);
        if existed {
            self.inner
                .commit_ops_locked(vec![(table.to_owned(), key.to_vec(), None)], &mut wal_buf)?;
        }
        Ok(existed)
    }

    fn apply_batch(&self, ops: &[BatchOp]) -> Result<(), HpqlError> {
        if ops.is_empty() {
            return Ok(());
        }
        self.require_writable()?;
        let mut wal_buf = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        let mut converted = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                BatchOp::Put { table, key, value } => {
                    converted.push((table.clone(), key.clone(), Some(value.clone())));
                }
                BatchOp::Delete { table, key } => {
                    converted.push((table.clone(), key.clone(), None));
                }
            }
        }
        self.inner.commit_ops_locked(converted, &mut wal_buf)
    }

    fn bulk_put_flat_sorted(
        &self,
        tables: Vec<(String, crate::FlatKvTable)>,
    ) -> Result<(), HpqlError> {
        if tables.iter().all(|(_, flat)| flat.is_empty()) {
            return Ok(());
        }
        self.require_writable()?;
        hpql_core::budget::check_interrupt_now()?;
        let write_guard = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        self.inner.flush_mem_locked()?;
        let next_seq = self.inner.commit_seq.load(Ordering::Acquire) + 1;
        let converted: TableEntriesInput = tables
            .into_iter()
            .map(|(name, flat)| (name, TableEntries::Flat(flat)))
            .collect();
        self.inner
            .write_segment_locked(converted, false, next_seq)?;
        drop(write_guard);
        if let Err(err) = self.maybe_auto_compact() {
            tracing::warn!(error = %err, "opportunistic auto-compaction failed after durable commit");
        }
        Ok(())
    }

    fn bulk_put_flat_sorted_ref(
        &self,
        tables: &[(&str, &crate::FlatKvTable)],
    ) -> Result<(), HpqlError> {
        if tables.iter().all(|(_, flat)| flat.is_empty()) {
            return Ok(());
        }
        self.require_writable()?;
        hpql_core::budget::check_interrupt_now()?;
        let write_guard = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        self.inner.flush_mem_locked()?;
        let next_seq = self.inner.commit_seq.load(Ordering::Acquire) + 1;
        self.inner
            .write_segment_direct_flat_locked(tables, next_seq)?;
        drop(write_guard);
        if let Err(err) = self.maybe_auto_compact() {
            tracing::warn!(error = %err, "opportunistic auto-compaction failed after durable commit");
        }
        Ok(())
    }

    fn bulk_put_sorted(&self, tables: Vec<(String, KvPairs)>) -> Result<(), HpqlError> {
        if tables.iter().all(|(_, pairs)| pairs.is_empty()) {
            return Ok(());
        }
        self.require_writable()?;
        hpql_core::budget::check_interrupt_now()?;
        let write_guard = self
            .inner
            .write_mu
            .lock()
            .map_err(|_| HpqlError::Storage("write lock poisoned".into()))?;
        // Flush any pending WAL entries first so segment chronology stays exact.
        self.inner.flush_mem_locked()?;
        let next_seq = self.inner.commit_seq.load(Ordering::Acquire) + 1;
        let converted: TableEntriesInput = tables
            .into_iter()
            .map(|(name, pairs)| (name, TableEntries::Live(pairs)))
            .collect();
        self.inner
            .write_segment_locked(converted, false, next_seq)?;
        drop(write_guard);
        if let Err(err) = self.maybe_auto_compact() {
            tracing::warn!(error = %err, "opportunistic auto-compaction failed after durable commit");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_unencrypted_round_trip_and_bit_flip_detection()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("packed.hpqldb");

        {
            let store =
                PackedStorage::open_unencrypted(&path, 4 * 1024 * 1024, Durability::Normal, true)?;
            let mut pairs = Vec::new();
            for i in 0..500u32 {
                pairs.push((
                    format!("src/module_{:02}/fn_{:04}", i % 10, i).into_bytes(),
                    format!("payload_value_for_symbol_{i}_repeated_padding_text").into_bytes(),
                ));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            store.bulk_put_sorted(vec![("symbols".to_owned(), pairs)])?;
            store.put("symbols", b"z_extra", b"wal_value")?;
            store.delete("symbols", b"src/module_00/fn_0000")?;
        }

        // Reopen and verify bulk + WAL replay + tombstone hiding.
        {
            let reopened =
                PackedStorage::open_unencrypted(&path, 4 * 1024 * 1024, Durability::Normal, false)?;
            assert_eq!(
                reopened.get("symbols", b"z_extra")?,
                Some(b"wal_value".to_vec())
            );
            assert_eq!(reopened.get("symbols", b"src/module_00/fn_0000")?, None);
            assert!(reopened.get("symbols", b"src/module_01/fn_0001")?.is_some());
            assert_eq!(reopened.row_count("symbols")?, 500);
        }

        // Compact and verify everything survives with tombstones stripped.
        PackedStorage::compact_unencrypted(&path)?;
        {
            let reopened =
                PackedStorage::open_unencrypted(&path, 4 * 1024 * 1024, Durability::Normal, false)?;
            assert_eq!(
                reopened.get("symbols", b"z_extra")?,
                Some(b"wal_value".to_vec())
            );
            assert_eq!(reopened.get("symbols", b"src/module_00/fn_0000")?, None);
            assert_eq!(reopened.row_count("symbols")?, 500);
        }

        // Flip 1 bit inside the committed data block region -> MUST fail closed on read!
        let mut raw = std::fs::read(&path)?;
        let flip_idx = usize::try_from(DATA_START_OFFSET).unwrap() + 16;
        raw[flip_idx] ^= 0x01;
        std::fs::write(&path, &raw)?;

        let corrupted =
            PackedStorage::open_unencrypted(&path, 4 * 1024 * 1024, Durability::Normal, false)?;
        let res = corrupted.get("symbols", b"src/module_01/fn_0001");
        assert!(
            res.is_err(),
            "expected CRC32C bit-flip detection, got {res:?}"
        );
        Ok(())
    }

    #[test]
    fn packed_encrypted_passphrase_hides_plaintext_and_rejects_wrong_passphrase()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("vault.hpqldb");
        let secret = b"super-secret-packed-record-xyz123456789";

        {
            let store = PackedStorage::open_with_passphrase(
                &path,
                b"my-passphrase",
                4 * 1024 * 1024,
                Durability::Full,
                true,
            )?;
            store.bulk_put_sorted(vec![(
                "notes".to_owned(),
                vec![(b"k1".to_vec(), secret.to_vec())],
            )])?;
            store.put("notes", b"k2", b"wal-secret-entry")?;
        }

        let raw = std::fs::read(&path)?;
        assert!(!raw.windows(secret.len()).any(|w| w == secret));
        assert!(!raw.windows(16).any(|w| w == b"wal-secret-entry"));

        // Unencrypted open & wrong passphrase must fail closed.
        assert!(PackedStorage::open_unencrypted(&path, 4 << 20, Durability::Full, false).is_err());
        assert!(
            PackedStorage::open_with_passphrase(&path, b"wrong", 4 << 20, Durability::Full, false)
                .is_err()
        );

        let ok = PackedStorage::open_with_passphrase(
            &path,
            b"my-passphrase",
            4 << 20,
            Durability::Full,
            false,
        )?;
        assert_eq!(ok.get("notes", b"k1")?, Some(secret.to_vec()));
        assert_eq!(ok.get("notes", b"k2")?, Some(b"wal-secret-entry".to_vec()));
        Ok(())
    }

    #[test]
    fn packed_mvcc_snapshot_isolation_and_conflict_detection() -> Result<(), HpqlError> {
        let store = PackedStorage::in_memory()?;
        store.put("acct", b"1", b"100")?;

        let mut tx_a = store.begin_transaction()?;
        let mut tx_b = store.begin_transaction()?;

        assert_eq!(tx_a.get("acct", b"1")?, Some(b"100".to_vec()));
        assert_eq!(tx_b.get("acct", b"1")?, Some(b"100".to_vec()));

        tx_a.stage(vec![BatchOp::Put {
            table: "acct".into(),
            key: b"1".to_vec(),
            value: b"90".to_vec(),
        }])?;
        store.commit(tx_a)?;

        // tx_b still sees its pinned snapshot (100), and committing must detect conflict!
        assert_eq!(tx_b.get("acct", b"1")?, Some(b"100".to_vec()));
        tx_b.stage(vec![BatchOp::Put {
            table: "acct".into(),
            key: b"1".to_vec(),
            value: b"80".to_vec(),
        }])?;
        assert!(matches!(
            store.commit(tx_b),
            Err(HpqlError::TransactionConflict)
        ));
        assert_eq!(store.get("acct", b"1")?, Some(b"90".to_vec()));
        Ok(())
    }

    #[test]
    fn packed_segment_footer_corruption_and_tier_picker() -> Result<(), Box<dyn std::error::Error>>
    {
        let make_seg = |id: u64, bytes: u64| {
            Arc::new(Segment {
                id,
                tables: HashMap::new(),
                footer_offset: 0,
                footer_len: 0,
                data_bytes: bytes,
                zonemaps: segment::LazyZoneMaps::None,
                uses_shuffle_lz4: false,
            })
        };
        // Big base + 4 small L0 segments -> picks ONLY the 4 small L0 segments (`1..=4`).
        let s1 = vec![
            make_seg(1, 100_000_000),
            make_seg(2, 1_000_000),
            make_seg(3, 1_200_000),
            make_seg(4, 900_000),
            make_seg(5, 1_100_000),
        ];
        assert_eq!(pick_minor_compaction_range(&s1), Some((1, 4)));

        // Big base + medium L1s + 1 tiny newest L0 -> merges the medium L1s (`1..=3`), never base.
        let s2 = vec![
            make_seg(1, 500_000_000),
            make_seg(2, 10_000_000),
            make_seg(3, 12_000_000),
            make_seg(4, 9_000_000),
            make_seg(5, 100_000),
        ];
        assert_eq!(pick_minor_compaction_range(&s2), Some((1, 3)));

        // Strictly exponential pyramid -> merges the 2 smallest adjacent segments (`3..=4`).
        let s3 = vec![
            make_seg(1, 1_000_000_000),
            make_seg(2, 100_000_000),
            make_seg(3, 10_000_000),
            make_seg(4, 1_000_000),
            make_seg(5, 100_000),
        ];
        assert_eq!(pick_minor_compaction_range(&s3), Some((3, 4)));

        // Corrupting a byte inside a segment footer fails closed with HpqlError::Corrupt.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("footer_corrupt.hpqldb");
        let footer_off = {
            let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, true)?;
            store.bulk_put_sorted(vec![(
                "t".to_owned(),
                vec![(b"k1".to_vec(), b"v1".to_vec())],
            )])?;
            let guard = store.inner.state.read().unwrap();
            let seg = &guard.segments[0];
            assert!(seg.footer_len > 0);
            seg.footer_offset
        };
        let mut bytes = std::fs::read(&path)?;
        bytes[usize::try_from(footer_off).unwrap() + 2] ^= 0xFF;
        std::fs::write(&path, bytes)?;
        let res = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, false);
        assert!(
            matches!(res, Err(HpqlError::Corrupt(_))),
            "expected Corrupt on tampered segment footer, got {res:?}"
        );
        Ok(())
    }

    #[test]
    fn bug12_deferred_bulk_finish_uses_single_in_place_compaction_without_bloat()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Simulate a multi-chunk deferred-manifest cold bulk load (80 equal-sized L0 segments,
        //    exceeding threshold + MAX_MINOR_COMPACT_RUN = 64).
        //    publish_deferred_manifest() must jump directly to ONE compact_in_place()
        //    (generation += 2: 1 manifest publish + 1 compact_in_place), never looping
        //    append-only compact_minor() passes that inflate file size.
        let dir = tempfile::tempdir()?;
        let path80 = dir.path().join("bug12_80_chunks.hpqldb");
        {
            let store = PackedStorage::open_unencrypted(&path80, 1 << 20, Durability::None, true)?;
            let gen_before = store.inner.state.read().unwrap().generation;
            store.set_bulk_defer_manifest(true);
            for chunk in 0..80_u32 {
                let mut rows = Vec::with_capacity(64);
                for j in 0..64_u32 {
                    let key = format!("k_{chunk:04}_{j:04}").into_bytes();
                    let val = format!("payload_{chunk:04}_{j:04}_abcdefghijklmnop").into_bytes();
                    rows.push((key, val));
                }
                store.bulk_put_sorted(vec![("t".to_owned(), rows)])?;
            }
            assert_eq!(store.segment_count(), 80);
            let pre_publish_len = std::fs::metadata(&path80)?.len();

            store.publish_deferred_manifest()?;

            let gen_after = store.inner.state.read().unwrap().generation;
            let post_len = std::fs::metadata(&path80)?.len();
            assert_eq!(
                store.segment_count(),
                1,
                "expected 1 segment after single direct compact_in_place"
            );
            assert_eq!(
                gen_after,
                gen_before + 2,
                "expected exactly 2 generations (publish + 1 compact_in_place), got {}",
                gen_after - gen_before
            );
            assert!(
                post_len <= pre_publish_len + 64 * 1024,
                "file size must not bloat after deferred bulk finish: pre={pre_publish_len}, post={post_len}"
            );
            assert_eq!(
                store.get("t", b"k_0000_0000")?,
                Some(b"payload_0000_0000_abcdefghijklmnop".to_vec())
            );
            assert_eq!(
                store.get("t", b"k_0079_0063")?,
                Some(b"payload_0079_0063_abcdefghijklmnop".to_vec())
            );
        }

        // 2. Medium deferred bulk load (40 equal-sized chunks: > 32, <= 64).
        //    compact_minor() must detect merged_bytes >= 50% of live_bytes and jump straight to
        //    ONE compact_in_place() instead of appending an L1 segment.
        let path40 = dir.path().join("bug12_40_chunks.hpqldb");
        {
            let store = PackedStorage::open_unencrypted(&path40, 1 << 20, Durability::None, true)?;
            let gen_before = store.inner.state.read().unwrap().generation;
            store.set_bulk_defer_manifest(true);
            for chunk in 0..40_u32 {
                let mut rows = Vec::with_capacity(64);
                for j in 0..64_u32 {
                    let key = format!("m_{chunk:04}_{j:04}").into_bytes();
                    let val = format!("medium_{chunk:04}_{j:04}_0123456789abcdef").into_bytes();
                    rows.push((key, val));
                }
                store.bulk_put_sorted(vec![("t".to_owned(), rows)])?;
            }
            assert_eq!(store.segment_count(), 40);
            store.publish_deferred_manifest()?;
            let gen_after = store.inner.state.read().unwrap().generation;
            assert_eq!(store.segment_count(), 1);
            assert_eq!(gen_after, gen_before + 2);
            assert_eq!(
                store.get("t", b"m_0039_0063")?,
                Some(b"medium_0039_0063_0123456789abcdef".to_vec())
            );
        }

        // 3. Dominant base segment (>50% of live bytes) + 40 tiny L0 chunks:
        //    minor compaction must merge ONLY the small L0 tier and keep the base untouched.
        let path_base = dir.path().join("bug12_dominant_base.hpqldb");
        {
            let store =
                PackedStorage::open_unencrypted(&path_base, 1 << 20, Durability::None, true)?;
            let mut base_rows = Vec::with_capacity(4_000);
            for i in 0..4_000_u32 {
                let key = format!("base_{i:06}").into_bytes();
                let val = format!("base_val_{i:06}_{}", i.wrapping_mul(2_654_435_761)).into_bytes();
                base_rows.push((key, val));
            }
            store.bulk_put_sorted(vec![("t".to_owned(), base_rows)])?;
            assert_eq!(store.segment_count(), 1);

            store.set_bulk_defer_manifest(true);
            for chunk in 0..40_u32 {
                let key = format!("z_delta_{chunk:04}").into_bytes();
                let val = format!("d_{chunk:04}").into_bytes();
                store.bulk_put_sorted(vec![("t".to_owned(), vec![(key, val)])])?;
            }
            assert_eq!(store.segment_count(), 41);
            store.publish_deferred_manifest()?;
            let segs = store.segment_count();
            assert!(
                (2..=DEFAULT_MINOR_COMPACT_SEGMENTS).contains(&segs),
                "dominant base segment should remain untouched while L0s compact, got {segs}"
            );
            assert_eq!(store.get("t", b"z_delta_0039")?, Some(b"d_0039".to_vec()));
        }

        Ok(())
    }

    #[test]
    fn bug15_lock_error_mapping_and_concurrent_reader_with_writer()
    -> Result<(), Box<dyn std::error::Error>> {
        // Verify Windows sharing/lock error codes (32, 33) and WouldBlock normalize cleanly.
        for code in [32_i32, 33_i32] {
            let mapped = map_lock_error(io::Error::from_raw_os_error(code));
            assert_eq!(mapped.kind(), io::ErrorKind::WouldBlock);
            assert!(
                mapped
                    .to_string()
                    .contains("database is already open in another process"),
                "unexpected message: {mapped}"
            );
        }
        let wb = map_lock_error(io::Error::new(io::ErrorKind::WouldBlock, "busy"));
        assert_eq!(wb.kind(), io::ErrorKind::WouldBlock);
        assert!(
            wb.to_string()
                .contains("database is already open in another process")
        );

        // Concurrent read-only reader must succeed while a writer holds the exclusive lock,
        // while a second writable open is rejected with "already open in another process".
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bug15_lock.hpqldb");
        let writer = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;
        writer.bulk_put_sorted(vec![(
            "t".to_owned(),
            vec![(b"k1".to_vec(), b"v1".to_vec())],
        )])?;

        let reader = PackedStorage::open_unencrypted_read_only(&path, 1 << 20)?;
        assert_eq!(reader.get("t", b"k1")?, Some(b"v1".to_vec()));

        let dup = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, false);
        assert!(
            matches!(dup, Err(HpqlError::Storage(ref m)) if m.contains("database is already open in another process")),
            "expected exclusive writer conflict, got {dup:?}"
        );
        Ok(())
    }

    #[test]
    fn oltp_inplace_memtable_overwrite_preserves_mvcc_and_bounds_mem_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = PackedStorage::in_memory()?;

        // 1. With no active concurrent readers, repeated in-place updates overwrite the single
        //    MemVersions slot instead of growing mem_bytes linearly with commit count.
        let payload = vec![b'x'; 512];
        for i in 0..500_u32 {
            let mut tx = store.begin_transaction()?;
            let mut val = payload.clone();
            val[..4].copy_from_slice(&i.to_le_bytes());
            tx.stage(vec![BatchOp::Put {
                table: "t".to_owned(),
                key: b"hot".to_vec(),
                value: val,
            }])?;
            store.commit(tx)?;
        }
        {
            let guard = store.inner.state.read().unwrap();
            assert!(
                guard.mem_bytes < 4_096,
                "expected bounded mem_bytes for 500 in-place updates, got {}",
                guard.mem_bytes
            );
            let tbl = guard.mem.get("t").unwrap();
            assert!(matches!(
                tbl.get(&b"hot"[..]),
                Some(MemVersions::Single(_, _))
            ));
        }

        // 2. While another transaction holds a pinned snapshot, writes MUST retain MVCC history
        //    so the pinned snapshot continues seeing its pre-commit value.
        let snap_tx = store.begin_transaction()?;
        let before = snap_tx.get("t", b"hot")?.unwrap();
        assert_eq!(&before[..4], &499_u32.to_le_bytes());

        let mut writer_tx = store.begin_transaction()?;
        writer_tx.stage(vec![BatchOp::Put {
            table: "t".to_owned(),
            key: b"hot".to_vec(),
            value: b"newer_value".to_vec(),
        }])?;
        store.commit(writer_tx)?;

        // Pinned transaction still sees the old value; fresh reads see the new value.
        assert_eq!(snap_tx.get("t", b"hot")?, Some(before));
        assert_eq!(store.get("t", b"hot")?, Some(b"newer_value".to_vec()));

        // After the pinned snapshot drops, the next update reclaims historical versions.
        drop(snap_tx);
        let mut final_tx = store.begin_transaction()?;
        final_tx.stage(vec![BatchOp::Put {
            table: "t".to_owned(),
            key: b"hot".to_vec(),
            value: b"final_val".to_vec(),
        }])?;
        store.commit(final_tx)?;
        {
            let guard = store.inner.state.read().unwrap();
            let tbl = guard.mem.get("t").unwrap();
            assert!(matches!(
                tbl.get(&b"hot"[..]),
                Some(MemVersions::Single(_, _))
            ));
        }
        assert_eq!(store.get("t", b"hot")?, Some(b"final_val".to_vec()));
        Ok(())
    }

    #[test]
    fn superblock_wire_layout_is_byte_pinned() {
        let sb = Superblock {
            generation: 7,
            manifest_offset: 0x0000_0000_0001_2345,
            manifest_len: 0x0000_0400,
            next_seg_id: 9,
            data_end: 0x0000_0000_0002_0000,
            wal_start: 0x0000_0000_0002_0000,
            commit_seq: 42,
        };
        let frozen: [u8; SB_PLAIN_LEN] = [
            0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // generation = 7
            0x45, 0x23, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // manifest_offset
            0x00, 0x04, 0x00, 0x00, // manifest_len = 1024
            0x09, 0x00, 0x00, 0x00, // next_seg_id = 9
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // data_end
            0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // wal_start
            0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // commit_seq = 42
        ];
        assert_eq!(sb.encode_plain(), frozen);
        let decoded = Superblock::decode_plain(&frozen).expect("frozen superblock decodes");
        assert_eq!(decoded.generation, 7);
        assert_eq!(decoded.manifest_offset, 0x1_2345);
        assert_eq!(decoded.manifest_len, 1024);
        assert_eq!(decoded.next_seg_id, 9);
        assert_eq!(decoded.data_end, 0x2_0000);
        assert_eq!(decoded.wal_start, 0x2_0000);
        assert_eq!(decoded.commit_seq, 42);
    }

    #[test]
    fn header_feature_flags_enforce_compat_ro_compat_incompat_and_crc() -> Result<(), HpqlError> {
        use std::io::{Read, Seek, SeekFrom, Write};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("feat.hpqldb");

        {
            let store = PackedStorage::open_unencrypted(&path, 0, Durability::None, true)?;
            store.put("db:default:tbl:t", b"k1", b"v1")?;
            store.flush()?;
            assert_eq!(store.header_features(), HeaderFeatures::ZERO);
        }

        let stamp_features = |feat: HeaderFeatures| {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let mut hdr = vec![0u8; 4096];
            f.read_exact(&mut hdr).unwrap();
            hdr[28..].fill(0);
            feat.encode_into_header(&mut hdr);
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&hdr).unwrap();
            f.flush().unwrap();
        };

        // 1. Unknown `compat` bit: BOTH read-write and read-only opens succeed, and features persist.
        let compat_feat = HeaderFeatures {
            compat: 0x0000_0001,
            ro_compat: 0,
            incompat: 0,
        };
        stamp_features(compat_feat);
        {
            let rw = PackedStorage::open_unencrypted(&path, 0, Durability::None, false)?;
            assert_eq!(rw.header_features(), compat_feat);
            assert_eq!(rw.get("db:default:tbl:t", b"k1")?, Some(b"v1".to_vec()));
            rw.compact_in_place()?;
            assert_eq!(rw.header_features(), compat_feat);
        }
        {
            let ro = PackedStorage::open_unencrypted_read_only(&path, 0)?;
            assert_eq!(ro.header_features(), compat_feat);
            assert_eq!(ro.get("db:default:tbl:t", b"k1")?, Some(b"v1".to_vec()));
        }

        // 2. Unknown `ro_compat` bit: read-only SUCCEEDS, read-write FAILS CLOSED.
        stamp_features(HeaderFeatures {
            compat: 0,
            ro_compat: 0x0000_0004,
            incompat: 0,
        });
        {
            let ro = PackedStorage::open_unencrypted_read_only(&path, 0)?;
            assert_eq!(ro.get("db:default:tbl:t", b"k1")?, Some(b"v1".to_vec()));
        }
        let rw_err = PackedStorage::open_unencrypted(&path, 0, Durability::None, false)
            .unwrap_err()
            .to_string();
        assert!(
            rw_err.contains("read-only-compatible feature flags 0x00000004"),
            "{rw_err}"
        );

        // 3. Unknown `incompat` bit: BOTH read-only and read-write FAIL CLOSED.
        stamp_features(HeaderFeatures {
            compat: 0,
            ro_compat: 0,
            incompat: 0x0000_0010,
        });
        let read_only_err = PackedStorage::open_unencrypted_read_only(&path, 0)
            .unwrap_err()
            .to_string();
        assert!(
            read_only_err.contains("incompatible feature flags 0x00000010"),
            "{read_only_err}"
        );
        let read_write_err = PackedStorage::open_unencrypted(&path, 0, Durability::None, false)
            .unwrap_err()
            .to_string();
        assert!(
            read_write_err.contains("incompatible feature flags 0x00000010"),
            "{read_write_err}"
        );

        // 4. Corrupt feature-block CRC fails with HpqlError::Corrupt.
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            f.seek(SeekFrom::Start(40)).unwrap();
            f.write_all(&[0xFF]).unwrap();
        }
        assert!(matches!(
            PackedStorage::open_unencrypted_read_only(&path, 0),
            Err(HpqlError::Corrupt(_))
        ));
        Ok(())
    }

    #[test]
    fn wal_preallocation_and_zero_tail_crash_recovery() -> Result<(), HpqlError> {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wal_prealloc.hpqldb");

        // 1. Durability::Full preallocates ahead of wal_end while open, and lock-free readers
        //    refresh cleanly across preallocated zero tails without spurious errors.
        {
            let store = PackedStorage::open_unencrypted(&path, 0, Durability::Full, true)?;
            let mut tx = store.begin_transaction()?;
            tx.stage(vec![BatchOp::Put {
                table: "items".into(),
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            }])?;
            store.commit(tx)?;

            let open_len = std::fs::metadata(&path).unwrap().len();
            assert!(
                open_len >= DATA_START_OFFSET + WAL_PREALLOC_SMALL,
                "expected Durability::Full to preallocate ahead of WAL end, got {open_len}"
            );

            let ro = PackedStorage::open_unencrypted_read_only(&path, 0)?;
            assert_eq!(ro.get("items", b"k1")?.as_deref(), Some(b"v1".as_slice()));
            assert!(!ro.refresh_snapshot()?);

            let mut tx2 = store.begin_transaction()?;
            tx2.stage(vec![BatchOp::Put {
                table: "items".into(),
                key: b"k2".to_vec(),
                value: b"v2".to_vec(),
            }])?;
            store.commit(tx2)?;

            // Commit landed inside the already-preallocated extent (no file size growth!).
            assert_eq!(std::fs::metadata(&path).unwrap().len(), open_len);
            assert!(ro.refresh_snapshot()?);
            assert_eq!(ro.get("items", b"k2")?.as_deref(), Some(b"v2".as_slice()));
        }

        // Clean Drop trims unused preallocated zero tail back to exact WAL end.
        let closed_len = std::fs::metadata(&path).unwrap().len();
        assert!(
            closed_len < DATA_START_OFFSET + WAL_PREALLOC_SMALL,
            "expected clean close to trim preallocated tail, got {closed_len}"
        );

        // 2. Simulate crash mid-final-WAL-frame followed by a 64 KiB preallocated zero tail:
        //    reopening must recover k1 and k2 cleanly and truncate the torn frame + zero tail.
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            let mut torn_hdr = [0u8; 16];
            torn_hdr[0..4].copy_from_slice(WAL_MAGIC_V2);
            torn_hdr[4..8].copy_from_slice(&32u32.to_le_bytes());
            torn_hdr[8..16].copy_from_slice(&99u64.to_le_bytes());
            f.write_all(&torn_hdr).unwrap();
            f.write_all(&[0xAA; 32]).unwrap(); // bogus CRC/payload
            f.write_all(&vec![0u8; 65_536]).unwrap(); // preallocated zero tail
        }
        {
            let recovered = PackedStorage::open_unencrypted(&path, 0, Durability::Normal, false)?;
            assert_eq!(
                recovered.get("items", b"k1")?.as_deref(),
                Some(b"v1".as_slice())
            );
            assert_eq!(
                recovered.get("items", b"k2")?.as_deref(),
                Some(b"v2".as_slice())
            );
        }
        assert_eq!(std::fs::metadata(&path).unwrap().len(), closed_len);

        // 3. Genuine mid-WAL corruption (non-zero bytes after a bad frame) MUST still fail closed!
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            let mut bad_hdr = [0u8; 16];
            bad_hdr[0..4].copy_from_slice(WAL_MAGIC_V2);
            bad_hdr[4..8].copy_from_slice(&16u32.to_le_bytes());
            bad_hdr[8..16].copy_from_slice(&100u64.to_le_bytes());
            f.write_all(&bad_hdr).unwrap();
            f.write_all(&[0xBB; 16]).unwrap();
            // Non-zero bytes following the corrupted frame => cannot be a torn final tail!
            f.write_all(b"HPW2trailingdata").unwrap();
        }
        assert!(matches!(
            PackedStorage::open_unencrypted(&path, 0, Durability::Normal, false),
            Err(HpqlError::Corrupt(_))
        ));
        Ok(())
    }

    fn encode_test_zm_row(id: i64, tag: &str) -> Vec<u8> {
        // ROW_CODEC_INDEXED_U16 (0x05), 2 columns: [I64 (0x04), STR (0x06)].
        let mut out = vec![0x05, 2, 0, 0, 0, 0, 0];
        let base = out.len();
        out.push(0x04);
        out.extend_from_slice(&id.to_le_bytes());
        let e0 = u16::try_from(out.len() - base).unwrap();
        out.push(0x06);
        out.extend_from_slice(tag.as_bytes());
        let e1 = u16::try_from(out.len() - base).unwrap();
        out[3..5].copy_from_slice(&e0.to_le_bytes());
        out[5..7].copy_from_slice(&e1.to_le_bytes());
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn seg_footer_v3_lazy_zonemaps_zero_idle_ram_and_compact_passthrough()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let table = ":tbl:default:items";
        let make_rows = |start: i64, count: i64| -> Vec<(Vec<u8>, Vec<u8>)> {
            (start..start + count)
                .map(|i| {
                    let key = format!("k_{i:06}").into_bytes();
                    let payload = format!("payload_{i:06}_abcdefghijklmnopqrstuvwxyz0123456789");
                    (key, encode_test_zm_row(i, &payload))
                })
                .collect()
        };

        for encrypted in [false, true] {
            let path = dir.path().join(if encrypted {
                "lazy_zm_enc.hpqldb"
            } else {
                "lazy_zm_plain.hpqldb"
            });
            let key = MasterKey::from_bytes([0x5A; 32]);
            let open_rw = |create: bool| -> Result<PackedStorage, HpqlError> {
                if encrypted {
                    PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::Normal, create)
                } else {
                    PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, create)
                }
            };
            let open_reader = || -> Result<PackedStorage, HpqlError> {
                if encrypted {
                    PackedStorage::open_encrypted_read_only(&path, &key, 1 << 20)
                } else {
                    PackedStorage::open_unencrypted_read_only(&path, 1 << 20)
                }
            };

            {
                let store = open_rw(true)?;
                store.bulk_put_sorted(vec![(table.to_owned(), make_rows(0, 1_500))])?;
                {
                    let guard = store.inner.state.read().unwrap();
                    assert_eq!(guard.segments.len(), 1);
                    let seg = &guard.segments[0];
                    assert!(seg.has_zonemaps());
                    assert!(
                        !seg.is_zonemaps_loaded(),
                        "zone maps must be dropped immediately after out-of-line flush"
                    );
                }

                // Append a second disjoint segment and compact via pass-through fast path.
                store.bulk_put_sorted(vec![(table.to_owned(), make_rows(1_500, 1_000))])?;
                assert!(store.compact_in_place()?);
                {
                    let guard = store.inner.state.read().unwrap();
                    assert_eq!(guard.segments.len(), 1);
                    let seg = &guard.segments[0];
                    assert!(seg.has_zonemaps());
                    assert!(
                        !seg.is_zonemaps_loaded(),
                        "compact_in_place must not leave decoded zone maps pinned in RAM"
                    );
                }

                // Also verify minor compaction preserves out-of-line zone maps lazily.
                store.bulk_put_sorted(vec![(table.to_owned(), make_rows(2_500, 200))])?;
                store.bulk_put_sorted(vec![(table.to_owned(), make_rows(2_700, 200))])?;
                assert!(store.compact_minor()?);
                {
                    let guard = store.inner.state.read().unwrap();
                    for seg in guard.segments.iter() {
                        assert!(seg.has_zonemaps());
                        assert!(
                            !seg.is_zonemaps_loaded(),
                            "compact_minor must not leave decoded zone maps pinned in RAM"
                        );
                    }
                }
                assert!(store.compact_in_place()?);
            }

            // Cold read-only open: 0 decoded zone maps loaded on open OR after point/prefix reads!
            let ro = open_reader()?;
            {
                let guard = ro.inner.state.read().unwrap();
                assert_eq!(guard.segments.len(), 1);
                assert!(guard.segments[0].has_zonemaps());
                assert!(!guard.segments[0].is_zonemaps_loaded());
            }
            assert!(ro.get(table, b"k_000042")?.is_some());
            assert_eq!(ro.scan_prefix(table, b"k_00010")?.len(), 10);
            {
                let guard = ro.inner.state.read().unwrap();
                assert!(
                    !guard.segments[0].is_zonemaps_loaded(),
                    "indexed point & prefix reads must never trigger lazy zone-map loading"
                );
            }

            // First pruned scan loads FlatTableZoneMaps lazily and skips >80% of blocks!
            let pred = ZonePredicate::IntRange {
                col: 0,
                lo: Some((2_850, true)),
                hi: Some((2_859, true)),
            };
            let mut matched = 0usize;
            let stats = ro.walk_rows_pruned(
                RowScan {
                    data: table,
                    index: None,
                    reverse: false,
                },
                &pred,
                &mut |_k, raw| {
                    let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if (2_850..=2_859).contains(&id) {
                        matched += 1;
                    }
                    Ok(true)
                },
            )?;
            assert_eq!(matched, 10);
            assert!(
                stats.blocks_total >= 10,
                "expected >= 10 blocks, got {stats:?}"
            );
            assert!(
                stats.blocks_skipped * 10 >= stats.blocks_total * 8,
                "expected >= 80% block pruning, got {stats:?}"
            );
            {
                let guard = ro.inner.state.read().unwrap();
                assert!(
                    guard.segments[0].is_zonemaps_loaded(),
                    "first pruned scan must cache lazily loaded FlatTableZoneMaps"
                );
            }

            // Top-N block reordering also prunes blocks cleanly using FlatTableZoneMaps.
            let seen_ids = std::cell::RefCell::new(Vec::<i64>::new());
            let top_stats = ro.walk_rows_top_n_ordered(
                RowScan {
                    data: table,
                    index: None,
                    reverse: false,
                },
                0,
                true,
                None,
                &mut |zm| {
                    let ids = seen_ids.borrow();
                    if ids.len() < 5 {
                        return false;
                    }
                    let cutoff = *ids.iter().min().unwrap();
                    zm.col(0).is_some_and(
                        |c| matches!(c.bounds(), ColZoneBounds::Int { max, .. } if max < cutoff),
                    )
                },
                &mut |_k, raw| {
                    let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                    seen_ids.borrow_mut().push(id);
                    Ok(true)
                },
            )?;
            assert!(top_stats.blocks_skipped > 0);
            let mut seen_ids = seen_ids.into_inner();
            seen_ids.sort_unstable_by(|a, b| b.cmp(a));
            assert_eq!(&seen_ids[..5], &[2_899, 2_898, 2_897, 2_896, 2_895]);
        }
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn legacy_seg_footer_v2_inline_zonemaps_decode_lazily_on_demand()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("legacy_v2_inline.hpqldb");
        let table = ":tbl:default:legacy_items";

        let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..1_200_i64)
            .map(|i| {
                let key = format!("k_{i:06}").into_bytes();
                let payload = format!("legacy_payload_{i:06}_0123456789abcdef0123456789abcdef");
                (key, encode_test_zm_row(i, &payload))
            })
            .collect();

        // Build a real segment, then synthesize an authentic v0.8.0 SEG_FOOTER_V2 inline footer.
        {
            let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;
            store.bulk_put_sorted(vec![(table.to_owned(), rows)])?;

            let (bs, db_id, cur_slot, cur_gen, next_seg_id, cur_seq, seg_id, f_off, f_len, wal_end) = {
                let guard = store.inner.state.read().unwrap();
                let seg = &guard.segments[0];
                (
                    Arc::clone(&guard.store),
                    guard.db_id,
                    guard.active_slot,
                    guard.generation,
                    guard.next_seg_id,
                    store.inner.commit_seq.load(Ordering::Acquire),
                    seg.id,
                    seg.footer_offset,
                    seg.footer_len,
                    guard.wal_end,
                )
            };

            let v3_raw = read_unsealed_record(&bs, None, f_off, f_len)?;
            assert!(v3_raw.starts_with(b"\xffS3"));
            let zm_off = u64::from_le_bytes(
                v3_raw[v3_raw.len() - 12..v3_raw.len() - 4]
                    .try_into()
                    .unwrap(),
            );
            let zm_len = u32::from_le_bytes(v3_raw[v3_raw.len() - 4..].try_into().unwrap());
            let zm_raw = read_unsealed_record(&bs, None, zm_off, zm_len)?;

            // Authentic v0.8.0 SEG_FOOTER_V2 layout: "\xffS2" + [seg_id:8B][tables_v2] + [ZM_V1 inline]
            let zm_slices = index_segment_zonemaps(&zm_raw)?;
            let mut zm_v1 = Vec::new();
            encode_varint(zm_slices.len(), &mut zm_v1);
            for (tbl_name, payload) in zm_slices {
                encode_varint(tbl_name.len(), &mut zm_v1);
                zm_v1.extend_from_slice(tbl_name.as_bytes());
                zm_v1.extend_from_slice(payload);
            }
            let mut v2_raw = Vec::with_capacity(v3_raw.len() - 12 + zm_v1.len());
            v2_raw.extend_from_slice(b"\xffS2");
            v2_raw.extend_from_slice(&v3_raw[3..v3_raw.len() - 12]);
            v2_raw.extend_from_slice(&zm_v1);

            let v2_off = wal_end;
            let v2_sealed = seal_metadata_block(&v2_raw, v2_off, None)?;
            let v2_len = u32::try_from(v2_sealed.len()).unwrap();
            bs.write_all_at(v2_off, &v2_sealed)?;

            let manifest_off = v2_off + u64::from(v2_len);
            let mut manifest_raw = Vec::new();
            manifest_raw.extend_from_slice(b"\xffM3");
            encode_varint(1, &mut manifest_raw);
            manifest_raw.extend_from_slice(&seg_id.to_le_bytes());
            manifest_raw.extend_from_slice(&v2_off.to_le_bytes());
            manifest_raw.extend_from_slice(&v2_len.to_le_bytes());
            let manifest_sealed = seal_metadata_block(&manifest_raw, manifest_off, None)?;
            let manifest_len = u32::try_from(manifest_sealed.len()).unwrap();
            bs.write_all_at(manifest_off, &manifest_sealed)?;

            let new_end = manifest_off + u64::from(manifest_len);
            let next_slot = cur_slot ^ 1;
            let sb = Superblock {
                generation: cur_gen + 1,
                manifest_offset: manifest_off,
                manifest_len,
                next_seg_id,
                data_end: new_end,
                wal_start: new_end,
                commit_seq: cur_seq,
            };
            let sb_sealed = seal_superblock(&sb, &db_id, next_slot, HeaderFeatures::ZERO, None)?;
            bs.write_all_at(slot_offset(next_slot), &sb_sealed)?;
        }

        // Opening the legacy v0.8.0 SEG_FOOTER_V2 file must NOT eagerly decode zone maps!
        let legacy = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, false)?;
        {
            let guard = legacy.inner.state.read().unwrap();
            assert_eq!(guard.segments.len(), 1);
            assert!(guard.segments[0].has_zonemaps());
            assert!(
                !guard.segments[0].is_zonemaps_loaded(),
                "legacy SEG_FOOTER_V2 zone maps must stay unloaded on open()"
            );
        }

        // First pruned scan lazily decodes the legacy inline zone maps and prunes blocks.
        let pred = ZonePredicate::IntRange {
            col: 0,
            lo: Some((1_150, true)),
            hi: Some((1_159, true)),
        };
        let mut hits = 0usize;
        let stats = legacy.walk_rows_pruned(
            RowScan {
                data: table,
                index: None,
                reverse: false,
            },
            &pred,
            &mut |_k, raw| {
                let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                if (1_150..=1_159).contains(&id) {
                    hits += 1;
                }
                Ok(true)
            },
        )?;
        assert_eq!(hits, 10);
        assert!(stats.blocks_skipped > 0);
        {
            let guard = legacy.inner.state.read().unwrap();
            assert!(guard.segments[0].is_zonemaps_loaded());
        }

        // Compaction upgrades legacy SEG_FOOTER_V2 to out-of-line SEG_FOOTER_V3 with 0 pinned RAM.
        assert!(legacy.compact_in_place()?);
        {
            let guard = legacy.inner.state.read().unwrap();
            let seg = &guard.segments[0];
            assert!(seg.has_zonemaps());
            assert!(!seg.is_zonemaps_loaded());
            let upgraded_footer =
                read_unsealed_record(&guard.store, None, seg.footer_offset, seg.footer_len)?;
            assert!(upgraded_footer.starts_with(b"\xffS3"));
        }
        Ok(())
    }

    #[test]
    fn zone_maps_disabled_writes_v1_footer_and_preserves_correctness()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("no_zm.hpqldb");
        let table = ":tbl:default:strict_items";

        let rows1: Vec<(Vec<u8>, Vec<u8>)> = (0..300_i64)
            .map(|i| {
                (
                    format!("k_{i:06}").into_bytes(),
                    encode_test_zm_row(i, "strict_indexed_row_payload"),
                )
            })
            .collect();
        let rows2: Vec<(Vec<u8>, Vec<u8>)> = (300..600_i64)
            .map(|i| {
                (
                    format!("k_{i:06}").into_bytes(),
                    encode_test_zm_row(i, "strict_indexed_row_payload"),
                )
            })
            .collect();

        {
            let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;
            store.set_zone_maps_enabled(false);
            assert!(!store.zone_maps_enabled());
            store.bulk_put_sorted(vec![(table.to_owned(), rows1)])?;
            store.bulk_put_sorted(vec![(table.to_owned(), rows2)])?;
            {
                let guard = store.inner.state.read().unwrap();
                for seg in guard.segments.iter() {
                    assert!(!seg.has_zonemaps());
                    assert!(!seg.is_zonemaps_loaded());
                    let footer = read_unsealed_record(
                        &guard.store,
                        None,
                        seg.footer_offset,
                        seg.footer_len,
                    )?;
                    assert!(
                        footer.starts_with(b"\xffS1"),
                        "zone_maps(false) must emit byte-compact SEG_FOOTER_V1"
                    );
                }
            }
            assert!(store.compact_in_place()?);
            {
                let guard = store.inner.state.read().unwrap();
                let seg = &guard.segments[0];
                assert!(!seg.has_zonemaps());
                let footer =
                    read_unsealed_record(&guard.store, None, seg.footer_offset, seg.footer_len)?;
                assert!(footer.starts_with(b"\xffS1"));
            }
        }

        let reopened = PackedStorage::open_unencrypted_read_only(&path, 1 << 20)?;
        {
            let guard = reopened.inner.state.read().unwrap();
            assert!(!guard.segments[0].has_zonemaps());
        }
        let mut count = 0usize;
        let stats = reopened.walk_rows_pruned(
            RowScan {
                data: table,
                index: None,
                reverse: false,
            },
            &ZonePredicate::int_eq(0, 42),
            &mut |_k, raw| {
                let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                if id == 42 {
                    count += 1;
                }
                Ok(true)
            },
        )?;
        assert_eq!(count, 1);
        assert_eq!(stats.blocks_skipped, 0);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn compact_in_place_multi_table_raw_reseal_partial_edit_disjoint_splice_and_per_table_lazy_load()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("multi_tbl_parallel_zm.hpqldb");

        // Deterministic incompressible ASCII payload (~1.5 KiB/row * 320 rows * 10 tables >= 4.5 MiB)
        // so `compact_in_place()` exceeds the 4 MiB threshold and runs across parallel workers.
        let make_table_rows = |tbl_idx: usize, start: i64, count: i64| -> Vec<(Vec<u8>, Vec<u8>)> {
            let mut state =
                0x9E37_79B9_7F4A_7C15_u64 ^ ((tbl_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            let mut payload = vec![0u8; 1_536];
            (start..start + count)
                .map(|i| {
                    for b in &mut payload {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        *b = b'!' + ((state & 0x3f) as u8);
                    }
                    let tag = std::str::from_utf8(&payload).expect("ascii");
                    (format!("k_{i:06}").into_bytes(), encode_test_zm_row(i, tag))
                })
                .collect()
        };

        let table_names: Vec<String> = (0..10).map(|t| format!(":tbl:default:mt_{t}")).collect();
        let initial_tables: Vec<(String, KvPairs)> = table_names
            .iter()
            .enumerate()
            .map(|(idx, name)| (name.clone(), make_table_rows(idx, 0, 320)))
            .collect();

        let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;
        store.bulk_put_sorted(initial_tables)?;

        // Confirm sealed volume >= 4 MiB (ensuring multi-worker parallel compaction triggers)
        // and out-of-line zone-map payload uses length-prefixed ZM_V2 (`\x00Z2`).
        {
            let guard = store.inner.state.read().unwrap();
            assert_eq!(guard.segments.len(), 1);
            let seg = &guard.segments[0];
            assert!(
                seg.data_bytes >= 4 * 1024 * 1024,
                "expected >= 4 MiB sealed data to exercise parallel workers, got {}",
                seg.data_bytes
            );
            assert!(seg.has_zonemaps());
            assert!(!seg.is_zonemaps_loaded());
            assert_eq!(seg.loaded_zonemap_table_count(), 0);
            let (zm_off, zm_len) = seg.out_of_line_zonemap_ref().expect("OutOfLine ZM");
            let zm_raw = read_unsealed_record(&guard.store, None, zm_off, zm_len)?;
            assert!(
                zm_raw.starts_with(ZONEMAP_BLOCK_V2_MAGIC),
                "fresh out-of-line zone maps must use length-prefixed ZM_V2"
            );
        }

        // Helper to run a pruned scan on a single table and return `(hits, blocks_skipped)`.
        let scan_range =
            |db: &PackedStorage, tbl: &str, lo: i64, hi: i64| -> Result<(usize, u64), HpqlError> {
                let mut hits = 0usize;
                let stats = db.walk_rows_pruned(
                    RowScan {
                        data: tbl,
                        index: None,
                        reverse: false,
                    },
                    &ZonePredicate::IntRange {
                        col: 0,
                        lo: Some((lo, true)),
                        hi: Some((hi, true)),
                    },
                    &mut |_k, raw| {
                        let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                        if (lo..=hi).contains(&id) {
                            hits += 1;
                        }
                        Ok(true)
                    },
                )?;
                Ok((hits, stats.blocks_skipped))
            };

        // 1. Per-table lazy decode: scanning 1 of 10 tables loads ONLY that 1 table (not 10!).
        let ro_before = PackedStorage::open_unencrypted_read_only(&path, 1 << 20)?;
        let (hits_t3, skip_t3_before) = scan_range(&ro_before, &table_names[3], 150, 159)?;
        assert_eq!(hits_t3, 10);
        assert!(skip_t3_before > 0);
        {
            let guard = ro_before.inner.state.read().unwrap();
            assert_eq!(
                guard.segments[0].loaded_zonemap_table_count(),
                1,
                "pruned scan of 1 table must decode ONLY that 1 table (leaving other 9 at 0 bytes)"
            );
        }
        let (hits_t9, skip_t9_before) = scan_range(&ro_before, &table_names[9], 290, 299)?;
        assert_eq!(hits_t9, 10);
        assert!(skip_t9_before > 0);
        {
            let guard = ro_before.inner.state.read().unwrap();
            assert_eq!(guard.segments[0].loaded_zonemap_table_count(), 2);
        }
        drop(ro_before);

        // 2. Clean short-circuit AND Fast Path A forced raw re-seal:
        //    - Regular `compact_in_place()` on an already-clean single-segment DB short-circuits
        //      in O(1) (`Ok(false)`) without bumping `file_epoch`.
        //    - Forced `compact_if_needed(force: true)` exercises Fast Path A across parallel
        //      workers, raw-resealing the out-of-line ZM block with 0 decode and 0 pinned RAM.
        let epoch_before_noop = store.inner.state.read().unwrap().file_epoch;
        assert!(
            !store.compact_in_place()?,
            "clean single-segment DB must short-circuit without rewriting"
        );
        assert_eq!(
            store.inner.state.read().unwrap().file_epoch,
            epoch_before_noop
        );
        assert!(store.compact_if_needed(CompactPolicy {
            force: true,
            ..CompactPolicy::default()
        })?);
        assert_eq!(
            store.inner.state.read().unwrap().file_epoch,
            epoch_before_noop + 1
        );
        {
            let guard = store.inner.state.read().unwrap();
            assert_eq!(guard.segments.len(), 1);
            let seg = &guard.segments[0];
            assert!(seg.has_zonemaps());
            assert!(!seg.is_zonemaps_loaded());
            assert_eq!(seg.loaded_zonemap_table_count(), 0);
        }
        let (hits_t3_after, skip_t3_after) = scan_range(&store, &table_names[3], 150, 159)?;
        assert_eq!(hits_t3_after, 10);
        assert_eq!(skip_t3_after, skip_t3_before);
        {
            let guard = store.inner.state.read().unwrap();
            assert_eq!(guard.segments[0].loaded_zonemap_table_count(), 1);
        }
        // Top-N block reordering also continues to work identically after raw re-seal.
        let top_ids = std::cell::RefCell::new(Vec::<i64>::new());
        let top_stats = store.walk_rows_top_n_ordered(
            RowScan {
                data: &table_names[9],
                index: None,
                reverse: false,
            },
            0,
            true,
            None,
            &mut |zm| {
                let ids = top_ids.borrow();
                if ids.len() < 5 {
                    return false;
                }
                let kth = *ids.iter().min().unwrap();
                zm.col(0).is_some_and(
                    |c| matches!(c.bounds(), ColZoneBounds::Int { max, .. } if max <= kth),
                )
            },
            &mut |_k, raw| {
                let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                let mut ids = top_ids.borrow_mut();
                ids.push(id);
                ids.sort_unstable_by(|a, b| b.cmp(a));
                ids.truncate(5);
                Ok(true)
            },
        )?;
        assert_eq!(*top_ids.borrow(), vec![319, 318, 317, 316, 315]);
        assert!(top_stats.blocks_skipped > 0);

        // 3. Fast Path B (partial edit + full table deletion):
        //    Edit t1 & t7 via WAL, delete all rows of t8, leave 7 tables untouched pass-through!
        let mut ops = Vec::new();
        ops.push(BatchOp::Put {
            table: table_names[1].clone(),
            key: b"k_000500".to_vec(),
            value: encode_test_zm_row(500, "edited_t1_row"),
        });
        ops.push(BatchOp::Delete {
            table: table_names[1].clone(),
            key: b"k_000000".to_vec(),
        });
        ops.push(BatchOp::Put {
            table: table_names[7].clone(),
            key: b"k_000600".to_vec(),
            value: encode_test_zm_row(600, "edited_t7_row"),
        });
        for i in 0..320_i64 {
            ops.push(BatchOp::Delete {
                table: table_names[8].clone(),
                key: format!("k_{i:06}").into_bytes(),
            });
        }
        let mut tx = store.begin_transaction()?;
        tx.stage(ops)?;
        store.commit(tx)?;

        let _ = store.compact_in_place()?;
        {
            let guard = store.inner.state.read().unwrap();
            assert_eq!(guard.segments.len(), 1);
            let seg = &guard.segments[0];
            assert!(seg.has_zonemaps());
            assert!(!seg.is_zonemaps_loaded());
            assert_eq!(seg.loaded_zonemap_table_count(), 0);
            assert!(!seg.tables.contains_key(&table_names[8]));
        }
        // Verify untouched pass-through tables AND edited merged tables all prune accurately!
        let (h0, s0) = scan_range(&store, &table_names[0], 100, 109)?;
        assert_eq!(h0, 10);
        assert!(s0 > 0);
        let (h1, s1) = scan_range(&store, &table_names[1], 500, 500)?;
        assert_eq!(h1, 1);
        assert!(s1 > 0);
        let (h7, s7) = scan_range(&store, &table_names[7], 600, 600)?;
        assert_eq!(h7, 1);
        assert!(s7 > 0);
        let (h9, s9) = scan_range(&store, &table_names[9], 290, 299)?;
        assert_eq!(h9, 10);
        assert_eq!(s9, skip_t9_before);

        // 4. Fast Path B (multi-segment disjoint pass-through wire concatenation):
        //    Append strictly higher disjoint keys for t0 & t2, then compact_in_place().
        store.bulk_put_sorted(vec![
            (table_names[0].clone(), make_table_rows(0, 1_000, 160)),
            (table_names[2].clone(), make_table_rows(2, 1_000, 160)),
        ])?;
        let _ = store.compact_in_place()?;
        {
            let guard = store.inner.state.read().unwrap();
            assert_eq!(guard.segments.len(), 1);
            assert!(guard.segments[0].has_zonemaps());
            assert!(!guard.segments[0].is_zonemaps_loaded());
        }
        // Both lower-segment range and upper-segment range must hit and prune cleanly!
        let (lo_hits_t0, lo_skip_t0) = scan_range(&store, &table_names[0], 50, 59)?;
        assert_eq!(lo_hits_t0, 10);
        assert!(lo_skip_t0 > 0);
        let (hi_hits_t0, hi_skip_t0) = scan_range(&store, &table_names[0], 1_100, 1_109)?;
        assert_eq!(hi_hits_t0, 10);
        assert!(hi_skip_t0 > 0);
        let (hi_hits_t2, hi_skip_t2) = scan_range(&store, &table_names[2], 1_050, 1_059)?;
        assert_eq!(hi_hits_t2, 10);
        assert!(hi_skip_t2 > 0);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn compact_in_place_compat_with_v081_zm_v1_v080_multi_table_v2_and_encrypted_reseal()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let t_a = ":tbl:default:alpha";
        let t_b = ":tbl:default:beta";
        let t_c = ":tbl:default:gamma";
        let make_rows = |start: i64, count: i64| -> Vec<(Vec<u8>, Vec<u8>)> {
            (start..start + count)
                .map(|i| {
                    (
                        format!("k_{i:06}").into_bytes(),
                        encode_test_zm_row(i, &format!("val_{i:06}_padding_0123456789abcdef")),
                    )
                })
                .collect()
        };

        // --- Part 1: Legacy v0.8.1/v0.8.2 SEG_FOOTER_V3 + ZM_V1 multi-table file ---
        let v081_path = dir.path().join("legacy_v081_zmv1.hpqldb");
        {
            let store =
                PackedStorage::open_unencrypted(&v081_path, 1 << 20, Durability::Normal, true)?;
            store.bulk_put_sorted(vec![
                (t_a.to_owned(), make_rows(0, 600)),
                (t_b.to_owned(), make_rows(0, 600)),
                (t_c.to_owned(), make_rows(0, 600)),
            ])?;
            let (db_id, cur_slot, cur_gen, next_seg_id, wal_end, cur_seq, seg_id, f_off, f_len) = {
                let g = store.inner.state.read().unwrap();
                let seg = &g.segments[0];
                (
                    g.db_id,
                    g.active_slot,
                    g.generation,
                    g.next_seg_id,
                    g.wal_end,
                    store.inner.commit_seq.load(Ordering::Acquire),
                    seg.id,
                    seg.footer_offset,
                    seg.footer_len,
                )
            };
            drop(store);

            // Rewrite out-of-line zone-map block into authentic v0.8.1/v0.8.2 ZM_V1 format.
            let file = OpenOptions::new().read(true).write(true).open(&v081_path)?;
            let bs = BackingStore::File {
                file,
                #[cfg(not(unix))]
                io_mu: Mutex::new(()),
            };
            let v3_raw = read_unsealed_record(&bs, None, f_off, f_len)?;
            let zm_off = u64::from_le_bytes(
                v3_raw[v3_raw.len() - 12..v3_raw.len() - 4]
                    .try_into()
                    .unwrap(),
            );
            let zm_len = u32::from_le_bytes(v3_raw[v3_raw.len() - 4..].try_into().unwrap());
            let zm_v2_raw = read_unsealed_record(&bs, None, zm_off, zm_len)?;
            assert!(zm_v2_raw.starts_with(ZONEMAP_BLOCK_V2_MAGIC));

            let slices = index_segment_zonemaps(&zm_v2_raw)?;
            let mut zm_v1 = Vec::new();
            encode_varint(slices.len(), &mut zm_v1);
            for (name, payload) in slices {
                encode_varint(name.len(), &mut zm_v1);
                zm_v1.extend_from_slice(name.as_bytes());
                zm_v1.extend_from_slice(payload);
            }
            assert!(!zm_v1.starts_with(ZONEMAP_BLOCK_V2_MAGIC));

            let new_zm_off = wal_end;
            let new_zm_sealed = seal_metadata_block(&zm_v1, new_zm_off, None)?;
            let new_zm_len = u32::try_from(new_zm_sealed.len()).unwrap();
            bs.write_all_at(new_zm_off, &new_zm_sealed)?;

            let mut new_v3_raw = v3_raw[..v3_raw.len() - 12].to_vec();
            new_v3_raw.extend_from_slice(&new_zm_off.to_le_bytes());
            new_v3_raw.extend_from_slice(&new_zm_len.to_le_bytes());
            let new_f_off = new_zm_off + u64::from(new_zm_len);
            let new_f_sealed = seal_metadata_block(&new_v3_raw, new_f_off, None)?;
            let new_f_len = u32::try_from(new_f_sealed.len()).unwrap();
            bs.write_all_at(new_f_off, &new_f_sealed)?;

            let manifest_off = new_f_off + u64::from(new_f_len);
            let mut manifest_raw = Vec::new();
            manifest_raw.extend_from_slice(b"\xffM3");
            encode_varint(1, &mut manifest_raw);
            manifest_raw.extend_from_slice(&seg_id.to_le_bytes());
            manifest_raw.extend_from_slice(&new_f_off.to_le_bytes());
            manifest_raw.extend_from_slice(&new_f_len.to_le_bytes());
            let manifest_sealed = seal_metadata_block(&manifest_raw, manifest_off, None)?;
            let manifest_len = u32::try_from(manifest_sealed.len()).unwrap();
            bs.write_all_at(manifest_off, &manifest_sealed)?;

            let new_end = manifest_off + u64::from(manifest_len);
            let next_slot = cur_slot ^ 1;
            let sb = Superblock {
                generation: cur_gen + 1,
                manifest_offset: manifest_off,
                manifest_len,
                next_seg_id,
                data_end: new_end,
                wal_start: new_end,
                commit_seq: cur_seq,
            };
            let sb_sealed = seal_superblock(&sb, &db_id, next_slot, HeaderFeatures::ZERO, None)?;
            bs.write_all_at(slot_offset(next_slot), &sb_sealed)?;
        }

        let db = PackedStorage::open_unencrypted(&v081_path, 1 << 20, Durability::Normal, false)?;
        {
            let g = db.inner.state.read().unwrap();
            assert!(!g.segments[0].is_zonemaps_loaded());
        }
        // Single-table pruned scan on ZM_V1 loads ONLY that 1 table (not all 3!).
        let mut hits = 0usize;
        let stats = db.walk_rows_pruned(
            RowScan {
                data: t_b,
                index: None,
                reverse: false,
            },
            &ZonePredicate::IntRange {
                col: 0,
                lo: Some((250, true)),
                hi: Some((259, true)),
            },
            &mut |_k, raw| {
                let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                if (250..=259).contains(&id) {
                    hits += 1;
                }
                Ok(true)
            },
        )?;
        assert_eq!(hits, 10);
        assert!(stats.blocks_skipped > 0);
        {
            let g = db.inner.state.read().unwrap();
            assert_eq!(g.segments[0].loaded_zonemap_table_count(), 1);
        }
        // Pass-through compaction (Fast Path A) preserves ZM_V1 cleanly with 0 loaded RAM.
        let _ = db.compact_in_place()?;
        {
            let g = db.inner.state.read().unwrap();
            assert!(!g.segments[0].is_zonemaps_loaded());
        }
        // Partial-edit compaction (Fast Path B) upgrades ZM_V1 -> ZM_V2 cleanly!
        let mut tx = db.begin_transaction()?;
        tx.stage(vec![BatchOp::Put {
            table: t_a.to_owned(),
            key: b"k_000999".to_vec(),
            value: encode_test_zm_row(999, "upgrade_trigger"),
        }])?;
        db.commit(tx)?;
        let _ = db.compact_in_place()?;
        {
            let g = db.inner.state.read().unwrap();
            let seg = &g.segments[0];
            assert!(!seg.is_zonemaps_loaded());
            let (zm_off, zm_len) = seg.out_of_line_zonemap_ref().expect("OutOfLine ZM");
            let zm_raw = read_unsealed_record(&g.store, None, zm_off, zm_len)?;
            assert!(zm_raw.starts_with(ZONEMAP_BLOCK_V2_MAGIC));
        }

        // --- Part 2: Encrypted whole-segment raw re-seal (Fast Path A) + partial edit (Fast Path B) ---
        let enc_path = dir.path().join("enc_reseal_zm.hpqldb");
        let key = MasterKey::from_bytes([0xA5; 32]);
        {
            let enc =
                PackedStorage::open_encrypted(&enc_path, &key, 1 << 20, Durability::Normal, true)?;
            enc.bulk_put_sorted(vec![
                (t_a.to_owned(), make_rows(0, 600)),
                (t_b.to_owned(), make_rows(0, 600)),
            ])?;
            // Fast Path A: encrypted clean no-op short-circuit + forced AEAD raw re-seal.
            assert!(!enc.compact_in_place()?);
            assert!(enc.compact_if_needed(CompactPolicy {
                force: true,
                ..CompactPolicy::default()
            })?);
            {
                let g = enc.inner.state.read().unwrap();
                assert!(!g.segments[0].is_zonemaps_loaded());
            }
            let mut enc_hits = 0usize;
            let enc_stats = enc.walk_rows_pruned(
                RowScan {
                    data: t_b,
                    index: None,
                    reverse: false,
                },
                &ZonePredicate::IntRange {
                    col: 0,
                    lo: Some((400, true)),
                    hi: Some((409, true)),
                },
                &mut |_k, raw| {
                    let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if (400..=409).contains(&id) {
                        enc_hits += 1;
                    }
                    Ok(true)
                },
            )?;
            assert_eq!(enc_hits, 10);
            assert!(enc_stats.blocks_skipped > 0);
            {
                let g = enc.inner.state.read().unwrap();
                assert_eq!(g.segments[0].loaded_zonemap_table_count(), 1);
            }

            // Fast Path B: encrypted partial-edit splice.
            let mut tx = enc.begin_transaction()?;
            tx.stage(vec![BatchOp::Put {
                table: t_a.to_owned(),
                key: b"k_000888".to_vec(),
                value: encode_test_zm_row(888, "enc_edit"),
            }])?;
            enc.commit(tx)?;
            let _ = enc.compact_in_place()?;
        }
        let enc_ro = PackedStorage::open_encrypted_read_only(&enc_path, &key, 1 << 20)?;
        {
            let g = enc_ro.inner.state.read().unwrap();
            assert!(!g.segments[0].is_zonemaps_loaded());
        }
        let mut h_a = 0usize;
        let s_a = enc_ro.walk_rows_pruned(
            RowScan {
                data: t_a,
                index: None,
                reverse: false,
            },
            &ZonePredicate::int_eq(0, 888),
            &mut |_k, raw| {
                let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                if id == 888 {
                    h_a += 1;
                }
                Ok(true)
            },
        )?;
        assert_eq!(h_a, 1);
        assert!(s_a.blocks_skipped > 0);
        let mut h_b = 0usize;
        let s_b = enc_ro.walk_rows_pruned(
            RowScan {
                data: t_b,
                index: None,
                reverse: false,
            },
            &ZonePredicate::IntRange {
                col: 0,
                lo: Some((100, true)),
                hi: Some((109, true)),
            },
            &mut |_k, raw| {
                let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                if (100..=109).contains(&id) {
                    h_b += 1;
                }
                Ok(true)
            },
        )?;
        assert_eq!(h_b, 10);
        assert!(s_b.blocks_skipped > 0);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clean_compact_noop_o1_truncate_storage_stats_policy_and_streaming_reseal()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("clean_compact_stats.hpqldb");
        let table = ":tbl:default:records";
        let make_rows = |start: i64, count: i64| -> Vec<(Vec<u8>, Vec<u8>)> {
            (start..start + count)
                .map(|i| {
                    (
                        format!("k_{i:06}").into_bytes(),
                        encode_test_zm_row(i, &format!("record_payload_{i:06}_abcdefghijkl")),
                    )
                })
                .collect()
        };

        // 1. Clean single-segment DB: `compact_in_place()` short-circuits in O(1) with 0 temp
        //    files, unchanged `file_epoch`/inode, and warm `BlockCache` preserved.
        {
            let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;
            store.bulk_put_sorted(vec![(table.to_owned(), make_rows(0, 600))])?;

            let stats = store.storage_stats()?;
            assert_eq!(stats.segment_count, 1);
            assert_eq!(stats.file_bytes, stats.live_bytes);
            assert_eq!(stats.dead_bytes, 0);
            assert!(stats.dead_ratio().abs() < f64::EPSILON);
            assert_eq!(stats.wal_bytes, 0);
            assert_eq!(stats.mem_bytes, 0);
            assert_eq!(stats.tombstone_tables, 0);
            assert!(stats.zonemap_bytes > 0);
            assert!(!stats.needs_format_upgrade);

            // Warm BlockCache with a point lookup.
            assert!(store.get(table, b"k_000010")?.is_some());
            let (epoch_before, blk0_off) = {
                let g = store.inner.state.read().unwrap();
                let off = g.segments[0].tables[table].block_ref(0).offset;
                (g.file_epoch, off)
            };
            assert!(store.inner.cache.get(epoch_before, blk0_off).is_some());
            #[cfg(unix)]
            let ino_before = std::fs::metadata(&path)?.ino();

            let t0 = std::time::Instant::now();
            assert!(
                !store.compact_in_place()?,
                "already-clean DB must short-circuit and return Ok(false)"
            );
            assert!(
                t0.elapsed() < std::time::Duration::from_millis(50),
                "clean no-op compact took unexpectedly long: {:?}",
                t0.elapsed()
            );
            assert!(!sibling_temp_path(&path).exists());
            assert_eq!(store.inner.state.read().unwrap().file_epoch, epoch_before);
            #[cfg(unix)]
            assert_eq!(std::fs::metadata(&path)?.ino(), ino_before);
            assert!(
                store.inner.cache.get(epoch_before, blk0_off).is_some(),
                "clean no-op compact must NOT evict BlockCache"
            );

            // 2. Trailing WAL preallocation slack only (`wal_end == live_bytes && file_len > live_bytes`):
            //    `compact_in_place()` truncates in O(1) (`Ok(true)`) without rewriting or evicting cache!
            let slack: u64 = 256 * 1024;
            {
                let g = store.inner.state.read().unwrap();
                g.store.set_len(stats.live_bytes + slack)?;
            }
            let slack_stats = store.storage_stats()?;
            assert_eq!(slack_stats.dead_bytes, slack);
            assert!(slack_stats.dead_ratio() > 0.0);
            assert!(
                store.compact_in_place()?,
                "trailing-slack O(1) truncate must return Ok(true)"
            );
            assert_eq!(store.inner.state.read().unwrap().file_epoch, epoch_before);
            #[cfg(unix)]
            assert_eq!(std::fs::metadata(&path)?.ino(), ino_before);
            assert!(
                store.inner.cache.get(epoch_before, blk0_off).is_some(),
                "O(1) trailing truncate must NOT evict BlockCache"
            );
            let post_trunc = store.storage_stats()?;
            assert_eq!(post_trunc.dead_bytes, 0);
            assert_eq!(post_trunc.file_bytes, post_trunc.live_bytes);
        }

        // 3. Reopening an existing SEG_FOOTER_V3 DB with `zone_maps(false)` must report
        //    `needs_format_upgrade == true` and rewrite on `compact_in_place()` to strip zone maps.
        {
            let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, false)?;
            store.set_zone_maps_enabled(false);
            let stats = store.storage_stats()?;
            assert!(stats.needs_format_upgrade);
            assert!(stats.zonemap_bytes > 0);
            let epoch_before = store.inner.state.read().unwrap().file_epoch;
            assert!(store.compact_in_place()?);
            assert_eq!(
                store.inner.state.read().unwrap().file_epoch,
                epoch_before + 1
            );
            let after = store.storage_stats()?;
            assert!(!after.needs_format_upgrade);
            assert_eq!(after.zonemap_bytes, 0);
            assert_eq!(after.dead_bytes, 0);
            {
                let g = store.inner.state.read().unwrap();
                let seg = &g.segments[0];
                let footer =
                    read_unsealed_record(&g.store, None, seg.footer_offset, seg.footer_len)?;
                assert!(footer.starts_with(b"\xffS1"));
            }
            // Second compact is now a clean no-op!
            assert!(!store.compact_in_place()?);
        }

        // 4. Reopening that SEG_FOOTER_V1 DB with default `zone_maps(true)` must report
        //    `needs_format_upgrade == true` and upgrade to SEG_FOOTER_V3 with built zone maps.
        {
            let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, false)?;
            let stats = store.storage_stats()?;
            assert!(stats.needs_format_upgrade);
            assert_eq!(stats.zonemap_bytes, 0);
            assert!(store.compact_if_needed(CompactPolicy {
                min_dead_bytes: None,
                min_dead_ratio: None,
                max_segments: None,
                min_wal_bytes: None,
                reclaim_tombstones: false,
                upgrade_format: true,
                force: false,
            })?);
            let after = store.storage_stats()?;
            assert!(!after.needs_format_upgrade);
            assert!(after.zonemap_bytes > 0);
            assert_eq!(after.dead_bytes, 0);
            let mut hits = 0usize;
            let ps = store.walk_rows_pruned(
                RowScan {
                    data: table,
                    index: None,
                    reverse: false,
                },
                &ZonePredicate::IntRange {
                    col: 0,
                    lo: Some((200, true)),
                    hi: Some((209, true)),
                },
                &mut |_k, raw| {
                    let id = i64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if (200..=209).contains(&id) {
                        hits += 1;
                    }
                    Ok(true)
                },
            )?;
            assert_eq!(hits, 10);
            assert!(ps.blocks_skipped > 0);
            assert!(!store.compact_in_place()?);
        }

        // 5. Unencrypted chunked `> 64 KiB` streaming `reseal_raw_record()` (3 * 64 KiB chunks)
        //    must verify CRC, stream in fixed 64 KiB chunks, re-seal at new offset, and reject bit flips.
        {
            let mut payload = vec![0u8; 192 * 1024 + 137];
            let mut st = 0x1357_9BDF_2468_ACE0_u64;
            for b in &mut payload {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                *b = (st & 0xff) as u8;
            }
            let src_store = BackingStore::Memory(RwLock::new(Vec::new()));
            let dst_store = BackingStore::Memory(RwLock::new(Vec::new()));
            let old_off = DATA_START_OFFSET;
            let new_off = DATA_START_OFFSET + 4_096;
            let sealed = seal_raw_uncompressed(&payload, old_off, None)?;
            assert!(sealed.len() > RESEAL_STREAM_CHUNK_BYTES * 2);
            src_store.write_all_at(old_off, &sealed)?;

            let resealed_len = reseal_raw_record(
                &src_store,
                &dst_store,
                None,
                old_off,
                u32::try_from(sealed.len()).unwrap(),
                new_off,
            )?;
            assert_eq!(resealed_len as usize, sealed.len());
            let decoded = read_unsealed_record(&dst_store, None, new_off, resealed_len)?;
            assert_eq!(decoded, payload);

            // Flip 1 bit deep in the 3rd chunk (byte 150_000) -> must fail closed with Corrupt.
            let mut corrupt = sealed;
            corrupt[150_000] ^= 0x01;
            src_store.write_all_at(old_off, &corrupt)?;
            assert!(matches!(
                reseal_raw_record(
                    &src_store,
                    &dst_store,
                    None,
                    old_off,
                    u32::try_from(corrupt.len()).unwrap(),
                    new_off,
                ),
                Err(HpqlError::Corrupt(_))
            ));
        }

        Ok(())
    }

    #[test]
    fn contiguous64_block_directory_roundtrips_above_4gib_and_matches_streaming_footer()
    -> Result<(), Box<dyn std::error::Error>> {
        use segment::{BlockDirectory, decode_segment_footer};

        // 1. Span > 4 GiB (100 contiguous blocks * 64 MiB = 6.4 GiB) -> Contiguous64 (`dir_kind=0x02`).
        let base = DATA_START_OFFSET;
        let blk_len: u32 = 64 * 1024 * 1024;
        let n_blocks = 100usize;
        let mut offsets = Vec::with_capacity(n_blocks);
        let mut lens = Vec::with_capacity(n_blocks);
        let mut kb = KeyIndexBuilder::with_capacity(n_blocks);
        let mut cur = base;
        for i in 0..n_blocks {
            offsets.push(cur);
            lens.push(blk_len);
            kb.push(format!("key_{i:06}").as_bytes());
            cur += u64::from(blk_len);
        }
        let dir = BlockDirectory::from_vecs(offsets.clone(), lens.clone());
        assert!(
            matches!(dir, BlockDirectory::Contiguous64 { .. }),
            "expected Contiguous64 for >4 GiB contiguous span, got {dir:?}"
        );
        assert_eq!(dir.len(), n_blocks);
        assert_eq!(
            dir.total_sealed_bytes(),
            u64::from(blk_len) * (n_blocks as u64)
        );
        for i in [0, 1, 31, 32, 33, 63, 64, 99] {
            let r = dir.get(i);
            assert_eq!(r.offset, offsets[i]);
            assert_eq!(r.len, lens[i]);
        }

        let mut tables = HashMap::new();
        tables.insert(
            ":tbl:default:huge_json".to_owned(),
            TableSegment::from_key_index(
                kb.finish(b"key_000099_z"),
                offsets.clone(),
                lens.clone(),
                BloomFilter::with_capacity(128),
                100,
                false,
            ),
        );
        let seg = Segment::new(7, tables);
        let encoded = encode_segment_footer(&seg, None);
        let mut streamed = Vec::new();
        stream_segment_footer(&seg, None, &mut |chunk| {
            streamed.extend_from_slice(chunk);
            Ok(())
        })?;
        assert_eq!(
            encoded, streamed,
            "stream_segment_footer must be byte-identical to encode_segment_footer"
        );

        let decoded = decode_segment_footer(&encoded, 7, DATA_START_OFFSET, 128)?;
        let dtbl = &decoded.tables[":tbl:default:huge_json"];
        assert!(matches!(dtbl.blocks, BlockDirectory::Contiguous64 { .. }));
        assert_eq!(dtbl.num_blocks(), n_blocks);
        for i in [0, 15, 31, 32, 64, 99] {
            let r = dtbl.block_ref(i);
            assert_eq!(r.offset, offsets[i]);
            assert_eq!(r.len, lens[i]);
        }

        // 2. Span <= 4 GiB must continue emitting `Contiguous` (`dir_kind = 0x01`) for backward compat.
        let small_dir = BlockDirectory::from_vecs(vec![base, base + 4096], vec![4096, 8192]);
        assert!(matches!(small_dir, BlockDirectory::Contiguous { .. }));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn streaming_crc_zonemap_splice_and_footer_roundtrip_and_reject_bitflip()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stream_meta_src.hpqldb");
        let t_pass = ":tbl:default:pass_tbl";
        let t_enc = ":tbl:default:enc_tbl";
        let make_rows = |start: i64, count: i64| -> Vec<(Vec<u8>, Vec<u8>)> {
            (start..start + count)
                .map(|i| {
                    (
                        format!("k_{i:06}").into_bytes(),
                        encode_test_zm_row(i, &format!("payload_{i:06}_{}", "x".repeat(400))),
                    )
                })
                .collect()
        };

        let store = PackedStorage::open_unencrypted(&path, 0, Durability::None, true)?;
        // Produce 3 disjoint segments with enough blocks that spliced ZM_V2 + footer exceed
        // 64 KiB when streamed, exercising multi-chunk flush + header CRC32C patching.
        store.set_bulk_defer_manifest(true);
        store.bulk_put_sorted(vec![(t_pass.to_owned(), make_rows(0, 1_500))])?;
        store.bulk_put_sorted(vec![(t_pass.to_owned(), make_rows(1_500, 1_500))])?;
        store.bulk_put_sorted(vec![(t_pass.to_owned(), make_rows(3_000, 1_500))])?;
        store.publish_deferred_manifest_with_auto_compact(false)?;
        assert_eq!(store.segment_count(), 3);

        let (old_store, old_segs) = {
            let g = store.inner.state.read().unwrap();
            (Arc::clone(&g.store), Arc::clone(&g.segments))
        };
        let mut total_blocks = 0usize;
        let mut pass_srcs = Vec::new();
        let mut kb = KeyIndexBuilder::new();
        let mut offs = Vec::new();
        let mut lens = Vec::new();
        let mut fake_off = DATA_START_OFFSET;
        for (si, seg) in old_segs.iter().enumerate() {
            let tbl = &seg.tables[t_pass];
            pass_srcs.push((si, tbl.num_blocks()));
            for _ in 0..tbl.num_blocks() {
                kb.push(format!("p_{total_blocks:06}").as_bytes());
                offs.push(fake_off);
                lens.push(4096);
                fake_off += 4096;
                total_blocks += 1;
            }
        }
        // Build an Encoded table with 256 blocks using StreamingTableZoneMapEncoder.
        let mut enc_zm = StreamingTableZoneMapEncoder::new();
        let mut zb = BlockZoneMapBuilder::new();
        let mut ekb = KeyIndexBuilder::new();
        let mut eoffs = Vec::new();
        let mut elens = Vec::new();
        for bi in 0..256_i64 {
            let row = encode_test_zm_row(bi * 10, &format!("enc_{bi:04}"));
            zb.observe_entry(Some(&row));
            zb.finish_into_stream(&mut enc_zm);
            ekb.push(format!("e_{bi:06}").as_bytes());
            eoffs.push(fake_off);
            elens.push(4096);
            fake_off += 4096;
        }
        let (enc_blocks, enc_body) = enc_zm.finish_parts();

        let mut new_tables = HashMap::new();
        new_tables.insert(
            t_pass.to_owned(),
            TableSegment::from_key_index(
                kb.finish(b"p_z"),
                offs,
                lens,
                BloomFilter::with_capacity(total_blocks),
                4_500,
                false,
            ),
        );
        new_tables.insert(
            t_enc.to_owned(),
            TableSegment::from_key_index(
                ekb.finish(b"e_z"),
                eoffs,
                elens,
                BloomFilter::with_capacity(256),
                256,
                false,
            ),
        );

        let mut seg_stream = Segment::new(10, new_tables.clone());
        let mut seg_comp = Segment::new(10, new_tables);

        let mut zms_stream = HashMap::new();
        zms_stream.insert(
            t_pass.to_owned(),
            CompactTableZoneMaps::PassThrough(pass_srcs.clone()),
        );
        zms_stream.insert(
            t_enc.to_owned(),
            CompactTableZoneMaps::Encoded {
                num_blocks: enc_blocks,
                body: enc_body.clone(),
            },
        );
        let mut zms_comp = HashMap::new();
        zms_comp.insert(
            t_pass.to_owned(),
            CompactTableZoneMaps::PassThrough(pass_srcs),
        );
        zms_comp.insert(
            t_enc.to_owned(),
            CompactTableZoneMaps::Encoded {
                num_blocks: enc_blocks,
                body: enc_body,
            },
        );

        let dst_stream = BackingStore::Memory(RwLock::new(Vec::new()));
        let dst_comp = BackingStore::Memory(RwLock::new(Vec::new()));
        let start = DATA_START_OFFSET;
        let after_zm_stream = splice_and_write_compacted_zonemaps_with_threshold(
            &old_store,
            &dst_stream,
            None,
            &old_segs,
            &mut seg_stream,
            zms_stream,
            start,
            1, // force streaming FLAG_RAW path
        )?;
        let _after_zm_comp = splice_and_write_compacted_zonemaps_with_threshold(
            &old_store,
            &dst_comp,
            None,
            &old_segs,
            &mut seg_comp,
            zms_comp,
            start,
            usize::MAX, // force LZ4 compressed path
        )?;

        let (s_off, s_len) = seg_stream.out_of_line_zonemap_ref().expect("stream zm");
        let (c_off, c_len) = seg_comp.out_of_line_zonemap_ref().expect("comp zm");
        // Verify streaming wrote FLAG_RAW (0x00) and decoded bytes match compressed path identically.
        let mut first_byte = [0u8; 1];
        dst_stream.read_exact_at(s_off, &mut first_byte)?;
        assert_eq!(
            first_byte[0], 0x00,
            "streaming metadata must write FLAG_RAW"
        );
        let raw_stream = read_unsealed_record(&dst_stream, None, s_off, s_len)?;
        let raw_comp = read_unsealed_record(&dst_comp, None, c_off, c_len)?;
        assert_eq!(raw_stream, raw_comp);
        assert!(raw_stream.starts_with(ZONEMAP_BLOCK_V2_MAGIC));

        // Stream footer as well and verify bit-for-bit parity with encoded footer + bit-flip detection.
        let _after_f_stream = write_segment_footer_with_threshold(
            &dst_stream,
            None,
            after_zm_stream,
            &mut seg_stream,
            1, // force streaming footer
        )?;
        let footer_raw = read_unsealed_record(
            &dst_stream,
            None,
            seg_stream.footer_offset,
            seg_stream.footer_len,
        )?;
        let expected_footer =
            encode_segment_footer(&seg_stream, seg_stream.out_of_line_zonemap_ref());
        assert_eq!(footer_raw, expected_footer);

        // Bit-flip inside streamed zone-map payload must fail closed with Corrupt.
        let flip_pos = s_off + u64::from(s_len / 2);
        let mut b = [0u8; 1];
        dst_stream.read_exact_at(flip_pos, &mut b)?;
        b[0] ^= 0x80;
        dst_stream.write_all_at(flip_pos, &b)?;
        assert!(matches!(
            read_unsealed_record(&dst_stream, None, s_off, s_len),
            Err(HpqlError::Corrupt(_))
        ));
        Ok(())
    }

    #[test]
    fn compact_policy_scales_without_thrashing_30gib_databases() {
        let gib = 1024_u64 * 1024 * 1024;
        let mib = 1024_u64 * 1024;
        let default_pol = CompactPolicy::default();

        // 15 GiB DB with 4 MiB dead bytes (0.026% dead ratio), 3 segments, 4 MiB WAL:
        // default policy MUST NOT trigger a 3,750x rewrite.
        let large_small_churn = StorageStats {
            file_bytes: 15 * gib,
            live_bytes: 15 * gib - 4 * mib,
            dead_bytes: 4 * mib,
            wal_bytes: 4 * mib,
            mem_bytes: 4 * 1024 * 1024,
            segment_count: 3,
            tombstone_tables: 0,
            zonemap_bytes: 100 * mib,
            needs_format_upgrade: false,
        };
        assert!(!default_pol.should_compact(&large_small_churn));

        // Same 15 GiB DB once dead bytes reach 20% (3 GiB): MUST trigger (<= 5x WA).
        let large_20pct_dead = StorageStats {
            dead_bytes: 3 * gib,
            live_bytes: 12 * gib,
            ..large_small_churn
        };
        assert!(default_pol.should_compact(&large_20pct_dead));

        // Small 1 MiB DB with 300 KiB dead (30% ratio, < 4 MiB floor): skipped (no thrashing).
        let tiny_high_ratio = StorageStats {
            file_bytes: mib,
            live_bytes: 700 * 1024,
            dead_bytes: 300 * 1024,
            wal_bytes: 0,
            mem_bytes: 0,
            segment_count: 2,
            tombstone_tables: 0,
            zonemap_bytes: 4096,
            needs_format_upgrade: false,
        };
        assert!(!default_pol.should_compact(&tiny_high_ratio));

        // Single-threshold policies still work independently when the paired field is `None`.
        let ratio_only = CompactPolicy {
            min_dead_bytes: None,
            min_dead_ratio: Some(0.20),
            max_segments: None,
            min_wal_bytes: None,
            reclaim_tombstones: false,
            upgrade_format: false,
            force: false,
        };
        assert!(ratio_only.should_compact(&tiny_high_ratio));

        let bytes_only = CompactPolicy {
            min_dead_bytes: Some(4 * mib),
            min_dead_ratio: None,
            max_segments: None,
            min_wal_bytes: None,
            reclaim_tombstones: false,
            upgrade_format: false,
            force: false,
        };
        assert!(bytes_only.should_compact(&large_small_churn));
    }

    #[test]
    fn header_features_zero_clears_stale_bytes_and_auth_header_blocks_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. `ZERO.encode_into_header` must clear any stale `HPQLFT01` block and trailing bytes.
        let mut hdr = vec![0xEEu8; 4096];
        let nonzero = HeaderFeatures {
            compat: HeaderFeatures::COMPAT_SHUFFLE_LZ4,
            ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
            incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                | HeaderFeatures::INCOMPAT_AUTH_HEADER,
        };
        nonzero.encode_into_header(&mut hdr);
        assert_eq!(HeaderFeatures::decode_from_header(&hdr)?, nonzero);
        HeaderFeatures::ZERO.encode_into_header(&mut hdr);
        assert!(hdr[FEATURE_BLOCK_OFFSET..].iter().all(|&b| b == 0));
        assert_eq!(
            HeaderFeatures::decode_from_header(&hdr)?,
            HeaderFeatures::ZERO
        );

        // 2. For both plain (`HPQLPK1`) and encrypted (`HPQLPKE1`), `INCOMPAT_AUTH_HEADER`
        //    binds all 12 feature bytes into superblock authentication (CRC32C / AEAD AAD).
        let dir = tempfile::tempdir()?;
        let key = MasterKey::generate();
        for encrypted in [false, true] {
            let path = dir.path().join(if encrypted {
                "auth_enc.hpqldb"
            } else {
                "auth_plain.hpqldb"
            });
            {
                let store = if encrypted {
                    PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::Full, true)?
                } else {
                    PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, true)?
                };
                store.put("items", b"k1", b"v1")?;
                store.ensure_header_features(HeaderFeatures {
                    compat: 0,
                    ro_compat: 0,
                    incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
                })?;
                let expected = HeaderFeatures {
                    compat: 0,
                    ro_compat: 0,
                    incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                        | HeaderFeatures::INCOMPAT_AUTH_HEADER,
                };
                assert_eq!(store.header_features(), expected);
                store.put("items", b"k2", b"v2")?;
            }

            let open_mode = |ro: bool| {
                if encrypted {
                    if ro {
                        PackedStorage::open_encrypted_read_only(&path, &key, 1 << 20)
                    } else {
                        PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::Full, false)
                    }
                } else if ro {
                    PackedStorage::open_unencrypted_read_only(&path, 1 << 20)
                } else {
                    PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, false)
                }
            };

            // Legitimate reopen succeeds on both RO and RW.
            {
                let ro = open_mode(true)?;
                assert_eq!(ro.get("items", b"k1")?.as_deref(), Some(b"v1".as_slice()));
                assert_eq!(ro.get("items", b"k2")?.as_deref(), Some(b"v2".as_slice()));
                assert!(ro.header_features().auth_header());
                assert_ne!(
                    ro.header_features().incompat & HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
                    0
                );
            }
            let clean = std::fs::read(&path)?;

            // Attack A: strip bytes 28..52 to all zeros -> superblock auth MUST fail closed!
            let mut stripped = clean.clone();
            stripped[FEATURE_BLOCK_OFFSET..FEATURE_BLOCK_END].fill(0);
            std::fs::write(&path, &stripped)?;
            assert!(open_mode(true).is_err(), "stripped header opened RO");
            assert!(open_mode(false).is_err(), "stripped header opened RW");

            // Attack B: rewrite `HPQLFT01` with valid CRC32 but clearing `INCOMPAT_AUTH_HEADER`!
            let mut cleared_auth = clean.clone();
            HeaderFeatures {
                compat: 0,
                ro_compat: 0,
                incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
            }
            .encode_into_header(&mut cleared_auth[..4096]);
            std::fs::write(&path, &cleared_auth)?;
            assert!(open_mode(true).is_err(), "cleared auth bit opened RO");
            assert!(open_mode(false).is_err(), "cleared auth bit opened RW");

            // Attack C: mutate `compat` with valid CRC32 while keeping `INCOMPAT_AUTH_HEADER`!
            let mut mutated_compat = clean.clone();
            HeaderFeatures {
                compat: 0x0000_0040,
                ro_compat: 0,
                incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                    | HeaderFeatures::INCOMPAT_AUTH_HEADER,
            }
            .encode_into_header(&mut mutated_compat[..4096]);
            std::fs::write(&path, &mutated_compat)?;
            assert!(open_mode(true).is_err(), "mutated compat opened RO");
            assert!(open_mode(false).is_err(), "mutated compat opened RW");

            // Restore clean image and confirm recovery still works.
            std::fs::write(&path, &clean)?;
            let rw = open_mode(false)?;
            assert_eq!(rw.get("items", b"k2")?.as_deref(), Some(b"v2".as_slice()));
        }
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn refresh_snapshot_enforces_in_place_feature_upgrades_and_prefix_diff_detects_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key = MasterKey::generate();
        for encrypted in [false, true] {
            let path = dir.path().join(if encrypted {
                "refresh_feat_enc.hpqldb"
            } else {
                "refresh_feat_plain.hpqldb"
            });
            let rw = if encrypted {
                PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::Full, true)?
            } else {
                PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, true)?
            };
            rw.put("items", b"k1", b"v1")?;

            let ro = if encrypted {
                PackedStorage::open_encrypted_read_only(&path, &key, 1 << 20)?
            } else {
                PackedStorage::open_unencrypted_read_only(&path, 1 << 20)?
            };
            assert_eq!(ro.header_features(), HeaderFeatures::ZERO);

            // 1. Same-inode RO_COMPAT upgrade (Case B) propagates to `ro.header_features()`.
            rw.ensure_header_features(HeaderFeatures {
                compat: 0,
                ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                incompat: 0,
            })?;
            assert!(ro.refresh_snapshot()?);
            assert_eq!(
                ro.header_features().ro_compat,
                HeaderFeatures::RO_COMPAT_SCHEMA_META
            );

            // 2. Incremental WAL tail replay preserves updated `features`.
            rw.put("items", b"k2", b"v2")?;
            assert!(ro.refresh_snapshot()?);
            assert_eq!(ro.get("items", b"k2")?.as_deref(), Some(b"v2".as_slice()));
            assert_eq!(
                ro.header_features().ro_compat,
                HeaderFeatures::RO_COMPAT_SCHEMA_META
            );

            // 3. Same-inode Case A upgrade (`INCOMPAT_CATALOG_SEMANTICS | INCOMPAT_AUTH_HEADER`)
            //    advances superblock and refreshes cleanly on concurrent RO handle.
            rw.ensure_header_features(HeaderFeatures {
                compat: 0,
                ro_compat: 0,
                incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
            })?;
            rw.put("items", b"k3", b"v3")?;
            assert!(ro.refresh_snapshot()?);
            assert_eq!(ro.get("items", b"k3")?.as_deref(), Some(b"v3".as_slice()));
            assert!(ro.header_features().auth_header());
            assert_ne!(
                ro.header_features().incompat & HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS,
                0
            );

            // 4. Verify `stores_differ_at_prefix` (non-Unix atomic-rename replacement detector).
            let old_store = {
                let g = ro.inner.state.read().unwrap();
                Arc::clone(&g.store)
            };
            let same_probe = BackingStore::File {
                file: open_read_only_file(&path)?,
                #[cfg(not(unix))]
                io_mu: Mutex::new(()),
            };
            assert!(
                !PackedStorage::stores_differ_at_prefix(&old_store, &same_probe),
                "identical file must not report prefix diff"
            );
            rw.compact_in_place()?;
            let replaced_probe = BackingStore::File {
                file: open_read_only_file(&path)?,
                #[cfg(not(unix))]
                io_mu: Mutex::new(()),
            };
            assert!(
                PackedStorage::stores_differ_at_prefix(&old_store, &replaced_probe),
                "compacted replacement must report prefix diff"
            );
            assert!(ro.refresh_snapshot()?);
            assert_eq!(ro.get("items", b"k3")?.as_deref(), Some(b"v3".as_slice()));

            // Drop writer before raw-disk tampering on the same inode.
            drop(rw);
            let clean = std::fs::read(&path)?;

            // 5. Same-inode unknown `incompat` upgrade MUST fail closed on `refresh_snapshot`!
            let mut future_incompat = clean.clone();
            HeaderFeatures {
                compat: 0,
                ro_compat: HeaderFeatures::RO_COMPAT_SCHEMA_META,
                incompat: HeaderFeatures::INCOMPAT_CATALOG_SEMANTICS
                    | HeaderFeatures::INCOMPAT_AUTH_HEADER
                    | 0x0000_0080,
            }
            .encode_into_header(&mut future_incompat[..4096]);
            std::fs::write(&path, &future_incompat)?;
            let err = ro.refresh_snapshot().unwrap_err();
            assert!(
                matches!(err, HpqlError::Storage(_))
                    && err.to_string().contains("unsupported incompatible"),
                "expected incompatible feature rejection, got: {err}"
            );

            // 6. Same-inode `HPQLFT01` strip MUST fail closed on `refresh_snapshot`!
            let mut stripped = clean.clone();
            stripped[FEATURE_BLOCK_OFFSET..FEATURE_BLOCK_END].fill(0);
            std::fs::write(&path, &stripped)?;
            assert!(
                ro.refresh_snapshot().is_err(),
                "same-inode stripped HPQLFT01 must fail closed"
            );
        }
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn replay_wal_fails_closed_on_future_magic_and_unknown_compression_flags()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let key = MasterKey::generate();
        for encrypted in [false, true] {
            let path = dir.path().join(if encrypted {
                "wal_future_enc.hpqldb"
            } else {
                "wal_future_plain.hpqldb"
            });
            let (db_id, base_end, cipher) = {
                let store = if encrypted {
                    PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::Full, true)?
                } else {
                    PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, true)?
                };
                store.put("items", b"k1", b"v1")?;
                let g = store.inner.state.read().unwrap();
                let db_id = g.db_id;
                let wal_end = g.wal_end;
                let cipher = encrypted.then(|| {
                    KeySource::Key(&key)
                        .resolve_ciphers(db_id)
                        .unwrap()
                        .unwrap()
                        .0
                });
                (db_id, wal_end, cipher)
            };
            let _ = db_id;
            let clean = std::fs::read(&path)?;
            assert_eq!(clean.len() as u64, base_end);

            let open_mode = |ro: bool| {
                if encrypted {
                    if ro {
                        PackedStorage::open_encrypted_read_only(&path, &key, 1 << 20)
                    } else {
                        PackedStorage::open_encrypted(&path, &key, 1 << 20, Durability::Full, false)
                    }
                } else if ro {
                    PackedStorage::open_unencrypted_read_only(&path, 1 << 20)
                } else {
                    PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Full, false)
                }
            };

            // Case 1: future WAL magic `HPW3` with contiguous seq=2 and authenticated payload.
            {
                let payload_off = base_end + 16;
                let sealed =
                    seal_metadata_block(b"future-wal-v3-ops", payload_off, cipher.as_ref())?;
                let mut mutated = clean.clone();
                mutated.extend_from_slice(b"HPW3");
                mutated.extend_from_slice(&u32::try_from(sealed.len()).unwrap().to_le_bytes());
                mutated.extend_from_slice(&2u64.to_le_bytes());
                mutated.extend_from_slice(&sealed);
                let expected_len = mutated.len() as u64;
                std::fs::write(&path, &mutated)?;

                let read_only_err = open_mode(true).unwrap_err();
                assert!(
                    matches!(read_only_err, HpqlError::Storage(_)),
                    "RO must reject HPW3 fail-closed, got: {read_only_err}"
                );
                let read_write_err = open_mode(false).unwrap_err();
                assert!(
                    matches!(read_write_err, HpqlError::Storage(_)),
                    "RW must reject HPW3 fail-closed, got: {read_write_err}"
                );
                assert_eq!(
                    std::fs::metadata(&path)?.len(),
                    expected_len,
                    "RW open MUST NOT truncate unrecognized HPW3 WAL frame!"
                );
            }

            // Case 2: authenticated `HPW2` WAL frame carrying unsupported compression flag 0x04.
            {
                let payload_off = base_end + 16;
                let raw_body = b"future-zstd-compressed-ops";
                let unknown_flag = 0x04u8;
                let sealed = if let Some(ref c) = cipher {
                    let mut plain = Vec::with_capacity(1 + raw_body.len());
                    plain.push(unknown_flag);
                    plain.extend_from_slice(raw_body);
                    c.encrypt_page(payload_off, &plain)?
                } else {
                    let mut hasher = crc32fast::Hasher::new();
                    hasher.update(&[unknown_flag]);
                    hasher.update(&payload_off.to_le_bytes());
                    hasher.update(raw_body);
                    let mut out = Vec::with_capacity(5 + raw_body.len());
                    out.push(unknown_flag);
                    out.extend_from_slice(&hasher.finalize().to_le_bytes());
                    out.extend_from_slice(raw_body);
                    out
                };
                let mut mutated = clean.clone();
                mutated.extend_from_slice(WAL_MAGIC_V2);
                mutated.extend_from_slice(&u32::try_from(sealed.len()).unwrap().to_le_bytes());
                mutated.extend_from_slice(&2u64.to_le_bytes());
                mutated.extend_from_slice(&sealed);
                let expected_len = mutated.len() as u64;
                std::fs::write(&path, &mutated)?;

                let read_only_err = open_mode(true).unwrap_err();
                assert!(
                    matches!(read_only_err, HpqlError::Storage(_))
                        && read_only_err
                            .to_string()
                            .contains("unsupported record compression flags"),
                    "RO must fail closed on unknown WAL compression flag, got: {read_only_err}"
                );
                let read_write_err = open_mode(false).unwrap_err();
                assert!(
                    matches!(read_write_err, HpqlError::Storage(_))
                        && read_write_err
                            .to_string()
                            .contains("unsupported record compression flags"),
                    "RW must fail closed on unknown WAL compression flag, got: {read_write_err}"
                );
                assert_eq!(
                    std::fs::metadata(&path)?.len(),
                    expected_len,
                    "RW open MUST NOT truncate authenticated unknown-flag WAL frame!"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn shuffle_lz4_sets_compat_feature_and_stale_header_triggers_needs_format_upgrade()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("shuffle_compat.hpqldb");

        // Write structured 4-byte-aligned `:tbl:` rows that strongly favor `FLAG_SHUFFLE_LZ4`.
        let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;
        let mut flat = crate::FlatKvTable::new();
        for i in 0..1500_u32 {
            let k = format!("{i:08}").into_bytes();
            let mut v = Vec::with_capacity(64);
            for col in 0..16_u32 {
                let n = i.wrapping_mul(17).wrapping_add(col * 1000);
                v.extend_from_slice(&n.to_le_bytes());
            }
            flat.push(&k, &v)?;
        }
        store.bulk_put_flat_sorted(vec![("db:default:tbl:metrics".to_owned(), flat)])?;
        assert_ne!(
            store.header_features().compat & HeaderFeatures::COMPAT_SHUFFLE_LZ4,
            0,
            "expected FLAG_SHUFFLE_LZ4 segment to set COMPAT_SHUFFLE_LZ4 in HPQLFT01"
        );
        assert!(!store.storage_stats()?.needs_format_upgrade);

        // Simulate a segment whose in-memory `features` lacked `COMPAT_SHUFFLE_LZ4`:
        // `storage_stats().needs_format_upgrade` must report `true` and `compact_if_needed`
        // must rewrite and upgrade the header!
        {
            let mut g = store.inner.state.write().unwrap();
            g.features = HeaderFeatures::ZERO;
        }
        assert!(store.storage_stats()?.needs_format_upgrade);
        assert!(store.compact_if_needed(CompactPolicy::default())?);
        assert_ne!(
            store.header_features().compat & HeaderFeatures::COMPAT_SHUFFLE_LZ4,
            0
        );
        assert!(!store.storage_stats()?.needs_format_upgrade);
        drop(store);

        // Reopen verifies the upgraded `HPQLFT01` persisted on disk.
        let reopened = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, false)?;
        assert_ne!(
            reopened.header_features().compat & HeaderFeatures::COMPAT_SHUFFLE_LZ4,
            0
        );
        Ok(())
    }

    #[test]
    fn get_with_and_walk_rows_allow_reentrant_reads_and_writes_without_deadlock()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = PackedStorage::in_memory_with_cache(1 << 20)?;
        // 1. Pure-memtable rows (`state.read()` path).
        for i in 0..8_u32 {
            store.put("db:default:tbl:t", &i.to_be_bytes(), b"mem_val")?;
        }
        let mut visited = 0usize;
        let hit = store.get_with("db:default:tbl:t", &0_u32.to_be_bytes(), &mut |raw| {
            assert_eq!(raw, b"mem_val");
            // Re-entrant write (`state.write()`) inside `get_with` callback must NOT deadlock.
            store.put("db:default:tbl:t", &99_u32.to_be_bytes(), b"nested_put")?;
            visited += 1;
            Ok(())
        })?;
        assert!(hit && visited == 1);

        // Re-entrant write inside `walk_rows` pure-memtable callback must NOT deadlock.
        let mut walked = 0usize;
        store.walk_rows(
            crate::RowScan {
                data: "db:default:tbl:t",
                index: None,
                reverse: false,
            },
            &mut |_k, _v| {
                if walked == 0 {
                    store.put("db:default:tbl:t", &100_u32.to_be_bytes(), b"walk_put")?;
                }
                walked += 1;
                Ok(true)
            },
        )?;
        assert!(walked >= 8);

        // 2. Flushed segment + warm RowCache (`RowCache::get_with` path).
        store.flush()?;
        // Warm RowCache for key 0.
        let _ = store.get_with("db:default:tbl:t", &0_u32.to_be_bytes(), &mut |_| Ok(()))?;
        // Inside RowCache hit callback for key 0, probe 32 sibling keys (guaranteed to miss
        // and call `RowCache::insert` on all 4 shards, including key 0's own shard!).
        let mut inner_hits = 0usize;
        let cached_hit = store.get_with("db:default:tbl:t", &0_u32.to_be_bytes(), &mut |raw| {
            assert_eq!(raw, b"mem_val");
            for j in 1..8_u32 {
                if store.get_with("db:default:tbl:t", &j.to_be_bytes(), &mut |_| Ok(()))? {
                    inner_hits += 1;
                }
            }
            store.put("db:default:tbl:t", &101_u32.to_be_bytes(), b"after_cache")?;
            Ok(())
        })?;
        assert!(cached_hit);
        assert_eq!(inner_hits, 7);
        assert_eq!(
            store.get("db:default:tbl:t", &101_u32.to_be_bytes())?,
            Some(b"after_cache".to_vec())
        );
        Ok(())
    }

    #[test]
    fn mvcc_snapshot_survives_concurrent_flush_and_compact_in_place()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("mvcc_flush.hpqldb");
        let store = PackedStorage::open_unencrypted(&path, 1 << 20, Durability::Normal, true)?;

        // Seed rows in MemTable (not yet flushed to any segment!).
        store.put("db:default:tbl:t", b"k1", b"v1_orig")?;
        store.put("db:default:tbl:t", b"k2", b"v2_orig")?;

        // Open an MVCC snapshot BEFORE flush/compaction.
        let snap = store.begin_transaction()?;
        assert_eq!(
            snap.get("db:default:tbl:t", b"k1")?,
            Some(b"v1_orig".to_vec())
        );

        // Mutate and flush to segment while `snap` is still active!
        store.put("db:default:tbl:t", b"k1", b"v1_updated")?;
        store.delete("db:default:tbl:t", b"k2")?;
        store.put("db:default:tbl:t", b"k3", b"v3_new")?;
        store.flush()?;

        // Snapshot MUST still see pre-flush MVCC values via every ReadView method!
        assert_eq!(
            snap.get("db:default:tbl:t", b"k1")?,
            Some(b"v1_orig".to_vec())
        );
        assert_eq!(
            snap.get("db:default:tbl:t", b"k2")?,
            Some(b"v2_orig".to_vec())
        );
        assert_eq!(snap.get("db:default:tbl:t", b"k3")?, None);
        assert_eq!(snap.row_count("db:default:tbl:t")?, 2);
        let scanned = snap.scan_prefix("db:default:tbl:t", b"k")?;
        assert_eq!(
            scanned,
            vec![
                (b"k1".to_vec(), b"v1_orig".to_vec()),
                (b"k2".to_vec(), b"v2_orig".to_vec()),
            ]
        );

        // Now also run full online `compact_in_place` while `snap` is STILL open!
        store.put("db:default:tbl:t", b"k1", b"v1_compacted")?;
        let _ = store.compact_in_place()?;
        assert_eq!(
            snap.get("db:default:tbl:t", b"k1")?,
            Some(b"v1_orig".to_vec())
        );
        assert_eq!(
            snap.get("db:default:tbl:t", b"k2")?,
            Some(b"v2_orig".to_vec())
        );
        assert_eq!(snap.get("db:default:tbl:t", b"k3")?, None);

        // Fresh reader sees latest committed values cleanly.
        assert_eq!(
            store.get("db:default:tbl:t", b"k1")?,
            Some(b"v1_compacted".to_vec())
        );
        assert_eq!(store.get("db:default:tbl:t", b"k2")?, None);
        assert_eq!(
            store.get("db:default:tbl:t", b"k3")?,
            Some(b"v3_new".to_vec())
        );

        // Dropping the last active snapshot immediately reaps frozen memtables.
        drop(snap);
        assert!(
            store.inner.state.read().unwrap().frozen_mems.is_empty(),
            "frozen_mems should be reclaimed once active_views drops to 0"
        );
        Ok(())
    }

    #[test]
    fn packed_decompression_bombs_and_overflows_rejected() {
        // 1. Crafted CRC32C-valid unencrypted LZ4 (0x01) and shuffle-LZ4 (0x02) records
        // declaring 4 GiB uncompressed size in only 10 bytes!
        for flag in [0x01u8, 0x02u8] {
            let mut body = Vec::new();
            body.extend_from_slice(&u32::MAX.to_le_bytes()); // 4 GiB declared size
            body.extend_from_slice(&[0u8; 6]);
            let offset = 4096u64;
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&[flag]);
            hasher.update(&offset.to_le_bytes());
            hasher.update(&body);
            let crc = hasher.finalize();
            let mut sealed = Vec::with_capacity(5 + body.len());
            sealed.push(flag);
            sealed.extend_from_slice(&crc.to_le_bytes());
            sealed.extend_from_slice(&body);

            let err_raw =
                unseal_raw(&sealed, offset, None).expect_err("unseal_raw must reject 4 GiB bomb");
            assert!(matches!(err_raw, HpqlError::Corrupt(_)), "{err_raw}");

            let err_blk = block::unseal_block(&sealed, offset, None)
                .expect_err("unseal_block must reject 4 GiB bomb");
            assert!(matches!(err_blk, HpqlError::Corrupt(_)), "{err_blk}");
        }

        // 2. BlockData entry with `unshared = usize::MAX` and `vtag = 2` (`vlen = 1`) must NOT
        // panic on `unshared + vlen` arithmetic overflow!
        let mut raw_blk = Vec::new();
        raw_blk.push(0x00); // shared = 0
        // unshared = u64::MAX varint (10 bytes: 9x 0xFF, 0x01)
        raw_blk.extend_from_slice(&[0xFF; 9]);
        raw_blk.push(0x01);
        raw_blk.push(0x02); // vtag = 2 -> vlen = 1 -> unshared + vlen wraps to 0 if unchecked!
        raw_blk.extend_from_slice(&0u32.to_le_bytes()); // restart[0] = 0
        raw_blk.extend_from_slice(&1u32.to_le_bytes()); // num_restarts = 1
        let parsed = block::BlockData::parse(raw_blk).expect("block framing valid");
        let err_get = parsed
            .get(b"k")
            .expect_err("must cleanly reject unshared+vlen overflow");
        assert!(matches!(err_get, HpqlError::Corrupt(_)), "{err_get}");
        let err_scan = parsed
            .visit_prefix(b"", &mut |_, _| Ok(true))
            .expect_err("must cleanly reject unshared+vlen overflow in scan");
        assert!(matches!(err_scan, HpqlError::Corrupt(_)), "{err_scan}");

        // 3. Untrusted varint counts in WAL ops, zone maps, and manifests must NOT OOM!
        let huge_varint: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00];
        assert!(PackedInner::decode_wal_ops(&huge_varint).is_err());
        assert!(zonemap::decode_flat_table_zonemaps(&huge_varint).is_err());
        assert!(segment::index_segment_zonemaps(&huge_varint).is_err());
    }
}
