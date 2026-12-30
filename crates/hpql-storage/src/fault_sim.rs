#![forbid(unsafe_code)]

//! Deterministic fault-injection virtual filesystem and crash simulator.
//!
//! Models POSIX file and directory semantics with separate OS page-cache (`visible`)
//! and persistent-media (`durable`) layers, enabling 100% deterministic reproduction of:
//! - Short / torn writes at arbitrary byte offsets
//! - Full-disk `ENOSPC` with optional partial writes and quota recovery
//! - Out-of-order writeback and out-of-order `fsync` barriers
//! - Unsynced `create` / `rename` directory entries (missing `dir.sync_all()`)
//! - Process `SIGKILL` (page cache survives, Rust `Drop` never runs)
//! - Sudden power loss at every single I/O operation boundary
//! - Targeted and randomized bit-flips across on-disk structures

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Deterministic PRNG (`SplitMix64`) with zero external dependencies.
#[derive(Debug, Clone)]
pub struct DetRng {
    state: u64,
}

impl DetRng {
    /// Creates a new deterministic PRNG from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a value uniformly distributed in `0..upper` (or `0` when `upper == 0`).
    pub fn gen_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        #[allow(clippy::cast_possible_truncation)]
        let val = (self.next_u64() % (upper as u64)) as usize;
        val
    }

    /// Returns a value in `lo..hi`.
    pub fn gen_range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        lo + self.gen_usize(hi - lo)
    }

    /// Returns `true` with probability `num / den`.
    pub fn gen_bool(&mut self, num: u64, den: u64) -> bool {
        if den == 0 || num == 0 {
            return false;
        }
        if num >= den {
            return true;
        }
        (self.next_u64() % den) < num
    }

    /// Fills `buf` with deterministic pseudo-random bytes.
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

/// Kind of filesystem operation recorded by [`FaultFs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoOpKind {
    Write { offset: u64, len: usize },
    SetLen { new_len: u64 },
    SyncData,
    SyncAll,
    Create,
    Remove,
    Rename { from: PathBuf, to: PathBuf },
    DirSync,
}

/// Recorded filesystem event for deterministic tracing and replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoEvent {
    pub seq: u64,
    pub path: PathBuf,
    pub inode: Option<u64>,
    pub kind: IoOpKind,
}

/// Fault-injection rule applied deterministically by [`FaultFs`].
#[derive(Debug, Clone)]
pub enum FaultRule {
    /// On the `on_write_idx`-th write call (1-based), write only `keep_bytes` (capped at
    /// `data.len()`) into the page cache and return an I/O error.
    ShortWrite {
        on_write_idx: u64,
        keep_bytes: usize,
        err_kind: io::ErrorKind,
    },
    /// On the `on_write_idx`-th write call (1-based), write `partial_bytes` and return `ENOSPC`.
    EnospcOnWrite {
        on_write_idx: u64,
        partial_bytes: usize,
    },
    /// On the `on_sync_idx`-th `sync_data`/`sync_all` call (1-based), return `EIO`.
    /// When `flush_before_error` is `true`, data reaches disk before returning the error
    /// (modeling an indeterminate commit outcome).
    FailSync {
        on_sync_idx: u64,
        flush_before_error: bool,
    },
    /// On the `on_sync_idx`-th `sync_data`/`sync_all` call (1-based), simulate an out-of-order
    /// fsync barrier by deferring currently pending writes while allowing later writes to reach
    /// durable storage first.
    OutOfOrderFsyncBarrier { on_sync_idx: u64 },
    /// Drop all `dir_sync` calls (simulates a power loss before directory metadata flushes,
    /// or testing code paths that rely on unsynced directory renames).
    DropDirSync,
    /// Fail the `on_rename_idx`-th `rename` call (1-based) with an I/O error.
    FailRename { on_rename_idx: u64 },
    /// Fail the `on_set_len_idx`-th `set_len` call (1-based) with `ENOSPC` / `EIO`.
    FailSetLen { on_set_len_idx: u64, enospc: bool },
}

/// Power-loss / crash consistency model used to derive a post-crash [`FaultFs`] image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashModel {
    /// OS process `SIGKILL` (machine stays up): page cache and live directory entries survive,
    /// while process memory and Rust `Drop` handlers are abandoned instantly.
    ProcessSigkill,
    /// Clean power loss respecting `fsync`/`fdatasync` and `dir_sync` barriers: all unsynced
    /// writes, `set_len`s, and directory mutations vanish.
    CleanPowerLoss,
    /// POSIX-legal out-of-order writeback before power loss: a deterministic random subset of
    /// unsynced pending writes (some torn mid-buffer) and pending directory ops reach persistent
    /// media out of order, while all previously synced data remains intact.
    OutOfOrderPending { seed: u64 },
    /// Maximally adversarial out-of-order writeback: drops all earlier unsynced pending writes
    /// and persists ONLY the last `keep_last` pending writes on each inode (e.g., landing a
    /// superblock or later WAL frame ahead of earlier unsynced writes).
    ReverseOrderPending { keep_last: usize },
    /// Out-of-order fsync violation: applies currently `pending` writes to `durable` while
    /// dropping any writes previously held in `deferred_barrier` by
    /// [`FaultRule::OutOfOrderFsyncBarrier`].
    ReorderedFsyncBarrier,
}

/// A deterministic post-crash filesystem snapshot captured at an exact I/O point.
#[derive(Debug, Clone)]
pub struct CapturedCrash {
    pub op_seq: u64,
    pub trigger: String,
    pub checkpoint_id: u64,
    pub model: CrashModel,
    pub fs: FaultFs,
}

#[derive(Debug, Clone)]
enum PendingOp {
    Write { offset: u64, data: Vec<u8> },
    SetLen { new_len: u64 },
}

#[derive(Debug, Clone)]
enum PendingDirOp {
    Create { path: PathBuf, inode: u64 },
    Remove { path: PathBuf },
    Rename { from: PathBuf, to: PathBuf },
}

#[derive(Debug, Clone)]
struct SimInode {
    visible: Vec<u8>,
    durable: Vec<u8>,
    pending: Vec<PendingOp>,
    deferred_barrier: Vec<PendingOp>,
}

impl SimInode {
    fn new() -> Self {
        Self {
            visible: Vec::new(),
            durable: Vec::new(),
            pending: Vec::new(),
            deferred_barrier: Vec::new(),
        }
    }

    fn apply_op_to_buf(buf: &mut Vec<u8>, op: &PendingOp) {
        match op {
            PendingOp::Write { offset, data } => {
                if let Ok(start) = usize::try_from(*offset)
                    && let Some(end) = start.checked_add(data.len())
                {
                    if end > buf.len() {
                        buf.resize(end, 0);
                    }
                    buf[start..end].copy_from_slice(data);
                }
            }
            PendingOp::SetLen { new_len } => {
                if let Ok(len) = usize::try_from(*new_len) {
                    buf.resize(len, 0);
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CrashCaptureConfig {
    models: Vec<CrashModel>,
    tear_writes: bool,
    rng: DetRng,
    max_captures: usize,
    write_stride: u64,
    write_seen: u64,
}

#[derive(Debug)]
struct FaultFsInner {
    next_inode: u64,
    inodes: HashMap<u64, SimInode>,
    visible_dir: BTreeMap<PathBuf, u64>,
    durable_dir: BTreeMap<PathBuf, u64>,
    pending_dir: HashMap<PathBuf, Vec<PendingDirOp>>,
    locked_inodes: HashSet<u64>,
    op_seq: u64,
    write_count: u64,
    sync_count: u64,
    rename_count: u64,
    set_len_count: u64,
    checkpoint_id: u64,
    disk_quota: Option<u64>,
    partial_enospc: bool,
    rules: Vec<FaultRule>,
    record_events: bool,
    events: Vec<IoEvent>,
    capture: Option<CrashCaptureConfig>,
    captured: Vec<CapturedCrash>,
}

fn normalize_dir(parent: Option<&Path>) -> PathBuf {
    match parent {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn enospc_error() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOSPC)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(io::ErrorKind::StorageFull, "no space left on device")
    }
}

fn eio_error(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}

impl FaultFsInner {
    fn new() -> Self {
        Self {
            next_inode: 1,
            inodes: HashMap::new(),
            visible_dir: BTreeMap::new(),
            durable_dir: BTreeMap::new(),
            pending_dir: HashMap::new(),
            locked_inodes: HashSet::new(),
            op_seq: 0,
            write_count: 0,
            sync_count: 0,
            rename_count: 0,
            set_len_count: 0,
            checkpoint_id: 0,
            disk_quota: None,
            partial_enospc: true,
            rules: Vec::new(),
            record_events: false,
            events: Vec::new(),
            capture: None,
            captured: Vec::new(),
        }
    }

    /// Computes live disk usage across all inodes reachable from `visible_dir`, `durable_dir`,
    /// or currently open/locked handles.
    fn total_allocated_bytes(&self) -> u64 {
        let mut live: HashSet<u64> = HashSet::new();
        for &ino in self.visible_dir.values() {
            live.insert(ino);
        }
        for &ino in self.durable_dir.values() {
            live.insert(ino);
        }
        for &ino in &self.locked_inodes {
            live.insert(ino);
        }
        live.into_iter()
            .filter_map(|ino| self.inodes.get(&ino))
            .map(|n| n.visible.len().max(n.durable.len()) as u64)
            .fold(0u64, u64::saturating_add)
    }

    fn record(&mut self, path: &Path, inode: Option<u64>, kind: IoOpKind) -> u64 {
        self.op_seq += 1;
        let seq = self.op_seq;
        if self.record_events {
            self.events.push(IoEvent {
                seq,
                path: path.to_path_buf(),
                inode,
                kind,
            });
        }
        seq
    }

    fn apply_dir_op(dir: &mut BTreeMap<PathBuf, u64>, op: &PendingDirOp) {
        match op {
            PendingDirOp::Create { path, inode } => {
                dir.insert(path.clone(), *inode);
            }
            PendingDirOp::Remove { path } => {
                dir.remove(path);
            }
            PendingDirOp::Rename { from, to } => {
                if let Some(ino) = dir.remove(from) {
                    dir.insert(to.clone(), ino);
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn build_crash_fs(&self, model: CrashModel) -> FaultFs {
        let mut out = FaultFsInner::new();
        out.next_inode = self.next_inode;
        out.checkpoint_id = self.checkpoint_id;

        match model {
            CrashModel::ProcessSigkill => {
                out.visible_dir = self.visible_dir.clone();
                out.durable_dir = self.visible_dir.clone();
                for (&id, inode) in &self.inodes {
                    let mut n = SimInode::new();
                    n.visible.clone_from(&inode.visible);
                    n.durable.clone_from(&inode.visible);
                    out.inodes.insert(id, n);
                }
            }
            CrashModel::CleanPowerLoss => {
                out.visible_dir = self.durable_dir.clone();
                out.durable_dir = self.durable_dir.clone();
                for (&id, inode) in &self.inodes {
                    let mut n = SimInode::new();
                    n.visible.clone_from(&inode.durable);
                    n.durable.clone_from(&inode.durable);
                    out.inodes.insert(id, n);
                }
            }
            CrashModel::OutOfOrderPending { seed } => {
                let mut rng = DetRng::new(seed);
                let mut dir = self.durable_dir.clone();
                let mut dirs: Vec<&PathBuf> = self.pending_dir.keys().collect();
                dirs.sort();
                for d in dirs {
                    if let Some(ops) = self.pending_dir.get(d) {
                        for op in ops {
                            if rng.gen_bool(1, 2) {
                                Self::apply_dir_op(&mut dir, op);
                            }
                        }
                    }
                }
                out.visible_dir = dir.clone();
                out.durable_dir = dir;

                let mut ids: Vec<u64> = self.inodes.keys().copied().collect();
                ids.sort_unstable();
                for id in ids {
                    let inode = &self.inodes[&id];
                    let mut buf = inode.durable.clone();
                    for op in &inode.pending {
                        match op {
                            PendingOp::Write { offset, data } => {
                                let roll = rng.gen_usize(3);
                                if roll == 1 && !data.is_empty() {
                                    // Torn partial write (arbitrary prefix)
                                    let cut = rng.gen_range(1, data.len().max(2)).min(data.len());
                                    SimInode::apply_op_to_buf(
                                        &mut buf,
                                        &PendingOp::Write {
                                            offset: *offset,
                                            data: data[..cut].to_vec(),
                                        },
                                    );
                                } else if roll == 2 {
                                    SimInode::apply_op_to_buf(&mut buf, op);
                                }
                            }
                            PendingOp::SetLen { .. } => {
                                if rng.gen_bool(1, 2) {
                                    SimInode::apply_op_to_buf(&mut buf, op);
                                }
                            }
                        }
                    }
                    let mut n = SimInode::new();
                    n.visible.clone_from(&buf);
                    n.durable = buf;
                    out.inodes.insert(id, n);
                }
            }
            CrashModel::ReverseOrderPending { keep_last } => {
                out.visible_dir = self.durable_dir.clone();
                out.durable_dir = self.durable_dir.clone();
                let mut ids: Vec<u64> = self.inodes.keys().copied().collect();
                ids.sort_unstable();
                for id in ids {
                    let inode = &self.inodes[&id];
                    let mut buf = inode.durable.clone();
                    let start = inode.pending.len().saturating_sub(keep_last);
                    for op in &inode.pending[start..] {
                        SimInode::apply_op_to_buf(&mut buf, op);
                    }
                    let mut n = SimInode::new();
                    n.visible.clone_from(&buf);
                    n.durable = buf;
                    out.inodes.insert(id, n);
                }
            }
            CrashModel::ReorderedFsyncBarrier => {
                out.visible_dir = self.durable_dir.clone();
                out.durable_dir = self.durable_dir.clone();
                let mut ids: Vec<u64> = self.inodes.keys().copied().collect();
                ids.sort_unstable();
                for id in ids {
                    let inode = &self.inodes[&id];
                    let mut buf = inode.durable.clone();
                    // Apply post-barrier pending writes while intentionally skipping
                    // `deferred_barrier` writes (out-of-order fsync!).
                    for op in &inode.pending {
                        SimInode::apply_op_to_buf(&mut buf, op);
                    }
                    let mut n = SimInode::new();
                    n.visible.clone_from(&buf);
                    n.durable = buf;
                    out.inodes.insert(id, n);
                }
            }
        }

        FaultFs {
            inner: Arc::new(Mutex::new(out)),
        }
    }

    fn should_capture_write(&mut self, offset: u64) -> bool {
        let Some(cfg) = self.capture.as_mut() else {
            return false;
        };
        if self.captured.len() >= cfg.max_captures {
            return false;
        }
        // Always capture header & superblock writes (offset < 20_480); stride bulk data writes.
        if offset < 20_480 || cfg.write_stride <= 1 {
            return true;
        }
        cfg.write_seen += 1;
        cfg.write_seen.is_multiple_of(cfg.write_stride)
    }

    fn maybe_capture(&mut self, op_seq: u64, trigger: &str) {
        let Some(cfg) = self.capture.as_mut() else {
            return;
        };
        if self.captured.len() >= cfg.max_captures {
            return;
        }
        let models = cfg.models.clone();
        let seed_base = cfg.rng.next_u64();
        let checkpoint_id = self.checkpoint_id;
        for (idx, mut model) in models.into_iter().enumerate() {
            if let CrashModel::OutOfOrderPending { ref mut seed } = model {
                *seed = seed_base.wrapping_add(idx as u64);
            }
            let fs = self.build_crash_fs(model);
            self.captured.push(CapturedCrash {
                op_seq,
                trigger: trigger.to_owned(),
                checkpoint_id,
                model,
                fs,
            });
        }
    }

    fn maybe_capture_torn_write(
        &mut self,
        op_seq: u64,
        inode_id: u64,
        offset: u64,
        data: &[u8],
        path: &Path,
    ) {
        let Some(cfg) = self.capture.as_mut() else {
            return;
        };
        if !cfg.tear_writes || data.len() < 2 || self.captured.len() >= cfg.max_captures {
            return;
        }
        let cut = cfg.rng.gen_range(1, data.len());
        let checkpoint_id = self.checkpoint_id;
        // Build a ProcessSigkill-like torn snapshot where only `data[..cut]` landed on the target inode.
        let torn = self.build_crash_fs(CrashModel::ProcessSigkill);
        {
            let mut g = torn.inner.lock().expect("torn fs lock");
            if let Some(ino) = g.inodes.get_mut(&inode_id) {
                let op = PendingOp::Write {
                    offset,
                    data: data[..cut].to_vec(),
                };
                SimInode::apply_op_to_buf(&mut ino.visible, &op);
                SimInode::apply_op_to_buf(&mut ino.durable, &op);
            }
        }
        self.captured.push(CapturedCrash {
            op_seq,
            trigger: format!(
                "torn_write {} off={} cut={}/{}",
                path.display(),
                offset,
                cut,
                data.len()
            ),
            checkpoint_id,
            model: CrashModel::ProcessSigkill,
            fs: torn,
        });
    }
}

/// Deterministic in-memory virtual filesystem supporting crash snapshots and fault injection.
#[derive(Debug, Clone)]
pub struct FaultFs {
    inner: Arc<Mutex<FaultFsInner>>,
}

impl Default for FaultFs {
    fn default() -> Self {
        Self::new()
    }
}

impl FaultFs {
    /// Creates an empty virtual filesystem.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(FaultFsInner::new())),
        }
    }

    /// Sets or clears the simulated total disk capacity in bytes.
    pub fn set_disk_quota(&self, max_bytes: Option<u64>) {
        self.inner.lock().expect("fault fs lock").disk_quota = max_bytes;
    }

    /// Controls whether quota-exceeded `ENOSPC` writes a partial prefix before failing.
    pub fn set_partial_enospc(&self, allow_partial: bool) {
        self.inner.lock().expect("fault fs lock").partial_enospc = allow_partial;
    }

    /// Appends a deterministic fault rule.
    pub fn add_rule(&self, rule: FaultRule) {
        self.inner.lock().expect("fault fs lock").rules.push(rule);
    }

    /// Removes all configured fault rules.
    pub fn clear_rules(&self) {
        self.inner.lock().expect("fault fs lock").rules.clear();
    }

    /// Enables or disables recording of [`IoEvent`]s.
    pub fn record_events(&self, enable: bool) {
        self.inner.lock().expect("fault fs lock").record_events = enable;
    }

    /// Returns a snapshot of recorded [`IoEvent`]s.
    #[must_use]
    pub fn events(&self) -> Vec<IoEvent> {
        self.inner.lock().expect("fault fs lock").events.clone()
    }

    /// Updates the current committed checkpoint marker attached to captured crashes.
    pub fn mark_committed_checkpoint(&self, checkpoint_id: u64) {
        self.inner.lock().expect("fault fs lock").checkpoint_id = checkpoint_id;
    }

    /// Enables automatic crash snapshot capture at every mutating I/O operation.
    pub fn enable_crash_capture(
        &self,
        models: Vec<CrashModel>,
        tear_writes: bool,
        seed: u64,
        max_captures: usize,
    ) {
        self.enable_crash_capture_strided(models, tear_writes, seed, max_captures, 1);
    }

    /// Enables deterministic strided crash capture: always captures header/superblock writes
    /// (`offset < 20_480`), `set_len`, `sync`, `rename`, and `dir_sync`, while capturing every
    /// `write_stride`-th data-region write to cover long workloads quickly.
    pub fn enable_crash_capture_strided(
        &self,
        models: Vec<CrashModel>,
        tear_writes: bool,
        seed: u64,
        max_captures: usize,
        write_stride: u64,
    ) {
        let mut g = self.inner.lock().expect("fault fs lock");
        g.capture = Some(CrashCaptureConfig {
            models,
            tear_writes,
            rng: DetRng::new(seed),
            max_captures,
            write_stride: write_stride.max(1),
            write_seen: 0,
        });
    }

    /// Disables automatic crash capture and drains all captured crashes.
    #[must_use]
    pub fn take_captured_crashes(&self) -> Vec<CapturedCrash> {
        let mut g = self.inner.lock().expect("fault fs lock");
        g.capture = None;
        std::mem::take(&mut g.captured)
    }

    /// Produces an isolated post-crash clone of this filesystem under `model`.
    #[must_use]
    pub fn snapshot_crash(&self, model: CrashModel) -> Self {
        self.inner
            .lock()
            .expect("fault fs lock")
            .build_crash_fs(model)
    }

    /// Returns total write operations executed on this filesystem so far.
    #[must_use]
    pub fn write_count(&self) -> u64 {
        self.inner.lock().expect("fault fs lock").write_count
    }

    /// Returns total `sync_data`/`sync_all` operations executed so far.
    #[must_use]
    pub fn sync_count(&self) -> u64 {
        self.inner.lock().expect("fault fs lock").sync_count
    }

    /// Returns total allocated bytes across all live inodes.
    #[must_use]
    pub fn total_allocated_bytes(&self) -> u64 {
        self.inner
            .lock()
            .expect("fault fs lock")
            .total_allocated_bytes()
    }

    /// Lists all paths currently visible in this filesystem.
    #[must_use]
    pub fn list_files(&self) -> Vec<PathBuf> {
        self.inner
            .lock()
            .expect("fault fs lock")
            .visible_dir
            .keys()
            .cloned()
            .collect()
    }

    /// Returns whether `path` currently exists in the visible directory tree.
    #[must_use]
    pub fn file_exists(&self, path: &Path) -> bool {
        self.inner
            .lock()
            .expect("fault fs lock")
            .visible_dir
            .contains_key(path)
    }

    /// Reads the live page-cache contents of `path`, if it exists.
    #[must_use]
    pub fn read_visible_file(&self, path: &Path) -> Option<Vec<u8>> {
        let g = self.inner.lock().expect("fault fs lock");
        let &ino = g.visible_dir.get(path)?;
        g.inodes.get(&ino).map(|n| n.visible.clone())
    }

    /// Reads the durable on-disk contents of `path`, if it exists in `durable_dir`.
    #[must_use]
    pub fn read_durable_file(&self, path: &Path) -> Option<Vec<u8>> {
        let g = self.inner.lock().expect("fault fs lock");
        let &ino = g.durable_dir.get(path)?;
        g.inodes.get(&ino).map(|n| n.durable.clone())
    }

    /// Replaces both visible and durable bytes of `path` (used for deterministic bit-flip
    /// corruption injection on a closed/crashed disk image).
    pub fn overwrite_file_bytes(&self, path: &Path, bytes: Vec<u8>) -> io::Result<()> {
        let mut g = self.inner.lock().expect("fault fs lock");
        let &ino = g
            .visible_dir
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "sim file not found"))?;
        let inode = g
            .inodes
            .get_mut(&ino)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "sim inode not found"))?;
        inode.visible = bytes.clone();
        inode.durable = bytes;
        inode.pending.clear();
        inode.deferred_barrier.clear();
        Ok(())
    }

    /// Returns `(dev, ino)` identity for `path` in `visible_dir`.
    #[must_use]
    pub fn file_identity(&self, path: &Path) -> Option<(u64, u64)> {
        let g = self.inner.lock().expect("fault fs lock");
        g.visible_dir.get(path).map(|&ino| (0, ino))
    }

    /// Opens an existing file or creates a new one with exclusive locking.
    pub fn open_rw(&self, path: &Path, create: bool) -> io::Result<(SimFile, bool)> {
        let mut g = self.inner.lock().expect("fault fs lock");
        if let Some(&ino) = g.visible_dir.get(path) {
            if !g.locked_inodes.insert(ino) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "database is already open in another process",
                ));
            }
            return Ok((
                SimFile {
                    fs: self.clone(),
                    inode: ino,
                    path: path.to_path_buf(),
                    locked: true,
                },
                false,
            ));
        }
        if !create {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "simulated file does not exist",
            ));
        }
        let ino = g.next_inode;
        g.next_inode += 1;
        g.inodes.insert(ino, SimInode::new());
        g.visible_dir.insert(path.to_path_buf(), ino);
        let dir_key = normalize_dir(path.parent());
        g.pending_dir
            .entry(dir_key)
            .or_default()
            .push(PendingDirOp::Create {
                path: path.to_path_buf(),
                inode: ino,
            });
        g.locked_inodes.insert(ino);
        let seq = g.record(path, Some(ino), IoOpKind::Create);
        g.maybe_capture(seq, &format!("create {}", path.display()));
        Ok((
            SimFile {
                fs: self.clone(),
                inode: ino,
                path: path.to_path_buf(),
                locked: true,
            },
            true,
        ))
    }

    /// Creates a brand-new exclusively locked file, failing if it already exists.
    pub fn create_new(&self, path: &Path) -> io::Result<SimFile> {
        let mut g = self.inner.lock().expect("fault fs lock");
        if g.visible_dir.contains_key(path) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "simulated file already exists",
            ));
        }
        let ino = g.next_inode;
        g.next_inode += 1;
        g.inodes.insert(ino, SimInode::new());
        g.visible_dir.insert(path.to_path_buf(), ino);
        let dir_key = normalize_dir(path.parent());
        g.pending_dir
            .entry(dir_key)
            .or_default()
            .push(PendingDirOp::Create {
                path: path.to_path_buf(),
                inode: ino,
            });
        g.locked_inodes.insert(ino);
        let seq = g.record(path, Some(ino), IoOpKind::Create);
        g.maybe_capture(seq, &format!("create_new {}", path.display()));
        Ok(SimFile {
            fs: self.clone(),
            inode: ino,
            path: path.to_path_buf(),
            locked: true,
        })
    }

    /// Opens an existing file read-only without acquiring an exclusive lock.
    pub fn open_read_only(&self, path: &Path) -> io::Result<SimFile> {
        let g = self.inner.lock().expect("fault fs lock");
        let &ino = g.visible_dir.get(path).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "simulated file does not exist")
        })?;
        Ok(SimFile {
            fs: self.clone(),
            inode: ino,
            path: path.to_path_buf(),
            locked: false,
        })
    }

    /// Unlinks `path` from the visible directory tree.
    pub fn remove_file(&self, path: &Path) -> io::Result<()> {
        let mut g = self.inner.lock().expect("fault fs lock");
        let Some(ino) = g.visible_dir.remove(path) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "simulated file does not exist",
            ));
        };
        let dir_key = normalize_dir(path.parent());
        g.pending_dir
            .entry(dir_key)
            .or_default()
            .push(PendingDirOp::Remove {
                path: path.to_path_buf(),
            });
        let seq = g.record(path, Some(ino), IoOpKind::Remove);
        g.maybe_capture(seq, &format!("remove {}", path.display()));
        Ok(())
    }

    /// Atomically renames `from` over `to` in the visible directory tree (persisted on `dir_sync`).
    pub fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut g = self.inner.lock().expect("fault fs lock");
        g.rename_count += 1;
        let rc = g.rename_count;
        if g.rules
            .iter()
            .any(|r| matches!(r, FaultRule::FailRename { on_rename_idx } if *on_rename_idx == rc))
        {
            return Err(eio_error("injected rename failure"));
        }
        let Some(ino) = g.visible_dir.remove(from) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "rename source does not exist",
            ));
        };
        g.visible_dir.insert(to.to_path_buf(), ino);
        let dir_key = normalize_dir(to.parent());
        g.pending_dir
            .entry(dir_key)
            .or_default()
            .push(PendingDirOp::Rename {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
            });
        let seq = g.record(
            to,
            Some(ino),
            IoOpKind::Rename {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
            },
        );
        g.maybe_capture(
            seq,
            &format!("rename {} -> {}", from.display(), to.display()),
        );
        Ok(())
    }

    /// Flushes pending directory operations for `dir` into `durable_dir`.
    pub fn dir_sync(&self, dir: &Path) -> io::Result<()> {
        let mut g = self.inner.lock().expect("fault fs lock");
        let dir_key = normalize_dir(Some(dir));
        let drop_sync = g.rules.iter().any(|r| matches!(r, FaultRule::DropDirSync));
        if !drop_sync && let Some(ops) = g.pending_dir.remove(&dir_key) {
            for op in &ops {
                FaultFsInner::apply_dir_op(&mut g.durable_dir, op);
            }
        }
        let seq = g.record(&dir_key, None, IoOpKind::DirSync);
        g.maybe_capture(seq, &format!("dir_sync {}", dir_key.display()));
        Ok(())
    }
}

/// Handle to an open inode inside [`FaultFs`].
#[derive(Debug)]
pub struct SimFile {
    fs: FaultFs,
    inode: u64,
    path: PathBuf,
    locked: bool,
}

impl Drop for SimFile {
    fn drop(&mut self) {
        if self.locked
            && let Ok(mut g) = self.fs.inner.lock()
        {
            g.locked_inodes.remove(&self.inode);
        }
    }
}

impl SimFile {
    /// Returns this handle's simulated inode number.
    #[must_use]
    pub const fn inode_id(&self) -> u64 {
        self.inode
    }

    /// Returns the current visible byte length of this inode.
    pub fn len(&self) -> io::Result<u64> {
        let g = self
            .fs
            .inner
            .lock()
            .map_err(|_| io::Error::other("fault fs lock poisoned"))?;
        let ino = g
            .inodes
            .get(&self.inode)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "inode missing"))?;
        Ok(ino.visible.len() as u64)
    }

    /// Returns `true` when this inode currently has zero visible bytes.
    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Reads exactly `buf.len()` bytes from `offset` in the visible page cache.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let g = self
            .fs
            .inner
            .lock()
            .map_err(|_| io::Error::other("fault fs lock poisoned"))?;
        let ino = g
            .inodes
            .get(&self.inode)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "inode missing"))?;
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "offset overflow"))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "len overflow"))?;
        if end > ino.visible.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "failed to fill whole buffer",
            ));
        }
        buf.copy_from_slice(&ino.visible[start..end]);
        Ok(())
    }

    /// Writes `data` at `offset`, applying configured short-write / `ENOSPC` / crash rules.
    #[allow(clippy::too_many_lines)]
    pub fn write_all_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut g = self
            .fs
            .inner
            .lock()
            .map_err(|_| io::Error::other("fault fs lock poisoned"))?;
        g.write_count += 1;
        let wc = g.write_count;
        let seq = g.record(
            &self.path,
            Some(self.inode),
            IoOpKind::Write {
                offset,
                len: data.len(),
            },
        );

        let capture_this_write = g.should_capture_write(offset);

        // Capture a mid-write torn snapshot before applying the full buffer.
        if capture_this_write {
            g.maybe_capture_torn_write(seq, self.inode, offset, data, &self.path);
        }

        // Check explicit short-write / ENOSPC-on-write rules first.
        let mut injected: Option<(usize, io::Error)> = None;
        for rule in &g.rules {
            match *rule {
                FaultRule::ShortWrite {
                    on_write_idx,
                    keep_bytes,
                    err_kind,
                } if on_write_idx == wc => {
                    injected = Some((
                        keep_bytes.min(data.len()),
                        io::Error::new(err_kind, "injected short write"),
                    ));
                    break;
                }
                FaultRule::EnospcOnWrite {
                    on_write_idx,
                    partial_bytes,
                } if on_write_idx == wc => {
                    injected = Some((partial_bytes.min(data.len()), enospc_error()));
                    break;
                }
                _ => {}
            }
        }

        if let Some((keep, err)) = injected {
            if keep > 0 {
                let op = PendingOp::Write {
                    offset,
                    data: data[..keep].to_vec(),
                };
                if let Some(ino) = g.inodes.get_mut(&self.inode) {
                    SimInode::apply_op_to_buf(&mut ino.visible, &op);
                    ino.pending.push(op);
                }
            }
            g.maybe_capture(
                seq,
                &format!(
                    "injected_write_err {} off={} keep={}/{}",
                    self.path.display(),
                    offset,
                    keep,
                    data.len()
                ),
            );
            return Err(err);
        }

        // Enforce simulated disk quota across all live inodes.
        if let Some(quota) = g.disk_quota {
            let total_before = g.total_allocated_bytes();
            let cur_inode_len = g
                .inodes
                .get(&self.inode)
                .map_or(0, |n| n.visible.len().max(n.durable.len()) as u64);
            let write_end = offset.saturating_add(data.len() as u64);
            let growth = write_end.saturating_sub(cur_inode_len);
            if total_before.saturating_add(growth) > quota {
                let avail_growth = quota.saturating_sub(total_before);
                let allowed_end = cur_inode_len.saturating_add(avail_growth);
                if g.partial_enospc && allowed_end > offset {
                    let partial = usize::try_from(allowed_end - offset)
                        .unwrap_or(data.len())
                        .min(data.len());
                    if partial > 0 {
                        let op = PendingOp::Write {
                            offset,
                            data: data[..partial].to_vec(),
                        };
                        if let Some(ino) = g.inodes.get_mut(&self.inode) {
                            SimInode::apply_op_to_buf(&mut ino.visible, &op);
                            ino.pending.push(op);
                        }
                    }
                }
                return Err(enospc_error());
            }
        }

        let op = PendingOp::Write {
            offset,
            data: data.to_vec(),
        };
        let ino = g
            .inodes
            .get_mut(&self.inode)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "inode missing"))?;
        SimInode::apply_op_to_buf(&mut ino.visible, &op);
        ino.pending.push(op);
        if capture_this_write {
            g.maybe_capture(
                seq,
                &format!(
                    "write {} off={} len={}",
                    self.path.display(),
                    offset,
                    data.len()
                ),
            );
        }
        Ok(())
    }

    /// Resizes this inode in the visible page cache (queued in `pending` until synced).
    pub fn set_len(&self, new_len: u64) -> io::Result<()> {
        let mut g = self
            .fs
            .inner
            .lock()
            .map_err(|_| io::Error::other("fault fs lock poisoned"))?;
        g.set_len_count += 1;
        let slc = g.set_len_count;
        for rule in &g.rules {
            if let FaultRule::FailSetLen {
                on_set_len_idx,
                enospc,
            } = *rule
                && on_set_len_idx == slc
            {
                return Err(if enospc {
                    enospc_error()
                } else {
                    eio_error("injected set_len failure")
                });
            }
        }
        if let Some(quota) = g.disk_quota {
            let total_before = g.total_allocated_bytes();
            let cur_inode_len = g
                .inodes
                .get(&self.inode)
                .map_or(0, |n| n.visible.len().max(n.durable.len()) as u64);
            let growth = new_len.saturating_sub(cur_inode_len);
            if total_before.saturating_add(growth) > quota {
                return Err(enospc_error());
            }
        }
        let seq = g.record(&self.path, Some(self.inode), IoOpKind::SetLen { new_len });
        let op = PendingOp::SetLen { new_len };
        let ino = g
            .inodes
            .get_mut(&self.inode)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "inode missing"))?;
        SimInode::apply_op_to_buf(&mut ino.visible, &op);
        ino.pending.push(op);
        g.maybe_capture(
            seq,
            &format!("set_len {} len={new_len}", self.path.display()),
        );
        Ok(())
    }

    fn sync_impl(&self, all: bool) -> io::Result<()> {
        let mut g = self
            .fs
            .inner
            .lock()
            .map_err(|_| io::Error::other("fault fs lock poisoned"))?;
        g.sync_count += 1;
        let sc = g.sync_count;
        let seq = g.record(
            &self.path,
            Some(self.inode),
            if all {
                IoOpKind::SyncAll
            } else {
                IoOpKind::SyncData
            },
        );

        let mut fail_sync: Option<bool> = None;
        let mut ooo_barrier = false;
        for rule in &g.rules {
            match *rule {
                FaultRule::FailSync {
                    on_sync_idx,
                    flush_before_error,
                } if on_sync_idx == sc => {
                    fail_sync = Some(flush_before_error);
                    break;
                }
                FaultRule::OutOfOrderFsyncBarrier { on_sync_idx } if on_sync_idx == sc => {
                    ooo_barrier = true;
                    break;
                }
                _ => {}
            }
        }

        if ooo_barrier {
            // Defer currently pending writes instead of making them durable!
            // Subsequent writes will accumulate in `pending` and can land ahead of them.
            if let Some(ino) = g.inodes.get_mut(&self.inode) {
                let pending = std::mem::take(&mut ino.pending);
                ino.deferred_barrier.extend(pending);
            }
            g.maybe_capture(seq, &format!("ooo_sync_barrier {}", self.path.display()));
            return Ok(());
        }

        if let Some(flush_before_error) = fail_sync {
            if flush_before_error && let Some(ino) = g.inodes.get_mut(&self.inode) {
                for op in ino.deferred_barrier.drain(..) {
                    SimInode::apply_op_to_buf(&mut ino.durable, &op);
                }
                for op in ino.pending.drain(..) {
                    SimInode::apply_op_to_buf(&mut ino.durable, &op);
                }
            }
            g.maybe_capture(seq, &format!("fail_sync {}", self.path.display()));
            return Err(eio_error("injected fsync failure"));
        }

        let ino = g
            .inodes
            .get_mut(&self.inode)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "inode missing"))?;
        if ino.deferred_barrier.is_empty() {
            ino.durable = ino.visible.clone();
            ino.pending.clear();
        } else {
            // An earlier barrier was deferred: persist ONLY post-barrier pending writes first
            // so `ReorderedFsyncBarrier` / `CleanPowerLoss` sees the reordered state!
            let post = std::mem::take(&mut ino.pending);
            for op in &post {
                SimInode::apply_op_to_buf(&mut ino.durable, op);
            }
        }
        g.maybe_capture(
            seq,
            &format!(
                "{} {}",
                if all { "sync_all" } else { "sync_data" },
                self.path.display()
            ),
        );
        Ok(())
    }

    /// Flushes pending writes on this inode to durable storage.
    pub fn sync_data(&self) -> io::Result<()> {
        self.sync_impl(false)
    }

    /// Flushes pending writes and metadata on this inode to durable storage.
    pub fn sync_all(&self) -> io::Result<()> {
        self.sync_impl(true)
    }
}
