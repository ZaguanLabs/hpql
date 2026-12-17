//! Admission check for durable writes. A successful check is not a reservation
//! against concurrent filesystem users or a guarantee about the next commit.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use hpql_core::HpqlError;

#[derive(Debug)]
pub struct DiskReserve {
    path: PathBuf,
    minimum: u64,
    rejected: AtomicU64,
}

impl DiskReserve {
    pub(crate) fn new(path: &Path, minimum: u64) -> Result<Self, HpqlError> {
        // Check the parent before creating a new file. Resume existing databases
        // in read-only operation under pressure so operators can still inspect them.
        if !path
            .try_exists()
            .map_err(|e| HpqlError::Storage(e.to_string()))?
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if !fs2::available_space(parent).is_ok_and(|bytes| bytes >= minimum) {
                return Err(HpqlError::ResourceLimit(
                    "cannot verify sufficient disk space for database creation".into(),
                ));
            }
        }
        Ok(Self {
            path: path.to_owned(),
            minimum,
            rejected: AtomicU64::new(0),
        })
    }

    pub fn available(&self) -> Option<u64> {
        fs2::available_space(&self.path).ok()
    }

    pub fn minimum(&self) -> u64 {
        self.minimum
    }

    pub fn rejected(&self) -> u64 {
        self.rejected.load(Relaxed)
    }

    pub(crate) fn ready(&self) -> bool {
        self.available().is_some_and(|free| free >= self.minimum)
    }

    pub(crate) fn check_group(&self, requests: usize) -> Result<(), &'static str> {
        let free = self.available();
        if free.is_some_and(|n| n >= self.minimum) {
            return Ok(());
        }
        let count = self.rejected.fetch_add(requests as u64, Relaxed);
        if count == 0
            || count.leading_zeros() != count.saturating_add(requests as u64).leading_zeros()
        {
            tracing::warn!(available_bytes = ?free, minimum_bytes = self.minimum, "disk reserve blocked writes");
        }
        Err(if free.is_none() {
            "cannot check database filesystem space, writes paused"
        } else {
            "database filesystem below free space threshold, writes paused"
        })
    }
}
