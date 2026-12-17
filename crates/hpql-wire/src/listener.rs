//! Admission and graceful shutdown shared by the two network daemons.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

#[derive(Debug)]
pub struct Connections {
    capacity: u16,
    slots: Arc<Semaphore>,
    stopping: watch::Sender<bool>,
    accepted: AtomicU64,
    rejected: AtomicU64,
}

impl Connections {
    pub fn new(capacity: u16) -> Self {
        Self {
            capacity,
            slots: Arc::new(Semaphore::new(capacity.into())),
            stopping: watch::channel(false).0,
            accepted: AtomicU64::default(),
            rejected: AtomicU64::default(),
        }
    }

    /// Keep the permit until the entire session, including its response, drops.
    pub fn admit(&self) -> Result<OwnedSemaphorePermit, u64> {
        let stopping = self.stopping.borrow();
        if !*stopping && let Ok(permit) = self.slots.clone().try_acquire_owned() {
            self.accepted.fetch_add(1, Relaxed);
            return Ok(permit);
        }
        Err(self.rejected.fetch_add(1, Relaxed) + 1)
    }

    pub fn active(&self) -> usize {
        self.capacity() - self.slots.available_permits()
    }

    pub fn capacity(&self) -> usize {
        self.capacity.into()
    }

    pub fn accepted(&self) -> u64 {
        self.accepted.load(Relaxed)
    }

    pub fn rejected(&self) -> u64 {
        self.rejected.load(Relaxed)
    }

    pub fn is_stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    /// Race this against handshakes and input only. Never cancel an executing
    /// command or discard its response just because shutdown was requested.
    pub async fn stopping(&self) {
        let mut rx = self.stopping.subscribe();
        let _ = rx.wait_for(|&stop| stop).await;
    }

    /// Stop new sessions, wake idle connections and wait for every permit.
    /// Dropping this future on deadline leaves admission closed.
    pub async fn drain(&self) {
        self.stopping.send_replace(true);
        let _all = self.slots.acquire_many(self.capacity.into()).await;
    }
}

/// Drop every listener before waiting for connection permits.
pub async fn stop_listeners(handles: Vec<tokio::task::JoinHandle<()>>) {
    for handle in &handles {
        handle.abort();
    }
    for handle in handles {
        let _ = handle.await;
    }
}

pub async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

/// Identify a bound socket in the service-owned directory for later cleanup.
#[cfg(unix)]
#[derive(Debug)]
pub struct SocketPath<'a> {
    path: &'a std::path::Path,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl<'a> SocketPath<'a> {
    pub fn capture(path: &'a std::path::Path) -> io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = path.symlink_metadata()?;
        if !meta.file_type().is_socket() {
            return Err(io::Error::other("expected a Unix socket"));
        }
        Ok(Self {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    pub fn remove(&self) -> io::Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        match self.path.symlink_metadata() {
            Ok(m) if m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino => {
                std::fs::remove_file(self.path)
            }
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Limit high-volume diagnostics to ten events per one-second window.
/// Only the exceptional path takes this lock.
#[derive(Debug, Default)]
pub struct LogLimiter(std::sync::Mutex<Option<(std::time::Instant, u8)>>);

impl LogLimiter {
    pub fn allow(&self) -> bool {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (start, count) = guard.get_or_insert_with(|| (std::time::Instant::now(), 0));
        if start.elapsed().as_secs() > 0 {
            *start = std::time::Instant::now();
            *count = 0;
        }
        if *count >= 10 {
            return false;
        }
        *count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn draining_wakes_late_subscribers_and_waits_for_existing_sessions() {
        let sessions = Connections::new(1);
        let permit = sessions.admit().unwrap();
        assert_eq!(sessions.admit().unwrap_err(), 1);
        assert_eq!(sessions.active(), 1);
        let mut drain = std::pin::pin!(sessions.drain());
        tokio::select! {
            biased;
            () = &mut drain => panic!("drained a live session"),
            () = sessions.stopping() => {}
        }
        drop(permit);
        drain.await;
        assert_eq!(sessions.active(), 0);
        assert_eq!(sessions.admit().unwrap_err(), 2);
    }
}
