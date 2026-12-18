//! The per-run lock file that orders every operation on a run, and the blocking worker that
//! keeps the lock while file I/O runs.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::time::Duration;

use super::files::{io_error, plain_path, validate_path};
use super::ArtifactRun;
use crate::{Error, Result};

pub(super) const LOCK_FILE: &str = ".lock";
/// Pause between attempts to take a contended run lock.
const LOCK_RETRY: Duration = Duration::from_millis(10);

impl ArtifactRun {
    /// Take the run lock, waiting as long as another holder keeps it.
    pub(super) async fn lock(&self, init: bool) -> Result<File> {
        let lock = self.open_lock(init)?;
        while !try_lock(&lock)? {
            tokio::time::sleep(LOCK_RETRY).await;
        }
        Ok(lock)
    }

    /// Take the run lock of an existing run, waiting at most `wait`. `None` means another
    /// holder kept the lock for the whole wait, so the caller must leave the run untouched.
    pub(super) async fn lock_within(&self, wait: Duration) -> Result<Option<File>> {
        let lock = self.open_lock(false)?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if try_lock(&lock)? {
                return Ok(Some(lock));
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            tokio::time::sleep(LOCK_RETRY.min(left)).await;
        }
    }

    fn open_lock(&self, init: bool) -> Result<File> {
        if init {
            match fs::create_dir(&self.directory) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(io_error(err)),
            }
        }
        plain_path(&self.directory, true)?;
        let path = self.directory.join(LOCK_FILE);
        match path.symlink_metadata() {
            Ok(metadata) => validate_path(&metadata, false)?,
            Err(err) if init && err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(io_error(err)),
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(init)
            .truncate(false)
            .open(path)
            .map_err(io_error)
    }
}

/// Try the exclusive lock once. `false` means another holder has it.
fn try_lock(lock: &File) -> Result<bool> {
    match lock.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(err)) => Err(io_error(err)),
    }
}

// The blocking worker owns the lock until all file I/O finishes, even if the caller cancels.
pub(super) async fn blocking<T: Send + 'static>(
    lock: File,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<(File, T)> {
    tokio::task::spawn_blocking(move || Ok((lock, work()?)))
        .await
        .map_err(|err| Error::Unavailable(err.to_string()))?
}
