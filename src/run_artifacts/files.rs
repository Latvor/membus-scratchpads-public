//! Files in the run directory: plain-path checks, root binding, and streaming, hashing and
//! unlinking payloads.

use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{digest, Error, Result};

pub(super) fn io_error(err: io::Error) -> Error {
    Error::Unavailable(err.to_string())
}

pub(super) fn validate_path(metadata: &fs::Metadata, directory: bool) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err(Error::Corrupt);
        }
    }
    if (directory && metadata.is_dir()) || (!directory && metadata.is_file()) {
        Ok(())
    } else {
        Err(Error::Corrupt)
    }
}

pub(super) fn plain_path(path: &Path, directory: bool) -> Result<()> {
    validate_path(&path.symlink_metadata().map_err(io_error)?, directory)
}

pub(super) fn ensure_absent(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Error::Conflict),
        Err(err) => Err(io_error(err)),
    }
}

/// Unlink a regular payload file and return its exact length, or `None` if it was absent.
pub(super) fn unlink(path: &Path) -> Result<Option<u64>> {
    let Some(bytes) = payload_len(path)? else {
        return Ok(None);
    };
    fs::remove_file(path).map_err(io_error)?;
    Ok(Some(bytes))
}

/// Exact length of a regular payload file. Absence is `None`; any other entry is corrupt.
pub(super) fn payload_len(path: &Path) -> Result<Option<u64>> {
    match path.symlink_metadata() {
        Ok(meta) => {
            validate_path(&meta, false)?;
            Ok(Some(meta.len()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(io_error(err)),
    }
}

/// Canonicalize a scratch root, require a plain directory and derive its stable binding.
pub(crate) fn bind_root(root: &Path) -> Result<(PathBuf, String)> {
    let root = root.canonicalize().map_err(io_error)?;
    plain_path(&root, true)?;
    let binding = digest(root.as_os_str().as_encoded_bytes());
    Ok((root, binding))
}

pub(super) fn fingerprint(mut source: File, bytes: u64) -> Result<String> {
    source.rewind().map_err(io_error)?;
    transfer(&mut source, io::sink(), bytes)
}

pub(super) fn write_payload(path: &Path, mut source: File, bytes: u64) -> Result<String> {
    source.rewind().map_err(io_error)?;
    let mut file = File::create_new(path).map_err(io_error)?;
    let sha = transfer(&mut source, &mut file, bytes)?;
    file.sync_all().map_err(io_error)?;
    Ok(sha)
}

// The copy reads one extra byte for validation and never writes past the reservation.
pub(super) fn transfer(
    source: &mut File,
    mut output: impl Write,
    mut remaining: u64,
) -> Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    while remaining != 0 {
        let length = remaining.min(buffer.len() as u64) as usize;
        let count = source.read(&mut buffer[..length]).map_err(io_error)?;
        if count == 0 {
            return Err(Error::Corrupt);
        }
        hash.update(&buffer[..count]);
        output.write_all(&buffer[..count]).map_err(io_error)?;
        remaining -= count as u64;
    }
    if source.read(&mut buffer[..1]).map_err(io_error)? != 0 {
        return Err(Error::Corrupt);
    }
    Ok(format!("{:x}", hash.finalize()))
}
