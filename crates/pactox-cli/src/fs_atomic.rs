//! Atomic and standard file writing helpers for `pactox` outputs.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

const MAX_TEMP_ATTEMPTS: u32 = 16;

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            remove_temp_best_effort(&path);
        }
    }
}

/// Writes `content` to `path` atomically using a unique sibling temporary file.
///
/// The file is created with `create_new`, flushed, synced to disk via `sync_all`,
/// and renamed over the destination in the same directory.
pub(crate) fn write_file_atomic(path: &Path, content: &str) -> Result<()> {
    ensure_parent_dir(path)?;
    let (tmp_path, mut file) = create_unique_temp_file(path)?;
    let mut guard = TempFileGuard::new(tmp_path);

    let write_res = file
        .write_all(content.as_bytes())
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let display = guard
            .path()
            .map_or_else(|| path.display().to_string(), |p| p.display().to_string());
        return Err(err).with_context(|| format!("failed to write {display}"));
    }

    let Some(src_path) = guard.path() else {
        bail!(
            "internal error: missing temporary path for {}",
            path.display()
        );
    };
    fs::rename(src_path, path).with_context(|| format!("failed to replace {}", path.display()))?;
    guard.disarm();
    Ok(())
}

/// Writes `content` to `path`, creating missing parent directories first.
pub(crate) fn write_report_file(path: &Path, content: &str) -> Result<()> {
    ensure_parent_dir(path)?;
    fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    Ok(())
}

fn create_unique_temp_file(path: &Path) -> Result<(PathBuf, File)> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("pactox.out");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());

    for attempt in 0u32..MAX_TEMP_ATTEMPTS {
        let candidate =
            path.with_file_name(format!(".{file_name}.pactox.tmp.{pid}.{nanos}.{attempt}"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to create temp file {}", candidate.display())
                });
            }
        }
    }
    bail!("failed to allocate unique temp file for {}", path.display());
}

fn remove_temp_best_effort(path: &Path) {
    if let Err(err) = fs::remove_file(path) {
        eprintln!(
            "warning: failed to remove temporary file {}: {err}",
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_file_atomic_creates_and_replaces_target_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested").join("mcp.lock.json");
        write_file_atomic(&target, "first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");

        write_file_atomic(&target, "second").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");

        let leftover = fs::read_dir(dir.path().join("nested"))
            .unwrap()
            .filter_map(Result::ok)
            .count();
        assert_eq!(leftover, 1);
    }
}
