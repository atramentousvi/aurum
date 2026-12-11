// SPDX-License-Identifier: GPL-3.0-only

//! Atomic saves, the advisory write lock and bounded file reads
//! (`docs/format-v1.md` section 12).

use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aurum_os::fs::{create_private_file, durable_replace};

use crate::crypto;
use crate::error::{Error, Result};

/// The steps of an atomic save, in order. Tests inject a failure at each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    CreateTemp,
    WriteTemp,
    SyncTemp,
    CopyBackup,
    ReplaceBackup,
    ReplaceVault,
}

/// Lets tests make a chosen step fail. Production code passes `NoFaults`.
pub(crate) trait FaultHook {
    fn before(&mut self, step: Step) -> io::Result<()>;
}

pub(crate) struct NoFaults;

impl FaultHook for NoFaults {
    fn before(&mut self, _step: Step) -> io::Result<()> {
        Ok(())
    }
}

fn sibling(path: &Path, suffix: &str) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or(Error::Malformed("vault path has no file name"))?;
    let mut s = OsString::from(name);
    s.push(suffix);
    Ok(path.with_file_name(s))
}

fn temp_sibling(path: &Path, what: &str) -> Result<PathBuf> {
    let r = crypto::random_array::<8>()?;
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let name = path
        .file_name()
        .ok_or(Error::Malformed("vault path has no file name"))?;
    let mut s = OsString::from(".");
    s.push(name);
    s.push(format!(".{what}-{hex}.tmp"));
    Ok(path.with_file_name(s))
}

/// Path of the backup kept beside a vault.
pub(crate) fn backup_path(path: &Path) -> Result<PathBuf> {
    sibling(path, ".bak")
}

/// Writes `bytes` to a new private file at `tmp` and flushes it.
fn write_private(
    tmp: &Path,
    bytes: &[u8],
    hook: &mut dyn FaultHook,
    write: Step,
    sync: Step,
) -> Result<()> {
    let mut f = create_private_file(tmp)?;
    hook.before(write)?;
    f.write_all(bytes)?;
    hook.before(sync)?;
    f.sync_all()?;
    Ok(())
}

/// Atomically replaces the file at `path` with `bytes`, keeping the old
/// file as `<path>.bak` when `keep_backup` is set.
pub(crate) fn atomic_write(
    path: &Path,
    bytes: &[u8],
    keep_backup: bool,
    hook: &mut dyn FaultHook,
) -> Result<()> {
    let tmp = temp_sibling(path, "new")?;
    hook.before(Step::CreateTemp)?;
    let result = (|| -> Result<()> {
        write_private(&tmp, bytes, hook, Step::WriteTemp, Step::SyncTemp)?;
        if keep_backup && path.exists() {
            let old = read_limited(path, u64::MAX)?;
            let bak_tmp = temp_sibling(path, "bak")?;
            hook.before(Step::CopyBackup)?;
            let r = write_private(
                &bak_tmp,
                &old,
                &mut NoFaults,
                Step::WriteTemp,
                Step::SyncTemp,
            )
            .and_then(|()| {
                hook.before(Step::ReplaceBackup)?;
                durable_replace(&bak_tmp, &backup_path(path)?)?;
                Ok(())
            });
            if r.is_err() {
                let _ = std::fs::remove_file(&bak_tmp);
            }
            r?;
        }
        hook.before(Step::ReplaceVault)?;
        durable_replace(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Reads a whole file, refusing files larger than `max` bytes.
pub(crate) fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    if len > max {
        return Err(Error::TooLarge("file"));
    }
    let cap = usize::try_from(len).map_err(|_| Error::TooLarge("file"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|_| Error::TooLarge("file"))?;
    // The file may grow after the size check; never read past the limit.
    f.take(max.saturating_add(1).min(len.saturating_add(1)))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > len.min(max) {
        return Err(Error::TooLarge("file"));
    }
    Ok(buf)
}

/// An exclusive advisory lock on `<path>.lock`, held until dropped.
///
/// The lock file is left in place on release: deleting it would race with
/// another process that is acquiring it.
#[derive(Debug)]
pub(crate) struct WriteLock {
    _file: File,
}

impl WriteLock {
    pub(crate) fn acquire(path: &Path) -> Result<Self> {
        let lock_path = sibling(path, ".lock")?;
        let file = match create_private_file(&lock_path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                OpenOptions::new().read(true).write(true).open(&lock_path)?
            }
            Err(e) => return Err(e.into()),
        };
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(Error::Locked),
            Err(TryLockError::Error(e)) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_keeps_backup() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.aurum");
        atomic_write(&p, b"one", true, &mut NoFaults).unwrap();
        assert!(!backup_path(&p).unwrap().exists());
        atomic_write(&p, b"two", true, &mut NoFaults).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(std::fs::read(backup_path(&p).unwrap()).unwrap(), b"one");
        // No temporary files are left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.aurum");
        atomic_write(&p, b"one", true, &mut NoFaults).unwrap();
        atomic_write(&p, b"two", true, &mut NoFaults).unwrap();
        for f in [p.clone(), backup_path(&p).unwrap()] {
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    struct FailAt(Step);
    impl FaultHook for FailAt {
        fn before(&mut self, step: Step) -> io::Result<()> {
            if step == self.0 {
                Err(io::Error::other("injected"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn failure_at_any_step_leaves_old_or_new_file() {
        for step in [
            Step::CreateTemp,
            Step::WriteTemp,
            Step::SyncTemp,
            Step::CopyBackup,
            Step::ReplaceBackup,
            Step::ReplaceVault,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let p = dir.path().join("v.aurum");
            atomic_write(&p, b"old", true, &mut NoFaults).unwrap();
            assert!(atomic_write(&p, b"new", true, &mut FailAt(step)).is_err());
            assert_eq!(std::fs::read(&p).unwrap(), b"old", "step {step:?}");
            let leftovers = std::fs::read_dir(dir.path())
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".tmp")
                })
                .count();
            assert_eq!(leftovers, 0, "step {step:?} left a temporary file");
        }
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.aurum");
        let l = WriteLock::acquire(&p).unwrap();
        assert!(matches!(WriteLock::acquire(&p), Err(Error::Locked)));
        drop(l);
        WriteLock::acquire(&p).unwrap();
    }

    #[test]
    fn read_limited_refuses_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, [0u8; 100]).unwrap();
        assert!(matches!(read_limited(&p, 99), Err(Error::TooLarge(_))));
        assert_eq!(read_limited(&p, 100).unwrap().len(), 100);
    }
}
