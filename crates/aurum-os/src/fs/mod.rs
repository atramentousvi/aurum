// SPDX-License-Identifier: GPL-3.0-only

//! File-system operations with security or durability requirements that the
//! standard library cannot express portably.

use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;

#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
use windows as imp;

/// Creates a new file that only the current user can read or write, and
/// opens it for reading and writing.
///
/// Fails if `path` already exists. On Unix the file is created with mode
/// `0600`. On Windows it is created with an owner set to the current user
/// and a protected DACL granting full access to that user only, so no
/// permissions are inherited from the directory.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    imp::create_private_file(path)
}

/// Creates `path` and any missing parents. On Unix each directory created
/// gets mode `0700`; existing directories are left as they are. On Windows
/// the directories inherit the ACL of their parent, which for the per-user
/// application-data folders is already limited to the user; the files Aurum
/// puts there are created private by [`create_private_file`] in any case.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Atomically replaces `to` with `from` and makes the rename durable.
///
/// On Unix this renames and then flushes the containing directory. On
/// Windows it uses `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` and
/// `MOVEFILE_WRITE_THROUGH`. Both paths must be in the same directory.
pub fn durable_replace(from: &Path, to: &Path) -> io::Result<()> {
    imp::durable_replace(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn private_directories_are_created_with_parents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a").join("b");
        create_private_dir_all(&path).unwrap();
        create_private_dir_all(&path).unwrap();
        assert!(path.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [dir.path().join("a"), path] {
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
        }
    }

    #[test]
    fn creates_file_and_refuses_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let mut f = create_private_file(&path).unwrap();
        f.write_all(b"secret").unwrap();
        drop(f);
        assert_eq!(
            create_private_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut s = String::new();
        File::open(&path).unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "secret");
    }

    #[cfg(unix)]
    #[test]
    fn unix_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        create_private_file(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_is_user_only_and_not_inherited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        create_private_file(&path).unwrap();
        let out = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let aces: Vec<&str> = text.lines().filter(|l| l.contains(":(")).collect();
        assert_eq!(aces.len(), 1, "expected exactly one ACE, got:\n{text}");
        assert!(aces[0].contains("(F)"), "expected full control:\n{text}");
        assert!(!text.contains("(I)"), "no ACE may be inherited:\n{text}");
        let user = std::env::var("USERNAME").unwrap().to_lowercase();
        assert!(
            aces[0].to_lowercase().contains(&user),
            "ACE must name {user}:\n{text}"
        );
    }

    #[test]
    fn durable_replace_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, b"new").unwrap();
        std::fs::write(&b, b"old").unwrap();
        durable_replace(&a, &b).unwrap();
        assert!(!a.exists());
        assert_eq!(std::fs::read(&b).unwrap(), b"new");
    }
}
